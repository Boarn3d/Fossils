"""Integration tests for `fossils fsck` read-only consistency checks and recovery drills."""

from __future__ import annotations

import os
from dataclasses import replace
from pathlib import Path

import pytest
from conftest import (
    FakeOtsBackend,
    admit_commit_for_test as _admit,
    commit_file as _commit,
    git as _git,
    init_repo as _init_repo,
    push_rogue_encrypted_bundle,
    write_config,
)

from fossils.age import encrypt_stream_to_tree
from fossils.cli import main
from fossils.config import Config
from fossils.fsck import format_fsck, run_fsck
from fossils.git import ConfigError, FossilsError, Repo, TreeEntry, VerificationError, rmtree_force
from fossils.ots import BlockHeader, parse_ots_proof, serialize_ots_proof
from fossils.ots.wire import OTS_V1_SHA256_PREFIX, Timestamp, UnknownAttestation
from fossils.publish import publish_proofs
from fossils.records import RECORDS_REF, read_proofs_subtree_batch
from fossils.stamp import stamp, update_pending
from fossils.sync import epull, epush


def test_fsck_full_drill_local_remote_publish_offline_and_strict_ots(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Default fsck verifies local, encrypted remote drill, and publish strictly; --offline opts out of OTS node."""
    _, identity = age_keypair
    backend_ok = FakeOtsBackend(block_height=870000, confirmed=True)
    backend_no_node = FakeOtsBackend(no_bitcoin_node=True)

    pub_bare = tmp_path / "pub.git"
    pub_bare.mkdir()
    _git(pub_bare, "init", "--bare")

    dev = _init_repo(tmp_path / "dev")
    write_config(
        dev,
        signing_key=ssh_ed25519_key,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="vault-enc",
        age_identities=[identity],
        publish_remote=pub_bare,
        publish_branch="proofs",
    )
    repo = Repo.open(dev)
    cfg = Config.from_repo(repo)

    # Chunked base.age + work-only delta + records-only delta + pending request + public branch.
    c1 = _commit(dev, "blob.bin", os.urandom(80 * 1024), "c1")
    _admit(dev, c1, ssh_ed25519_key, backend_ok, block_height=870001)
    epush(repo, cfg, chunk_size_bytes=32 * 1024)

    c2 = _commit(dev, "story.md", b"v2\n", "c2")
    epush(repo, cfg)
    _admit(dev, c2, ssh_ed25519_key, backend_ok, block_height=870002)
    epush(repo, cfg)

    publish_proofs(repo, cfg, publish_all=True, ots_backend=backend_ok)

    c3 = _commit(dev, "story.md", b"v3-pending\n", "c3")
    pending_rep = stamp(repo, cfg, target=c3, ots_backend=FakeOtsBackend(confirmed=False))
    assert pending_rep.status == "created"
    assert pending_rep.request_id is not None

    # Delete local outer_cache.git to prove fsck --remote is read-only and never relies on or recreates it!
    cache_dir = repo.common_dir / "fossils" / "outer_cache.git"
    rmtree_force(cache_dir)

    # 1. Default strict run checks all 3 configured scopes and passes with a working Bitcoin node.
    report = run_fsck(repo, cfg, ots_backend=backend_ok)
    assert report.offline_ots is False
    assert report.skipped == ()
    assert report.local is not None
    assert report.local.snapshot_count == 2
    assert report.local.proof_count == 2
    assert report.local.pending_healthy == 1
    assert report.remote is not None
    assert report.remote.replay.delta_count == 2
    assert report.remote.proof_count == 2
    assert report.remote.work_relation == "local_ahead"
    assert report.remote.records_relation == "synced"
    assert report.publish is not None
    assert report.publish.proof_count == 2
    assert not cache_dir.exists()

    rendered = format_fsck(report)
    assert "strict (public API quorum (3/4 sources))" in rendered
    assert "zero-leakage layout" in rendered
    assert rendered.count("latest_work=") == 2

    # 2. Without --offline, an unavailable Bitcoin node MUST fail loudly (never silently downgrade!).
    with pytest.raises(FossilsError, match="Bitcoin node unavailable"):
        run_fsck(repo, cfg, ots_backend=backend_no_node)

    # 3. With --offline, OTS falls back explicitly to offline structure check and clearly reports it.
    offline_report = run_fsck(repo, cfg, offline=True, ots_backend=backend_no_node)
    assert offline_report.offline_ots is True
    assert "offline structure only (Bitcoin verification skipped)" in format_fsck(offline_report)

    # 4. Composable scope flags: --local alone, --remote alone, --publish alone.
    only_local = run_fsck(repo, cfg, check_local=True, ots_backend=backend_ok)
    assert only_local.local is not None and only_local.remote is None and only_local.publish is None
    only_remote = run_fsck(repo, cfg, check_remote=True, ots_backend=backend_ok)
    assert only_remote.remote is not None and only_remote.local is None and only_remote.publish is None
    only_pub = run_fsck(repo, cfg, check_publish=True, ots_backend=backend_ok)
    assert only_pub.publish is not None and only_pub.local is None and only_pub.remote is None

    # 5. CLI wiring test (`fossils fsck --local --offline` on a repo with no formal proofs/unconfigured remotes).
    minimal = _init_repo(tmp_path / "minimal")
    _commit(minimal, "readme.txt", b"hi\n", "init")
    monkeypatch.chdir(minimal)
    assert main(["fsck"]) == 0
    out = capsys.readouterr().out
    assert "  local:            ok (" in out
    assert "  encrypted remote: skipped (not configured)" in out
    assert "  publish:          skipped (not configured)" in out
    assert out.index("local:") < out.index("encrypted remote:") < out.index("publish:")
    assert main(["fsck", "--remote"]) == 2
    assert main(["fsck", "--publish"]) == 2
    with pytest.raises(ConfigError):
        run_fsck(Repo.open(minimal), Config(), check_remote=True)


def test_fsck_catches_corrupted_remote_delta_public_leak_pending_and_shallow(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
    ssh_ed25519_key: Path,
) -> None:
    """fsck detects corrupted remote ciphertext, public branch leaks, corrupt pending, and shallow repos."""
    _, identity = age_keypair
    backend_ok = FakeOtsBackend(block_height=871000, confirmed=True)
    pub_bare = tmp_path / "pub.git"
    pub_bare.mkdir()
    _git(pub_bare, "init", "--bare")

    dev = _init_repo(tmp_path / "dev")
    write_config(
        dev,
        signing_key=ssh_ed25519_key,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
        publish_remote=pub_bare,
        publish_branch="proofs",
    )
    repo = Repo.open(dev)
    cfg = Config.from_repo(repo)

    c1 = _commit(dev, "doc.md", b"v1\n", "c1")
    _admit(dev, c1, ssh_ed25519_key, backend_ok, block_height=871001)
    epush(repo, cfg)
    c2 = _commit(dev, "doc.md", b"v2\n", "c2")
    epush(repo, cfg)
    publish_proofs(repo, cfg, publish_all=True, ots_backend=backend_ok)

    # 1. Corrupt delta/000001.age on the remote bare repo while local repo & cache are 100% healthy:
    # zero-trust remote drill MUST catch the corrupted ciphertext!
    outer_bare = Repo.open_bare(bare_git_repo)
    old_outer = outer_bare.resolve_ref("refs/heads/main")
    assert old_outer is not None
    root_entries = {e.path: e for e in outer_bare.ls_tree(old_outer)}
    bad_delta_blob = outer_bare.hash_object_write(b"corrupted-age-ciphertext")
    bad_delta_tree = outer_bare.mktree(
        [TreeEntry("100644", "blob", bad_delta_blob, b"000001.age")]
    )
    bad_outer_tree = outer_bare.mktree(
        [
            root_entries[b"base.age"],
            TreeEntry("040000", "tree", bad_delta_tree, b"delta"),
        ]
    )
    bad_outer_commit = outer_bare.commit_tree(bad_outer_tree, [old_outer], "corrupt delta")
    outer_bare.update_refs_atomic([("refs/heads/main", bad_outer_commit, old_outer)])

    with pytest.raises(VerificationError, match="age decryption failed"):
        run_fsck(repo, cfg, check_remote=True, ots_backend=backend_ok)

    # 2. Inject an unexpected file onto the public branch -> fsck --publish MUST catch layout violation!
    pub_repo = Repo.open_bare(pub_bare)
    old_pub = pub_repo.resolve_ref("refs/heads/proofs")
    assert old_pub is not None
    pub_entries = list(pub_repo.ls_tree(old_pub))
    leak_blob = pub_repo.hash_object_write(b"leaked secret")
    pub_entries.append(TreeEntry("100644", "blob", leak_blob, b"secret.txt"))
    bad_pub_commit = pub_repo.commit_tree(pub_repo.mktree(pub_entries), [old_pub], "leak")
    pub_repo.update_refs_atomic([("refs/heads/proofs", bad_pub_commit, old_pub)])

    with pytest.raises(VerificationError, match="does not match Fossils public branch layout"):
        run_fsck(repo, cfg, check_publish=True, ots_backend=backend_ok)

    # 3. Corrupt a local pending item's signature -> fsck --local MUST fail with VerificationError!
    rep = stamp(repo, cfg, target=c2, ots_backend=FakeOtsBackend(confirmed=False))
    assert rep.status == "created"
    assert rep.request_id is not None
    sig_file = repo.common_dir / "fossils" / "pending" / rep.request_id / "work.sig"
    sig_bytes = sig_file.read_bytes()
    sig_file.write_bytes(sig_bytes[:-2] + b"XX")

    with pytest.raises(VerificationError, match="corrupted local pending request"):
        run_fsck(repo, cfg, check_local=True, ots_backend=backend_ok)

    # 4. Shallow repository MUST fail fsck --local!
    shallow_dir = tmp_path / "shallow"
    _git(tmp_path, "clone", "--depth=1", dev.as_uri(), str(shallow_dir))
    shallow_repo = Repo.open(shallow_dir)
    with pytest.raises(VerificationError, match="shallow clone"):
        run_fsck(shallow_repo, Config.from_repo(shallow_repo), check_local=True)

    # 5. Non-commit refs/fossils/records MUST fail fsck --local!
    bad_rec_dev = _init_repo(tmp_path / "bad_rec")
    _commit(bad_rec_dev, "a.txt", b"ok\n", "c1")
    bad_rec_repo = Repo.open(bad_rec_dev)
    blob_oid = bad_rec_repo.hash_object_write(b"not a commit")
    bad_rec_repo.update_refs_atomic([(RECORDS_REF, blob_oid, None)])
    with pytest.raises(VerificationError, match="does not resolve to a valid commit"):
        run_fsck(bad_rec_repo, Config.from_repo(bad_rec_repo), check_local=True)


def test_fsck_remote_drill_supports_sha256_inner_work_repo(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    """Remote drill auto-detects SHA-256 inner bundles hosted on a SHA-1 encrypted remote."""
    _, identity = age_keypair
    dev = _init_repo(tmp_path / "dev256", object_format="sha256")
    _commit(dev, "note.md", b"sha256 content\n", "c1")
    write_config(
        dev,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )
    repo = Repo.open(dev)
    cfg = Config.from_repo(repo)
    epush(repo, cfg)

    rep = run_fsck(repo, cfg, check_remote=True)
    assert rep.remote is not None
    assert rep.remote.replay.inner_object_format == "sha256"
    assert rep.remote.work_relation == "synced"
    assert rep.remote.records_relation == "synced"


def test_replay_rejects_unexpected_ref_in_epull_and_fsck(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    """Both epull and fsck --remote reject encrypted bundles containing an unexpected ref."""
    recipient, identity = age_keypair
    dev = _init_repo(tmp_path / "dev")
    _commit(dev, "note.md", b"v1\n", "c1")
    write_config(
        dev,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )
    repo = Repo.open(dev)
    cfg = Config.from_repo(repo)
    epush(repo, cfg)

    # Craft a valid Git bundle carrying an unexpected ref and inject it as delta/000001.age.
    _git(dev, "branch", "rogue")
    rogue_bundle = tmp_path / "rogue.bundle"
    _git(dev, "bundle", "create", str(rogue_bundle), "refs/heads/rogue")
    enc_dir = tmp_path / "enc"
    enc_dir.mkdir()
    with rogue_bundle.open("rb") as src:
        encrypt_stream_to_tree(
            src,
            enc_dir,
            "000001.age",
            recipients=[recipient],
            chunk_size_bytes=1024 * 1024,
        )

    outer_bare = Repo.open_bare(bare_git_repo)
    old_outer = outer_bare.resolve_ref("refs/heads/main")
    assert old_outer is not None
    root_entries = {e.path: e for e in outer_bare.ls_tree(old_outer)}
    delta_blob = outer_bare.hash_object_write((enc_dir / "000001.age").read_bytes())
    delta_tree = outer_bare.mktree([TreeEntry("100644", "blob", delta_blob, b"000001.age")])
    bad_outer_tree = outer_bare.mktree(
        [
            root_entries[b"base.age"],
            TreeEntry("040000", "tree", delta_tree, b"delta"),
        ]
    )
    bad_outer_commit = outer_bare.commit_tree(bad_outer_tree, [old_outer], "inject rogue ref")
    outer_bare.update_refs_atomic([("refs/heads/main", bad_outer_commit, old_outer)])

    expected = r"unexpected or duplicate ref in bundle delta/000001\.age: 'refs/heads/rogue'"
    with pytest.raises(VerificationError, match=expected):
        epull(repo, cfg)
    with pytest.raises(VerificationError, match=expected):
        run_fsck(repo, cfg, check_remote=True)


def test_fsck_local_and_remote_reject_gset_history_proof_stripping(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
    ssh_ed25519_key: Path,
) -> None:
    """fsck --local and --remote (strict and --offline) reject proof-dropping records commits."""
    _, identity = age_keypair
    backend = FakeOtsBackend(block_height=875000, confirmed=True)

    dev_a = _init_repo(tmp_path / "dev_a")
    write_config(
        dev_a,
        signing_key=ssh_ed25519_key,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )
    c1 = _commit(dev_a, "doc.md", b"v1\n", "c1")
    _admit(dev_a, c1, ssh_ed25519_key, backend, block_height=875001)
    repo_a = Repo.open(dev_a)
    cfg_a = Config.from_repo(repo_a)
    epush(repo_a, cfg_a)

    # Craft a fast-forward descendant of RECORDS_REF that drops all proofs (empty tip tree).
    rec1 = repo_a.resolve_ref(RECORDS_REF)
    assert rec1 is not None
    stripped = repo_a.commit_tree(repo_a.empty_tree_oid(), [rec1], "drop proofs")
    repo_a.update_refs_atomic([(RECORDS_REF, stripped, rec1)])

    # 1. fsck --local (both strict and --offline) rejects the stripped records history!
    with pytest.raises(VerificationError, match="G-Set violation"):
        run_fsck(repo_a, cfg_a, check_local=True, offline=False, ots_backend=backend)
    with pytest.raises(VerificationError, match="G-Set violation"):
        run_fsck(repo_a, cfg_a, check_local=True, offline=True, ots_backend=backend)

    # 2. Inject stripped records onto a rogue remote; fsck --remote rejects it (strict & --offline)!
    push_rogue_encrypted_bundle(
        dev_a,
        bare_git_repo,
        bundle_args=[RECORDS_REF, f"^{rec1}"],
        identities=[identity],
        delta_name="000001.age",
    )
    with pytest.raises(VerificationError, match="G-Set violation"):
        run_fsck(repo_a, cfg_a, check_remote=True, offline=False, ots_backend=backend)
    with pytest.raises(VerificationError, match="G-Set violation"):
        run_fsck(repo_a, cfg_a, check_remote=True, offline=True, ots_backend=backend)


def test_fsck_shares_ots_backend_cache_across_scopes(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Default run_fsck shares one OTS verifier cache across local, remote, and publish scopes."""
    _, identity = age_keypair
    backend_ok = FakeOtsBackend(block_height=876000, confirmed=True)
    pub_bare = tmp_path / "pub.git"
    pub_bare.mkdir()
    _git(pub_bare, "init", "--bare")

    dev = _init_repo(tmp_path / "dev")
    write_config(
        dev,
        signing_key=ssh_ed25519_key,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="vault-enc",
        age_identities=[identity],
        publish_remote=pub_bare,
        publish_branch="proofs",
    )
    repo = Repo.open(dev)
    cfg = replace(
        Config.from_repo(repo),
        ots_public_sources=("mempool.space",),
        ots_quorum=1,
    )

    c1 = _commit(dev, "a.txt", b"v1\n", "c1")
    _admit(dev, c1, ssh_ed25519_key, backend_ok, block_height=876001)
    c2 = _commit(dev, "a.txt", b"v2\n", "c2")
    _admit(dev, c2, ssh_ed25519_key, backend_ok, block_height=876002)
    epush(repo, cfg)
    publish_proofs(repo, cfg, publish_all=True, ots_backend=backend_ok)

    proofs_tree = repo.resolve_ref(f"{RECORDS_REF}:proofs")
    assert proofs_tree is not None
    _, materials_by_key = read_proofs_subtree_batch(repo, proofs_tree)
    merkle_by_height = {
        height: merkle_root
        for mat in materials_by_key.values()
        for height, merkle_root in parse_ots_proof(mat.signed_ots).bitcoin_attestations()
    }
    assert set(merkle_by_height) == {876001, 876002}

    fetched_heights: list[int] = []

    def _fake_fetch(
        label: str,
        base_url: str,
        height: int,
        timeout: float,
        *,
        allow_http: bool = False,
    ) -> BlockHeader:
        del base_url, timeout, allow_http
        fetched_heights.append(height)
        return BlockHeader(
            height=height,
            block_hash=f"{height:064x}",
            merkle_root=merkle_by_height[height],
            block_time=1700000000 + height,
            source=label,
        )

    monkeypatch.setattr("fossils.ots.verifier._fetch_esplora_header", _fake_fetch)

    report = run_fsck(repo, cfg)
    assert report.local is not None and report.local.proof_count == 2
    assert report.remote is not None and report.remote.proof_count == 2
    assert report.publish is not None and report.publish.proof_count == 2
    assert sorted(fetched_heights) == [876001, 876002]

    def _forbid_build(_config: Config | None = None) -> object:
        raise AssertionError("build_ots_backend should not be called when ots_backend is explicit")

    monkeypatch.setattr("fossils.fsck.build_ots_backend", _forbid_build)
    explicit_backend = FakeOtsBackend(block_height=876000, confirmed=True)
    explicit_report = run_fsck(repo, cfg, ots_backend=explicit_backend)
    assert explicit_report.local is not None and explicit_report.local.proof_count == 2
    assert explicit_report.remote is not None and explicit_report.remote.proof_count == 2
    assert explicit_report.publish is not None and explicit_report.publish.proof_count == 2
    assert explicit_backend.verify_strict_calls == 6


def test_fsck_catches_corrupted_pending_ots_body(
    tmp_path: Path,
    ssh_ed25519_key: Path,
) -> None:
    """`fsck --local` parses full pending `.ots` trees and rejects body/attestation corruption."""
    dev = _init_repo(tmp_path / "dev")
    write_config(dev, signing_key=ssh_ed25519_key, work_branch="main")
    c1 = _commit(dev, "note.md", b"pending body check\n", "c1")
    repo = Repo.open(dev)
    cfg = Config.from_repo(repo)

    rep = stamp(repo, cfg, target=c1, ots_backend=FakeOtsBackend(confirmed=False))
    assert rep.status == "created"
    assert rep.request_id is not None
    ots_file = repo.common_dir / "fossils" / "pending" / rep.request_id / "signed.ots"
    valid_ots = ots_file.read_bytes()
    prefix_len = len(OTS_V1_SHA256_PREFIX) + 32
    root_digest = valid_ots[len(OTS_V1_SHA256_PREFIX) : prefix_len]

    # 1. Valid header + matching root digest, but truncated body.
    ots_file.write_bytes(valid_ots[:prefix_len])
    with pytest.raises(VerificationError, match="corrupted local pending request"):
        run_fsck(repo, cfg, check_local=True, offline=True)

    # 2. Valid pending tree with trailing garbage bytes.
    ots_file.write_bytes(valid_ots + b"\x00")
    with pytest.raises(VerificationError, match="corrupted local pending request"):
        run_fsck(repo, cfg, check_local=True, offline=True)

    # 3. Syntactically valid OTS tree containing only an UnknownAttestation (never upgradable).
    unknown_only = serialize_ots_proof(
        Timestamp(
            msg=root_digest,
            attestations=[UnknownAttestation(tag=b"\x01\x02\x03\x04\x05\x06\x07\x08", payload=b"x")],
        )
    )
    ots_file.write_bytes(unknown_only)
    with pytest.raises(VerificationError, match="no pending or Bitcoin attestations"):
        run_fsck(repo, cfg, check_local=True, offline=True)

    # Restoring the intact pending receipt makes fsck pass again.
    ots_file.write_bytes(valid_ots)
    report = run_fsck(repo, cfg, check_local=True, offline=True)
    assert report.local is not None and report.local.pending_healthy == 1


def test_progress_reports_all_four_verification_loops(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
    ssh_ed25519_key: Path,
) -> None:
    """`stamp --update`, `publish --all`, `epull`, and `fsck` report i/N progress and clear cleanly."""
    from fossils.progress import progress_scope

    _, identity = age_keypair
    backend = FakeOtsBackend(block_height=880000, confirmed=False)
    pub_bare = tmp_path / "pub.git"
    pub_bare.mkdir()
    _git(pub_bare, "init", "--bare")

    dev = _init_repo(tmp_path / "dev")
    write_config(
        dev,
        signing_key=ssh_ed25519_key,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="vault-enc",
        age_identities=[identity],
        publish_remote=pub_bare,
        publish_branch="proofs",
    )
    repo = Repo.open(dev)
    cfg = Config.from_repo(repo)

    c1 = _commit(dev, "a.txt", b"v1\n", "c1")
    stamp(repo, cfg, target=c1, ots_backend=backend)
    c2 = _commit(dev, "a.txt", b"v2\n", "c2")
    stamp(repo, cfg, target=c2, ots_backend=backend)

    # 1. stamp --update
    backend.confirmed = True
    seen: list[str] = []
    with progress_scope(seen.append):
        update_pending(repo, cfg, ots_backend=backend)
    assert seen == ["updating pending 1/2...", "updating pending 2/2...", ""]

    # 2. publish --all (2 new proofs -> reports 1/2, 2/2; repeat with 0 new -> emits nothing)
    seen.clear()
    with progress_scope(seen.append):
        publish_proofs(repo, cfg, publish_all=True, ots_backend=backend)
    assert seen == ["verifying proofs 1/2...", "verifying proofs 2/2...", ""]

    seen.clear()
    with progress_scope(seen.append):
        publish_proofs(repo, cfg, publish_all=True, ots_backend=backend)
    assert seen == []

    # 3. epull onto fresh device (verifies 2 pulled records)
    epush(repo, cfg)
    dev2 = _init_repo(tmp_path / "dev2")
    write_config(
        dev2,
        signing_key=ssh_ed25519_key,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="vault-enc",
        age_identities=[identity],
    )
    seen.clear()
    with progress_scope(seen.append):
        epull(Repo.open(dev2), Config.from_repo(Repo.open(dev2)), ots_backend=backend)
    assert seen == ["verifying records 1/2...", "verifying records 2/2...", ""]

    # 4. fsck (local + remote + publish prefixed cleanly)
    seen.clear()
    with progress_scope(seen.append):
        run_fsck(repo, cfg, ots_backend=backend)
    assert seen == [
        "fsck local: verifying records 1/2...",
        "fsck local: verifying records 2/2...",
        "",
        "fsck remote: verifying records 1/2...",
        "fsck remote: verifying records 2/2...",
        "",
        "fsck publish: verifying proofs 1/2...",
        "fsck publish: verifying proofs 2/2...",
        "",
    ]


def test_cli_terminal_progress_respects_tty_and_term_dumb(
    tmp_path: Path,
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CLI `_terminal_progress` renders `\\r` updates only on interactive non-dumb `stderr`."""
    import io
    import sys

    from fossils.cli import main

    class _TtyStringIO(io.StringIO):
        def isatty(self) -> bool:
            return True

    dev = _init_repo(tmp_path / "dev")
    write_config(dev, signing_key=ssh_ed25519_key, work_branch="main")
    c1 = _commit(dev, "a.txt", b"hello\n", "c1")
    repo = Repo.open(dev)
    cfg = Config.from_repo(repo)
    backend = FakeOtsBackend(block_height=881000, confirmed=False)
    stamp(repo, cfg, target=c1, ots_backend=backend)

    monkeypatch.setattr("fossils.stamp.build_ots_backend", lambda *_a, **_k: backend)
    monkeypatch.chdir(dev)

    # Non-TTY stderr -> zero output on stderr.
    non_tty_err = io.StringIO()
    monkeypatch.setattr(sys, "stderr", non_tty_err)
    monkeypatch.setattr(sys, "stdout", io.StringIO())
    assert main(["stamp", "--update"]) == 0
    assert non_tty_err.getvalue() == ""

    # TERM=dumb on TTY stderr -> zero output on stderr.
    dumb_err = _TtyStringIO()
    monkeypatch.setenv("TERM", "dumb")
    monkeypatch.setattr(sys, "stderr", dumb_err)
    monkeypatch.setattr(sys, "stdout", io.StringIO())
    assert main(["stamp", "--update"]) == 0
    assert dumb_err.getvalue() == ""

    # Interactive TTY stderr -> prints `\rupdating pending 1/1...` and clears the line cleanly.
    tty_err = _TtyStringIO()
    tty_out = io.StringIO()
    monkeypatch.setenv("TERM", "xterm-256color")
    monkeypatch.setattr(sys, "stderr", tty_err)
    monkeypatch.setattr(sys, "stdout", tty_out)
    assert main(["stamp", "--update"]) == 0
    err_text = tty_err.getvalue()
    assert "\rupdating pending 1/1..." in err_text
    assert err_text.endswith("\r")
    assert "pending: 1" in tty_out.getvalue()
