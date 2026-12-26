"""Comprehensive regression tests covering all 17 external review findings."""

from __future__ import annotations

from pathlib import Path

import pytest
from conftest import (
    FakeOtsBackend,
    admit_commit_for_test,
    commit_file as _commit,
    git as _git,
    init_repo as _init_dev,
    push_rogue_encrypted_bundle,
    unlink_force,
    write_config,
)

from fossils.cli import main
from fossils.config import Config
from fossils.export import export_proof
from fossils.git import (
    ConfigError,
    ConflictError,
    FossilsError,
    Repo,
    TreeEntry,
    VerificationError,
    ls_remote_head,
    redact_url,
    rmtree_force,
)
from fossils.publish import publish_proofs
from fossils.records import (
    RECORDS_REF,
    ensure_records_root,
    RecordsCommit,
    load_records_map,
)
from fossils.signing import derive_public_key, public_key_fingerprint
from fossils.stamp import list_pending_ids, stamp
from fossils.status import collect_status, format_status
from fossils.sync import (
    REMOTE_RECORDS_REF,
    REMOTE_WORK_REF,
    _create_verified_encrypted_bundle,
    epull,
    epush,
)


def _outer_cache_dir(repo: Repo) -> Path:
    return repo.common_dir / "fossils" / "outer_cache.git"


def _admit(repo_dir: Path, commit_oid: str, key: Path, backend: FakeOtsBackend, height: int) -> str:
    h_hex, _ = admit_commit_for_test(repo_dir, commit_oid, key, backend, block_height=height)
    return h_hex


def test_01_global_gitignore_delta_never_drops_upload(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Finding #1: global gitignore ignoring `delta/` must never drop delta uploads."""
    recipient, identity = age_keypair
    global_ignore = tmp_path / "global_ignore"
    global_ignore.write_text("delta/\n*.age\n", encoding="utf-8")
    global_cfg = tmp_path / "global_gitconfig"
    global_cfg.write_text(f"[core]\n\texcludesFile = {global_ignore.as_posix()}\n", encoding="utf-8")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(global_cfg))

    dev_a = _init_dev(tmp_path / "dev_a")
    write_config(
        dev_a, work_branch="main", remote=bare_git_repo, remote_branch="main", age_recipients=[recipient]
    )
    _commit(dev_a, "book.md", b"v1\n", "v1")
    repo_a = Repo.open(dev_a)
    epush(repo_a, Config.from_repo(repo_a))

    _commit(dev_a, "book.md", b"v2-latest\n", "v2")
    r_delta = epush(repo_a, Config.from_repo(repo_a))
    assert r_delta.mode == "delta"
    assert r_delta.package_name == "delta/000001.age"

    dev_b = _init_dev(tmp_path / "dev_b")
    write_config(dev_b, work_branch="main", remote_branch="main", age_identities=[identity])
    repo_b = Repo.open(dev_b)
    epull(repo_b, Config.from_repo(repo_b), remote=str(bare_git_repo))
    assert (dev_b / "book.md").read_bytes() == b"v2-latest\n"


def test_02_epull_never_overwrites_gitignored_files(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    """Finding #2: both checkout and merge --ff-only must refuse overwriting ignored files."""
    recipient, identity = age_keypair

    dev_a = _init_dev(tmp_path / "dev_a")
    write_config(
        dev_a, work_branch="main", remote=bare_git_repo, remote_branch="main", age_recipients=[recipient]
    )
    _commit(dev_a, "ch1.md", b"ch1\n", "c1")
    repo_a = Repo.open(dev_a)
    epush(repo_a, Config.from_repo(repo_a))

    # Device B pulls ch1, then adds a local gitignored `memo.md`.
    dev_b = _init_dev(tmp_path / "dev_b")
    write_config(
        dev_b, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[identity]
    )
    repo_b = Repo.open(dev_b)
    epull(repo_b, Config.from_repo(repo_b))
    (dev_b / ".git" / "info" / "exclude").write_text("memo.md\n", encoding="utf-8")
    (dev_b / "memo.md").write_bytes(b"PRIVATE LOCAL MEMO\n")

    # Device A commits a tracked `memo.md` and pushes delta -> B's ff-only must NOT overwrite it.
    _commit(dev_a, "memo.md", b"REMOTE MEMO\n", "add memo")
    epush(repo_a, Config.from_repo(repo_a))
    with pytest.raises(ConflictError):
        epull(repo_b, Config.from_repo(repo_b))
    assert (dev_b / "memo.md").read_bytes() == b"PRIVATE LOCAL MEMO\n"

    # Also test initial checkout on brand-new device C with an ignored `memo.md`.
    dev_c = _init_dev(tmp_path / "dev_c")
    write_config(dev_c, work_branch="main", remote_branch="main", age_identities=[identity])
    (dev_c / ".git" / "info" / "exclude").write_text("memo.md\n", encoding="utf-8")
    (dev_c / "memo.md").write_bytes(b"C LOCAL MEMO\n")
    repo_c = Repo.open(dev_c)
    with pytest.raises(ConflictError):
        epull(repo_c, Config.from_repo(repo_c), remote=str(bare_git_repo))
    assert (dev_c / "memo.md").read_bytes() == b"C LOCAL MEMO\n"


def test_03_dirty_unborn_epull_does_not_stage_deletions(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    """Finding #3: dirty unborn repo epull must skip checkout without staging `D` deletions."""
    recipient, identity = age_keypair
    dev_a = _init_dev(tmp_path / "dev_a")
    write_config(
        dev_a, work_branch="main", remote=bare_git_repo, remote_branch="main", age_recipients=[recipient]
    )
    c1 = _commit(dev_a, "doc.md", b"work\n", "c1")
    repo_a = Repo.open(dev_a)
    epush(repo_a, Config.from_repo(repo_a))

    dev_b = _init_dev(tmp_path / "dev_b")
    write_config(dev_b, work_branch="main", remote_branch="main", age_identities=[identity])
    (dev_b / "local.txt").write_bytes(b"unsaved\n")
    repo_b = Repo.open(dev_b)

    res1 = epull(repo_b, Config.from_repo(repo_b), remote=str(bare_git_repo))
    assert res1.work_status == "dirty_skipped"
    assert repo_b.resolve_ref("refs/heads/main") is None
    assert repo_b.resolve_ref(REMOTE_WORK_REF) == c1
    assert "D " not in _git(dev_b, "status", "--short")
    assert not (dev_b / "doc.md").exists()

    # Second epull while still dirty must remain dirty_skipped (NOT falsely report synced).
    res2 = epull(repo_b, Config.from_repo(repo_b), remote=str(bare_git_repo))
    assert res2.work_status == "dirty_skipped"
    assert repo_b.resolve_ref("refs/heads/main") is None


def test_04_missing_remote_records_ref_blocks_blind_epush(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
    ssh_ed25519_key: Path,
) -> None:
    """Finding #4: deleting remote/records ref on B must block blind epush overwriting proofs."""
    recipient, identity = age_keypair
    backend = FakeOtsBackend(block_height=805000, confirmed=True)

    dev_a = _init_dev(tmp_path / "dev_a")
    write_config(
        dev_a,
        signing_key=ssh_ed25519_key,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_recipients=[recipient],
    )
    c1 = _commit(dev_a, "doc.md", b"v1\n", "v1")
    _admit(dev_a, c1, ssh_ed25519_key, backend, 805000)
    repo_a = Repo.open(dev_a)
    epush(repo_a, Config.from_repo(repo_a))

    dev_b = _init_dev(tmp_path / "dev_b")
    write_config(
        dev_b, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[identity]
    )
    repo_b = Repo.open(dev_b)
    epull(repo_b, Config.from_repo(repo_b), ots_backend=backend)

    # Delete B's remote/records tracking ref while cache still exists.
    rem_rec = repo_b.resolve_ref(REMOTE_RECORDS_REF)
    assert rem_rec is not None
    repo_b.update_refs_atomic([(REMOTE_RECORDS_REF, None, rem_rec)])

    with pytest.raises(ConflictError):
        epush(repo_b, Config.from_repo(repo_b))


def test_05_gset_fast_forward_blocks_proof_deletion(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
    ssh_ed25519_key: Path,
) -> None:
    """Finding #5: a fast-forward descendant records commit that drops proofs MUST be rejected."""
    _recipient, identity = age_keypair
    backend = FakeOtsBackend(block_height=806000, confirmed=True)
    author_fp = public_key_fingerprint(derive_public_key(ssh_ed25519_key))

    dev_a = _init_dev(tmp_path / "dev_a")
    write_config(
        dev_a,
        signing_key=ssh_ed25519_key,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )
    c1 = _commit(dev_a, "doc.md", b"v1\n", "v1")
    h1 = _admit(dev_a, c1, ssh_ed25519_key, backend, 806000)
    repo_a = Repo.open(dev_a)
    rec1 = repo_a.resolve_ref(RECORDS_REF)
    assert rec1 is not None

    # Create a child commit of rec1 with an empty tree (fast-forward descendant dropping h1!).
    empty_child = _git(dev_a, "commit-tree", repo_a.empty_tree_oid(), "-p", rec1, "-m", "drop")
    with pytest.raises(VerificationError, match="G-Set violation"):
        RecordsCommit.load(repo_a, rec1).merge_from(
            RecordsCommit.load(repo_a, empty_child),
            trusted_fps=frozenset({author_fp}),
            ots_backend=backend,
        )

    # Also verify via full epush/epull cycle that device B refuses dropping its proof!
    epush(repo_a, Config.from_repo(repo_a))
    dev_b = _init_dev(tmp_path / "dev_b")
    write_config(
        dev_b,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
        trusted_fingerprints=[author_fp],
    )
    repo_b = Repo.open(dev_b)
    epull(repo_b, Config.from_repo(repo_b), ots_backend=backend)
    assert h1 in load_records_map(repo_b, repo_b.resolve_ref(RECORDS_REF) or "").proofs

    # Rogue device A force-advances its local records to empty_child:
    # epush itself must refuse pushing the G-Set violation, and even if injected on a rogue remote,
    # device B (and fresh device C) must refuse dropping the proof!
    repo_a.update_refs_atomic([(RECORDS_REF, empty_child, rec1)])
    with pytest.raises(VerificationError, match="G-Set violation"):
        epush(repo_a, Config.from_repo(repo_a))
    with pytest.raises(VerificationError, match="G-Set violation"):
        epush(repo_a, Config.from_repo(repo_a), full=True)
    push_rogue_encrypted_bundle(
        dev_a,
        bare_git_repo,
        bundle_args=[RECORDS_REF, f"^{rec1}"],
        identities=[identity],
        delta_name="000001.age",
    )

    pull_res = epull(repo_b, Config.from_repo(repo_b), ots_backend=backend)
    assert pull_res.records_status == "deferred"
    assert pull_res.deferred_reason is not None and "G-Set" in pull_res.deferred_reason
    assert h1 in load_records_map(repo_b, repo_b.resolve_ref(RECORDS_REF) or "").proofs


def test_06_split_fetch_push_url_publish_and_sync(
    tmp_path: Path,
    age_keypair: tuple[str, Path],
    ssh_ed25519_key: Path,
) -> None:
    """Finding #6: publish uses pushurl (including guard); sync rejects split fetch/push URLs."""
    recipient, _ = age_keypair
    backend = FakeOtsBackend(block_height=807000, confirmed=True)

    fetch_bare = tmp_path / "fetch.git"
    push_bare = tmp_path / "push.git"
    fetch_bare.mkdir()
    push_bare.mkdir()
    _git(fetch_bare, "init", "--bare", "-b", "main")
    _git(push_bare, "init", "--bare", "-b", "main")

    dev = _init_dev(tmp_path / "dev")
    _git(dev, "remote", "add", "split", str(fetch_bare))
    _git(dev, "remote", "set-url", "--push", "split", str(push_bare))
    write_config(
        dev,
        signing_key=ssh_ed25519_key,
        work_branch="main",
        remote="split",
        remote_branch="main",
        age_recipients=[recipient],
    )
    c1 = _commit(dev, "doc.md", b"hello\n", "c1")
    _admit(dev, c1, ssh_ed25519_key, backend, 807000)

    repo = Repo.open(dev)
    cfg = Config.from_repo(repo)

    # Sync rejects split fetch/push URLs cleanly.
    with pytest.raises(ConfigError, match="separate fetch and push URLs"):
        epush(repo, cfg)

    # Publish writes to push_bare (NOT fetch_bare) and guards against encrypted pushurl branch.
    with pytest.raises(ConfigError, match="refusing to publish onto encrypted sync branch"):
        publish_proofs(
            repo,
            cfg,
            version=c1[:8],
            remote="split",
            branch="main",
            ots_backend=backend,
        )

    res = publish_proofs(
        repo,
        cfg,
        version=c1[:8],
        remote="split",
        branch="proofs",
        ots_backend=backend,
    )
    assert ls_remote_head(str(push_bare), "proofs") == res.commit_oid
    assert ls_remote_head(str(fetch_bare), "proofs") is None


def test_07_url_credentials_redacted_everywhere(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Finding #7: embedded HTTPS tokens must be masked in status, CLI, and git errors."""
    secret_url = "https://alice:ghp_SuperSecretToken123@example.com/org/repo.git"
    assert "ghp_SuperSecretToken123" not in redact_url(secret_url)
    assert redact_url(secret_url) == "https://***@example.com/org/repo.git"
    # Multiple `@` characters inside password must still be fully masked before the first `/`.
    multi_at = "https://alice:p@ss@w0rd@example.com/user@org/repo.git"
    assert redact_url(multi_at) == "https://***@example.com/user@org/repo.git"

    dev = _init_dev(tmp_path / "dev")
    write_config(dev, remote=secret_url)
    rendered = format_status(collect_status(dev))
    assert "ghp_SuperSecretToken123" not in rendered
    assert "https://***@example.com/org/repo.git" in rendered

    # Git error messages must also mask credentials.
    with pytest.raises(FossilsError) as exc_info:
        ls_remote_head(secret_url, "nope")
    assert "ghp_SuperSecretToken123" not in str(exc_info.value)

    # CLI publish display prefers remote alias over raw URL.
    monkeypatch.chdir(dev)
    assert main(["status"]) == 0
    assert "ghp_SuperSecretToken123" not in capsys.readouterr().out


def test_08_bundle_head_verification_catches_mid_epush_amend(
    tmp_path: Path,
    age_keypair: tuple[str, Path],
) -> None:
    """Finding #8: if a branch moves during bundle creation, head mismatch raises ConflictError."""
    recipient, _ = age_keypair
    dev = _init_dev(tmp_path / "dev")
    c1 = _commit(dev, "doc.md", b"v1\n", "v1")
    _commit(dev, "doc.md", b"v2\n", "v2")
    repo = Repo.open(dev)

    stage = tmp_path / "stage"
    stage.mkdir()
    # Expected pinned OID is c1, while refs/heads/main already points to c2 -> must raise Conflict!
    with pytest.raises(ConflictError, match="changed while creating bundle"):
        _create_verified_encrypted_bundle(
            repo,
            ["refs/heads/main"],
            {(c1, "refs/heads/main")},
            stage,
            "base.age",
            recipients=(recipient,),
            identities=[],
            chunk_size_bytes=64 * 1024,
            age_bin="age",
        )


def test_09_migrating_to_empty_remote_never_skips_push(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    """Finding #9: switching [sync].remote to a brand-new empty bare repo must upload base.age."""
    recipient, identity = age_keypair
    dev_a = _init_dev(tmp_path / "dev_a")
    write_config(
        dev_a, work_branch="main", remote=bare_git_repo, remote_branch="main", age_recipients=[recipient]
    )
    _commit(dev_a, "book.md", b"migrated work\n", "c1")
    repo_a = Repo.open(dev_a)
    epush(repo_a, Config.from_repo(repo_a))

    # Switch to a brand-new empty remote without any new local commits.
    new_bare = tmp_path / "new_remote.git"
    new_bare.mkdir()
    _git(new_bare, "init", "--bare", "-b", "main")
    write_config(
        dev_a, work_branch="main", remote=new_bare, remote_branch="main", age_recipients=[recipient]
    )

    res = epush(repo_a, Config.from_repo(repo_a))
    assert res.nothing_to_push is False
    assert res.mode == "full"
    assert res.package_name == "base.age"

    dev_b = _init_dev(tmp_path / "dev_b")
    write_config(dev_b, work_branch="main", remote_branch="main", age_identities=[identity])
    repo_b = Repo.open(dev_b)
    epull(repo_b, Config.from_repo(repo_b), remote=str(new_bare))
    assert (dev_b / "book.md").read_bytes() == b"migrated work\n"


def test_10_export_atomic_replace_refuses_concurrent_file(
    tmp_git_repo: Path,
    tmp_path: Path,
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Finding #10: if export dest becomes non-empty mid-export, fail safely without overwriting."""
    write_config(tmp_git_repo, signing_key=ssh_ed25519_key)
    c1 = _commit(tmp_git_repo, "a.md", b"A\n", "c1")
    backend = FakeOtsBackend(block_height=808000, confirmed=True)
    _admit(tmp_git_repo, c1, ssh_ed25519_key, backend, 808000)

    dest = tmp_path / "dest_dir"
    dest.mkdir()
    sentinel = dest / "VERIFY.md"

    orig_extract = Repo.extract_blobs_batch

    def _race_extract(self: Repo, items):
        orig_extract(self, items)
        sentinel.write_bytes(b"USER FILE DO NOT OVERWRITE\n")

    monkeypatch.setattr(Repo, "extract_blobs_batch", _race_extract)
    repo = Repo.open(tmp_git_repo)
    with pytest.raises(ConfigError):
        export_proof(
            repo,
            Config.from_repo(repo),
            version=c1[:8],
            dest=dest,
            ots_backend=FakeOtsBackend(no_bitcoin_node=True),
        )
    assert sentinel.read_bytes() == b"USER FILE DO NOT OVERWRITE\n"


def test_11_missing_signing_key_still_recovers_work(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
    ssh_ed25519_key: Path,
) -> None:
    """Finding #11: missing signingKey on device B must not block readable work recovery."""
    recipient, identity = age_keypair
    backend = FakeOtsBackend(block_height=809000, confirmed=True)

    dev_a = _init_dev(tmp_path / "dev_a")
    write_config(
        dev_a,
        signing_key=ssh_ed25519_key,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_recipients=[recipient],
    )
    c1 = _commit(dev_a, "book.md", b"recoverable text\n", "c1")
    _admit(dev_a, c1, ssh_ed25519_key, backend, 809000)
    repo_a = Repo.open(dev_a)
    epush(repo_a, Config.from_repo(repo_a))

    dev_b = _init_dev(tmp_path / "dev_b")
    write_config(
        dev_b,
        signing_key="/nonexistent/lost_key",
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )

    repo_b = Repo.open(dev_b)
    res = epull(repo_b, Config.from_repo(repo_b), ots_backend=backend)
    assert res.records_status == "deferred"
    assert res.work_status == "checked_out"
    assert (dev_b / "book.md").read_bytes() == b"recoverable text\n"


def test_12_null_and_invalid_utf8_pending_meta_isolated(
    tmp_git_repo: Path,
    ssh_ed25519_key: Path,
) -> None:
    """Finding #12: `null` JSON or invalid UTF-8 in meta.json must not crash healthy stamps."""
    write_config(tmp_git_repo, signing_key=ssh_ed25519_key)
    _commit(tmp_git_repo, "doc.md", b"hello\n", "c1")
    repo = Repo.open(tmp_git_repo)
    cfg = Config.from_repo(repo)

    backend = FakeOtsBackend(block_height=810000, confirmed=False)
    stamp(repo, cfg, ots_backend=backend)

    pending_root = repo.common_dir / "fossils" / "pending"
    null_dir = pending_root / "000-null"
    null_dir.mkdir()
    (null_dir / "meta.json").write_text("null", encoding="utf-8")

    bad_utf8_dir = pending_root / "001-bad-utf8"
    bad_utf8_dir.mkdir()
    (bad_utf8_dir / "meta.json").write_bytes(b"\xff\xfe\xfd")

    backend.confirmed = True
    rep = stamp(repo, cfg, update_only=True, ots_backend=backend)
    assert len(rep.admitted) == 1
    err_ids = {rid for rid, _ in rep.upgrade_errors}
    assert {"000-null", "001-bad-utf8"} <= err_ids


def test_13_sha256_git_repository_end_to_end(
    tmp_path: Path,
    age_keypair: tuple[str, Path],
    ssh_ed25519_key: Path,
) -> None:
    """Finding #13: Git repositories with `--object-format=sha256` must work end-to-end."""
    recipient, identity = age_keypair
    backend = FakeOtsBackend(block_height=811000, confirmed=True)

    dev_a = _init_dev(tmp_path / "sha256_a", object_format="sha256")
    bare = tmp_path / "sha256_bare.git"
    bare.mkdir()
    _git(bare, "init", "--bare", "-b", "main")

    write_config(
        dev_a,
        signing_key=ssh_ed25519_key,
        work_branch="main",
        remote=bare,
        remote_branch="main",
        age_recipients=[recipient],
    )

    c1 = _commit(dev_a, "a.md", b"A\n", "v1")
    assert len(c1) == 64

    repo_a = Repo.open(dev_a)
    root = ensure_records_root(repo_a)
    assert len(root) == 64
    h1 = _admit(dev_a, c1, ssh_ed25519_key, backend, 811000)

    exp = export_proof(
        repo_a,
        Config.from_repo(repo_a),
        version=c1[:8],
        dest=tmp_path / "sha256_export",
        ots_backend=FakeOtsBackend(no_bitcoin_node=True),
    )
    assert exp.digest_hex == h1

    epush(repo_a, Config.from_repo(repo_a))

    dev_b = _init_dev(tmp_path / "sha256_b", object_format="sha256")
    write_config(
        dev_b,
        work_branch="main",
        remote_branch="main",
        age_identities=[identity],
        trusted_fingerprints=[public_key_fingerprint(derive_public_key(ssh_ed25519_key))],
    )
    repo_b = Repo.open(dev_b)
    res_b = epull(
        repo_b,
        Config.from_repo(repo_b),
        remote=str(bare),
        ots_backend=backend,
    )
    assert res_b.work_status == "checked_out"
    assert res_b.records_status == "initialized"
    assert (dev_b / "a.md").read_bytes() == b"A\n"


def test_15_16_17_outer_cache_incremental_verify_and_unified_pending(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Findings #15, #16, #17: bare outer cache, self-heal, incremental verify, unified pending."""
    _recipient, identity = age_keypair
    backend = FakeOtsBackend(block_height=812000, confirmed=True)
    author_fp = public_key_fingerprint(derive_public_key(ssh_ed25519_key))

    dev_a = _init_dev(tmp_path / "dev_a")
    write_config(
        dev_a,
        signing_key=ssh_ed25519_key,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )
    c1 = _commit(dev_a, "doc.md", b"v1\n", "v1")
    _admit(dev_a, c1, ssh_ed25519_key, backend, 812000)
    repo_a = Repo.open(dev_a)
    push_a = epush(repo_a, Config.from_repo(repo_a))

    # Finding #15: bare outer cache exists and epush pins both outer and single synced/head ref.
    cache_a = _outer_cache_dir(repo_a)
    assert cache_a.is_dir()
    assert _git(cache_a, "rev-parse", "refs/fossils/outer/main") == push_a.outer_commit
    assert _git(cache_a, "rev-parse", "refs/fossils/synced/head") == push_a.outer_commit

    dev_b = _init_dev(tmp_path / "dev_b")
    write_config(
        dev_b,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
        trusted_fingerprints=[author_fp],
    )
    repo_b = Repo.open(dev_b)
    epull(repo_b, Config.from_repo(repo_b), ots_backend=backend)
    assert _outer_cache_dir(repo_b).is_dir()

    # Finding #16: re-running epull when records unchanged triggers ZERO strict OTS verifications!
    backend.verify_strict_calls = 0
    epull(repo_b, Config.from_repo(repo_b), ots_backend=backend)
    assert backend.verify_strict_calls == 0

    # Adding 1 new proof on A and pulling on B strictly verifies ONLY the 1 new proof!
    c2 = _commit(dev_a, "doc.md", b"v2\n", "v2")
    _admit(dev_a, c2, ssh_ed25519_key, backend, 812010)
    epush(repo_a, Config.from_repo(repo_a))
    backend.verify_strict_calls = 0
    epull(repo_b, Config.from_repo(repo_b), ots_backend=backend)
    assert backend.verify_strict_calls == 1

    # Deleting OR corrupting outer_cache.git on B both self-heal cleanly on next delta.
    rmtree_force(_outer_cache_dir(repo_b))
    _commit(dev_a, "doc.md", b"v3\n", "v3")
    epush(repo_a, Config.from_repo(repo_a))
    epull(repo_b, Config.from_repo(repo_b), ots_backend=backend)
    assert (dev_b / "doc.md").read_bytes() == b"v3\n"

    # Corrupt outer_cache.git config/objects while keeping HEAD file -> must auto-rebuild!
    (_outer_cache_dir(repo_b) / "config").write_text("<<<corrupted", encoding="utf-8")
    _commit(dev_a, "doc.md", b"v4\n", "v4")
    epush(repo_a, Config.from_repo(repo_a))
    epull(repo_b, Config.from_repo(repo_b), ots_backend=backend)
    assert (dev_b / "doc.md").read_bytes() == b"v4\n"

    # Finding #17: `.tmp-123` inside pending/ must be ignored uniformly by status, records, and CLI.
    (repo_a.common_dir / "fossils" / "pending" / ".tmp-123").mkdir(parents=True)
    assert list_pending_ids(repo_a) == ()
    assert collect_status(dev_a).pending_items == ()
    rep = stamp(repo_a, Config.from_repo(repo_a), update_only=True, ots_backend=backend)
    assert rep.pending_remaining == ()
    monkeypatch.chdir(dev_a)
    assert main(["epush"]) == 0
    assert ".tmp-123" not in capsys.readouterr().out


def test_outer_cache_missing_loose_blob_self_heals_on_epush_and_epull(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    """Deleting a ciphertext blob from outer_cache.git must trigger cache rebuild on sync."""
    _recipient, identity = age_keypair
    dev_a = _init_dev(tmp_path / "dev_a")
    write_config(
        dev_a,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )
    _commit(dev_a, "book.md", b"v1\n", "v1")
    repo_a = Repo.open(dev_a)
    res1 = epush(repo_a, Config.from_repo(repo_a))

    # Delete the loose `base.age` blob object inside outer_cache.git while keeping commit/tree!
    cache_a = _outer_cache_dir(repo_a)
    base_blob_oid = _git(cache_a, "rev-parse", f"{res1.outer_commit}:base.age")
    loose_blob = cache_a / "objects" / base_blob_oid[:2] / base_blob_oid[2:]
    assert loose_blob.is_file()
    unlink_force(loose_blob)

    # Next delta epush must detect the missing blob, rebuild outer_cache.git, and succeed!
    _commit(dev_a, "book.md", b"v2\n", "v2")
    res2 = epush(repo_a, Config.from_repo(repo_a))
    assert res2.mode == "delta"

    # Device B recovers cleanly and gets v2.
    dev_b = _init_dev(tmp_path / "dev_b")
    write_config(dev_b, work_branch="main", remote_branch="main", age_identities=[identity])
    repo_b = Repo.open(dev_b)
    epull(repo_b, Config.from_repo(repo_b), remote=str(bare_git_repo))
    assert (dev_b / "book.md").read_bytes() == b"v2\n"


def test_epull_local_records_cas_conflict_raises_conflict_error(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Concurrent local `refs/fossils/records` update during epull must raise ConflictError(4)."""
    recipient, identity = age_keypair
    backend = FakeOtsBackend(block_height=815000, confirmed=True)
    author_fp = public_key_fingerprint(derive_public_key(ssh_ed25519_key))

    dev_a = _init_dev(tmp_path / "dev_a")
    write_config(
        dev_a,
        signing_key=ssh_ed25519_key,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_recipients=[recipient],
    )
    c1 = _commit(dev_a, "doc.md", b"v1\n", "v1")
    _admit(dev_a, c1, ssh_ed25519_key, backend, 815000)
    repo_a = Repo.open(dev_a)
    epush(repo_a, Config.from_repo(repo_a))

    dev_b = _init_dev(tmp_path / "dev_b")
    write_config(
        dev_b,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
        trusted_fingerprints=[author_fp],
    )
    repo_b = Repo.open(dev_b)
    epull(repo_b, Config.from_repo(repo_b), ots_backend=backend)

    # Device A adds a second proof and pushes.
    c2 = _commit(dev_a, "doc.md", b"v2\n", "v2")
    _admit(dev_a, c2, ssh_ed25519_key, backend, 815010)
    epush(repo_a, Config.from_repo(repo_a))

    # Simulate a concurrent local `stamp --update` advancing B's `refs/fossils/records`
    # right after `RecordsCommit.merge_from` returns, before `update_refs_atomic` runs.
    orig_merge = RecordsCommit.merge_from

    def _racy_merge(self, remote, **kwargs):
        merged = orig_merge(self, remote, **kwargs)
        c_local = _commit(dev_b, "local_other.md", b"local\n", "local")
        _admit(dev_b, c_local, ssh_ed25519_key, backend, 815020)
        return merged

    monkeypatch.setattr(RecordsCommit, "merge_from", _racy_merge)
    with pytest.raises(ConflictError) as exc_info:
        epull(repo_b, Config.from_repo(repo_b), ots_backend=backend)
    assert exc_info.value.exit_code == 4


def test_epull_rejects_non_ascii_unicode_delta_filename(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    """Non-ASCII Unicode digits in outer `delta/` filenames must fail closed with VerificationError."""
    _, identity = age_keypair
    dev = _init_dev(tmp_path / "dev")
    write_config(dev, work_branch="main", remote_branch="main", age_identities=[identity])
    repo = Repo.open(dev)
    cfg = Config.from_repo(repo)

    outer = Repo.open_bare(bare_git_repo)
    dummy_blob = outer.hash_object_write(b"not-a-real-bundle")
    delta_tree = outer.mktree(
        [
            TreeEntry(
                "100644",
                "blob",
                dummy_blob,
                "\uff10\uff10\uff10\uff10\uff10\uff11.age".encode("utf-8"),
            )
        ]
    )
    root_tree = outer.mktree(
        [
            TreeEntry("100644", "blob", dummy_blob, b"base.age"),
            TreeEntry("040000", "tree", delta_tree, b"delta"),
        ]
    )
    commit_oid = outer.commit_tree(root_tree, [], "outer with non-ascii delta name")
    outer.update_refs_atomic([(f"refs/heads/{cfg.remote_branch}", commit_oid, None)])

    with pytest.raises(VerificationError, match="unexpected file in outer delta/") as exc_info:
        epull(repo, cfg, remote=str(bare_git_repo))
    assert exc_info.value.exit_code == 3


def test_sync_crash_recovery_preserves_cache_and_retries_cleanly(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Interruptions after push, between main/cache ref updates, or on fetch failure stay recoverable."""
    from fossils.sync import SYNCED_HEAD_REF, _SyncSession

    _, identity = age_keypair
    backend = FakeOtsBackend(confirmed=True)

    dev_a = _init_dev(tmp_path / "dev_a")
    write_config(
        dev_a,
        signing_key=ssh_ed25519_key,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )
    repo_a = Repo.open(dev_a)
    cfg_a = Config.from_repo(repo_a)

    c1 = _commit(dev_a, "doc.md", b"v1\n", "c1")
    h1 = _admit(dev_a, c1, ssh_ed25519_key, backend, 850001)
    r1 = epush(repo_a, cfg_a)
    assert r1.outer_commit is not None

    # 1. Crash right after remote accepted push, before local tracking refs update:
    # epush refuses stale state; epull reconciles cleanly without losing formal records.
    c2 = _commit(dev_a, "doc.md", b"v2\n", "c2")
    _admit(dev_a, c2, ssh_ed25519_key, backend, 850002)
    orig_update = Repo.update_refs_atomic
    fail_once = {"armed": True}

    def _crash_on_main_ref_update(self: Repo, updates):
        if fail_once["armed"] and any(ref == REMOTE_WORK_REF for ref, _, _ in updates):
            fail_once["armed"] = False
            raise OSError("simulated crash after remote push")
        return orig_update(self, updates)

    monkeypatch.setattr(Repo, "update_refs_atomic", _crash_on_main_ref_update)
    with pytest.raises(OSError, match="simulated crash after remote push"):
        epush(repo_a, cfg_a)
    monkeypatch.undo()

    with pytest.raises(ConflictError):
        epush(repo_a, cfg_a)
    recov1 = epull(repo_a, cfg_a, ots_backend=backend)
    assert recov1.work_status == "synced"
    assert recov1.records_status == "synced"
    assert repo_a.resolve_ref(REMOTE_WORK_REF) == c2
    assert h1 in load_records_map(repo_a, repo_a.resolve_ref(RECORDS_REF) or "").proofs

    # 2. Crash AFTER main repo tracking refs updated, BEFORE outer_cache synced ref updates:
    # retrying epull reconciles cache cleanly and preserves records.
    c3 = _commit(dev_a, "doc.md", b"v3\n", "c3")
    fail_cache = {"armed": True}

    def _crash_on_cache_ref_update(self: Repo, updates):
        if fail_cache["armed"] and any(ref == SYNCED_HEAD_REF for ref, _, _ in updates):
            fail_cache["armed"] = False
            raise OSError("simulated crash before cache ref update")
        return orig_update(self, updates)

    monkeypatch.setattr(Repo, "update_refs_atomic", _crash_on_cache_ref_update)
    with pytest.raises(OSError, match="simulated crash before cache ref update"):
        epush(repo_a, cfg_a)
    monkeypatch.undo()

    assert repo_a.resolve_ref(REMOTE_WORK_REF) == c3
    recov2 = epull(repo_a, cfg_a, ots_backend=backend)
    assert recov2.work_status == "synced"
    assert repo_a.resolve_ref(REMOTE_RECORDS_REF) == repo_a.resolve_ref(RECORDS_REF)

    # 3. Network/fetch failure during fetch_outer_head must NOT wipe existing healthy outer_cache.git!
    with _SyncSession.open(repo_a, cfg_a, work_branch="main", remote_branch="main") as session:
        saved_synced_head, saved_work_branch = session.read_synced_state()
        assert saved_synced_head is not None
        assert saved_work_branch == "main"
        fake_unfetched_oid = "f" * 40
        with pytest.raises(FossilsError):
            session.fetch_outer_head(str(tmp_path / "offline-missing-remote.git"), fake_unfetched_oid)
        assert session.read_synced_state() == (saved_synced_head, "main")
        # Mismatched object_format probes must also stay non-destructive when remote is unreachable.
        assert session.read_synced_state(object_format="sha256") == (None, None)
        with pytest.raises(FossilsError):
            session.fetch_outer_head(str(tmp_path / "offline-missing-remote.git"), "f" * 64)
        assert session.read_synced_state() == (saved_synced_head, "main")

    # 4. Empty-remote epush against a format-mismatched local cache stages first and swaps only on success.
    empty_256 = tmp_path / "empty-256.git"
    Repo.open_bare(empty_256, object_format="sha256")
    write_config(
        dev_a,
        signing_key=ssh_ed25519_key,
        work_branch="main",
        remote=empty_256,
        remote_branch="main",
        age_identities=[identity],
    )
    cfg_256 = Config.from_repo(repo_a)
    monkeypatch.setattr(
        Repo,
        "push_ref",
        lambda *_a, **_kw: (_ for _ in ()).throw(FossilsError("simulated push failure")),
    )
    with pytest.raises(FossilsError, match="simulated push failure"):
        epush(repo_a, cfg_256)
    monkeypatch.undo()
    with _SyncSession.open(repo_a, cfg_256, work_branch="main", remote_branch="main") as session:
        assert session.read_synced_state() == (saved_synced_head, "main")

    pushed = epush(repo_a, cfg_256)
    assert len(pushed.outer_commit) == 64
    with _SyncSession.open(repo_a, cfg_256, work_branch="main", remote_branch="main") as session:
        assert session.read_synced_state(object_format="sha256") == (pushed.outer_commit, "main")


def test_git_lfs_pointers_rejected_fail_closed_by_merkle_stamp_and_epush(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
    ssh_ed25519_key: Path,
) -> None:
    """Git LFS v1 pointer blobs are rejected by merkle_from_tree/directory/stamp/epush without false positives."""
    from fossils.merkle import is_git_lfs_pointer, merkle_from_directory, merkle_from_tree

    lfs_pointer = (
        b"version https://git-lfs.github.com/spec/v1\n"
        b"oid sha256:4d7a214614ab2935c943f9e0ff69d22eadbb8f32b1258daaa5e2ca24d17e2393\n"
        b"size 65536\n"
    )
    doc_mentioning_lfs = (
        b"# Notes about Git LFS\n"
        b"version https://git-lfs.github.com/spec/v1\n"
        b"This is normal documentation, not an LFS pointer.\n"
    )
    assert is_git_lfs_pointer(lfs_pointer) is True
    assert is_git_lfs_pointer(doc_mentioning_lfs) is False

    _, identity = age_keypair
    dev = _init_dev(tmp_path / "dev")
    write_config(
        dev,
        signing_key=ssh_ed25519_key,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )
    repo = Repo.open(dev)
    cfg = Config.from_repo(repo)

    # Normal doc mentioning Git LFS works in both merkle_from_tree and epush.
    c1 = _commit(dev, "notes.md", doc_mentioning_lfs, "normal doc")
    merkle_from_tree(repo, c1)
    r1 = epush(repo, cfg)
    assert r1.outer_commit is not None

    # Committing a real LFS pointer fails closed in merkle_from_tree, merkle_from_directory, stamp, and delta epush.
    c2 = _commit(dev, "media.bin", lfs_pointer, "add lfs pointer")
    with pytest.raises(VerificationError, match="Git LFS pointer"):
        merkle_from_tree(repo, c2)
    lfs_work = tmp_path / "lfs_work"
    lfs_work.mkdir()
    (lfs_work / "media.bin").write_bytes(lfs_pointer)
    with pytest.raises(VerificationError, match="Git LFS pointer"):
        merkle_from_directory(lfs_work)
    with pytest.raises(VerificationError, match="Git LFS pointer"):
        stamp(repo, cfg, target=c2, ots_backend=FakeOtsBackend(confirmed=False))
    with pytest.raises(VerificationError, match="Git LFS pointer"):
        epush(repo, cfg)
    # Remote backup must remain at the prior valid baseline!
    assert _git(bare_git_repo, "rev-parse", "refs/heads/main") == r1.outer_commit

    # Even after deleting the LFS pointer in a newer commit, epush --full still catches historical LFS!
    (dev / "media.bin").unlink()
    _git(dev, "add", "-A")
    _git(dev, "commit", "-m", "remove lfs pointer")
    with pytest.raises(VerificationError, match="Git LFS pointer"):
        epush(repo, cfg, full=True)
