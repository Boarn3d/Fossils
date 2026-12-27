"""End-to-end multi-device scenario tests and deterministic stateful invariant walk.

Covers real-world workflows across two active devices (A, B), a local bare encrypted
remote (relay), a public proofs remote, and a fresh recovery device (C) using real
Git, real `age`, and real OpenSSH signatures with deterministic `FakeOtsBackend`.
"""

from __future__ import annotations

import os
import random
from pathlib import Path

import pytest
from conftest import (
    FakeOtsBackend,
    admit_commit_for_test,
    commit_file,
    commit_files,
    git,
    init_repo,
    make_age_keypair,
    write_config,
)

from fossils.config import Config
from fossils.merkle import format_merkle_v1, merkle_from_tree
from fossils.export import export_proof, verify_proof_dir
from fossils.git import ConflictError, Repo
from fossils.publish import publish_proofs
from fossils.records import RECORDS_REF, load_records_map, read_proofs_subtree_batch
from fossils.signing import derive_public_key, public_key_fingerprint
from fossils.stamp import list_pending_ids, stamp
from fossils.status import collect_status, format_status
from fossils.sync import REMOTE_WORK_REF, epull, epush


def _configure_device(
    repo_dir: Path,
    *,
    remote: Path,
    recipient: str,
    identity: Path,
    signing_key: Path | None = None,
    trusted_fp: str | None = None,
    publish_remote: Path | None = None,
    chunk_size_mib: int | None = None,
) -> None:
    write_config(
        repo_dir,
        signing_key=signing_key,
        trusted_fingerprints=(trusted_fp,) if trusted_fp is not None else (),
        age_identities=(identity,),
        age_recipients=(recipient,),
        work_branch="main",
        remote=remote,
        remote_branch="main",
        chunk_size_mib=chunk_size_mib,
        publish_remote=publish_remote,
        publish_branch="proofs" if publish_remote is not None else None,
    )


def _init_bare(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    git(path, "init", "--bare")
    return path


def _proof_id_set(repo_dir: Path) -> set[tuple[str, str]]:
    repo = Repo.open(repo_dir)
    oid = repo.resolve_ref(RECORDS_REF)
    if oid is None:
        return set()
    rmap = load_records_map(repo, oid)
    return {(h_hex, pid) for h_hex, pm in rmap.proofs.items() for pid in pm}


def _snapshot_files(repo_dir: Path) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    for path in sorted(repo_dir.rglob("*")):
        if ".git" in path.parts or path.is_dir():
            continue
        out[path.relative_to(repo_dir).as_posix()] = path.read_bytes()
    return out


def test_scenario_07_08_travel_relay_pending_survives_remote_edits(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
    ssh_ed25519_key: Path,
) -> None:
    """Full travel-laptop relay: pending on A -> B pulls/edits/delta-pushes -> A updates & stamps."""
    recipient, identity = age_keypair
    author_fp = public_key_fingerprint(derive_public_key(ssh_ed25519_key))

    dev_a = init_repo(tmp_path / "dev_a")
    _configure_device(
        dev_a,
        remote=bare_git_repo,
        recipient=recipient,
        identity=identity,
        signing_key=ssh_ed25519_key,
    )
    # Travel laptop B has age keys only: no signingKey, no Bitcoin node.
    dev_b = init_repo(tmp_path / "dev_b")
    _configure_device(dev_b, remote=bare_git_repo, recipient=recipient, identity=identity)

    repo_a = Repo.open(dev_a)
    repo_b = Repo.open(dev_b)

    # 1. A writes V1, starts stamp (stays pending), and epushes without being blocked.
    v1 = commit_file(dev_a, "novel.md", b"Chapter 1 draft\n", "v1")
    v1_h1 = merkle_from_tree(repo_a, v1).root.hex()[:8]

    backend_a = FakeOtsBackend(block_height=860001, confirmed=False)
    st1 = stamp(repo_a, Config.from_repo(repo_a), ots_backend=backend_a)
    assert st1.created_request_id is not None
    assert len(list_pending_ids(repo_a)) == 1

    push1 = epush(repo_a, Config.from_repo(repo_a))
    assert push1.mode == "full"

    # 2. Travel laptop B pulls V1 cleanly; pending is local to A and never uploaded.
    no_node = FakeOtsBackend(no_bitcoin_node=True)
    pull_b1 = epull(repo_b, Config.from_repo(repo_b), ots_backend=no_node)
    assert pull_b1.work_status == "checked_out"
    assert pull_b1.records_status == "initialized"
    assert (dev_b / "novel.md").read_bytes() == b"Chapter 1 draft\n"
    assert list_pending_ids(repo_b) == ()

    # 3. Travel laptop B edits V2 and delta-pushes work back to relay.
    v2 = commit_file(dev_b, "novel.md", b"Chapter 1 + Chapter 2 on the train\n", "v2")
    push_b2 = epush(repo_b, Config.from_repo(repo_b))
    assert push_b2.mode == "delta"
    assert push_b2.work_oid == v2

    # 4. Back on desktop A: epull advances main to V2 while V1 pending ref still protects V1.
    pull_a2 = epull(repo_a, Config.from_repo(repo_a), ots_backend=backend_a)
    assert pull_a2.work_status == "fast_forwarded"
    assert (dev_a / "novel.md").read_bytes() == b"Chapter 1 + Chapter 2 on the train\n"
    assert len(list_pending_ids(repo_a)) == 1

    # 5. OTS confirms V1 -> A runs `stamp` (admits V1 AND submits V2) -> confirms & admits V2.
    backend_a.confirmed = True
    st2 = stamp(repo_a, Config.from_repo(repo_a), ots_backend=backend_a)
    assert len(st2.admitted) == 1
    assert st2.created_request_id is not None

    backend_a.block_height = 860002
    st3 = stamp(repo_a, Config.from_repo(repo_a), update_only=True, ots_backend=backend_a)
    assert len(st3.admitted) == 1
    assert list_pending_ids(repo_a) == ()
    assert len(_proof_id_set(dev_a)) == 2

    # 6. A delta-pushes both newly admitted formal proofs.
    push_a3 = epush(repo_a, Config.from_repo(repo_a))
    assert push_a3.mode == "delta"
    assert push_a3.records_untouched is False

    # 7. Travel laptop B pulls again (no trust configured, no node): work synced, records pending trust.
    pull_b3 = epull(repo_b, Config.from_repo(repo_b), ots_backend=no_node)
    assert pull_b3.work_status == "synced"
    assert pull_b3.records_status == "untrusted_pending"
    assert pull_b3.untrusted_fingerprints == (author_fp,)

    # Even if B configures trusted_fingerprints, lacking a Bitcoin node keeps records safely deferred.
    _configure_device(
        dev_b,
        remote=bare_git_repo,
        recipient=recipient,
        identity=identity,
        trusted_fp=author_fp,
    )
    pull_b3b = epull(repo_b, Config.from_repo(repo_b), ots_backend=no_node)
    assert pull_b3b.skipped_download is True
    assert pull_b3b.work_status == "synced"
    assert pull_b3b.records_status == "deferred"

    # 8. Travel laptop B writes V3 and does a work-only delta push without losing remote proofs!
    v3 = commit_file(dev_b, "novel.md", b"Chapter 1 + 2 + 3 epilogue\n", "v3")
    push_b4 = epush(repo_b, Config.from_repo(repo_b))
    assert push_b4.mode == "delta"
    assert push_b4.records_untouched is True
    assert push_b4.work_oid == v3

    # 9. Desktop A pulls V3 while preserving both V1 and V2 formal proofs.
    pull_a4 = epull(repo_a, Config.from_repo(repo_a), ots_backend=backend_a)
    assert pull_a4.work_status == "fast_forwarded"
    assert len(_proof_id_set(dev_a)) == 2

    # 10. Brand-new Device C recovers V3 AND both V1/V2 proofs, and exports old V1 via merkle-v1:.
    dev_c = init_repo(tmp_path / "dev_c")
    _configure_device(
        dev_c,
        remote=bare_git_repo,
        recipient=recipient,
        identity=identity,
        trusted_fp=author_fp,
    )
    repo_c = Repo.open(dev_c)
    pull_c = epull(repo_c, Config.from_repo(repo_c), ots_backend=backend_a)
    assert pull_c.work_status == "checked_out"
    assert pull_c.records_status == "initialized"
    assert (dev_c / "novel.md").read_bytes() == b"Chapter 1 + 2 + 3 epilogue\n"
    assert _proof_id_set(dev_c) == _proof_id_set(dev_a)

    export_v1 = tmp_path / "exported_v1"
    export_proof(repo_c, Config.from_repo(repo_c), version=v1_h1, dest=export_v1, ots_backend=backend_a)
    assert (export_v1 / "work" / "novel.md").read_bytes() == b"Chapter 1 draft\n"
    vres = verify_proof_dir(
        export_v1 / "proof",
        work_dir=export_v1 / "work",
        trusted_fps=frozenset({author_fp}),
        ots_backend=backend_a,
    )
    assert vres.work_verified is True


def test_scenario_11_dual_device_offline_stamps_gset_merge_and_publish(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
    ssh_ed25519_key: Path,
) -> None:
    """Two devices diverge offline on both work and formal proofs, then G-Set merge cleanly."""
    recipient, identity = age_keypair
    public_bare = _init_bare(tmp_path / "public.git")
    backend = FakeOtsBackend(block_height=870000, confirmed=True)

    dev_a = init_repo(tmp_path / "dev_a")
    dev_b = init_repo(tmp_path / "dev_b")
    for dev in (dev_a, dev_b):
        _configure_device(
            dev,
            remote=bare_git_repo,
            recipient=recipient,
            identity=identity,
            signing_key=ssh_ed25519_key,
            publish_remote=public_bare,
        )

    repo_a = Repo.open(dev_a)
    repo_b = Repo.open(dev_b)

    # Shared V1 baseline on both devices.
    commit_file(dev_a, "base.md", b"shared v1\n", "v1")
    epush(repo_a, Config.from_repo(repo_a))
    epull(repo_b, Config.from_repo(repo_b), ots_backend=backend)

    # Offline divergence: A stamps V2a; B independently stamps V2b.
    c_a = commit_file(dev_a, "from_a.md", b"written on A\n", "v2a")
    admit_commit_for_test(dev_a, c_a, ssh_ed25519_key, backend, block_height=870001)

    c_b = commit_file(dev_b, "from_b.md", b"written on B\n", "v2b")
    admit_commit_for_test(dev_b, c_b, ssh_ed25519_key, backend, block_height=870002)

    # A pushes first; B's asynchronous push must fail with ConflictError.
    epush(repo_a, Config.from_repo(repo_a))
    with pytest.raises(ConflictError):
        epush(repo_b, Config.from_repo(repo_b))

    # B pulls: records auto-merges as 2-parent G-Set union; work safely reports diverged.
    pull_b = epull(repo_b, Config.from_repo(repo_b), ots_backend=backend)
    assert pull_b.records_status == "merged"
    assert pull_b.work_status == "diverged"
    assert len(_proof_id_set(dev_b)) == 2
    # Confirm records commit actually has 2 parents (true Git merge commit).
    rec_parents = git(dev_b, "rev-list", "--parents", "-n", "1", RECORDS_REF).split()
    assert len(rec_parents) == 3

    # B merges remote work, pushes merged work + merged records; A pulls cleanly.
    git(dev_b, "merge", "--no-edit", REMOTE_WORK_REF)
    push_b = epush(repo_b, Config.from_repo(repo_b))
    assert push_b.mode == "delta"

    pull_a = epull(repo_a, Config.from_repo(repo_a), ots_backend=backend)
    assert pull_a.work_status == "fast_forwarded"
    assert pull_a.records_status == "fast_forwarded"
    assert _proof_id_set(dev_a) == _proof_id_set(dev_b)
    assert (dev_a / "from_a.md").read_bytes() == b"written on A\n"
    assert (dev_a / "from_b.md").read_bytes() == b"written on B\n"

    # Publish all proofs from A to public remote: 2 proofs present, zero snapshots.
    pub_res = publish_proofs(repo_a, Config.from_repo(repo_a), publish_all=True, ots_backend=backend)
    assert len(pub_res.published_paths) == 2
    pub_repo = Repo(public_bare, public_bare)
    root_names = {entry.path for entry in pub_repo.ls_tree(pub_res.commit_oid)}
    assert root_names == {b".gitattributes", b"README.md", b"VERIFY.md", b"proofs"}


def test_scenario_12_force_rewrite_full_baseline_and_old_device_recovery(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
    ssh_ed25519_key: Path,
) -> None:
    """A rewrites main with `--full --force`; previously synced B recovers and resumes delta."""
    recipient, identity = age_keypair
    backend = FakeOtsBackend(block_height=880001, confirmed=True)

    dev_a = init_repo(tmp_path / "dev_a")
    dev_b = init_repo(tmp_path / "dev_b")
    for dev in (dev_a, dev_b):
        _configure_device(
            dev,
            remote=bare_git_repo,
            recipient=recipient,
            identity=identity,
            signing_key=ssh_ed25519_key,
        )

    repo_a = Repo.open(dev_a)
    repo_b = Repo.open(dev_b)

    # V1 stamped and synced to both A and B; then V2 synced too.
    v1 = commit_file(dev_a, "story.md", b"original v1\n", "v1")
    v1_h1 = merkle_from_tree(repo_a, v1).root.hex()[:8]
    admit_commit_for_test(dev_a, v1, ssh_ed25519_key, backend, block_height=880001)
    epush(repo_a, Config.from_repo(repo_a))
    epull(repo_b, Config.from_repo(repo_b), ots_backend=backend)

    commit_file(dev_a, "story.md", b"v2 bad draft\n", "v2")
    epush(repo_a, Config.from_repo(repo_a))
    epull(repo_b, Config.from_repo(repo_b), ots_backend=backend)

    # A amends V2 (rewriting history). Both default delta and `--full` must refuse.
    (dev_a / "story.md").write_bytes(b"v2 rewritten cleanly\n")
    git(dev_a, "add", "story.md")
    git(dev_a, "commit", "--amend", "-m", "v2 rewritten")

    with pytest.raises(ConflictError):
        epush(repo_a, Config.from_repo(repo_a))
    with pytest.raises(ConflictError):
        epush(repo_a, Config.from_repo(repo_a), full=True)

    # `--full --force` establishes a new baseline while preserving V1 proof in records.
    forced = epush(repo_a, Config.from_repo(repo_a), full=True, force=True)
    assert forced.mode == "full"
    assert forced.package_name == "base.age"

    # Old device B pulls: sees new base.age, reports diverged work, keeps records intact.
    pull_b = epull(repo_b, Config.from_repo(repo_b), ots_backend=backend)
    assert pull_b.skipped_download is False
    assert pull_b.work_status == "diverged"
    assert pull_b.records_status == "synced"
    assert len(_proof_id_set(dev_b)) == 1

    # B explicitly aligns main to remote/work, adds V3, and resumes normal delta push!
    git(dev_b, "reset", "--hard", REMOTE_WORK_REF)
    assert (dev_b / "story.md").read_bytes() == b"v2 rewritten cleanly\n"
    commit_file(dev_b, "story.md", b"v3 after force rebase\n", "v3")
    push_b = epush(repo_b, Config.from_repo(repo_b))
    assert push_b.mode == "delta"
    assert push_b.package_name == "delta/000001.age"

    # A pulls V3 and can still export V1 via merkle-v1: even after history rewrites.
    pull_a = epull(repo_a, Config.from_repo(repo_a), ots_backend=backend)
    assert pull_a.work_status == "fast_forwarded"
    assert (dev_a / "story.md").read_bytes() == b"v3 after force rebase\n"

    exp = tmp_path / "exp_v1"
    export_proof(repo_a, Config.from_repo(repo_a), version=v1_h1, dest=exp, ots_backend=backend)
    assert (exp / "work" / "story.md").read_bytes() == b"original v1\n"


def test_scenario_13_stale_device_across_delta_compaction_and_new_deltas(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
    ssh_ed25519_key: Path,
) -> None:
    """Stale B stuck on base1+delta1 cleanly catches up after A compacts to base2+new deltas."""
    recipient, identity = age_keypair
    backend = FakeOtsBackend(block_height=885000, confirmed=True)

    dev_a = init_repo(tmp_path / "dev_a")
    dev_b = init_repo(tmp_path / "dev_b")
    for dev in (dev_a, dev_b):
        _configure_device(
            dev,
            remote=bare_git_repo,
            recipient=recipient,
            identity=identity,
            signing_key=ssh_ed25519_key,
        )

    repo_a = Repo.open(dev_a)
    repo_b = Repo.open(dev_b)

    # Generation 1: base1 (V1) + delta/000001 (V2), both A and B synced.
    commit_file(dev_a, "log.txt", b"v1\n", "v1")
    epush(repo_a, Config.from_repo(repo_a))
    commit_file(dev_a, "log.txt", b"v2\n", "v2")
    assert epush(repo_a, Config.from_repo(repo_a)).package_name == "delta/000001.age"
    epull(repo_b, Config.from_repo(repo_b), ots_backend=backend)
    assert (dev_b / "log.txt").read_bytes() == b"v2\n"

    # B goes offline. A adds delta2 (V3 + proof), compacts via --full, then adds 2 new deltas!
    v3 = commit_file(dev_a, "log.txt", b"v3\n", "v3")
    admit_commit_for_test(dev_a, v3, ssh_ed25519_key, backend, block_height=885001)
    assert epush(repo_a, Config.from_repo(repo_a)).package_name == "delta/000002.age"

    compact = epush(repo_a, Config.from_repo(repo_a), full=True)
    assert compact.mode == "full"
    assert compact.package_name == "base.age"

    commit_file(dev_a, "log.txt", b"v4\n", "v4")
    assert epush(repo_a, Config.from_repo(repo_a)).package_name == "delta/000001.age"
    v5 = commit_file(dev_a, "log.txt", b"v5\n", "v5")
    admit_commit_for_test(dev_a, v5, ssh_ed25519_key, backend, block_height=885002)
    assert epush(repo_a, Config.from_repo(repo_a)).package_name == "delta/000002.age"

    # Stale B comes back online and pulls across the compaction boundary.
    pull_b = epull(repo_b, Config.from_repo(repo_b), ots_backend=backend)
    assert pull_b.work_status == "fast_forwarded"
    assert pull_b.records_status == "fast_forwarded"
    assert (dev_b / "log.txt").read_bytes() == b"v5\n"
    assert _proof_id_set(dev_b) == _proof_id_set(dev_a)

    # B immediately pushes delta/000003.age on top of the compacted generation.
    commit_file(dev_b, "log.txt", b"v6 from B\n", "v6")
    push_b = epush(repo_b, Config.from_repo(repo_b))
    assert push_b.mode == "delta"
    assert push_b.package_name == "delta/000003.age"

    pull_a = epull(repo_a, Config.from_repo(repo_a), ots_backend=backend)
    assert pull_a.work_status == "fast_forwarded"
    assert (dev_a / "log.txt").read_bytes() == b"v6 from B\n"


def test_scenario_15_mixed_chunked_and_single_file_packages_replay(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    """Replay mixed chunked base.age + single-file delta1 + chunked delta2 onto a fresh device."""
    recipient, identity = age_keypair

    dev_a = init_repo(tmp_path / "dev_a")
    _configure_device(
        dev_a,
        remote=bare_git_repo,
        recipient=recipient,
        identity=identity,
        chunk_size_mib=1,
    )
    repo_a = Repo.open(dev_a)

    # >1 MiB incompressible payload -> chunked base.age/000001.part + 000002.part.
    blob_1 = os.urandom(1_250_000)
    commit_files(dev_a, {"asset1.bin": blob_1, "notes.md": b"initial\n"}, "v1 big")
    push1 = epush(repo_a, Config.from_repo(repo_a))
    assert push1.mode == "full"

    # Tiny change -> single-file delta/000001.age.
    commit_file(dev_a, "notes.md", b"tiny edit\n", "v2 small")
    push2 = epush(repo_a, Config.from_repo(repo_a))
    assert push2.package_name == "delta/000001.age"

    # Another >1 MiB incompressible payload -> chunked delta/000002.age/*.part.
    blob_2 = os.urandom(1_250_000)
    commit_file(dev_a, "asset2.bin", blob_2, "v3 big")
    push3 = epush(repo_a, Config.from_repo(repo_a))
    assert push3.package_name == "delta/000002.age"

    # Verify outer bare remote actually has mixed tree (chunked dir) and blob (single file).
    bare_repo = Repo(bare_git_repo, bare_git_repo)
    outer_head = bare_repo.resolve_ref("refs/heads/main")
    assert outer_head is not None
    root_entries = {e.path: e for e in bare_repo.ls_tree(outer_head)}
    assert root_entries[b"base.age"].obj_type == "tree"
    delta_entries = {e.path: e for e in bare_repo.ls_tree(root_entries[b"delta"].oid)}
    assert delta_entries[b"000001.age"].obj_type == "blob"
    assert delta_entries[b"000002.age"].obj_type == "tree"

    # Brand-new device C recovers all 3 commits byte-for-byte.
    dev_c = init_repo(tmp_path / "dev_c")
    _configure_device(dev_c, remote=bare_git_repo, recipient=recipient, identity=identity)
    repo_c = Repo.open(dev_c)
    pull_c = epull(repo_c, Config.from_repo(repo_c))
    assert pull_c.work_status == "checked_out"
    assert (dev_c / "asset1.bin").read_bytes() == blob_1
    assert (dev_c / "asset2.bin").read_bytes() == blob_2
    assert (dev_c / "notes.md").read_bytes() == b"tiny edit\n"


def test_scenario_20_dual_device_publish_race_and_clean_recovery(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Concurrent publish from two devices fails fast with ConflictError, then merges on rerun."""
    from fossils import publish as publish_mod

    recipient, identity = age_keypair
    public_bare = _init_bare(tmp_path / "public.git")
    backend = FakeOtsBackend(block_height=890000, confirmed=True)

    dev_a = init_repo(tmp_path / "dev_a")
    dev_b = init_repo(tmp_path / "dev_b")
    for dev in (dev_a, dev_b):
        _configure_device(
            dev,
            remote=bare_git_repo,
            recipient=recipient,
            identity=identity,
            signing_key=ssh_ed25519_key,
            publish_remote=public_bare,
        )

    repo_a = Repo.open(dev_a)
    repo_b = Repo.open(dev_b)

    c_a = commit_file(dev_a, "a.md", b"work A\n", "a1")
    h_a, pid_a = admit_commit_for_test(dev_a, c_a, ssh_ed25519_key, backend, block_height=890001)
    c_b = commit_file(dev_b, "b.md", b"work B\n", "b1")
    h_b, pid_b = admit_commit_for_test(dev_b, c_b, ssh_ed25519_key, backend, block_height=890002)

    # While B is publishing, A races ahead and publishes first right after B's ls_remote_head.
    orig_ls_remote = publish_mod.ls_remote_head
    raced = False

    def _racy_ls_remote(remote_url: str, branch: str) -> str | None:
        nonlocal raced
        head = orig_ls_remote(remote_url, branch)
        if not raced and remote_url == str(public_bare):
            raced = True
            publish_proofs(repo_a, Config.from_repo(repo_a), publish_all=True, ots_backend=backend)
        return head

    monkeypatch.setattr(publish_mod, "ls_remote_head", _racy_ls_remote)
    with pytest.raises(ConflictError):
        publish_proofs(repo_b, Config.from_repo(repo_b), publish_all=True, ots_backend=backend)
    monkeypatch.undo()

    # B simply reruns publish --all: cleanly merges A's already-published proof with B's proof.
    res = publish_proofs(repo_b, Config.from_repo(repo_b), publish_all=True, ots_backend=backend)
    assert res.nothing_to_publish is False

    pub_repo = Repo(public_bare, public_bare)
    proofs_oid = pub_repo.resolve_ref(f"{res.commit_oid}:proofs")
    assert proofs_oid is not None
    tree_oids, _ = read_proofs_subtree_batch(pub_repo, proofs_oid)
    assert (h_a, pid_a) in tree_oids
    assert (h_b, pid_b) in tree_oids


def test_scenario_25_stateful_multi_device_walk_invariants(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
    ssh_ed25519_key: Path,
) -> None:
    """Deterministic 35-step stateful walk across A, B, relay, public repo, and fresh device C."""
    rng = random.Random(20261224)
    recipient, identity = age_keypair
    author_fp = public_key_fingerprint(derive_public_key(ssh_ed25519_key))
    public_bare = _init_bare(tmp_path / "public.git")
    backend = FakeOtsBackend(block_height=900000, confirmed=False)

    dev_a = init_repo(tmp_path / "dev_a")
    dev_b = init_repo(tmp_path / "dev_b")
    for dev in (dev_a, dev_b):
        _configure_device(
            dev,
            remote=bare_git_repo,
            recipient=recipient,
            identity=identity,
            signing_key=ssh_ed25519_key,
            publish_remote=public_bare,
        )

    devices = {"A": dev_a, "B": dev_b}
    repos = {name: Repo.open(path) for name, path in devices.items()}

    # Seed initial commit on A and establish initial baseline on both A and B.
    commit_file(dev_a, "book.md", b"seed 0\n", "seed")
    first_push = epush(repos["A"], Config.from_repo(repos["A"]))
    assert first_push.mode == "full"
    epull(repos["B"], Config.from_repo(repos["B"]), ots_backend=backend)

    # Track invariants across all steps.
    proofs_seen: dict[str, set[tuple[str, str]]] = {"A": set(), "B": set()}
    remote_proofs_seen: set[tuple[str, str]] = set()
    public_proofs_seen: set[tuple[str, str]] = set()
    stamped_h1s: list[str] = []
    fresh_c_counter = 0

    def _verify_fresh_recovery(expected_work_oid: str, expected_records_oid: str) -> None:
        nonlocal fresh_c_counter
        fresh_c_counter += 1
        dev_c = init_repo(tmp_path / f"fresh_c_{fresh_c_counter}")
        _configure_device(
            dev_c,
            remote=bare_git_repo,
            recipient=recipient,
            identity=identity,
            trusted_fp=author_fp,
        )
        repo_c = Repo.open(dev_c)
        pull_c = epull(repo_c, Config.from_repo(repo_c), ots_backend=backend)
        assert pull_c.work_status == "checked_out"
        assert pull_c.records_status == "initialized"
        assert repo_c.resolve_ref("refs/heads/main") == expected_work_oid
        assert repo_c.resolve_ref(RECORDS_REF) == expected_records_oid

        # G-Set monotonicity on remote records.
        c_proofs = _proof_id_set(dev_c)
        assert remote_proofs_seen <= c_proofs
        remote_proofs_seen.update(c_proofs)

    for step in range(1, 36):
        dev_name = rng.choice(["A", "B"])
        dev_path = devices[dev_name]
        repo = repos[dev_name]
        cfg = Config.from_repo(repo)

        action = rng.choices(
            ["commit", "amend", "stamp", "stamp_update", "epush_delta", "epush_full", "epull", "publish"],
            weights=[22, 8, 14, 14, 16, 6, 14, 6],
            k=1,
        )[0]

        if action == "commit":
            fname = rng.choice(["book.md", "notes.md", "chapters/ch1.md"])
            commit_file(dev_path, fname, f"step {step} from {dev_name}\n".encode(), f"s{step}")

        elif action == "amend":
            (dev_path / "book.md").write_bytes(f"amended step {step} on {dev_name}\n".encode())
            git(dev_path, "add", "book.md")
            git(dev_path, "commit", "--amend", "-m", f"amend s{step}")

        elif action == "stamp":
            backend.confirmed = rng.choice([False, True])
            backend.block_height += 1
            h1_val = format_merkle_v1(merkle_from_tree(repo, "HEAD").root).decode("ascii").strip()
            rep = stamp(repo, cfg, ots_backend=backend)
            if rep.admitted or rep.created_request_id:
                stamped_h1s.append(h1_val)

        elif action == "stamp_update":
            backend.confirmed = True
            backend.block_height += 1
            stamp(repo, cfg, update_only=True, ots_backend=backend)

        elif action == "epush_delta":
            try:
                res = epush(repo, cfg)
                if not res.nothing_to_push:
                    _verify_fresh_recovery(res.work_oid, res.records_oid)
            except ConflictError:
                pass

        elif action == "epush_full":
            force = rng.choice([False, True])
            try:
                res = epush(repo, cfg, full=True, force=force)
                _verify_fresh_recovery(res.work_oid, res.records_oid)
            except ConflictError:
                pass

        elif action == "epull":
            backend.confirmed = True
            pull_res = epull(repo, cfg, ots_backend=backend)
            if pull_res.work_status == "diverged":
                # Simulate user resolving diverged work either by merge or reset to remote.
                if rng.choice([True, False]):
                    proc = git(dev_path, "merge", "--no-edit", "-X", "theirs", REMOTE_WORK_REF)
                    assert proc is not None
                else:
                    git(dev_path, "reset", "--hard", REMOTE_WORK_REF)

        elif action == "publish":
            if _proof_id_set(dev_path):
                backend.confirmed = True
                pub_res = publish_proofs(repo, cfg, publish_all=True, ots_backend=backend)
                pub_repo = Repo(public_bare, public_bare)
                root_names = {e.path for e in pub_repo.ls_tree(pub_res.commit_oid)}
                assert b"snapshots" not in root_names
                assert root_names == {b".gitattributes", b"README.md", b"VERIFY.md", b"proofs"}
                proofs_oid = pub_repo.resolve_ref(f"{pub_res.commit_oid}:proofs")
                assert proofs_oid is not None
                tree_oids, _ = read_proofs_subtree_batch(pub_repo, proofs_oid)
                cur_pub = set(tree_oids)
                assert public_proofs_seen <= cur_pub
                public_proofs_seen.update(cur_pub)

        # Universal per-step invariants on both devices:
        for name in ("A", "B"):
            cur = _proof_id_set(devices[name])
            assert proofs_seen[name] <= cur, f"G-Set monotonicity broken on {name} at step {step}"
            proofs_seen[name] = cur
            status_report = collect_status(devices[name])
            assert format_status(status_report)

    # Final convergence: flush all pending on both devices, converge A <-> B, verify exports!
    backend.confirmed = True
    for name in ("A", "B"):
        backend.block_height += 1
        stamp(repos[name], Config.from_repo(repos[name]), update_only=True, ots_backend=backend)

    # Converge A -> relay -> B -> relay -> A.
    for name in ("A", "B", "A"):
        repo = repos[name]
        cfg = Config.from_repo(repo)
        pull_res = epull(repo, cfg, ots_backend=backend)
        if pull_res.work_status == "diverged":
            git(devices[name], "merge", "--no-edit", "-X", "theirs", REMOTE_WORK_REF)
        try:
            res = epush(repo, cfg)
            if not res.nothing_to_push:
                _verify_fresh_recovery(res.work_oid, res.records_oid)
        except ConflictError:
            res = epush(repo, cfg, full=True, force=True)
            _verify_fresh_recovery(res.work_oid, res.records_oid)

    epull(repos["B"], Config.from_repo(repos["B"]), ots_backend=backend)
    assert _snapshot_files(dev_a) == _snapshot_files(dev_b)
    assert _proof_id_set(dev_a) == _proof_id_set(dev_b)
    assert _proof_id_set(dev_a) >= remote_proofs_seen
    assert len(_proof_id_set(dev_a)) >= 1

    # Export and strictly verify every admitted digest (including ones whose commit was amended!).
    rmap_final = load_records_map(repos["A"], repos["A"].resolve_ref(RECORDS_REF) or "")
    for idx, h_hex in enumerate(sorted(rmap_final.proofs)):
        dest = tmp_path / f"final_export_{idx}"
        export_proof(
            repos["A"],
            Config.from_repo(repos["A"]),
            version=h_hex[:8],
            dest=dest,
            ots_backend=backend,
        )
        vres = verify_proof_dir(
            dest / "proof",
            work_dir=dest / "work",
            trusted_fps=frozenset({author_fp}),
            ots_backend=backend,
        )
        assert vres.work_verified is True
        assert vres.digest_hex == h_hex


def test_whitespace_paths_end_to_end_across_stamp_sync_publish_export_search(
    tmp_path: Path,
) -> None:
    """Repos, remotes, keys, files, and export destinations with spaces work end to end."""
    import subprocess

    from fossils.search import search_repo

    root = tmp_path / "My Work 2026"
    dev_a = init_repo(root / "repo with spaces")
    dev_b = init_repo(root / "device two repo")
    enc_bare = root / "vault dir" / "encrypted remote.git"
    pub_bare = root / "public dir" / "proofs remote.git"
    enc_bare.mkdir(parents=True)
    pub_bare.mkdir(parents=True)
    git(enc_bare, "init", "--bare")
    git(pub_bare, "init", "--bare")

    key_dir = root / "my keys"
    key_dir.mkdir(parents=True)
    ssh_key = key_dir / "my signing ed25519"
    subprocess.run(
        ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(ssh_key), "-C", "space@test", "-q"],
        check=True,
        capture_output=True,
    )
    _recipient, age_id = make_age_keypair(key_dir, "my age identity.key")

    c1 = commit_files(
        dev_a,
        {"chapters/chapter 01.md": b"Once upon a time\n", "notes/my draft.txt": b"draft\n"},
        "initial chapter",
    )
    write_config(
        dev_a,
        signing_key=ssh_key,
        work_branch="main",
        remote=enc_bare,
        remote_branch="main",
        age_identities=[age_id],
        publish_remote=pub_bare.as_uri(),
        publish_branch="proofs",
    )

    repo_a = Repo.open(dev_a)
    cfg_a = Config.from_repo(repo_a)
    backend = FakeOtsBackend(block_height=930001, confirmed=True)

    # 1. Stamp + admit (ssh-keygen + git on paths with spaces).
    stamp(repo_a, cfg_a, ots_backend=backend)
    rep = stamp(repo_a, cfg_a, update_only=True, ots_backend=backend)
    assert len(rep.admitted) == 1
    m_hex = rep.admitted[0].digest_hex

    # 2. Encrypted epush + fresh-device epull --strict (age + age-keygen + bundle on space paths).
    push_res = epush(repo_a, cfg_a)
    assert push_res.mode == "full"
    write_config(
        dev_b,
        signing_key=ssh_key,
        work_branch="main",
        remote=enc_bare,
        remote_branch="main",
        age_identities=[age_id],
    )
    repo_b = Repo.open(dev_b)
    pull_res = epull(repo_b, Config.from_repo(repo_b), strict=True, ots_backend=backend)
    assert pull_res.work_status == "checked_out"
    assert (dev_b / "chapters" / "chapter 01.md").read_bytes() == b"Once upon a time\n"

    # 3. Publish via file:// URI containing %20 spaces.
    pub_res = publish_proofs(repo_a, cfg_a, version=c1[:8], ots_backend=backend)
    assert pub_res.nothing_to_publish is False

    # 4. Export + verify + offline search into paths with spaces.
    export_dest = root / "evidence output" / "bundle v1"
    exp = export_proof(repo_b, Config.from_repo(repo_b), version=m_hex[:8], dest=export_dest, ots_backend=backend)
    assert exp.file_count == 2
    ver = verify_proof_dir(
        export_dest / "proof",
        work_dir=export_dest / "work",
        trusted_fps=frozenset({public_key_fingerprint(derive_public_key(ssh_key))}),
        ots_backend=backend,
    )
    assert ver.work_verified is True

    found = search_repo(repo_b, str(export_dest))
    assert len(found.entries) == 1 and found.entries[0].commits[0].oid == c1
