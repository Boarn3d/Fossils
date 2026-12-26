"""Integration tests for encrypted sync (epush/epull), multi-device recovery, and decoupling."""

from __future__ import annotations

import os
import sys
import threading
from pathlib import Path

import pytest
from conftest import (
    FakeOtsBackend,
    admit_commit_for_test as _admit_commit,
    admit_proof_for_test,
    commit_file as _commit_file,
    git as _git,
    init_repo as _init_device,
    make_fake_ots_proof,
    push_rogue_encrypted_bundle,
    write_config,
)

from fossils.cli import main
from fossils.config import Config
from fossils.merkle import format_merkle_v1, merkle_from_tree
from fossils.git import (
    ConfigError,
    ConflictError,
    FossilsError,
    Repo,
    rmtree_force,
    TreeEntry,
    VerificationError,
)
from fossils.records import (
    RECORDS_REF,
    ProofMaterials,
    ensure_records_root,
    load_records_map,
    select_earliest_proof,
)
from fossils.signing import derive_public_key, public_key_fingerprint, sign_digest
from fossils.stamp import stamp
from fossils.sync import (
    REMOTE_RECORDS_REF,
    REMOTE_WORK_REF,
    SYNCED_HEAD_REF,
    _SyncContext,
    _create_verified_encrypted_bundle,
    epull,
    epush,
)


def _outer_cache_dir(repo: Repo) -> Path:
    return repo.common_dir / "fossils" / "outer_cache.git"


def test_sync_without_signing_key_or_ots_never_stamped_repo(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    """A repo that has never been stamped (no signingKey, no OTS) syncs and recovers cleanly."""
    _recipient, identity = age_keypair

    dev_a = _init_device(tmp_path / "dev_a")
    write_config(
        dev_a,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )
    _commit_file(dev_a, "chapter1.md", b"Hello from device A\n", "c1")

    repo_a = Repo.open(dev_a)
    push_res = epush(repo_a, Config.from_repo(repo_a))
    assert push_res.mode == "full"
    assert push_res.package_name == "base.age"

    # Brand-new device B with ONLY age_identities configured (no signing_key / trusted_fingerprints).
    dev_b = _init_device(tmp_path / "dev_b")
    write_config(
        dev_b,
        work_branch="main",
        remote_branch="main",
        age_identities=[identity],
    )
    repo_b = Repo.open(dev_b)
    pull_res = epull(repo_b, Config.from_repo(repo_b), remote=str(bare_git_repo))
    assert pull_res.skipped_download is False
    assert pull_res.work_status == "checked_out"
    assert pull_res.records_status == "initialized"
    assert (dev_b / "chapter1.md").read_bytes() == b"Hello from device A\n"


def test_multi_device_full_deltas_cache_rebuild_divergence_and_untrusted_recovery(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _recipient, identity = age_keypair
    author_fp = public_key_fingerprint(derive_public_key(ssh_ed25519_key))
    backend = FakeOtsBackend(block_height=800000, confirmed=True)

    # Device A setup.
    dev_a = _init_device(tmp_path / "dev_a")
    _git(dev_a, "remote", "add", "vault", str(bare_git_repo))
    write_config(
        dev_a,
        signing_key=ssh_ed25519_key,
        work_branch="main",
        remote="vault",
        remote_branch="main",
        age_identities=[identity],
    )

    # 1. Full push with 64 KiB chunking (tests multi-part base.age/000001.part... end-to-end).
    c1 = _commit_file(dev_a, "blob.bin", os.urandom(140 * 1024), "c1")
    repo_a = Repo.open(dev_a)
    r_full = epush(repo_a, Config.from_repo(repo_a), chunk_size_bytes=64 * 1024)
    assert r_full.mode == "full"
    assert r_full.package_name == "base.age"

    # 2. Delta type 1: work-only advance.
    c2 = _commit_file(dev_a, "story.md", b"chapter 2\n", "c2")
    r_d1 = epush(repo_a, Config.from_repo(repo_a))
    assert r_d1.mode == "delta"
    assert r_d1.package_name == "delta/000001.age"

    # 3. Delta type 2: records-only advance.
    h2, _pid2 = _admit_commit(dev_a, c2, ssh_ed25519_key, backend, block_height=810000)
    r_d2 = epush(repo_a, Config.from_repo(repo_a))
    assert r_d2.mode == "delta"
    assert r_d2.package_name == "delta/000002.age"

    # 4. Delta type 3: both work + records advance.
    c3 = _commit_file(dev_a, "story.md", b"chapter 3\n", "c3")
    h3, _pid3 = _admit_commit(dev_a, c3, ssh_ed25519_key, backend, block_height=810010)
    r_d3 = epush(repo_a, Config.from_repo(repo_a))
    assert r_d3.mode == "delta"
    assert r_d3.package_name == "delta/000003.age"

    # 5. No-op delta when nothing changed.
    r_noop = epush(repo_a, Config.from_repo(repo_a))
    assert r_noop.nothing_to_push is True

    # 6. New device B WITHOUT trusted_fingerprints: work is readable, records stay untrusted_pending!
    dev_b = _init_device(tmp_path / "dev_b")
    write_config(
        dev_b,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )
    repo_b = Repo.open(dev_b)

    p_untrusted = epull(repo_b, Config.from_repo(repo_b), ots_backend=backend)
    assert p_untrusted.skipped_download is False
    assert p_untrusted.work_status == "checked_out"
    assert p_untrusted.records_status == "untrusted_pending"
    assert p_untrusted.untrusted_fingerprints == (author_fp,)
    assert (dev_b / "story.md").read_bytes() == b"chapter 3\n"
    assert repo_b.resolve_ref(RECORDS_REF) is None
    assert repo_b.resolve_ref(REMOTE_RECORDS_REF) is not None

    # 7. After configuring trusted_fingerprints, re-running epull skips download and merges locally!
    write_config(
        dev_b,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
        trusted_fingerprints=[author_fp],
    )
    p_trusted = epull(repo_b, Config.from_repo(repo_b), ots_backend=backend)
    assert p_trusted.skipped_download is True
    assert p_trusted.records_status == "initialized"
    assert p_trusted.work_status == "synced"
    b_records = repo_b.resolve_ref(RECORDS_REF)
    assert b_records is not None
    assert set(load_records_map(repo_b, b_records).proofs) == {h2, h3}

    # 8. Delete outer_cache.git on B and push one more delta on A -> B rebuilds seamlessly.
    rmtree_force(_outer_cache_dir(repo_b))
    c4 = _commit_file(dev_a, "story.md", b"chapter 4\n", "c4")
    epush(repo_a, Config.from_repo(repo_a))
    p_rebuild = epull(repo_b, Config.from_repo(repo_b), ots_backend=backend)
    assert p_rebuild.skipped_download is False
    assert p_rebuild.work_status == "fast_forwarded"
    assert (dev_b / "story.md").read_bytes() == b"chapter 4\n"

    # 9. Bidirectional divergence (including identical proof admitted independently on A and B!).
    write_config(
        dev_b,
        signing_key=ssh_ed25519_key,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
        trusted_fingerprints=[author_fp],
    )
    d4 = format_merkle_v1(merkle_from_tree(repo_a, c4).root)
    pub = derive_public_key(ssh_ed25519_key)
    sig4 = sign_digest(d4, ssh_ed25519_key)
    ots4 = make_fake_ots_proof(d4 + sig4, block_height=810020)
    same_mat = ProofMaterials(d4, pub, sig4, ots4)

    monkeypatch.setenv("GIT_AUTHOR_DATE", "1700000000 +0000")
    monkeypatch.setenv("GIT_COMMITTER_DATE", "1700000000 +0000")
    admit_proof_for_test(
        repo_a,
        commit_oid=c4,
        materials=same_mat,
        trusted_fps=frozenset({author_fp}),
        ots_backend=backend,
    )
    monkeypatch.setenv("GIT_AUTHOR_DATE", "1700000060 +0000")
    monkeypatch.setenv("GIT_COMMITTER_DATE", "1700000060 +0000")
    admit_proof_for_test(
        repo_b,
        commit_oid=c4,
        materials=same_mat,
        trusted_fps=frozenset({author_fp}),
        ots_backend=backend,
    )
    assert repo_a.resolve_ref(RECORDS_REF) != repo_b.resolve_ref(RECORDS_REF)
    assert repo_a.resolve_ref(f"{RECORDS_REF}^{{tree}}") == repo_b.resolve_ref(
        f"{RECORDS_REF}^{{tree}}"
    )
    # Also diverge work branches.
    _commit_file(dev_a, "a_only.md", b"from A\n", "a-side")
    _commit_file(dev_b, "b_only.md", b"from B\n", "b-side")

    epush(repo_a, Config.from_repo(repo_a))

    # Concurrent push from B (stale outer HEAD) must fail with ConflictError (exit 4)!
    with pytest.raises(ConflictError) as exc_conflict:
        epush(repo_b, Config.from_repo(repo_b))
    assert exc_conflict.value.exit_code == 4

    # B pulls: records merge creates 2-parent merge commit (even with identical tree!),
    # while diverged work branch is preserved untouched for manual merge.
    p_div = epull(repo_b, Config.from_repo(repo_b), ots_backend=backend)
    assert p_div.records_status == "merged"
    assert p_div.work_status == "diverged"
    merged_rec = repo_b.resolve_ref(RECORDS_REF)
    assert merged_rec is not None
    parents = _git(dev_b, "rev-list", "--parents", "-n", "1", merged_rec).split()[1:]
    assert len(parents) == 2
    assert (dev_b / "b_only.md").read_bytes() == b"from B\n"
    assert not (dev_b / "a_only.md").exists()

    # 10. Explicit --full rebuild on A replaces base.age and clears old delta/.
    r_rebuild = epush(repo_a, Config.from_repo(repo_a), full=True)
    assert r_rebuild.mode == "full"
    assert r_rebuild.package_name == "base.age"
    assert c1 != c4


def test_travel_device_work_only_delta_push_and_diverged_records_blocked(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Travel laptop without Bitcoin node can push work-only deltas; diverged local proofs block."""
    _recipient, identity = age_keypair
    backend_ok = FakeOtsBackend(block_height=820000, confirmed=True)
    backend_no_node = FakeOtsBackend(no_bitcoin_node=True)

    # Home desktop pushes work + formal proof.
    dev_a = _init_device(tmp_path / "dev_a")
    write_config(
        dev_a,
        signing_key=ssh_ed25519_key,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )
    c1 = _commit_file(dev_a, "doc.md", b"v1\n", "v1")
    h1, _ = _admit_commit(dev_a, c1, ssh_ed25519_key, backend_ok, block_height=820000)
    repo_a = Repo.open(dev_a)
    epush(repo_a, Config.from_repo(repo_a))

    # Travel laptop pulls WITHOUT Bitcoin node: work recovers, records deferred in remote/records.
    dev_b = _init_device(tmp_path / "dev_b")
    write_config(
        dev_b,
        signing_key=ssh_ed25519_key,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )
    repo_b = Repo.open(dev_b)

    p_def = epull(repo_b, Config.from_repo(repo_b), ots_backend=backend_no_node)
    assert p_def.records_status == "deferred"
    assert p_def.deferred_reason is not None
    assert p_def.work_status == "checked_out"
    assert (dev_b / "doc.md").read_bytes() == b"v1\n"

    # Laptop writes new chapter + creates a local pending stamp (NO new local formal proofs):
    # `epush --full` is still forbidden, but normal delta `epush` pushes work cleanly!
    c2 = _commit_file(dev_b, "doc.md", b"v2-from-trip\n", "v2")
    with pytest.raises(ConflictError, match="verify remote proofs before --full"):
        epush(repo_b, Config.from_repo(repo_b), full=True)

    pending_backend = FakeOtsBackend(confirmed=False)
    rep_p = stamp(repo_b, Config.from_repo(repo_b), target=c2, ots_backend=pending_backend)
    assert rep_p.created_request_id is not None

    monkeypatch.chdir(dev_b)
    assert main(["epush"]) == 0
    out = capsys.readouterr().out
    assert "epush (delta) succeeded:" in out
    assert "pushed work only (remote proofs untouched)" in out
    assert "local pending request(s) NOT uploaded" in out
    assert rep_p.created_request_id in out
    assert repo_b.resolve_ref(REMOTE_WORK_REF) == c2
    assert repo_b.resolve_ref(REMOTE_RECORDS_REF) == repo_a.resolve_ref(RECORDS_REF)

    # Back home: desktop pulls laptop's work cleanly with original formal proof intact!
    p_home = epull(repo_a, Config.from_repo(repo_a), ots_backend=backend_ok)
    assert p_home.work_status == "fast_forwarded"
    assert p_home.records_status == "synced"
    assert (dev_a / "doc.md").read_bytes() == b"v2-from-trip\n"
    assert h1 in load_records_map(repo_a, repo_a.resolve_ref(RECORDS_REF) or "").proofs

    # Contrast: if laptop has DIVERGED local formal proofs (unmerged local proof vs remote),
    # epush MUST refuse with ConflictError instead of silently skipping local proofs!
    _admit_commit(dev_b, c2, ssh_ed25519_key, backend_ok, block_height=820005)
    _commit_file(dev_b, "doc.md", b"v3\n", "v3")
    with pytest.raises(ConflictError, match="local records diverged from remote/records"):
        epush(repo_b, Config.from_repo(repo_b))


def test_epush_deleted_cache_blocks_blind_full_and_delta_push(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    _recipient, identity = age_keypair

    dev_a = _init_device(tmp_path / "dev_a")
    write_config(
        dev_a,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )
    _commit_file(dev_a, "ch1.md", b"ch1\n", "c1")
    repo_a = Repo.open(dev_a)
    epush(repo_a, Config.from_repo(repo_a))

    # Device B pulls and pushes ch2-from-B.
    dev_b = _init_device(tmp_path / "dev_b")
    write_config(
        dev_b,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )
    repo_b = Repo.open(dev_b)
    epull(repo_b, Config.from_repo(repo_b))
    _commit_file(dev_b, "ch2.md", b"ch2-from-B\n", "c2")
    epush(repo_b, Config.from_repo(repo_b))

    # Device A deletes its local cache and tries blind epush --full and delta without epull!
    rmtree_force(_outer_cache_dir(repo_a))
    _commit_file(dev_a, "a_local.md", b"local\n", "a-local")

    with pytest.raises(ConflictError) as exc_full:
        epush(repo_a, Config.from_repo(repo_a), full=True)
    assert exc_full.value.exit_code == 4

    with pytest.raises(ConflictError) as exc_delta:
        epush(repo_a, Config.from_repo(repo_a))
    assert exc_delta.value.exit_code == 4

    # Device C recovers from bare remote and verifies B's ch2-from-B was NOT clobbered!
    dev_c = _init_device(tmp_path / "dev_c")
    write_config(dev_c, work_branch="main", remote_branch="main", age_identities=[identity])
    repo_c = Repo.open(dev_c)
    epull(repo_c, Config.from_repo(repo_c), remote=str(bare_git_repo))
    assert (dev_c / "ch2.md").read_bytes() == b"ch2-from-B\n"


def test_epush_full_refuses_to_overwrite_non_fossils_code_branch(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    recipient, _identity = age_keypair

    # Seed bare_git_repo's `main` branch with a normal source code repository.
    code_repo = _init_device(tmp_path / "code_repo")
    _commit_file(code_repo, "IMPORTANT_SOURCE.py", b"print('do not delete')\n", "init code")
    _git(code_repo, "push", str(bare_git_repo), "HEAD:refs/heads/main")
    code_head = _git(code_repo, "rev-parse", "HEAD")

    dev_a = _init_device(tmp_path / "dev_a")
    write_config(
        dev_a,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_recipients=[recipient],
    )
    c_note = _commit_file(dev_a, "notes.md", b"notes\n", "n1")
    repo_a = Repo.open(dev_a)
    rec_root = ensure_records_root(repo_a)

    # Even if BOTH tracking refs AND outer_cache synced ref match the remote commit OID,
    # epush --full must inspect the outer tree and refuse to overwrite a non-Fossils code branch.
    repo_a.update_refs_atomic(
        [
            (REMOTE_WORK_REF, c_note, None),
            (REMOTE_RECORDS_REF, rec_root, None),
        ],
    )
    outer_cache = Repo.open_bare(_outer_cache_dir(repo_a))
    _git(
        outer_cache.toplevel,
        "fetch",
        "--depth=1",
        str(bare_git_repo),
        f"refs/heads/main:{SYNCED_HEAD_REF}",
    )
    with pytest.raises(VerificationError, match="invalid outer encrypted branch layout"):
        epush(repo_a, Config.from_repo(repo_a), full=True)

    # Verify bare_git_repo still points to the untouched code commit.
    remote_head = _git(bare_git_repo, "rev-parse", "refs/heads/main")
    assert remote_head == code_head


def test_epull_corrupt_remote_records_still_recovers_readable_work(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    recipient, identity = age_keypair

    dev_a = _init_device(tmp_path / "dev_a")
    write_config(
        dev_a,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_recipients=[recipient],
    )
    _commit_file(dev_a, "novel.md", b"precious manuscript\n", "v1")
    repo_a = Repo.open(dev_a)

    # Craft a corrupt refs/fossils/records tree with a stray top-level blob.
    junk_blob = repo_a.hash_object_write(b"corrupt")
    bad_tree = repo_a.mktree([TreeEntry("100644", "blob", junk_blob, b"junk.txt")])
    bad_rec_commit = repo_a.commit_tree(bad_tree, [], "corrupt records")
    repo_a.update_refs_atomic([(RECORDS_REF, bad_rec_commit, None)])
    with pytest.raises(VerificationError):
        epush(repo_a, Config.from_repo(repo_a), full=True)
    push_rogue_encrypted_bundle(
        dev_a,
        bare_git_repo,
        bundle_args=["refs/heads/main", RECORDS_REF],
        recipients=[recipient],
    )

    # Device B pulls: records are deferred with reason, work is STILL recovered cleanly!
    dev_b = _init_device(tmp_path / "dev_b")
    write_config(dev_b, work_branch="main", remote_branch="main", age_identities=[identity])
    repo_b = Repo.open(dev_b)

    res = epull(repo_b, Config.from_repo(repo_b), remote=str(bare_git_repo))
    assert res.records_status == "deferred"
    assert res.deferred_reason is not None
    assert repo_b.resolve_ref(RECORDS_REF) is None
    assert res.work_status == "checked_out"
    assert (dev_b / "novel.md").read_bytes() == b"precious manuscript\n"


def test_epull_dirty_unborn_worktree_and_failed_bundle_cleanup(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    recipient, identity = age_keypair

    dev_a = _init_device(tmp_path / "dev_a")
    write_config(
        dev_a,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_recipients=[recipient],
    )
    c1 = _commit_file(dev_a, "doc.md", b"from A\n", "c1")
    repo_a = Repo.open(dev_a)
    epush(repo_a, Config.from_repo(repo_a))

    # Device B has an unborn branch AND an unsaved dirty file in worktree.
    dev_b = _init_device(tmp_path / "dev_b")
    write_config(dev_b, work_branch="main", remote_branch="main", age_identities=[identity])
    (dev_b / "unsaved.txt").write_bytes(b"do not touch\n")
    repo_b = Repo.open(dev_b)

    res = epull(repo_b, Config.from_repo(repo_b), remote=str(bare_git_repo))
    assert res.work_status == "dirty_skipped"
    assert repo_b.resolve_ref("refs/heads/main") is None
    assert repo_b.resolve_ref(REMOTE_WORK_REF) == c1
    status_out = _git(dev_b, "status", "--short")
    assert "D " not in status_out
    assert (dev_b / "unsaved.txt").read_bytes() == b"do not touch\n"
    assert not (dev_b / "doc.md").exists()

    # Failed upstream `git bundle create` must clean up any temporary files.
    stage = tmp_path / "bundle_fail_stage"
    stage.mkdir()
    ctx = _SyncContext(
        work_branch="main",
        remote_url="",
        remote_branch="main",
        identity_paths=(),
        age_recipients=(recipient,),
        age_bin="age",
        chunk_size_bytes=64 * 1024,
    )
    with pytest.raises(FossilsError, match="bundle create"):
        _create_verified_encrypted_bundle(
            repo_a,
            ctx,
            ["refs/heads/nonexistent-branch-xyz"],
            {(c1, "refs/heads/nonexistent-branch-xyz")},
            stage,
            "base.age",
        )
    assert not (stage / "base.age").exists()


def test_concurrent_epull_serialized_by_sync_lock(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    """Two concurrent epull threads in the same repo serialize cleanly via `sync.lock`."""
    recipient, identity = age_keypair
    dev_a = _init_device(tmp_path / "dev_a")
    write_config(
        dev_a,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_recipients=[recipient],
    )
    _commit_file(dev_a, "book.md", b"locked content\n", "c1")
    repo_a = Repo.open(dev_a)
    epush(repo_a, Config.from_repo(repo_a))

    dev_b = _init_device(tmp_path / "dev_b")
    write_config(
        dev_b,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )
    repo_b = Repo.open(dev_b)
    cfg_b = Config.from_repo(repo_b)

    errors: list[BaseException] = []

    def _run_pull() -> None:
        try:
            epull(repo_b, cfg_b)
        except BaseException as exc:
            errors.append(exc)

    t1 = threading.Thread(target=_run_pull)
    t2 = threading.Thread(target=_run_pull)
    t1.start()
    t2.start()
    t1.join()
    t2.join()

    assert errors == []
    assert (dev_b / "book.md").read_bytes() == b"locked content\n"


def test_git_mental_model_epush_full_force_and_epull_other_branch(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    """`epush --full` requires FF (use `--full --force` for rewritten history); `epull` keeps HEAD."""
    _recipient, identity = age_keypair
    dev_a = _init_device(tmp_path / "dev_a")
    write_config(
        dev_a,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )
    _commit_file(dev_a, "doc.md", b"v1\n", "v1")
    repo_a = Repo.open(dev_a)
    epush(repo_a, Config.from_repo(repo_a))

    # `--force` without `--full` is rejected with ConfigError(2).
    with pytest.raises(ConfigError, match="--force requires --full"):
        epush(repo_a, Config.from_repo(repo_a), force=True)

    # Rewrite history via amend -> plain `epush --full` MUST refuse diverged work!
    (dev_a / "doc.md").write_bytes(b"v1-rewritten\n")
    _git(dev_a, "add", "doc.md")
    _git(dev_a, "commit", "--amend", "-m", "amended v1")
    with pytest.raises(ConflictError, match="--full --force"):
        epush(repo_a, Config.from_repo(repo_a), full=True)

    # Explicit `epush --full --force` succeeds (force-with-lease).
    res_force = epush(repo_a, Config.from_repo(repo_a), full=True, force=True)
    assert res_force.mode == "full"

    # Device B on active `feature` branch (with no `main` yet): `epull` must NOT yank HEAD off feature!
    dev_b = _init_device(tmp_path / "dev_b")
    _git(dev_b, "checkout", "-b", "feature")
    _commit_file(dev_b, "feat.md", b"my feature\n", "feat")
    write_config(
        dev_b,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )
    repo_b = Repo.open(dev_b)
    pull_b = epull(repo_b, Config.from_repo(repo_b))
    assert pull_b.work_status == "branch_not_checked_out"
    assert _git(dev_b, "symbolic-ref", "--short", "HEAD") == "feature"
    assert repo_b.resolve_ref("refs/heads/main") is None

    # Fresh unborn repo initialized with default `master` branch MUST still recover `main`!
    dev_master = tmp_path / "dev_master"
    dev_master.mkdir()
    _git(dev_master, "init", "-b", "master")
    _git(dev_master, "config", "core.autocrlf", "false")
    write_config(
        dev_master,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )
    repo_master = Repo.open(dev_master)
    pull_m = epull(repo_master, Config.from_repo(repo_master))
    assert pull_m.work_status == "checked_out"
    assert (dev_master / "doc.md").read_bytes() == b"v1-rewritten\n"

    # Empty-tree outer remote commit must raise VerificationError (not retryable ConflictError).
    empty_bare = tmp_path / "empty_tree_remote.git"
    empty_bare.mkdir()
    _git(empty_bare, "init", "--bare")
    scratch = _init_device(tmp_path / "scratch_empty")
    empty_tree = _git(scratch, "mktree")
    empty_commit = _git(scratch, "commit-tree", empty_tree, "-m", "empty outer tree")
    _git(scratch, "push", str(empty_bare), f"{empty_commit}:refs/heads/main")
    dev_empty = _init_device(tmp_path / "dev_empty")
    write_config(dev_empty, work_branch="main", remote_branch="main", age_identities=[identity])
    repo_empty = Repo.open(dev_empty)
    with pytest.raises(VerificationError, match="invalid outer encrypted branch layout"):
        epull(repo_empty, Config.from_repo(repo_empty), remote=str(empty_bare))


def test_switching_remote_branch_and_sha256_remote_and_git_dir_hook_isolation(
    tmp_path: Path,
    age_keypair: tuple[str, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Single synced/head prevents branch-switch skew; SHA-256 remotes & GIT_DIR env work safely."""
    _recipient, identity = age_keypair

    # SHA-256 bare remote!
    sha256_bare = tmp_path / "remote_sha256.git"
    sha256_bare.mkdir()
    _git(sha256_bare, "init", "--bare", "--object-format=sha256")

    dev_a = _init_device(tmp_path / "dev_a")
    write_config(
        dev_a,
        work_branch="main",
        remote=sha256_bare,
        remote_branch="main",
        age_identities=[identity],
    )
    _commit_file(dev_a, "book.md", b"main-v1\n", "v1")
    repo_a = Repo.open(dev_a)

    # Simulate running inside a Git hook where GIT_DIR & core.autocrlf are set in host env!
    monkeypatch.setenv("GIT_DIR", str(dev_a / ".git"))
    monkeypatch.setenv("GIT_WORK_TREE", str(dev_a))
    epush(repo_a, Config.from_repo(repo_a))

    # Push a different branch `backup` with newer content, switch back to `main`, and verify
    # epull does NOT falsely skip download on `main`!
    write_config(
        dev_a,
        work_branch="main",
        remote=sha256_bare,
        remote_branch="backup",
        age_identities=[identity],
    )
    _commit_file(dev_a, "book.md", b"backup-v2\n", "v2")
    epush(repo_a, Config.from_repo(repo_a))

    write_config(
        dev_a,
        work_branch="main",
        remote=sha256_bare,
        remote_branch="main",
        age_identities=[identity],
    )
    p_back = epull(repo_a, Config.from_repo(repo_a))
    assert p_back.skipped_download is False
    assert p_back.work_status == "ahead"

    # Fresh device B recovers cleanly from the SHA-256 bare remote!
    monkeypatch.undo()
    dev_b = _init_device(tmp_path / "dev_b")
    write_config(dev_b, work_branch="main", remote_branch="main", age_identities=[identity])
    repo_b = Repo.open(dev_b)
    epull(repo_b, Config.from_repo(repo_b), remote=str(sha256_bare))
    assert (dev_b / "book.md").read_bytes() == b"main-v1\n"


def test_sync_and_publish_fail_loudly_when_branches_unconfigured(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
    ssh_ed25519_key: Path,
) -> None:
    """Missing work_branch / remote_branch / publish.branch must raise ConfigError(2)."""
    _, identity = age_keypair
    dev = _init_device(tmp_path / "dev")
    _commit_file(dev, "doc.md", b"hi\n", "c1")
    repo = Repo.open(dev)

    write_config(dev, remote=bare_git_repo, remote_branch="main", age_identities=[identity])
    with pytest.raises(ConfigError, match="work_branch"):
        epush(repo, Config.from_repo(repo))
    with pytest.raises(ConfigError, match="work_branch"):
        epull(repo, Config.from_repo(repo))

    write_config(dev, work_branch="main", remote=bare_git_repo, age_identities=[identity])
    with pytest.raises(ConfigError, match="remote_branch"):
        epush(repo, Config.from_repo(repo))
    with pytest.raises(ConfigError, match="remote_branch"):
        epull(repo, Config.from_repo(repo))

    from fossils.publish import publish_proofs

    write_config(dev, signing_key=ssh_ed25519_key, publish_remote=bare_git_repo)
    with pytest.raises(ConfigError, match="publish"):
        publish_proofs(repo, Config.from_repo(repo), publish_all=True)


def test_switching_work_branch_blocks_delta_and_recovers_after_full_push(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    """Switching work_branch to a descendant branch must block delta push and recover after --full."""
    _recipient, identity = age_keypair
    dev_a = _init_device(tmp_path / "dev_a")
    write_config(
        dev_a,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )
    _commit_file(dev_a, "doc.md", b"v1 on main\n", "v1")
    repo_a = Repo.open(dev_a)
    epush(repo_a, Config.from_repo(repo_a))

    # Branch `new` from `main`, commit, switch work_branch = "new" -> both delta epush and epull
    # must raise ConflictError pointing to `epush --full` (not a corrupt-bundle VerificationError).
    _git(dev_a, "checkout", "-b", "new")
    _commit_file(dev_a, "doc.md", b"v2 on new\n", "v2")
    write_config(
        dev_a,
        work_branch="new",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )
    with pytest.raises(ConflictError, match="work_branch changed"):
        epush(repo_a, Config.from_repo(repo_a))
    with pytest.raises(ConflictError, match="work_branch changed"):
        epull(repo_a, Config.from_repo(repo_a))

    # Explicit `epush --full` rebuilds base.age for `new`, and a fresh device recovers cleanly.
    res_full = epush(repo_a, Config.from_repo(repo_a), full=True)
    assert res_full.mode == "full"

    dev_b = _init_device(tmp_path / "dev_b")
    write_config(
        dev_b,
        work_branch="new",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )
    repo_b = Repo.open(dev_b)
    pull_b = epull(repo_b, Config.from_repo(repo_b))
    assert pull_b.work_status == "checked_out"
    assert (dev_b / "doc.md").read_bytes() == b"v2 on new\n"


def test_shallow_repo_rejected_by_epush_and_full_bundle_standalone_verified(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    """Shallow repos cannot epush; standalone full-bundle verification catches incomplete bundles."""
    recipient, identity = age_keypair

    # Seed a full 2-commit repo and push a valid baseline backup first.
    src = _init_device(tmp_path / "src")
    _commit_file(src, "doc.md", b"v1\n", "c1")
    c2 = _commit_file(src, "doc.md", b"v2\n", "c2")
    write_config(
        src,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )
    src_repo = Repo.open(src)
    baseline = epush(src_repo, Config.from_repo(src_repo))
    assert baseline.outer_commit is not None

    # Create a depth=1 shallow clone of `src`.
    shallow = tmp_path / "shallow"
    _git(tmp_path, "clone", "--depth=1", src.as_uri(), str(shallow))
    _git(shallow, "config", "user.name", "Author")
    _git(shallow, "config", "user.email", "author@example.com")
    write_config(
        shallow,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )
    shallow_repo = Repo.open(shallow)
    assert shallow_repo.is_shallow() is True

    # epush refuses shallow repos before touching the remote backup.
    with pytest.raises(ConfigError, match="unshallow"):
        epush(shallow_repo, Config.from_repo(shallow_repo), full=True)
    assert _git(bare_git_repo, "rev-parse", "refs/heads/main") == baseline.outer_commit

    # Even if called directly, standalone full-bundle verification catches shallow bundles.
    rec_oid = ensure_records_root(shallow_repo)
    stage = tmp_path / "shallow_stage"
    stage.mkdir()
    ctx = _SyncContext(
        work_branch="main",
        remote_url="",
        remote_branch="main",
        identity_paths=(),
        age_recipients=(recipient,),
        age_bin="age",
        chunk_size_bytes=64 * 1024,
    )
    with pytest.raises(VerificationError, match="standalone import verification"):
        _create_verified_encrypted_bundle(
            shallow_repo,
            ctx,
            ["refs/heads/main", RECORDS_REF],
            {(c2, "refs/heads/main"), (rec_oid, RECORDS_REF)},
            stage,
            "base.age",
            verify_standalone=True,
        )

    # After unshallowing, pushing to a fresh remote succeeds and recovers cleanly in an empty repo.
    _git(shallow, "fetch", "--unshallow")
    assert shallow_repo.is_shallow() is False
    fresh_remote = tmp_path / "fresh_remote.git"
    fresh_remote.mkdir()
    _git(fresh_remote, "init", "--bare")
    write_config(
        shallow,
        work_branch="main",
        remote=fresh_remote,
        remote_branch="main",
        age_identities=[identity],
    )
    res = epush(shallow_repo, Config.from_repo(shallow_repo))
    assert res.mode == "full"

    empty_dev = _init_device(tmp_path / "empty_dev")
    write_config(
        empty_dev,
        work_branch="main",
        remote=fresh_remote,
        remote_branch="main",
        age_identities=[identity],
    )
    empty_repo = Repo.open(empty_dev)
    pull_res = epull(empty_repo, Config.from_repo(empty_repo))
    assert pull_res.work_status == "checked_out"
    assert (empty_dev / "doc.md").read_bytes() == b"v2\n"
    empty_repo.fsck_full()


@pytest.mark.skipif(
    sys.platform == "win32",
    reason="docs/PROTOCOL.md §4.1 manual recovery snippet is a POSIX bash script",
)
def test_protocol_manual_recovery_script_end_to_end(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
    ssh_ed25519_key: Path,
) -> None:
    """Execute the exact bash recovery script in docs/PROTOCOL.md §4.1 across base, deltas & chunks."""
    import re
    import subprocess

    protocol_md = (Path(__file__).resolve().parents[2] / "docs" / "PROTOCOL.md").read_text(
        encoding="utf-8"
    )
    sec_match = re.search(
        r"### 4\.1 .*?```bash\n(.*?)\n```",
        protocol_md,
        flags=re.DOTALL,
    )
    assert sec_match is not None, "could not locate §4.1 bash recovery block in docs/PROTOCOL.md"
    script_path = tmp_path / "recover.sh"
    script_path.write_text(sec_match.group(1) + "\n", encoding="utf-8", newline="\n")

    _recipient, identity = age_keypair
    author_fp = public_key_fingerprint(derive_public_key(ssh_ed25519_key))
    backend = FakeOtsBackend(block_height=840000, confirmed=True)

    # Non-default remote branch ("vault-enc" while bare HEAD is "main") & non-default work branch.
    src = _init_device(tmp_path / "src")
    _git(src, "checkout", "-b", "book")
    payload = os.urandom(90 * 1024)
    c1 = _commit_file(src, "blob.bin", payload, "c1")
    h1, pid1 = _admit_commit(src, c1, ssh_ed25519_key, backend, block_height=840001)
    write_config(
        src,
        signing_key=ssh_ed25519_key,
        work_branch="book",
        remote=bare_git_repo,
        remote_branch="vault-enc",
        age_identities=[identity],
    )
    src_repo = Repo.open(src)

    def _run_manual_recovery(run_dir: Path, remote_dir: Path, remote_br: str, work_br: str) -> Path:
        run_dir.mkdir()
        env = os.environ.copy()
        env.update(
            {
                "REMOTE_URL": str(remote_dir),
                "REMOTE_BRANCH": remote_br,
                "WORK_BRANCH": work_br,
                "AGE_KEY": str(identity),
            }
        )
        subprocess.run(["bash", str(script_path)], cwd=run_dir, env=env, check=True)
        return run_dir / "restored-repo"

    # 1. Base-only (chunked .part directory) recovery.
    epush(src_repo, Config.from_repo(src_repo), chunk_size_bytes=32 * 1024)
    r_base = _run_manual_recovery(tmp_path / "rec_base", bare_git_repo, "vault-enc", "book")
    assert _git(r_base, "rev-parse", "refs/heads/book") == c1
    assert _git(r_base, "rev-parse", RECORDS_REF) == src_repo.resolve_ref(RECORDS_REF)
    assert (r_base / "blob.bin").read_bytes() == payload

    # 2. Add all three delta kinds: work-only, records-only, and both work + records.
    c2 = _commit_file(src, "story.md", b"ch2\n", "c2")
    epush(src_repo, Config.from_repo(src_repo))  # delta/000001 (work only)
    _admit_commit(src, c2, ssh_ed25519_key, backend, block_height=840002)
    epush(src_repo, Config.from_repo(src_repo))  # delta/000002 (records only)
    c3 = _commit_file(src, "story.md", b"ch3\n", "c3")
    h3, pid3 = _admit_commit(src, c3, ssh_ed25519_key, backend, block_height=840003)
    epush(src_repo, Config.from_repo(src_repo))  # delta/000003 (both)

    r_full = _run_manual_recovery(tmp_path / "rec_all", bare_git_repo, "vault-enc", "book")
    assert _git(r_full, "rev-parse", "refs/heads/book") == c3
    assert _git(r_full, "rev-parse", RECORDS_REF) == src_repo.resolve_ref(RECORDS_REF)
    assert (r_full / "story.md").read_bytes() == b"ch3\n"
    assert (r_full / "blob.bin").read_bytes() == payload

    # Verify formal proof recovered in refs/fossils/records (distinct from merely fetching the ref).
    rec_repo = Repo.open(r_full)
    rmap = load_records_map(rec_repo, rec_repo.resolve_ref(RECORDS_REF) or "")
    assert set(rmap.proofs) >= {h1, h3}
    h3_tree = rec_repo.resolve_ref(f"{RECORDS_REF}:proofs/merkle-v1/{h3}")
    assert h3_tree is not None
    chosen_pid, _, height = select_earliest_proof(
        rec_repo,
        h3_tree,
        h3,
        trusted_fps=frozenset({author_fp}),
        ots_backend=backend,
        strict_ots=True,
    )
    assert chosen_pid == pid3
    assert height == 840003
    assert pid1 in rmap.proofs[h1]

    # 3. SHA-256 work repository manual recovery.
    src256 = _init_device(tmp_path / "src256", object_format="sha256")
    c256 = _commit_file(src256, "note.md", b"sha256 work\n", "c1")
    bare256 = tmp_path / "bare256.git"
    bare256.mkdir()
    _git(bare256, "init", "--bare")
    write_config(
        src256,
        work_branch="main",
        remote=bare256,
        remote_branch="main",
        age_identities=[identity],
    )
    epush(Repo.open(src256), Config.from_repo(Repo.open(src256)))
    r_256 = _run_manual_recovery(tmp_path / "rec_256", bare256, "main", "main")
    assert _git(r_256, "rev-parse", "refs/heads/main") == c256
    assert (r_256 / "note.md").read_bytes() == b"sha256 work\n"


def test_recipient_and_key_rotation_require_full_push_for_independent_recovery(
    tmp_path: Path,
    bare_git_repo: Path,
) -> None:
    """Adding, removing, or rotating age keys blocks delta epush until --full rebuilds base.age."""
    from conftest import make_age_keypair

    rec_a, id_a = make_age_keypair(tmp_path, "a.key")
    rec_b, id_b = make_age_keypair(tmp_path, "b.key")
    rec_c, id_c = make_age_keypair(tmp_path, "c.key")

    dev_a = _init_device(tmp_path / "dev_a")
    write_config(
        dev_a,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[id_a],
        age_recipients=[rec_b],
    )
    _commit_file(dev_a, "doc.md", b"v1\n", "c1")
    repo_a = Repo.open(dev_a)
    epush(repo_a, Config.from_repo(repo_a))

    # 1. Adding recipient C (without --full) must be rejected on delta push.
    _commit_file(dev_a, "doc.md", b"v2\n", "c2")
    write_config(
        dev_a,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[id_a],
        age_recipients=[rec_b, rec_c],
    )
    with pytest.raises(ConflictError, match="epush --full"):
        epush(repo_a, Config.from_repo(repo_a))

    # After --full, A, B, and C can each independently recover from an empty repo!
    epush(repo_a, Config.from_repo(repo_a), full=True)
    for label, id_path in (("a", id_a), ("b", id_b), ("c", id_c)):
        fresh = _init_device(tmp_path / f"rec_{label}")
        write_config(
            fresh,
            work_branch="main",
            remote=bare_git_repo,
            remote_branch="main",
            age_identities=[id_path],
        )
        res = epull(Repo.open(fresh), Config.from_repo(Repo.open(fresh)))
        assert res.work_status == "checked_out"
        assert (fresh / "doc.md").read_bytes() == b"v2\n"

    # 2. Removing recipient B also blocks delta push until --full; afterward B cannot decrypt new tip.
    _commit_file(dev_a, "doc.md", b"v3\n", "c3")
    write_config(
        dev_a,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[id_a],
        age_recipients=[rec_c],
    )
    with pytest.raises(ConflictError, match="epush --full"):
        epush(repo_a, Config.from_repo(repo_a))
    epush(repo_a, Config.from_repo(repo_a), full=True)

    fresh_b_after = _init_device(tmp_path / "rec_b_removed")
    write_config(
        fresh_b_after,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[id_b],
    )
    with pytest.raises(VerificationError, match="age decryption failed"):
        epull(Repo.open(fresh_b_after), Config.from_repo(Repo.open(fresh_b_after)))

    # 3. Rotating key IN-PLACE at the exact same identity file path must ALSO block delta push!
    _rec_a2, id_a2 = make_age_keypair(tmp_path, "a_new.key")
    id_a.write_bytes(id_a2.read_bytes())
    _commit_file(dev_a, "doc.md", b"v4\n", "c4")
    with pytest.raises(ConflictError, match="epush --full"):
        epush(repo_a, Config.from_repo(repo_a))
    epush(repo_a, Config.from_repo(repo_a), full=True)

    # Both rotated A (same path) and C can independently recover v4 from scratch.
    for label, id_path in (("a2", id_a), ("c2", id_c)):
        fresh = _init_device(tmp_path / f"rec_{label}")
        write_config(
            fresh,
            work_branch="main",
            remote=bare_git_repo,
            remote_branch="main",
            age_identities=[id_path],
        )
        assert epull(Repo.open(fresh), Config.from_repo(Repo.open(fresh))).work_status == "checked_out"
        assert (fresh / "doc.md").read_bytes() == b"v4\n"
    assert rec_a != _rec_a2


def test_epull_strict_raises_explicit_errors_and_recovers_after_fixing_conditions(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`epull --strict` raises VerificationError(3) for unverified records and ConflictError(4) for work."""
    _, identity = age_keypair
    author_fp = public_key_fingerprint(derive_public_key(ssh_ed25519_key))
    backend_ok = FakeOtsBackend(confirmed=True)
    backend_offline = FakeOtsBackend(no_bitcoin_node=True)

    dev_a = _init_device(tmp_path / "dev_a")
    write_config(
        dev_a,
        signing_key=ssh_ed25519_key,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )
    c1 = _commit_file(dev_a, "doc.md", b"v1\n", "c1")
    _admit_commit(dev_a, c1, ssh_ed25519_key, backend_ok, block_height=860001)
    repo_a = Repo.open(dev_a)
    epush(repo_a, Config.from_repo(repo_a))

    # 1. Missing trusted_fingerprints -> atomic strict VerificationError (exit 3):
    # remote tracking refs are cached, while local work branch, worktree, and RECORDS_REF stay untouched.
    dev_b = _init_device(tmp_path / "dev_b")
    write_config(
        dev_b,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )
    repo_b = Repo.open(dev_b)
    with pytest.raises(VerificationError, match="untrusted signing key") as exc_untrusted:
        epull(repo_b, Config.from_repo(repo_b), strict=True, ots_backend=backend_ok)
    assert exc_untrusted.value.exit_code == 3
    assert repo_b.resolve_ref(REMOTE_RECORDS_REF) is not None
    assert repo_b.resolve_ref("refs/heads/main") is None
    assert repo_b.resolve_ref(RECORDS_REF) is None
    assert not (dev_b / "doc.md").exists()

    # 2. Trusted key added, but OTS node unavailable -> atomic strict VerificationError (exit 3).
    write_config(
        dev_b,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
        trusted_fingerprints=[author_fp],
    )
    with pytest.raises(VerificationError, match="verification deferred") as exc_def:
        epull(repo_b, Config.from_repo(repo_b), strict=True, ots_backend=backend_offline)
    assert exc_def.value.exit_code == 3
    assert repo_b.resolve_ref("refs/heads/main") is None
    assert repo_b.resolve_ref(RECORDS_REF) is None
    assert not (dev_b / "doc.md").exists()

    # Once Bitcoin node is available, strict retry succeeds atomically!
    ok_res = epull(repo_b, Config.from_repo(repo_b), strict=True, ots_backend=backend_ok)
    assert ok_res.records_status == "initialized"
    assert ok_res.work_status == "checked_out"
    assert (dev_b / "doc.md").read_bytes() == b"v1\n"

    # 3. Push v2 + new proof from A; dirty worktree on B -> atomic ConflictError (exit 4):
    # neither worktree NOR local RECORDS_REF is mutated!
    c2 = _commit_file(dev_a, "doc.md", b"v2\n", "c2")
    _admit_commit(dev_a, c2, ssh_ed25519_key, backend_ok, block_height=860002)
    epush(repo_a, Config.from_repo(repo_a))
    records_before_dirty = repo_b.resolve_ref(RECORDS_REF)
    (dev_b / "dirty.txt").write_bytes(b"unsaved\n")

    with pytest.raises(ConflictError, match="dirty_skipped") as exc_dirty:
        epull(repo_b, Config.from_repo(repo_b), strict=True, ots_backend=backend_ok)
    assert exc_dirty.value.exit_code == 4
    assert repo_b.resolve_ref(RECORDS_REF) == records_before_dirty

    monkeypatch.setattr("fossils.records.build_ots_backend", lambda _cfg=None: backend_ok)
    monkeypatch.chdir(dev_b)
    assert main(["epull", "--strict"]) == 4
    assert repo_b.resolve_ref(RECORDS_REF) == records_before_dirty

    # 4. Clean worktree, switch to another branch -> ConflictError (exit 4, branch_not_checked_out).
    (dev_b / "dirty.txt").unlink()
    _git(dev_b, "checkout", "-b", "other")
    with pytest.raises(ConflictError, match="branch_not_checked_out") as exc_branch:
        epull(repo_b, Config.from_repo(repo_b), strict=True, ots_backend=backend_ok)
    assert exc_branch.value.exit_code == 4
    assert repo_b.resolve_ref(RECORDS_REF) == records_before_dirty

    # 5. Switch back to main and diverge -> ConflictError (exit 4, diverged).
    _git(dev_b, "checkout", "main")
    _commit_file(dev_b, "local.md", b"diverged\n", "div")
    with pytest.raises(ConflictError, match="diverged") as exc_div:
        epull(repo_b, Config.from_repo(repo_b), strict=True, ots_backend=backend_ok)
    assert exc_div.value.exit_code == 4
    assert repo_b.resolve_ref(RECORDS_REF) == records_before_dirty

    # 6. Reset main to v1 and retry strict epull -> updates both work and records atomically!
    _git(dev_b, "reset", "--hard", c1)
    final_res = epull(repo_b, Config.from_repo(repo_b), strict=True, ots_backend=backend_ok)
    assert final_res.work_status == "fast_forwarded"
    assert final_res.records_status == "fast_forwarded"
    assert (dev_b / "doc.md").read_bytes() == b"v2\n"
    assert repo_b.resolve_ref(RECORDS_REF) != records_before_dirty
