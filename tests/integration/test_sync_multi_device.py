"""Integration tests for encrypted sync (epush/epull), multi-device recovery, and decoupling."""

from __future__ import annotations

import ast
import os
import shutil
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
)

from fossils.cli import main
from fossils.dirhash import format_h1, hash_tree
from fossils.git import (
    ConflictError,
    FossilsError,
    TreeEntry,
    VerificationError,
    commit_tree,
    find_repo,
    hash_object_write,
    load_config,
    mktree,
    resolve_ref,
    update_refs_atomic,
)
from fossils.records import (
    RECORDS_REF,
    ProofMaterials,
    ensure_records_root,
    load_records_map,
)
from fossils.signing import derive_public_key, public_key_fingerprint, sign_digest
from fossils.stamp import stamp
from fossils.sync import (
    REMOTE_RECORDS_REF,
    REMOTE_WORK_REF,
    SYNCED_HEAD_REF,
    _create_verified_encrypted_bundle,
    _open_outer_cache,
    _outer_cache_dir,
    epull,
    epush,
)


def test_sync_without_signing_key_or_ots_never_stamped_repo(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    """A repo that has never been stamped (no signingKey, no OTS) syncs and recovers cleanly."""
    recipient, identity = age_keypair

    dev_a = _init_device(tmp_path / "dev_a")
    _git(dev_a, "config", "--local", "fossils.remote", str(bare_git_repo))
    _git(dev_a, "config", "--local", "fossils.ageRecipient", recipient)
    _commit_file(dev_a, "chapter1.md", b"Hello from device A\n", "c1")

    repo_a = find_repo(dev_a)
    push_res = epush(repo_a, load_config(repo_a))
    assert push_res.mode == "full"
    assert push_res.package_name == "base.age"

    # Brand-new device B with ONLY ageIdentity configured (no signingKey / trustedFingerprint).
    dev_b = _init_device(tmp_path / "dev_b")
    _git(dev_b, "config", "--local", "fossils.ageIdentity", str(identity))
    repo_b = find_repo(dev_b)
    pull_res = epull(repo_b, load_config(repo_b), remote=str(bare_git_repo))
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
    recipient, identity = age_keypair
    author_fp = public_key_fingerprint(derive_public_key(ssh_ed25519_key))
    backend = FakeOtsBackend(block_height=800000, confirmed=True)

    # Device A setup.
    dev_a = _init_device(tmp_path / "dev_a")
    _git(dev_a, "remote", "add", "vault", str(bare_git_repo))
    _git(dev_a, "config", "--local", "fossils.remote", "vault")
    _git(dev_a, "config", "--local", "fossils.ageRecipient", recipient)
    _git(dev_a, "config", "--local", "fossils.ageIdentity", str(identity))
    _git(dev_a, "config", "--local", "fossils.signingKey", str(ssh_ed25519_key))

    # 1. Full push with 64 KiB chunking (tests multi-part base.age/000001.part... end-to-end).
    c1 = _commit_file(dev_a, "blob.bin", os.urandom(140 * 1024), "c1")
    repo_a = find_repo(dev_a)
    r_full = epush(repo_a, load_config(repo_a), chunk_size_bytes=64 * 1024)
    assert r_full.mode == "full"
    assert r_full.package_name == "base.age"

    # 2. Delta type 1: work-only advance.
    c2 = _commit_file(dev_a, "story.md", b"chapter 2\n", "c2")
    r_d1 = epush(repo_a, load_config(repo_a))
    assert r_d1.mode == "delta"
    assert r_d1.package_name == "delta/000001.age"

    # 3. Delta type 2: records-only advance.
    h2, _pid2 = _admit_commit(dev_a, c2, ssh_ed25519_key, backend, block_height=810000)
    r_d2 = epush(repo_a, load_config(repo_a))
    assert r_d2.mode == "delta"
    assert r_d2.package_name == "delta/000002.age"

    # 4. Delta type 3: both work + records advance.
    c3 = _commit_file(dev_a, "story.md", b"chapter 3\n", "c3")
    h3, _pid3 = _admit_commit(dev_a, c3, ssh_ed25519_key, backend, block_height=810010)
    r_d3 = epush(repo_a, load_config(repo_a))
    assert r_d3.mode == "delta"
    assert r_d3.package_name == "delta/000003.age"

    # 5. No-op delta when nothing changed.
    r_noop = epush(repo_a, load_config(repo_a))
    assert r_noop.nothing_to_push is True

    # 6. New device B WITHOUT trustedFingerprint: work stays in remote/work, records untrusted_pending!
    dev_b = _init_device(tmp_path / "dev_b")
    _git(dev_b, "config", "--local", "fossils.remote", str(bare_git_repo))
    _git(dev_b, "config", "--local", "fossils.ageRecipient", recipient)
    _git(dev_b, "config", "--local", "fossils.ageIdentity", str(identity))
    repo_b = find_repo(dev_b)

    p_untrusted = epull(repo_b, load_config(repo_b), ots_backend=backend)
    assert p_untrusted.skipped_download is False
    assert p_untrusted.work_status == "untrusted_pending"
    assert p_untrusted.records_status == "untrusted_pending"
    assert p_untrusted.untrusted_fingerprints == (author_fp,)
    assert not (dev_b / "story.md").exists()
    assert resolve_ref(repo_b, REMOTE_WORK_REF) is not None
    assert resolve_ref(repo_b, RECORDS_REF) is None
    assert resolve_ref(repo_b, REMOTE_RECORDS_REF) is not None

    # 7. After configuring trustedFingerprint, re-running epull skips download and checks out locally!
    _git(dev_b, "config", "--local", "--add", "fossils.trustedFingerprint", author_fp)
    p_trusted = epull(repo_b, load_config(repo_b), ots_backend=backend)
    assert p_trusted.skipped_download is True
    assert p_trusted.records_status == "initialized"
    assert p_trusted.work_status == "checked_out"
    assert (dev_b / "story.md").read_bytes() == b"chapter 3\n"
    b_records = resolve_ref(repo_b, RECORDS_REF)
    assert b_records is not None
    assert set(load_records_map(repo_b, b_records).proofs) == {h2, h3}

    # 8. Delete outer_cache.git on B and push one more delta on A -> B rebuilds seamlessly.
    shutil.rmtree(_outer_cache_dir(repo_b))
    c4 = _commit_file(dev_a, "story.md", b"chapter 4\n", "c4")
    epush(repo_a, load_config(repo_a))
    p_rebuild = epull(repo_b, load_config(repo_b), ots_backend=backend)
    assert p_rebuild.skipped_download is False
    assert p_rebuild.work_status == "fast_forwarded"
    assert (dev_b / "story.md").read_bytes() == b"chapter 4\n"

    # 9. Bidirectional divergence (including identical proof admitted independently on A and B!).
    _git(dev_b, "config", "--local", "fossils.signingKey", str(ssh_ed25519_key))
    d4 = format_h1(hash_tree(repo_a, c4))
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
    assert resolve_ref(repo_a, RECORDS_REF) != resolve_ref(repo_b, RECORDS_REF)
    assert resolve_ref(repo_a, f"{RECORDS_REF}^{{tree}}") == resolve_ref(
        repo_b, f"{RECORDS_REF}^{{tree}}"
    )
    # Also diverge work branches.
    _commit_file(dev_a, "a_only.md", b"from A\n", "a-side")
    _commit_file(dev_b, "b_only.md", b"from B\n", "b-side")

    epush(repo_a, load_config(repo_a))

    # Concurrent push from B (stale outer HEAD) must fail with ConflictError (exit 4)!
    with pytest.raises(ConflictError) as exc_conflict:
        epush(repo_b, load_config(repo_b))
    assert exc_conflict.value.exit_code == 4

    # B pulls: records merge creates 2-parent merge commit (even with identical tree!),
    # while diverged work branch is preserved untouched for manual merge.
    p_div = epull(repo_b, load_config(repo_b), ots_backend=backend)
    assert p_div.records_status == "merged"
    assert p_div.work_status == "diverged"
    merged_rec = resolve_ref(repo_b, RECORDS_REF)
    assert merged_rec is not None
    parents = _git(dev_b, "rev-list", "--parents", "-n", "1", merged_rec).split()[1:]
    assert len(parents) == 2
    assert (dev_b / "b_only.md").read_bytes() == b"from B\n"
    assert not (dev_b / "a_only.md").exists()

    # 10. Explicit --full rebuild on A replaces base.age and clears old delta/.
    r_rebuild = epush(repo_a, load_config(repo_a), full=True)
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
    recipient, identity = age_keypair
    backend_ok = FakeOtsBackend(block_height=820000, confirmed=True)
    backend_no_node = FakeOtsBackend(no_bitcoin_node=True)

    # Home desktop pushes work + formal proof.
    dev_a = _init_device(tmp_path / "dev_a")
    _git(dev_a, "config", "--local", "fossils.remote", str(bare_git_repo))
    _git(dev_a, "config", "--local", "fossils.ageRecipient", recipient)
    _git(dev_a, "config", "--local", "fossils.ageIdentity", str(identity))
    _git(dev_a, "config", "--local", "fossils.signingKey", str(ssh_ed25519_key))
    c1 = _commit_file(dev_a, "doc.md", b"v1\n", "v1")
    h1, _ = _admit_commit(dev_a, c1, ssh_ed25519_key, backend_ok, block_height=820000)
    repo_a = find_repo(dev_a)
    epush(repo_a, load_config(repo_a))

    # Travel laptop pulls WITHOUT Bitcoin node: work recovers, records deferred in remote/records.
    dev_b = _init_device(tmp_path / "dev_b")
    _git(dev_b, "config", "--local", "fossils.remote", str(bare_git_repo))
    _git(dev_b, "config", "--local", "fossils.ageRecipient", recipient)
    _git(dev_b, "config", "--local", "fossils.ageIdentity", str(identity))
    _git(dev_b, "config", "--local", "fossils.signingKey", str(ssh_ed25519_key))
    repo_b = find_repo(dev_b)

    p_def = epull(repo_b, load_config(repo_b), ots_backend=backend_no_node)
    assert p_def.records_status == "deferred"
    assert p_def.deferred_reason is not None
    assert p_def.work_status == "checked_out"
    assert (dev_b / "doc.md").read_bytes() == b"v1\n"

    # Laptop writes new chapter + creates a local pending stamp (NO new local formal proofs):
    # `epush --full` is still forbidden, but normal delta `epush` pushes work cleanly!
    c2 = _commit_file(dev_b, "doc.md", b"v2-from-trip\n", "v2")
    with pytest.raises(ConflictError, match="verify remote proofs before --full"):
        epush(repo_b, load_config(repo_b), full=True)

    pending_backend = FakeOtsBackend(confirmed=False)
    rep_p = stamp(repo_b, load_config(repo_b), target=c2, ots_backend=pending_backend)
    assert rep_p.created_request_id is not None

    monkeypatch.chdir(dev_b)
    assert main(["epush"]) == 0
    out = capsys.readouterr().out
    assert "epush (delta) succeeded:" in out
    assert "pushed work only (remote proofs untouched)" in out
    assert "local pending request(s) NOT uploaded" in out
    assert rep_p.created_request_id in out
    assert resolve_ref(repo_b, REMOTE_WORK_REF) == c2
    assert resolve_ref(repo_b, REMOTE_RECORDS_REF) == resolve_ref(repo_a, RECORDS_REF)

    # Back home: desktop pulls laptop's work cleanly with original formal proof intact!
    p_home = epull(repo_a, load_config(repo_a), ots_backend=backend_ok)
    assert p_home.work_status == "fast_forwarded"
    assert p_home.records_status == "synced"
    assert (dev_a / "doc.md").read_bytes() == b"v2-from-trip\n"
    assert h1 in load_records_map(repo_a, resolve_ref(repo_a, RECORDS_REF) or "").proofs

    # Contrast: if laptop has DIVERGED local formal proofs (unmerged local proof vs remote),
    # epush MUST refuse with ConflictError instead of silently skipping local proofs!
    _admit_commit(dev_b, c2, ssh_ed25519_key, backend_ok, block_height=820005)
    _commit_file(dev_b, "doc.md", b"v3\n", "v3")
    with pytest.raises(ConflictError, match="local records diverged from remote/records"):
        epush(repo_b, load_config(repo_b))


def test_epush_deleted_cache_blocks_blind_full_and_delta_push(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    recipient, identity = age_keypair

    dev_a = _init_device(tmp_path / "dev_a")
    _git(dev_a, "config", "--local", "fossils.remote", str(bare_git_repo))
    _git(dev_a, "config", "--local", "fossils.ageRecipient", recipient)
    _git(dev_a, "config", "--local", "fossils.ageIdentity", str(identity))
    _commit_file(dev_a, "ch1.md", b"ch1\n", "c1")
    repo_a = find_repo(dev_a)
    epush(repo_a, load_config(repo_a))

    # Device B pulls and pushes ch2-from-B.
    dev_b = _init_device(tmp_path / "dev_b")
    _git(dev_b, "config", "--local", "fossils.remote", str(bare_git_repo))
    _git(dev_b, "config", "--local", "fossils.ageRecipient", recipient)
    _git(dev_b, "config", "--local", "fossils.ageIdentity", str(identity))
    repo_b = find_repo(dev_b)
    epull(repo_b, load_config(repo_b))
    _commit_file(dev_b, "ch2.md", b"ch2-from-B\n", "c2")
    epush(repo_b, load_config(repo_b))

    # Device A deletes its local cache and tries blind epush --full and delta without epull!
    shutil.rmtree(_outer_cache_dir(repo_a))
    _commit_file(dev_a, "a_local.md", b"local\n", "a-local")

    with pytest.raises(ConflictError) as exc_full:
        epush(repo_a, load_config(repo_a), full=True)
    assert exc_full.value.exit_code == 4

    with pytest.raises(ConflictError) as exc_delta:
        epush(repo_a, load_config(repo_a))
    assert exc_delta.value.exit_code == 4

    # Device C recovers from bare remote and verifies B's ch2-from-B was NOT clobbered!
    dev_c = _init_device(tmp_path / "dev_c")
    _git(dev_c, "config", "--local", "fossils.ageIdentity", str(identity))
    repo_c = find_repo(dev_c)
    epull(repo_c, load_config(repo_c), remote=str(bare_git_repo))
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
    _git(dev_a, "config", "--local", "fossils.remote", str(bare_git_repo))
    _git(dev_a, "config", "--local", "fossils.ageRecipient", recipient)
    c_note = _commit_file(dev_a, "notes.md", b"notes\n", "n1")
    repo_a = find_repo(dev_a)
    rec_root = ensure_records_root(repo_a)

    # Even if BOTH tracking refs AND outer_cache synced ref match the remote commit OID,
    # epush --full must inspect the outer tree and refuse to overwrite a non-Fossils code branch.
    update_refs_atomic(
        repo_a,
        [
            (REMOTE_WORK_REF, c_note, None),
            (REMOTE_RECORDS_REF, rec_root, None),
        ],
    )
    outer_cache = _open_outer_cache(repo_a, create=True)
    assert outer_cache is not None
    _git(
        outer_cache.toplevel,
        "fetch",
        "--depth=1",
        str(bare_git_repo),
        f"refs/heads/main:{SYNCED_HEAD_REF}",
    )
    with pytest.raises(VerificationError, match="invalid outer encrypted branch layout"):
        epush(repo_a, load_config(repo_a), full=True)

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
    _git(dev_a, "config", "--local", "fossils.remote", str(bare_git_repo))
    _git(dev_a, "config", "--local", "fossils.ageRecipient", recipient)
    _commit_file(dev_a, "novel.md", b"precious manuscript\n", "v1")
    repo_a = find_repo(dev_a)

    # Craft a corrupt refs/fossils/records tree with a stray top-level blob.
    junk_blob = hash_object_write(repo_a, b"corrupt")
    bad_tree = mktree(repo_a, [TreeEntry("100644", "blob", junk_blob, b"junk.txt")])
    bad_rec_commit = commit_tree(repo_a, bad_tree, [], "corrupt records")
    update_refs_atomic(repo_a, [(RECORDS_REF, bad_rec_commit, None)])
    epush(repo_a, load_config(repo_a), full=True)

    # Device B pulls: records are deferred with reason, work is STILL recovered cleanly!
    dev_b = _init_device(tmp_path / "dev_b")
    _git(dev_b, "config", "--local", "fossils.ageIdentity", str(identity))
    repo_b = find_repo(dev_b)

    res = epull(repo_b, load_config(repo_b), remote=str(bare_git_repo))
    assert res.records_status == "deferred"
    assert res.deferred_reason is not None
    assert resolve_ref(repo_b, RECORDS_REF) is None
    assert res.work_status == "checked_out"
    assert (dev_b / "novel.md").read_bytes() == b"precious manuscript\n"


def test_epull_dirty_unborn_worktree_and_failed_bundle_cleanup(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    recipient, identity = age_keypair

    dev_a = _init_device(tmp_path / "dev_a")
    _git(dev_a, "config", "--local", "fossils.remote", str(bare_git_repo))
    _git(dev_a, "config", "--local", "fossils.ageRecipient", recipient)
    c1 = _commit_file(dev_a, "doc.md", b"from A\n", "c1")
    repo_a = find_repo(dev_a)
    epush(repo_a, load_config(repo_a))

    # Device B has an unborn branch AND an unsaved dirty file in worktree.
    dev_b = _init_device(tmp_path / "dev_b")
    _git(dev_b, "config", "--local", "fossils.ageIdentity", str(identity))
    (dev_b / "unsaved.txt").write_bytes(b"do not touch\n")
    repo_b = find_repo(dev_b)

    res = epull(repo_b, load_config(repo_b), remote=str(bare_git_repo))
    assert res.work_status == "dirty_skipped"
    assert resolve_ref(repo_b, "refs/heads/main") is None
    assert resolve_ref(repo_b, REMOTE_WORK_REF) == c1
    status_out = _git(dev_b, "status", "--short")
    assert "D " not in status_out
    assert (dev_b / "unsaved.txt").read_bytes() == b"do not touch\n"
    assert not (dev_b / "doc.md").exists()

    # Failed upstream `git bundle create` must clean up any temporary files.
    stage = tmp_path / "bundle_fail_stage"
    stage.mkdir()
    with pytest.raises(FossilsError, match="bundle create"):
        _create_verified_encrypted_bundle(
            repo_a,
            ["refs/heads/nonexistent-branch-xyz"],
            {(c1, "refs/heads/nonexistent-branch-xyz")},
            stage,
            "base.age",
            recipients=(recipient,),
            chunk_size_bytes=64 * 1024,
            age_bin="age",
        )
    assert not (stage / "base.age").exists()


def test_sync_module_static_decoupling_no_ots_no_pending() -> None:
    """Enforce architectural boundary: sync.py MUST NOT import ots or read pending/."""
    sync_path = Path(__file__).resolve().parents[2] / "src" / "fossils" / "sync.py"
    source = sync_path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(sync_path))

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert "ots" not in alias.name.split("."), f"forbidden import in sync.py: {alias}"
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            assert "ots" not in mod.split("."), f"forbidden from-import in sync.py: {mod}"
            for alias in node.names:
                assert "ots" not in alias.name.lower(), (
                    f"forbidden OTS symbol import in sync.py: {alias.name}"
                )
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            assert "fossils/pending" not in node.value
            assert "refs/fossils/pending" not in node.value
            assert node.value != "pending"


def test_concurrent_epull_serialized_by_sync_lock(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    """Two concurrent epull threads in the same repo serialize cleanly via `sync.lock`."""
    recipient, identity = age_keypair
    dev_a = _init_device(tmp_path / "dev_a")
    _git(dev_a, "config", "--local", "fossils.remote", str(bare_git_repo))
    _git(dev_a, "config", "--local", "fossils.ageRecipient", recipient)
    _commit_file(dev_a, "book.md", b"locked content\n", "c1")
    epush(find_repo(dev_a), load_config(find_repo(dev_a)))

    dev_b = _init_device(tmp_path / "dev_b")
    _git(dev_b, "config", "--local", "fossils.remote", str(bare_git_repo))
    _git(dev_b, "config", "--local", "fossils.ageIdentity", str(identity))
    repo_b = find_repo(dev_b)
    cfg_b = load_config(repo_b)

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
    from fossils.git import ConfigError

    recipient, identity = age_keypair
    dev_a = _init_device(tmp_path / "dev_a")
    _git(dev_a, "config", "--local", "fossils.remote", str(bare_git_repo))
    _git(dev_a, "config", "--local", "fossils.ageRecipient", recipient)
    _git(dev_a, "config", "--local", "fossils.ageIdentity", str(identity))
    _commit_file(dev_a, "doc.md", b"v1\n", "v1")
    repo_a = find_repo(dev_a)
    epush(repo_a, load_config(repo_a))

    # `--force` without `--full` is rejected with ConfigError(2).
    with pytest.raises(ConfigError, match="--force requires --full"):
        epush(repo_a, load_config(repo_a), force=True)

    # Rewrite history via amend -> plain `epush --full` MUST refuse diverged work!
    (dev_a / "doc.md").write_bytes(b"v1-rewritten\n")
    _git(dev_a, "add", "doc.md")
    _git(dev_a, "commit", "--amend", "-m", "amended v1")
    with pytest.raises(ConflictError, match="--full --force"):
        epush(repo_a, load_config(repo_a), full=True)

    # Explicit `epush --full --force` succeeds (force-with-lease).
    res_force = epush(repo_a, load_config(repo_a), full=True, force=True)
    assert res_force.mode == "full"

    # Device B on active `feature` branch (with no `main` yet): `epull` must NOT yank HEAD off feature!
    dev_b = _init_device(tmp_path / "dev_b")
    _git(dev_b, "checkout", "-b", "feature")
    _commit_file(dev_b, "feat.md", b"my feature\n", "feat")
    _git(dev_b, "config", "--local", "fossils.remote", str(bare_git_repo))
    _git(dev_b, "config", "--local", "fossils.ageIdentity", str(identity))
    repo_b = find_repo(dev_b)
    pull_b = epull(repo_b, load_config(repo_b))
    assert pull_b.work_status == "branch_not_checked_out"
    assert _git(dev_b, "symbolic-ref", "--short", "HEAD") == "feature"
    assert resolve_ref(repo_b, "refs/heads/main") is None

    # Fresh unborn repo initialized with default `master` branch MUST still recover `main`!
    dev_master = tmp_path / "dev_master"
    dev_master.mkdir()
    _git(dev_master, "init", "-b", "master")
    _git(dev_master, "config", "--local", "fossils.remote", str(bare_git_repo))
    _git(dev_master, "config", "--local", "fossils.ageIdentity", str(identity))
    pull_m = epull(find_repo(dev_master), load_config(find_repo(dev_master)))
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
    _git(dev_empty, "config", "--local", "fossils.ageIdentity", str(identity))
    with pytest.raises(VerificationError, match="invalid outer encrypted branch layout"):
        epull(find_repo(dev_empty), load_config(find_repo(dev_empty)), remote=str(empty_bare))


def test_switching_remote_branch_and_sha256_remote_and_git_dir_hook_isolation(
    tmp_path: Path,
    age_keypair: tuple[str, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Single synced/head prevents branch-switch skew; SHA-256 remotes & GIT_DIR env work safely."""
    recipient, identity = age_keypair

    # SHA-256 bare remote!
    sha256_bare = tmp_path / "remote_sha256.git"
    sha256_bare.mkdir()
    _git(sha256_bare, "init", "--bare", "--object-format=sha256")

    dev_a = _init_device(tmp_path / "dev_a")
    _git(dev_a, "config", "--local", "fossils.remote", str(sha256_bare))
    _git(dev_a, "config", "--local", "fossils.ageRecipient", recipient)
    _git(dev_a, "config", "--local", "fossils.ageIdentity", str(identity))
    _commit_file(dev_a, "book.md", b"main-v1\n", "v1")
    repo_a = find_repo(dev_a)

    # Simulate running inside a Git hook where GIT_DIR & core.autocrlf are set in host env!
    monkeypatch.setenv("GIT_DIR", str(dev_a / ".git"))
    monkeypatch.setenv("GIT_WORK_TREE", str(dev_a))
    epush(repo_a, load_config(repo_a))

    # Push a different branch `backup` with newer content, switch back to `main`, and verify
    # epull does NOT falsely skip download on `main`!
    _git(dev_a, "config", "--local", "fossils.remoteBranch", "backup")
    _commit_file(dev_a, "book.md", b"backup-v2\n", "v2")
    epush(repo_a, load_config(repo_a))

    _git(dev_a, "config", "--local", "fossils.remoteBranch", "main")
    p_back = epull(repo_a, load_config(repo_a))
    assert p_back.skipped_download is False
    assert p_back.work_status == "ahead"

    # Fresh device B recovers cleanly from the SHA-256 bare remote!
    monkeypatch.undo()
    dev_b = _init_device(tmp_path / "dev_b")
    _git(dev_b, "config", "--local", "fossils.ageIdentity", str(identity))
    repo_b = find_repo(dev_b)
    epull(repo_b, load_config(repo_b), remote=str(sha256_bare))
    assert (dev_b / "book.md").read_bytes() == b"main-v1\n"


def test_signed_sync_rejects_forged_unsigned_tampered_and_untrusted_bundles(
    tmp_path: Path,
    age_keypair: tuple[str, Path],
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Signed sync rejects forged unsigned, untrusted, tampered, and transplanted bundles."""
    import subprocess

    from fossils.sync import _TMP_RECORDS_REF, _TMP_WORK_REF

    recipient, identity = age_keypair
    author_fp = public_key_fingerprint(derive_public_key(ssh_ed25519_key))

    # --- 1. Forged unsigned bundle encrypted ONLY with victim's ageRecipient ---
    forged_bare = tmp_path / "forged_remote.git"
    forged_bare.mkdir()
    _git(forged_bare, "init", "--bare", "-b", "main")

    forger_inner = _init_device(tmp_path / "forger_inner")
    _commit_file(forger_inner, "injected.txt", b"unauthenticated-remote-marker\n", "forged commit")
    ensure_records_root(find_repo(forger_inner))
    forged_bundle = tmp_path / "forged.bundle"
    _git(forger_inner, "bundle", "create", str(forged_bundle), "refs/heads/main", RECORDS_REF)

    forger_outer = _init_device(tmp_path / "forger_outer")
    with forged_bundle.open("rb") as src, (forger_outer / "base.age").open("wb") as dst:
        subprocess.run(["age", "-e", "-r", recipient], stdin=src, stdout=dst, check=True)
    _git(forger_outer, "add", "base.age")
    _git(forger_outer, "commit", "-m", "forged outer")
    _git(forger_outer, "push", str(forged_bare), "HEAD:refs/heads/main")

    victim = _init_device(tmp_path / "victim")
    _git(victim, "config", "--local", "fossils.remote", str(forged_bare))
    _git(victim, "config", "--local", "fossils.ageIdentity", str(identity))
    _git(victim, "config", "--local", "fossils.signingKey", str(ssh_ed25519_key))
    _git(victim, "config", "--local", "--add", "fossils.trustedFingerprint", author_fp)
    victim_repo = find_repo(victim)

    with pytest.raises(VerificationError, match="unsigned encrypted sync bundle") as exc_unsigned:
        epull(victim_repo, load_config(victim_repo))
    assert exc_unsigned.value.exit_code == 3
    assert not (victim / "injected.txt").exists()
    assert resolve_ref(victim_repo, REMOTE_WORK_REF) is None
    assert resolve_ref(victim_repo, REMOTE_RECORDS_REF) is None
    assert resolve_ref(victim_repo, RECORDS_REF) is None
    assert resolve_ref(victim_repo, _TMP_WORK_REF) is None
    assert resolve_ref(victim_repo, _TMP_RECORDS_REF) is None
    victim_cache = _open_outer_cache(victim_repo, create=False)
    assert victim_cache is None or resolve_ref(victim_cache, SYNCED_HEAD_REF) is None

    # CLI must also return exit code 3 and NOT write injected.txt.
    monkeypatch.chdir(victim)
    assert main(["epull"]) == 3
    assert not (victim / "injected.txt").exists()

    # --- 2. Bundle signed by an UNTRUSTED Ed25519 key ---
    attacker_key = tmp_path / "attacker_ed25519"
    subprocess.run(
        ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(attacker_key), "-q"],
        check=True,
        capture_output=True,
    )
    untrusted_bare = tmp_path / "untrusted_remote.git"
    untrusted_bare.mkdir()
    _git(untrusted_bare, "init", "--bare", "-b", "main")

    attacker_dev = _init_device(tmp_path / "attacker_dev")
    _git(attacker_dev, "config", "--local", "fossils.remote", str(untrusted_bare))
    _git(attacker_dev, "config", "--local", "fossils.ageRecipient", recipient)
    _git(attacker_dev, "config", "--local", "fossils.signingKey", str(attacker_key))
    _commit_file(attacker_dev, "injected.txt", b"signed-by-attacker\n", "attacker commit")
    epush(find_repo(attacker_dev), load_config(find_repo(attacker_dev)))

    with pytest.raises(VerificationError, match="untrusted key"):
        epull(victim_repo, load_config(victim_repo), remote=str(untrusted_bare))
    assert not (victim / "injected.txt").exists()
    assert resolve_ref(victim_repo, REMOTE_WORK_REF) is None
    assert resolve_ref(victim_repo, _TMP_WORK_REF) is None

    # --- 3. Valid signed full + delta push/pull + explicit --allow-untrusted recovery ---
    good_bare = tmp_path / "good_remote.git"
    good_bare.mkdir()
    _git(good_bare, "init", "--bare", "-b", "main")

    dev_a = _init_device(tmp_path / "dev_a")
    _git(dev_a, "config", "--local", "fossils.remote", str(good_bare))
    _git(dev_a, "config", "--local", "fossils.ageRecipient", recipient)
    _git(dev_a, "config", "--local", "fossils.ageIdentity", str(identity))
    _git(dev_a, "config", "--local", "fossils.signingKey", str(ssh_ed25519_key))
    _commit_file(dev_a, "doc.md", b"v1\n", "v1")
    epush(find_repo(dev_a), load_config(find_repo(dev_a)))
    _commit_file(dev_a, "doc.md", b"v2\n", "v2")
    epush(find_repo(dev_a), load_config(find_repo(dev_a)))

    # Trusted reader (trustedFingerprint only, no signingKey) succeeds cleanly.
    dev_trusted = _init_device(tmp_path / "dev_trusted")
    _git(dev_trusted, "config", "--local", "fossils.remote", str(good_bare))
    _git(dev_trusted, "config", "--local", "fossils.ageIdentity", str(identity))
    _git(dev_trusted, "config", "--local", "fossils.trustedFingerprint", author_fp)
    res_t = epull(find_repo(dev_trusted), load_config(find_repo(dev_trusted)))
    assert res_t.work_status == "checked_out"
    assert (dev_trusted / "doc.md").read_bytes() == b"v2\n"

    # Untrusted fresh device keeps work in remote/work until explicit allow_untrusted=True.
    dev_new = _init_device(tmp_path / "dev_new")
    _git(dev_new, "config", "--local", "fossils.remote", str(good_bare))
    _git(dev_new, "config", "--local", "fossils.ageIdentity", str(identity))
    repo_new = find_repo(dev_new)
    res_new = epull(repo_new, load_config(repo_new))
    assert res_new.work_status == "untrusted_pending"
    assert res_new.untrusted_fingerprints == (author_fp,)
    assert not (dev_new / "doc.md").exists()
    res_opt_in = epull(repo_new, load_config(repo_new), allow_untrusted=True)
    assert res_opt_in.skipped_download is True
    assert res_opt_in.work_status == "checked_out"
    assert (dev_new / "doc.md").read_bytes() == b"v2\n"

    # --- 4. Tampered signature inside base.age fails even without trustedFingerprint ---
    tamper_bare = tmp_path / "tamper_remote.git"
    shutil.copytree(good_bare, tamper_bare)
    tamper_work = tmp_path / "tamper_outer"
    _git(tmp_path, "clone", str(tamper_bare), str(tamper_work))
    plain_pkg = subprocess.run(
        ["age", "-d", "-i", str(identity), str(tamper_work / "base.age")],
        check=True,
        capture_output=True,
    ).stdout
    assert plain_pkg.startswith(b"FOSSILS-SYNC-V1\n")
    sig_idx = plain_pkg.index(b"-----BEGIN SSH SIGNATURE-----") + 40
    tampered_plain = (
        plain_pkg[:sig_idx]
        + bytes([ord("A") if plain_pkg[sig_idx] != ord("A") else ord("B")])
        + plain_pkg[sig_idx + 1 :]
    )
    with (tamper_work / "base.age").open("wb") as dst:
        subprocess.run(
            ["age", "-e", "-r", recipient],
            input=tampered_plain,
            stdout=dst,
            check=True,
        )
    _git(tamper_work, "config", "user.name", "Tamper")
    _git(tamper_work, "config", "user.email", "t@example.com")
    _git(tamper_work, "add", "base.age")
    _git(tamper_work, "commit", "-m", "tamper sig")
    _git(tamper_work, "push", "origin", "HEAD:refs/heads/main")

    dev_tamper = _init_device(tmp_path / "dev_tamper")
    _git(dev_tamper, "config", "--local", "fossils.ageIdentity", str(identity))
    with pytest.raises(VerificationError):
        epull(find_repo(dev_tamper), load_config(find_repo(dev_tamper)), remote=str(tamper_bare))
    assert not (dev_tamper / "doc.md").exists()

    # --- 5. Transplanted valid delta onto a different valid base fails base_oid check ---
    transplant_bare = tmp_path / "transplant_remote.git"
    shutil.copytree(good_bare, transplant_bare)
    t_work = tmp_path / "transplant_outer"
    _git(tmp_path, "clone", str(transplant_bare), str(t_work))
    # Replace base.age with a fresh re-encryption of the same signed base (different outer OID).
    with (t_work / "base.age").open("wb") as dst:
        subprocess.run(["age", "-e", "-r", recipient], input=plain_pkg, stdout=dst, check=True)
    _git(t_work, "config", "user.name", "Transplant")
    _git(t_work, "config", "user.email", "t@example.com")
    _git(t_work, "add", "base.age")
    _git(t_work, "commit", "-m", "swap base oid")
    _git(t_work, "push", "origin", "HEAD:refs/heads/main")

    dev_transplant = _init_device(tmp_path / "dev_transplant")
    _git(dev_transplant, "config", "--local", "fossils.ageIdentity", str(identity))
    _git(dev_transplant, "config", "--local", "fossils.trustedFingerprint", author_fp)
    with pytest.raises(VerificationError):
        epull(
            find_repo(dev_transplant),
            load_config(find_repo(dev_transplant)),
            remote=str(transplant_bare),
        )
    assert not (dev_transplant / "doc.md").exists()
