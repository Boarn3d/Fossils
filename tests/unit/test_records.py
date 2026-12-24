"""Unit tests for fossils.records (admission rules, normalization, G-Set merge, pending)."""

from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path

import pytest
from conftest import (
    FakeOtsBackend,
    admit_proof_for_test,
    make_fake_ots_proof,
    make_pending_ots_proof,
)

from fossils.dirhash import digest_hex, format_h1, hash_tree
from fossils.git import (
    ConfigError,
    FossilsError,
    TreeEntry,
    VerificationError,
    commit_tree,
    find_repo,
    hash_object_write,
    load_config,
    ls_tree,
    mktree,
    resolve_ref,
)
from fossils.records import (
    RECORDS_REF,
    ProofMaterials,
    compute_proof_id,
    ensure_records_root,
    load_records_map,
    merge_records_commits,
    normalize_snapshot_tree,
    parse_version_selector,
    validate_digest_h1,
    validate_records_tree,
)
from fossils.signing import (
    derive_public_key,
    public_key_fingerprint,
    sign_digest,
)
from fossils.stamp import PENDING_REF_PREFIX, stamp


def _git(repo_dir: Path, *args: str, input_bytes: bytes | None = None) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=repo_dir,
        input=input_bytes,
        capture_output=True,
        check=True,
    )
    return proc.stdout.decode("ascii").strip()


def _commit_files(repo_dir: Path, files: dict[str, bytes], msg: str = "commit") -> str:
    for rel, content in files.items():
        p = repo_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(content)
    _git(repo_dir, "add", "-A")
    _git(repo_dir, "commit", "-m", msg)
    return _git(repo_dir, "rev-parse", "HEAD")


def _make_materials(
    repo_dir: Path,
    commit_oid: str,
    key_path: Path,
    *,
    block_height: int = 800000,
) -> ProofMaterials:
    repo = find_repo(repo_dir)
    d = format_h1(hash_tree(repo, commit_oid))
    pub = derive_public_key(key_path)
    sig = sign_digest(d, key_path)
    ots = make_fake_ots_proof(d + sig, block_height=block_height)
    return ProofMaterials(digest_h1=d, author_pub=pub, work_sig=sig, signed_ots=ots)


def test_validate_digest_h1_and_proof_id_framing() -> None:
    d = b"h1:d1qlo+v86jD69+vuMm3hwQ7M7YeHOQXvrFBgf8uzytM=\n"
    raw, h_hex = validate_digest_h1(d)
    assert len(raw) == 32
    assert h_hex == "775aa5a3ebfcea30faf7ebee326de1c10ecced87873905efac50607fcbb3cad3"

    for bad in (d[:-1], b"h1:short=\n", b"h2:" + d[3:], d + b"x"):
        with pytest.raises(VerificationError):
            validate_digest_h1(bad)

    m = ProofMaterials(digest_h1=d, author_pub=b"pub", work_sig=b"sig", signed_ots=b"ots")
    expected_payload = (
        b"fossils-proof-v1\n"
        + f"{len(d)}\x00".encode("ascii")
        + d
        + b"3\x00pub"
        + b"3\x00sig"
        + b"3\x00ots"
    )
    assert compute_proof_id(m) == hashlib.sha256(expected_payload).hexdigest()

    # 1-byte change changes proof-id.
    m2 = ProofMaterials(digest_h1=d, author_pub=b"pub", work_sig=b"sig", signed_ots=b"otS")
    assert compute_proof_id(m2) != compute_proof_id(m)


def test_parse_version_selector_all_forms(tmp_git_repo: Path) -> None:
    c1 = _commit_files(tmp_git_repo, {"a.md": b"A\n", "b.md": b"B"})
    repo = find_repo(tmp_git_repo)
    expected_h = "775aa5a3ebfcea30faf7ebee326de1c10ecced87873905efac50607fcbb3cad3"

    assert parse_version_selector(repo, "HEAD") == (c1, expected_h)
    assert parse_version_selector(repo, c1[:7]) == (c1, expected_h)
    assert parse_version_selector(
        repo, "h1:d1qlo+v86jD69+vuMm3hwQ7M7YeHOQXvrFBgf8uzytM="
    ) == (None, expected_h)

    for bad in ("", "h1:invalid", f"h1-hex:{expected_h}", "nonexistent-ref"):
        with pytest.raises(ConfigError):
            parse_version_selector(repo, bad)


def test_normalize_snapshot_tree_reuses_unchanged_and_rebuilds_only_affected(
    tmp_git_repo: Path,
) -> None:
    repo = find_repo(tmp_git_repo)
    blob_doc = hash_object_write(repo, b"doc")
    blob_sh = hash_object_write(repo, b"#!/bin/sh\n")

    # Pure 100644 tree -> O(1) reuse of original tree OID.
    other_tree = mktree(repo, [TreeEntry("100644", "blob", blob_doc, b"note.md")])
    pure_root = mktree(repo, [TreeEntry("040000", "tree", other_tree, b"other")])
    assert normalize_snapshot_tree(repo, pure_root) == pure_root

    # Tree with 100755 in `scripts/` and untouched `other/`:
    scripts_755 = mktree(repo, [TreeEntry("100755", "blob", blob_sh, b"run.sh")])
    mixed_root = mktree(
        repo,
        [
            TreeEntry("040000", "tree", other_tree, b"other"),
            TreeEntry("040000", "tree", scripts_755, b"scripts"),
        ],
    )
    norm_root = normalize_snapshot_tree(repo, mixed_root)
    assert norm_root != mixed_root

    top_entries = {e.path: e for e in ls_tree(repo, norm_root)}
    # Untouched `other/` subtree is reused verbatim!
    assert top_entries[b"other"].oid == other_tree
    # `scripts/run.sh` is now 100644 reusing the exact same blob OID!
    script_entries = ls_tree(repo, top_entries[b"scripts"].oid)
    assert script_entries == [TreeEntry("100644", "blob", blob_sh, b"run.sh")]

    # Symlink (120000) and submodule (160000) are rejected.
    c1 = _commit_files(tmp_git_repo, {"f.txt": b"x"})
    sym_tree = mktree(repo, [TreeEntry("120000", "blob", blob_doc, b"link")])
    sub_tree = mktree(repo, [TreeEntry("160000", "commit", c1, b"sub")])
    with pytest.raises(VerificationError):
        normalize_snapshot_tree(repo, sym_tree)
    with pytest.raises(VerificationError):
        normalize_snapshot_tree(repo, sub_tree)


def test_admission_four_rules_and_trust_enforcement(
    tmp_git_repo: Path,
    tmp_path: Path,
    ssh_ed25519_key: Path,
) -> None:
    c1 = _commit_files(tmp_git_repo, {"a.md": b"A\n", "b.md": b"B"})
    repo = find_repo(tmp_git_repo)
    backend = FakeOtsBackend(block_height=800001)

    trusted_pub = derive_public_key(ssh_ed25519_key)
    trusted_fp = public_key_fingerprint(trusted_pub)
    trusted_set = frozenset({trusted_fp})

    # 1. Valid manually constructed proof signed by trusted key (no signingKey configured) passes.
    mat = _make_materials(tmp_git_repo, c1, ssh_ed25519_key, block_height=800001)
    h_hex, pid, height = admit_proof_for_test(
        repo,
        commit_oid=c1,
        materials=mat,
        trusted_fps=trusted_set,
        ots_backend=backend,
    )
    assert height == 800001
    records_oid = resolve_ref(repo, RECORDS_REF)
    assert records_oid is not None
    validate_records_tree(repo, records_oid, trusted_fps=trusted_set, ots_backend=backend)

    # 2. Valid proof signed by an UNTRUSTED stranger key is rejected.
    stranger_key = tmp_path / "stranger_ed25519"
    subprocess.run(
        ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(stranger_key), "-q"],
        check=True,
        capture_output=True,
    )
    stranger_mat = _make_materials(tmp_git_repo, c1, stranger_key, block_height=800002)
    with pytest.raises(VerificationError, match="untrusted"):
        admit_proof_for_test(
            repo,
            commit_oid=c1,
            materials=stranger_mat,
            trusted_fps=trusted_set,
            ots_backend=backend,
        )

    # 3. Synthetic broken trees fail validate_records_tree (missing snapshot, wrong H, wrong pid).
    rmap = load_records_map(repo, records_oid)
    snap_oid = rmap.snapshots[h_hex]
    proof_dir_oid = rmap.proofs[h_hex][pid]

    # Missing snapshots/ side.
    h_proof_tree = mktree(repo, [TreeEntry("040000", "tree", proof_dir_oid, pid.encode("ascii"))])
    proofs_h1 = mktree(repo, [TreeEntry("040000", "tree", h_proof_tree, h_hex.encode("ascii"))])
    proofs_only = mktree(repo, [TreeEntry("040000", "tree", proofs_h1, b"h1")])
    broken_no_snap = mktree(repo, [TreeEntry("040000", "tree", proofs_only, b"proofs")])
    with pytest.raises(VerificationError):
        validate_records_tree(repo, broken_no_snap, trusted_fps=trusted_set, ots_backend=backend)

    # Wrong proof-id directory name.
    wrong_pid = "0" * 64
    bad_pid_tree = mktree(
        repo, [TreeEntry("040000", "tree", proof_dir_oid, wrong_pid.encode("ascii"))]
    )
    bad_proofs_h1 = mktree(repo, [TreeEntry("040000", "tree", bad_pid_tree, h_hex.encode("ascii"))])
    bad_proofs = mktree(repo, [TreeEntry("040000", "tree", bad_proofs_h1, b"h1")])
    snaps_h1 = mktree(repo, [TreeEntry("040000", "tree", snap_oid, h_hex.encode("ascii"))])
    snaps_tree = mktree(repo, [TreeEntry("040000", "tree", snaps_h1, b"h1")])
    broken_pid_root = mktree(
        repo,
        [
            TreeEntry("040000", "tree", bad_proofs, b"proofs"),
            TreeEntry("040000", "tree", snaps_tree, b"snapshots"),
        ],
    )
    with pytest.raises(VerificationError, match="proof-id"):
        validate_records_tree(repo, broken_pid_root, trusted_fps=trusted_set, ots_backend=backend)

    # Snapshot content does not match H.
    c2 = _commit_files(tmp_git_repo, {"a.md": b"CHANGED\n"})
    wrong_snap = normalize_snapshot_tree(repo, c2)
    bad_snaps_h1 = mktree(repo, [TreeEntry("040000", "tree", wrong_snap, h_hex.encode("ascii"))])
    bad_snaps = mktree(repo, [TreeEntry("040000", "tree", bad_snaps_h1, b"h1")])
    broken_snap_root = mktree(
        repo,
        [
            TreeEntry("040000", "tree", proofs_only, b"proofs"),
            TreeEntry("040000", "tree", bad_snaps, b"snapshots"),
        ],
    )
    with pytest.raises(VerificationError, match="snapshot digest mismatch"):
        validate_records_tree(repo, broken_snap_root, trusted_fps=trusted_set, ots_backend=backend)


def test_gset_merge_reuses_snapshot_and_creates_two_parent_commit_when_trees_equal(
    tmp_git_repo: Path,
    ssh_ed25519_key: Path,
) -> None:
    c1 = _commit_files(tmp_git_repo, {"doc.md": b"chapter 1\n"})
    repo = find_repo(tmp_git_repo)
    backend = FakeOtsBackend()
    trusted = frozenset({public_key_fingerprint(derive_public_key(ssh_ed25519_key))})

    base_oid = ensure_records_root(repo)

    # Admit proof A on local branch, then build diverged remote commit with proof B for SAME H.
    mat_a = _make_materials(tmp_git_repo, c1, ssh_ed25519_key, block_height=800010)
    h_hex, pid_a, _ = admit_proof_for_test(
        repo, commit_oid=c1, materials=mat_a, trusted_fps=trusted, ots_backend=backend
    )
    local_oid = resolve_ref(repo, RECORDS_REF)
    assert local_oid is not None

    # Build a diverged commit directly from base_oid containing proof B (same H, different block).
    _git(repo.toplevel, "update-ref", RECORDS_REF, base_oid)
    mat_b = _make_materials(tmp_git_repo, c1, ssh_ed25519_key, block_height=800005)
    _, pid_b, _ = admit_proof_for_test(
        repo, commit_oid=c1, materials=mat_b, trusted_fps=trusted, ots_backend=backend
    )
    remote_oid = resolve_ref(repo, RECORDS_REF)
    assert remote_oid is not None
    assert pid_a != pid_b

    merged_oid = merge_records_commits(
        repo, local_oid, remote_oid, trusted_fps=trusted, ots_backend=backend
    )
    rmap = load_records_map(repo, merged_oid)
    assert set(rmap.snapshots.keys()) == {h_hex}
    assert set(rmap.proofs[h_hex].keys()) == {pid_a, pid_b}

    parents = _git(repo.toplevel, "rev-list", "--parents", "-n", "1", merged_oid).split()[1:]
    assert parents == [local_oid, remote_oid]

    # Two diverged commits with identical root trees must still create a 2-parent merge commit.
    same_tree = resolve_ref(repo, f"{local_oid}^{{tree}}")
    assert same_tree is not None
    side1 = commit_tree(repo, same_tree, [base_oid], "device A admitted same proof")
    side2 = commit_tree(repo, same_tree, [base_oid], "device B admitted same proof")
    assert side1 != side2

    merged_same_tree = merge_records_commits(
        repo, side1, side2, trusted_fps=trusted, ots_backend=backend
    )
    parents_same = _git(
        repo.toplevel, "rev-list", "--parents", "-n", "1", merged_same_tree
    ).split()[1:]
    assert parents_same == [side1, side2]


def test_stamp_pending_lifecycle_rollback_reuse_and_amend(
    tmp_git_repo: Path,
    ssh_ed25519_key: Path,
) -> None:
    _git(tmp_git_repo, "config", "--local", "fossils.signingKey", str(ssh_ed25519_key))
    c1 = _commit_files(tmp_git_repo, {"novel.md": b"original draft\n"})
    repo = find_repo(tmp_git_repo)
    cfg = load_config(repo)
    expected_h = digest_hex(hash_tree(repo, c1))

    # 1. Calendar failure during stamp rolls back temporary pending ref cleanly.
    offline_backend = FakeOtsBackend(calendar_offline=True)
    with pytest.raises(FossilsError):
        stamp(repo, cfg, ots_backend=offline_backend)
    assert _git(tmp_git_repo, "for-each-ref", PENDING_REF_PREFIX) == ""
    assert not (repo.common_dir / "fossils" / "pending").exists()

    # 2. Normal stamp creates pending request and anchors c1.
    backend = FakeOtsBackend(block_height=801000, confirmed=False)
    rep1 = stamp(repo, cfg, ots_backend=backend)
    assert rep1.created_request_id is not None
    assert rep1.admitted == ()
    assert rep1.target_digest_hex == expected_h
    assert resolve_ref(repo, f"{PENDING_REF_PREFIX}{rep1.created_request_id}") == c1

    # 3. Repeated stamp on same content reuses existing pending (no duplicate).
    rep2 = stamp(repo, cfg, ots_backend=backend)
    assert rep2.created_request_id is None
    assert rep2.reused_pending_id == rep1.created_request_id

    # 4. Calendar offline during --update preserves original pending files untouched.
    backend.calendar_offline = True
    rep_off = stamp(repo, cfg, update_only=True, ots_backend=backend)
    assert rep_off.admitted == ()
    assert rep_off.pending_remaining == (rep1.created_request_id,)
    assert len(rep_off.upgrade_errors) == 1
    backend.calendar_offline = False

    # 5. Amend HEAD on main to different content while pending; --update must NOT stamp new HEAD,
    # and once confirmed must still admit original anchored c1!
    (tmp_git_repo / "novel.md").write_bytes(b"rewritten draft\n")
    _git(tmp_git_repo, "add", "novel.md")
    _git(tmp_git_repo, "commit", "--amend", "-m", "amended")
    amended_head = _git(tmp_git_repo, "rev-parse", "HEAD")
    assert amended_head != c1

    backend.confirmed = True
    rep_done = stamp(repo, cfg, update_only=True, ots_backend=backend)
    assert len(rep_done.admitted) == 1
    assert rep_done.admitted[0][0] == expected_h
    assert rep_done.admitted[0][2] == 801000
    assert rep_done.pending_remaining == ()
    assert _git(tmp_git_repo, "for-each-ref", PENDING_REF_PREFIX) == ""
    assert list((repo.common_dir / "fossils" / "pending").iterdir()) == []

    # 6. Stamping an already-admitted content hash reuses formal proof.
    c_same = _commit_files(tmp_git_repo, {"novel.md": b"original draft\n"}, msg="restore")
    assert digest_hex(hash_tree(repo, c_same)) == expected_h
    rep_reuse = stamp(repo, cfg, ots_backend=backend)
    assert rep_reuse.reused_proof_hash == expected_h
    assert rep_reuse.created_request_id is None


def test_concurrent_pending_cleanup_after_admission_does_not_crash(
    tmp_git_repo: Path,
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """If another concurrent `stamp --update` removes the pending ref/dir first, succeed cleanly."""
    import shutil

    from fossils import stamp as stamp_mod

    _git(tmp_git_repo, "config", "--local", "fossils.signingKey", str(ssh_ed25519_key))
    _commit_files(tmp_git_repo, {"doc.md": b"race\n"})
    repo = find_repo(tmp_git_repo)
    cfg = load_config(repo)

    backend = FakeOtsBackend(block_height=802000, confirmed=False)
    rep1 = stamp(repo, cfg, ots_backend=backend)
    req_id = rep1.created_request_id
    assert req_id is not None

    orig_commit = stamp_mod.commit_admitted_proof

    def _racy_commit(*args, **kwargs):
        result = orig_commit(*args, **kwargs)
        # Simulate another concurrent process deleting both the pending ref and directory.
        _git(tmp_git_repo, "update-ref", "-d", f"{PENDING_REF_PREFIX}{req_id}")
        shutil.rmtree(repo.common_dir / "fossils" / "pending" / req_id)
        return result

    monkeypatch.setattr(stamp_mod, "commit_admitted_proof", _racy_commit)
    backend.confirmed = True
    rep2 = stamp(repo, cfg, update_only=True, ots_backend=backend)
    assert len(rep2.admitted) == 1
    assert rep2.pending_remaining == ()


def test_stamp_rejects_mismatched_companion_pub_before_calling_ots(
    tmp_git_repo: Path,
    tmp_path: Path,
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Mismatched sibling `.pub` must fail BEFORE OTS submission and roll back pending ref."""
    other_key = tmp_path / "other_ed25519"
    subprocess.run(
        ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(other_key), "-q"],
        check=True,
        capture_output=True,
    )
    other_pub_bytes = other_key.with_name(f"{other_key.name}.pub").read_bytes()
    pub_sibling = ssh_ed25519_key.with_name(f"{ssh_ed25519_key.name}.pub")
    orig_pub_bytes = pub_sibling.read_bytes()

    _git(tmp_git_repo, "config", "--local", "fossils.signingKey", str(ssh_ed25519_key))
    _commit_files(tmp_git_repo, {"doc.md": b"hello\n"})
    repo = find_repo(tmp_git_repo)
    cfg = load_config(repo)

    ots_called = False

    class _RecordingBackend(FakeOtsBackend):
        def stamp(self, signed_bytes: bytes) -> bytes:
            nonlocal ots_called
            ots_called = True
            return super().stamp(signed_bytes)

    # Case 1: With a tampered sibling `.pub`, `derive_public_key` ignores the tampered `.pub`
    # and derives the true key directly from the private key, while `ssh-keygen -Y sign` refuses
    # to sign when the sibling `.pub` mismatches — so stamp fails cleanly BEFORE OTS submission.
    from fossils.signing import normalize_public_key

    pub_sibling.write_bytes(other_pub_bytes)
    assert derive_public_key(ssh_ed25519_key) == normalize_public_key(orig_pub_bytes)
    with pytest.raises(FossilsError):
        stamp(repo, cfg, ots_backend=_RecordingBackend())
    assert ots_called is False
    assert _git(tmp_git_repo, "for-each-ref", PENDING_REF_PREFIX) == ""
    assert not (repo.common_dir / "fossils" / "pending").exists()

    # Case 2: If derived public key mismatches the signing key (e.g. encrypted key fallback to
    # stale `.pub`), verify_signature catches the mismatch BEFORE OTS submission and rolls back!
    pub_sibling.write_bytes(orig_pub_bytes)
    from fossils import stamp as stamp_mod

    monkeypatch.setattr(stamp_mod, "derive_public_key", lambda _p: normalize_public_key(other_pub_bytes))
    with pytest.raises(VerificationError):
        stamp(repo, cfg, ots_backend=_RecordingBackend())
    assert ots_called is False
    assert _git(tmp_git_repo, "for-each-ref", PENDING_REF_PREFIX) == ""
    assert not (repo.common_dir / "fossils" / "pending").exists()


def test_stamp_calls_verify_strict_once_and_isolates_corrupt_pending(
    tmp_git_repo: Path,
    ssh_ed25519_key: Path,
) -> None:
    _git(tmp_git_repo, "config", "--local", "fossils.signingKey", str(ssh_ed25519_key))
    c1 = _commit_files(tmp_git_repo, {"doc.md": b"hello\n"})
    repo = find_repo(tmp_git_repo)
    cfg = load_config(repo)
    expected_h = digest_hex(hash_tree(repo, c1))

    backend = FakeOtsBackend(block_height=805000, confirmed=False)
    rep1 = stamp(repo, cfg, ots_backend=backend)
    assert rep1.created_request_id is not None

    # Plant a corrupt pending directory that sorts BEFORE the healthy pending request.
    corrupt_dir = repo.common_dir / "fossils" / "pending" / "000-corrupt"
    corrupt_dir.mkdir(parents=True)
    (corrupt_dir / "meta.json").write_text("{not valid json", encoding="utf-8")

    backend.confirmed = True
    backend.verify_strict_calls = 0
    rep2 = stamp(repo, cfg, update_only=True, ots_backend=backend)

    # Healthy pending must be admitted with exactly ONE verify_strict call (no duplicate call).
    assert backend.verify_strict_calls == 1
    assert len(rep2.admitted) == 1
    assert rep2.admitted[0][0] == expected_h
    assert rep2.admitted[0][2] == 805000

    # Corrupt pending must be preserved in pending_remaining and reported in upgrade_errors.
    assert rep2.pending_remaining == ("000-corrupt",)
    assert len(rep2.upgrade_errors) == 1
    assert rep2.upgrade_errors[0][0] == "000-corrupt"
    assert corrupt_dir.is_dir()


def test_records_commits_succeed_without_git_user_identity(
    tmp_path: Path,
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Fresh Git repo with NO user.name / user.email anywhere (no system/global/HOME gitconfig).
    clean_repo_dir = tmp_path / "clean_repo"
    clean_repo_dir.mkdir()
    empty_home = tmp_path / "empty_home"
    empty_home.mkdir()

    subprocess.run(
        ["git", "init", "-b", "main"],
        cwd=clean_repo_dir,
        check=True,
        capture_output=True,
    )
    (clean_repo_dir / "work.txt").write_bytes(b"hello world\n")
    subprocess.run(["git", "add", "work.txt"], cwd=clean_repo_dir, check=True)
    subprocess.run(
        ["git", "-c", "user.name=Temp", "-c", "user.email=temp@invalid", "commit", "-m", "init"],
        cwd=clean_repo_dir,
        check=True,
        capture_output=True,
    )
    c1 = _git(clean_repo_dir, "rev-parse", "HEAD")

    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", "/dev/null")
    monkeypatch.setenv("HOME", str(empty_home))

    repo = find_repo(clean_repo_dir)
    root_oid = ensure_records_root(repo)
    assert root_oid is not None

    backend = FakeOtsBackend(block_height=806000)
    mat = _make_materials(clean_repo_dir, c1, ssh_ed25519_key, block_height=806000)
    trusted = frozenset({public_key_fingerprint(derive_public_key(ssh_ed25519_key))})
    admit_proof_for_test(repo, commit_oid=c1, materials=mat, trusted_fps=trusted, ots_backend=backend)

    ident = _git(
        clean_repo_dir,
        "show",
        "-s",
        "--format=%an <%ae> | %cn <%ce>",
        RECORDS_REF,
    )
    assert ident == "Fossils <fossils@local> | Fossils <fossils@local>"


def test_stamp_propagates_conflict_error_and_read_proof_batches_and_recursion_error(
    tmp_git_repo: Path,
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify #4 (ConflictError not swallowed), #6 (batched proof reads), and #8 (deep tree)."""
    from fossils import git as git_mod
    from fossils import records as rec_mod
    from fossils import stamp as stamp_mod

    _git(tmp_git_repo, "config", "--local", "fossils.signingKey", str(ssh_ed25519_key))
    c1 = _commit_files(tmp_git_repo, {"doc.md": b"hello\n"})
    repo = find_repo(tmp_git_repo)
    cfg = load_config(repo)

    # #4: ConflictError during admission must propagate (exit 4), NOT degrade into a warning.
    backend = FakeOtsBackend(block_height=807000, confirmed=False)
    rep1 = stamp(repo, cfg, ots_backend=backend)
    assert rep1.created_request_id is not None

    monkeypatch.setattr(
        stamp_mod,
        "commit_admitted_proof",
        lambda *_a, **_k: (_ for _ in ()).throw(git_mod.ConflictError("CAS exhausted")),
    )
    backend.confirmed = True
    with pytest.raises(git_mod.ConflictError) as exc_conflict:
        stamp(repo, cfg, update_only=True, ots_backend=backend)
    assert exc_conflict.value.exit_code == 4

    # #6: read_proof_tree reads all 4 blobs via read_blobs_batch without calling cat-file blob.
    monkeypatch.undo()
    rep2 = stamp(repo, cfg, update_only=True, ots_backend=backend)
    assert len(rep2.admitted) == 1
    records_oid = resolve_ref(repo, RECORDS_REF)
    assert records_oid is not None
    rmap = load_records_map(repo, records_oid)
    h_hex = next(iter(rmap.proofs))
    pid = next(iter(rmap.proofs[h_hex]))
    proof_tree_oid = rmap.proofs[h_hex][pid]

    git_calls: list[list[str]] = []
    orig_run_git = git_mod.run_git

    def _spy_run_git(args, **kwargs):
        git_calls.append(list(args))
        return orig_run_git(args, **kwargs)

    monkeypatch.setattr(git_mod, "run_git", _spy_run_git)
    mat = rec_mod.read_proof_tree(repo, proof_tree_oid)
    assert mat.digest_h1.startswith(b"h1:")
    assert not any(call[:2] == ["cat-file", "blob"] for call in git_calls)

    # #8: RecursionError in normalize_snapshot_tree converts cleanly to VerificationError.
    monkeypatch.setattr(
        rec_mod,
        "_normalize_tree_recursive",
        lambda *_a, **_k: (_ for _ in ()).throw(RecursionError("maximum recursion depth")),
    )
    with pytest.raises(VerificationError, match="too deep"):
        normalize_snapshot_tree(repo, c1)


def test_stamp_persists_partial_ots_upgrade_on_pending_error(
    tmp_git_repo: Path,
    ssh_ed25519_key: Path,
) -> None:
    """Partial calendar upgrades that still raise PendingOtsError must persist to signed.ots."""
    _git(tmp_git_repo, "config", "--local", "fossils.signingKey", str(ssh_ed25519_key))
    _commit_files(tmp_git_repo, {"doc.md": b"partial upgrade\n"})
    repo = find_repo(tmp_git_repo)
    cfg = load_config(repo)

    class _PartialUpgradeBackend(FakeOtsBackend):
        def __init__(self) -> None:
            super().__init__(confirmed=False)
            self.partial_bytes: bytes | None = None

        def upgrade(self, ots_bytes: bytes) -> tuple[bytes, bool]:
            signed_bytes = self._pending_to_signed.get(ots_bytes)
            if signed_bytes is None:
                return ots_bytes, False
            upgraded = make_pending_ots_proof(
                signed_bytes,
                calendar_url="https://bob.btc.calendar.opentimestamps.org",
            )
            self.partial_bytes = upgraded
            return upgraded, upgraded != ots_bytes

    backend = _PartialUpgradeBackend()
    rep1 = stamp(repo, cfg, ots_backend=backend)
    req_id = rep1.created_request_id
    assert req_id is not None
    signed_ots_path = repo.common_dir / "fossils" / "pending" / req_id / "signed.ots"
    original_bytes = signed_ots_path.read_bytes()

    rep2 = stamp(repo, cfg, update_only=True, ots_backend=backend)
    assert rep2.admitted == ()
    assert rep2.upgrade_errors == ()
    assert rep2.pending_remaining == (req_id,)
    assert backend.partial_bytes is not None
    assert backend.partial_bytes != original_bytes
    assert signed_ots_path.read_bytes() == backend.partial_bytes


def test_stamp_persists_upgraded_ots_on_offline_bitcoind_and_conflict(
    tmp_git_repo: Path,
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Upgraded signed.ots must persist when bitcoind is offline or admission hits ConflictError."""
    from fossils import git as git_mod
    from fossils import stamp as stamp_mod

    _git(tmp_git_repo, "config", "--local", "fossils.signingKey", str(ssh_ed25519_key))
    _commit_files(tmp_git_repo, {"doc.md": b"offline bitcoind\n"})
    repo = find_repo(tmp_git_repo)
    cfg = load_config(repo)

    backend = FakeOtsBackend(block_height=808000, confirmed=False)
    rep1 = stamp(repo, cfg, ots_backend=backend)
    req_id = rep1.created_request_id
    assert req_id is not None
    signed_ots_path = repo.common_dir / "fossils" / "pending" / req_id / "signed.ots"
    original_bytes = signed_ots_path.read_bytes()

    # 1. Calendar returns confirmed receipt, but bitcoind is offline during verify_strict.
    backend.confirmed = True
    backend.no_bitcoin_node = True
    rep_offline = stamp(repo, cfg, update_only=True, ots_backend=backend)
    assert rep_offline.admitted == ()
    assert rep_offline.pending_remaining == (req_id,)
    assert len(rep_offline.upgrade_errors) == 1
    persisted_bytes = signed_ots_path.read_bytes()
    assert persisted_bytes != original_bytes
    assert backend.inspect_structure(persisted_bytes).block_height == 808000

    # 2. On a later run when bitcoind is back online and upgrade is a no-op (calendar not needed),
    # admission succeeds using the persisted receipt.
    backend.no_bitcoin_node = False
    monkeypatch.setattr(
        stamp_mod,
        "commit_admitted_proof",
        lambda *_a, **_k: (_ for _ in ()).throw(git_mod.ConflictError("CAS conflict")),
    )
    with pytest.raises(git_mod.ConflictError):
        stamp(repo, cfg, update_only=True, ots_backend=backend)
    assert signed_ots_path.read_bytes() == persisted_bytes

    monkeypatch.undo()
    rep_admitted = stamp(repo, cfg, update_only=True, ots_backend=backend)
    assert len(rep_admitted.admitted) == 1
    assert rep_admitted.admitted[0][2] == 808000
    assert rep_admitted.pending_remaining == ()


def test_stamp_rejects_corrupt_or_mismatched_ots_upgrade_without_overwriting(
    tmp_git_repo: Path,
    ssh_ed25519_key: Path,
) -> None:
    """Corrupt or wrong-digest bytes from backend.upgrade must never overwrite signed.ots."""
    _git(tmp_git_repo, "config", "--local", "fossils.signingKey", str(ssh_ed25519_key))
    _commit_files(tmp_git_repo, {"doc.md": b"corrupt upgrade\n"})
    repo = find_repo(tmp_git_repo)
    cfg = load_config(repo)

    class _BadUpgradeBackend(FakeOtsBackend):
        def __init__(self) -> None:
            super().__init__(confirmed=False)
            self.bad_payload: bytes | None = None

        def upgrade(self, ots_bytes: bytes) -> tuple[bytes, bool]:
            if self.bad_payload is not None:
                return self.bad_payload, True
            return super().upgrade(ots_bytes)

    backend = _BadUpgradeBackend()
    rep1 = stamp(repo, cfg, ots_backend=backend)
    req_id = rep1.created_request_id
    assert req_id is not None
    signed_ots_path = repo.common_dir / "fossils" / "pending" / req_id / "signed.ots"
    original_bytes = signed_ots_path.read_bytes()

    # Case 1: Empty / corrupt OTS bytes.
    for bad_bytes in (b"", b"not-an-ots-file"):
        backend.bad_payload = bad_bytes
        rep_bad = stamp(repo, cfg, update_only=True, ots_backend=backend)
        assert rep_bad.admitted == ()
        assert rep_bad.pending_remaining == (req_id,)
        assert len(rep_bad.upgrade_errors) == 1
        assert signed_ots_path.read_bytes() == original_bytes

    # Case 2: Valid OTS structure for a different payload (root digest mismatch).
    backend.bad_payload = make_fake_ots_proof(b"wrong-signed-bytes", block_height=809000)
    rep_mismatch = stamp(repo, cfg, update_only=True, ots_backend=backend)
    assert rep_mismatch.admitted == ()
    assert rep_mismatch.pending_remaining == (req_id,)
    assert len(rep_mismatch.upgrade_errors) == 1
    assert signed_ots_path.read_bytes() == original_bytes


def test_stamp_removes_pending_dir_before_deleting_ref_and_preserves_ref_on_oserror(
    tmp_git_repo: Path,
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Pending directory must be removed before deleting anchor ref; OSError keeps ref intact."""
    import os
    import shutil

    from fossils import stamp as stamp_mod

    _git(tmp_git_repo, "config", "--local", "fossils.signingKey", str(ssh_ed25519_key))
    _commit_files(tmp_git_repo, {"doc.md": b"cleanup ordering\n"})
    repo = find_repo(tmp_git_repo)
    cfg = load_config(repo)

    backend = FakeOtsBackend(block_height=810000, confirmed=False)
    rep1 = stamp(repo, cfg, ots_backend=backend)
    req_id = rep1.created_request_id
    assert req_id is not None
    pending_ref = f"{PENDING_REF_PREFIX}{req_id}"
    req_dir = repo.common_dir / "fossils" / "pending" / req_id

    # 1. OSError during os.rename leaves both req_dir and pending_ref intact.
    backend.confirmed = True
    orig_rename = os.rename

    def _fail_rename(src, dst):
        if Path(src) == req_dir:
            raise OSError("simulated rename failure")
        return orig_rename(src, dst)

    monkeypatch.setattr(stamp_mod.os, "rename", _fail_rename)
    with pytest.raises(OSError, match="simulated rename failure"):
        stamp(repo, cfg, update_only=True, ots_backend=backend)
    assert req_dir.is_dir()
    assert resolve_ref(repo, pending_ref) is not None
    monkeypatch.undo()

    # 2. OSError during shutil.rmtree leaves pending_ref intact and hides req_dir as a tombstone;
    # the next locked stamp run cleans up the leftover tombstone directory.
    orig_rmtree = shutil.rmtree

    def _fail_tombstone_rmtree(path, *args, **kwargs):
        if Path(path).name.startswith(".removing-"):
            raise OSError("simulated rmtree failure")
        return orig_rmtree(path, *args, **kwargs)

    monkeypatch.setattr(stamp_mod.shutil, "rmtree", _fail_tombstone_rmtree)
    with pytest.raises(OSError, match="simulated rmtree failure"):
        stamp(repo, cfg, update_only=True, ots_backend=backend)
    assert not req_dir.exists()
    assert resolve_ref(repo, pending_ref) is not None
    tombstones = [
        p for p in (repo.common_dir / "fossils" / "pending").iterdir() if p.name.startswith(".")
    ]
    assert len(tombstones) == 1
    monkeypatch.undo()

    # Next locked stamp run cleans up leftover tombstones without error.
    rep_after = stamp(repo, cfg, update_only=True, ots_backend=backend)
    assert rep_after.pending_remaining == ()
    assert list((repo.common_dir / "fossils" / "pending").iterdir()) == []


def test_stamp_normal_admission_deletes_dir_before_ref(
    tmp_git_repo: Path,
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """On normal admission, req_dir must already be absent when update_refs_atomic deletes ref."""
    from fossils import stamp as stamp_mod

    _git(tmp_git_repo, "config", "--local", "fossils.signingKey", str(ssh_ed25519_key))
    _commit_files(tmp_git_repo, {"doc.md": b"order check\n"})
    repo = find_repo(tmp_git_repo)
    cfg = load_config(repo)

    backend = FakeOtsBackend(block_height=811000, confirmed=False)
    rep1 = stamp(repo, cfg, ots_backend=backend)
    req_id = rep1.created_request_id
    assert req_id is not None
    pending_ref = f"{PENDING_REF_PREFIX}{req_id}"
    req_dir = repo.common_dir / "fossils" / "pending" / req_id

    orig_update_refs = stamp_mod.update_refs_atomic
    dir_existed_at_ref_delete: list[bool] = []

    def _spy_update_refs(r, updates):
        for refname, new_oid, _old_oid in updates:
            if refname == pending_ref and new_oid is None:
                dir_existed_at_ref_delete.append(req_dir.exists())
        return orig_update_refs(r, updates)

    monkeypatch.setattr(stamp_mod, "update_refs_atomic", _spy_update_refs)
    backend.confirmed = True
    rep2 = stamp(repo, cfg, update_only=True, ots_backend=backend)
    assert len(rep2.admitted) == 1
    assert rep2.pending_remaining == ()
    assert dir_existed_at_ref_delete == [False]
    assert not req_dir.exists()
    assert resolve_ref(repo, pending_ref) is None
