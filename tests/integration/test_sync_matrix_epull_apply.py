"""Sync Matrix Table E — `epull` worktree apply, records merge & `--strict` matrix (E01-E19)."""

from __future__ import annotations

from pathlib import Path

import pytest
from conftest import (
    FakeOtsBackend,
    admit_commit_for_test,
    commit_file,
    git,
    init_repo,
    push_rogue_encrypted_bundle,
    write_config,
)

from fossils.config import Config
from fossils.git import ConfigError, ConflictError, FossilsError, Repo, TreeEntry, VerificationError
from fossils.records import RECORDS_REF, load_records_map
from fossils.signing import derive_public_key, public_key_fingerprint
from fossils.sync import REMOTE_RECORDS_REF, REMOTE_WORK_REF, epull, epush


def _setup_remote_with_proof(
    tmp_path: Path,
    vault: Path,
    identity: Path,
    signing_key: Path,
    backend: FakeOtsBackend,
    *,
    block_height: int = 885000,
) -> tuple[Path, Repo, str, str]:
    dev_a = init_repo(tmp_path / "dev_a")
    write_config(
        dev_a,
        signing_key=signing_key,
        work_branch="main",
        remote=vault,
        remote_branch="main",
        age_identities=[identity],
    )
    c1 = commit_file(dev_a, "doc.md", b"v1\n", "v1")
    h1, _ = admit_commit_for_test(dev_a, c1, signing_key, backend, block_height=block_height)
    repo_a = Repo.open(dev_a)
    epush(repo_a, Config.from_repo(repo_a))
    return dev_a, repo_a, c1, h1


def test_e01_e02_e03_e04_unborn_worktree_variants(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
    ssh_ed25519_key: Path,
) -> None:
    _, identity = age_keypair
    backend = FakeOtsBackend(confirmed=True)
    fp = public_key_fingerprint(derive_public_key(ssh_ed25519_key))
    _setup_remote_with_proof(tmp_path, bare_git_repo, identity, ssh_ed25519_key, backend)

    # E01: unborn + clean -> checked_out & initialized
    b1 = init_repo(tmp_path / "b_clean")
    write_config(b1, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[identity], trusted_fingerprints=[fp])
    r1 = epull(Repo.open(b1), Config.from_repo(Repo.open(b1)), strict=True, ots_backend=backend)
    assert r1.work_status == "checked_out"
    assert r1.records_status == "initialized"
    assert (b1 / "doc.md").read_bytes() == b"v1\n"

    # E02 + E03: unborn + dirty -> dirty_skipped without creating refs/heads/main; --strict raises ConflictError(4)
    b2 = init_repo(tmp_path / "b_dirty")
    (b2 / "untracked.txt").write_bytes(b"keep me\n")
    write_config(b2, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[identity], trusted_fingerprints=[fp])
    repo_b2 = Repo.open(b2)
    r2 = epull(repo_b2, Config.from_repo(repo_b2), strict=False, ots_backend=backend)
    assert r2.work_status == "dirty_skipped"
    assert repo_b2.resolve_ref("refs/heads/main") is None
    assert (b2 / "untracked.txt").read_bytes() == b"keep me\n"

    with pytest.raises(ConflictError, match="dirty_skipped") as exc_e03:
        epull(repo_b2, Config.from_repo(repo_b2), strict=True, ots_backend=backend)
    assert exc_e03.value.exit_code == 4
    assert repo_b2.resolve_ref("refs/heads/main") is None

    # E04: unborn work_branch while HEAD is on another committed branch -> branch_not_checked_out / ConflictError(4)
    b3 = init_repo(tmp_path / "b_other_branch")
    git(b3, "checkout", "-b", "scratch")
    commit_file(b3, "scratch.txt", b"active\n", "scratch")
    write_config(b3, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[identity], trusted_fingerprints=[fp])
    repo_b3 = Repo.open(b3)
    r3 = epull(repo_b3, Config.from_repo(repo_b3), strict=False, ots_backend=backend)
    assert r3.work_status == "branch_not_checked_out"
    assert repo_b3.current_branch_ref() == "refs/heads/scratch"
    with pytest.raises(ConflictError, match="branch_not_checked_out") as exc_e04:
        epull(repo_b3, Config.from_repo(repo_b3), strict=True, ots_backend=backend)
    assert exc_e04.value.exit_code == 4


def test_e05_e06_e07_e08_e09_e10_e11_existing_work_branch_and_records_merge(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
    ssh_ed25519_key: Path,
) -> None:
    _, identity = age_keypair
    backend = FakeOtsBackend(confirmed=True)
    fp = public_key_fingerprint(derive_public_key(ssh_ed25519_key))
    dev_a, repo_a, c1, _ = _setup_remote_with_proof(tmp_path, bare_git_repo, identity, ssh_ed25519_key, backend)

    dev_b = init_repo(tmp_path / "dev_b")
    write_config(dev_b, signing_key=ssh_ed25519_key, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[identity], trusted_fingerprints=[fp])
    repo_b = Repo.open(dev_b)
    epull(repo_b, Config.from_repo(repo_b), strict=True, ots_backend=backend)

    # E05: synced idempotent no-op
    r_sync = epull(repo_b, Config.from_repo(repo_b), strict=True, ots_backend=backend)
    assert r_sync.work_status == "synced"
    assert r_sync.records_status == "synced"

    # E06: A adds v2 + proof; B has disjoint proof -> fast_forwarded work + merged records (G-Set union)
    c2 = commit_file(dev_a, "doc.md", b"v2\n", "v2")
    h2, _ = admit_commit_for_test(dev_a, c2, ssh_ed25519_key, backend, block_height=885002)
    epush(repo_a, Config.from_repo(repo_a))

    c_b_stamp = commit_file(dev_b, "extra.md", b"b-only\n", "b-extra")
    h_b, _ = admit_commit_for_test(dev_b, c_b_stamp, ssh_ed25519_key, backend, block_height=885003)
    git(dev_b, "reset", "--hard", c1)

    r_merge = epull(repo_b, Config.from_repo(repo_b), strict=True, ots_backend=backend)
    assert r_merge.work_status == "fast_forwarded"
    assert r_merge.records_status == "merged"
    rmap = load_records_map(repo_b, repo_b.resolve_ref(RECORDS_REF) or "")
    assert {h2, h_b}.issubset(set(rmap.proofs))

    # E07: --no-overwrite-ignore protects ignored local file colliding with incoming tracked file
    commit_file(dev_a, "secret.log", b"tracked-from-a\n", "track secret.log")
    epush(repo_a, Config.from_repo(repo_a))
    (dev_b / ".git" / "info" / "exclude").write_text("secret.log\n", encoding="utf-8")
    (dev_b / "secret.log").write_bytes(b"local-ignored-treasure\n")
    with pytest.raises(FossilsError):
        epull(repo_b, Config.from_repo(repo_b), strict=False, ots_backend=backend)
    assert (dev_b / "secret.log").read_bytes() == b"local-ignored-treasure\n"
    (dev_b / "secret.log").unlink()

    # E08: dirty worktree on behind work_branch -> dirty_skipped (default 0 / strict 4)
    (dev_b / "dirty.txt").write_bytes(b"unsaved\n")
    r_dirty = epull(repo_b, Config.from_repo(repo_b), strict=False, ots_backend=backend)
    assert r_dirty.work_status == "dirty_skipped"
    with pytest.raises(ConflictError, match="dirty_skipped") as exc_e08:
        epull(repo_b, Config.from_repo(repo_b), strict=True, ots_backend=backend)
    assert exc_e08.value.exit_code == 4
    (dev_b / "dirty.txt").unlink()

    # E09: checked out on another branch while main is behind -> branch_not_checked_out (default 0 / strict 4)
    git(dev_b, "checkout", "-b", "feature")
    r_other = epull(repo_b, Config.from_repo(repo_b), strict=False, ots_backend=backend)
    assert r_other.work_status == "branch_not_checked_out"
    with pytest.raises(ConflictError, match="branch_not_checked_out") as exc_e09:
        epull(repo_b, Config.from_repo(repo_b), strict=True, ots_backend=backend)
    assert exc_e09.value.exit_code == 4

    # Fast-forward cleanly, then test E10 (ahead -> allowed under --strict!) and E11 (diverged -> default 0 / strict 4)
    git(dev_b, "checkout", "main")
    epull(repo_b, Config.from_repo(repo_b), strict=True, ots_backend=backend)
    commit_file(dev_b, "ahead.md", b"local-ahead\n", "ahead")
    r_ahead = epull(repo_b, Config.from_repo(repo_b), strict=True, ots_backend=backend)
    assert r_ahead.work_status == "ahead"

    commit_file(dev_a, "div.md", b"from-a\n", "a-div")
    epush(repo_a, Config.from_repo(repo_a))
    r_div = epull(repo_b, Config.from_repo(repo_b), strict=False, ots_backend=backend)
    assert r_div.work_status == "diverged"
    assert repo_b.resolve_ref(REMOTE_WORK_REF) is not None
    with pytest.raises(ConflictError, match="diverged") as exc_e11:
        epull(repo_b, Config.from_repo(repo_b), strict=True, ots_backend=backend)
    assert exc_e11.value.exit_code == 4


def test_e12_e13_e14_e15_e16_e17_e18_e19_records_degradation_strict_precedence_and_cas(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, identity = age_keypair
    backend_ok = FakeOtsBackend(confirmed=True)
    backend_down = FakeOtsBackend(no_bitcoin_node=True)
    fp = public_key_fingerprint(derive_public_key(ssh_ed25519_key))
    dev_a, repo_a, c1, h1 = _setup_remote_with_proof(tmp_path, bare_git_repo, identity, ssh_ed25519_key, backend_ok)

    # E12 + E13: trusted_fingerprints empty -> default recovers work; --strict is atomic (leaves work & records untouched)
    b_strict_untrusted = init_repo(tmp_path / "b_strict_untrusted")
    write_config(b_strict_untrusted, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[identity])
    with pytest.raises(VerificationError, match="untrusted signing key") as exc_e13:
        epull(Repo.open(b_strict_untrusted), Config.from_repo(Repo.open(b_strict_untrusted)), strict=True, ots_backend=backend_ok)
    assert exc_e13.value.exit_code == 3
    assert Repo.open(b_strict_untrusted).resolve_ref("refs/heads/main") is None
    assert Repo.open(b_strict_untrusted).resolve_ref(RECORDS_REF) is None
    assert not (b_strict_untrusted / "doc.md").exists()

    b_untrusted = init_repo(tmp_path / "b_untrusted")
    write_config(b_untrusted, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[identity])
    r_u = epull(Repo.open(b_untrusted), Config.from_repo(Repo.open(b_untrusted)), strict=False, ots_backend=backend_ok)
    assert r_u.records_status == "untrusted_pending"
    assert fp in r_u.untrusted_fingerprints
    assert r_u.work_status == "checked_out"
    assert (b_untrusted / "doc.md").read_bytes() == b"v1\n"
    assert Repo.open(b_untrusted).resolve_ref(RECORDS_REF) is None

    # E14: trusted_fingerprints configured with DIFFERENT key -> deferred (0) / strict VerificationError (3)
    b_wrong_fp = init_repo(tmp_path / "b_wrong_fp")
    write_config(
        b_wrong_fp,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
        trusted_fingerprints=["SHA256:0000000000000000000000000000000000000000000"],
    )
    r_wfp = epull(Repo.open(b_wrong_fp), Config.from_repo(Repo.open(b_wrong_fp)), strict=False, ots_backend=backend_ok)
    assert r_wfp.records_status == "deferred"
    assert (b_wrong_fp / "doc.md").read_bytes() == b"v1\n"
    with pytest.raises(VerificationError, match="untrusted author public key fingerprint") as exc_e14:
        epull(Repo.open(b_wrong_fp), Config.from_repo(Repo.open(b_wrong_fp)), strict=True, ots_backend=backend_ok)
    assert exc_e14.value.exit_code == 3

    # Missing signing key config -> non-strict defers, strict preserves original ConfigError (exit 2).
    b_bad_cfg = init_repo(tmp_path / "b_bad_cfg")
    write_config(
        b_bad_cfg,
        signing_key=b_bad_cfg / "missing.key",
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )
    r_bcfg = epull(Repo.open(b_bad_cfg), Config.from_repo(Repo.open(b_bad_cfg)), strict=False, ots_backend=backend_ok)
    assert r_bcfg.records_status == "deferred"
    assert r_bcfg.deferred_reason is not None
    with pytest.raises(ConfigError) as exc_bcfg:
        epull(Repo.open(b_bad_cfg), Config.from_repo(Repo.open(b_bad_cfg)), strict=True, ots_backend=backend_ok)
    assert exc_bcfg.value.exit_code == 2

    # E15 + E18: OTS node unavailable + dirty worktree -> strict propagates original FossilsError(1) BEFORE dirty ConflictError(4)!
    b_ots = init_repo(tmp_path / "b_ots")
    (b_ots / "dirty.txt").write_bytes(b"unsaved\n")
    write_config(
        b_ots,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
        trusted_fingerprints=[fp],
    )
    r_ots = epull(Repo.open(b_ots), Config.from_repo(Repo.open(b_ots)), strict=False, ots_backend=backend_down)
    assert r_ots.records_status == "deferred"
    assert r_ots.work_status == "dirty_skipped"
    with pytest.raises(FossilsError, match="Bitcoin node unavailable") as exc_e18:
        epull(Repo.open(b_ots), Config.from_repo(Repo.open(b_ots)), strict=True, ots_backend=backend_down)
    assert type(exc_e18.value) is FossilsError
    assert exc_e18.value.exit_code == 1

    # Clean worktree & node online -> recovers cleanly!
    (b_ots / "dirty.txt").unlink()
    r_ok = epull(Repo.open(b_ots), Config.from_repo(Repo.open(b_ots)), strict=True, ots_backend=backend_ok)
    assert r_ok.records_status == "initialized"
    assert r_ok.work_status == "checked_out"

    # E19: Concurrent local RECORDS_REF CAS race during epull -> ConflictError (4), never swallowed!
    c2 = commit_file(dev_a, "doc.md", b"v2\n", "v2")
    admit_commit_for_test(dev_a, c2, ssh_ed25519_key, backend_ok, block_height=885004)
    epush(repo_a, Config.from_repo(repo_a))

    repo_b_ots = Repo.open(b_ots)
    orig_update = Repo.update_refs_atomic
    raced = {"done": False}

    def _race_records_cas(self: Repo, updates):
        if not raced["done"] and any(ref == RECORDS_REF for ref, _, _ in updates):
            raced["done"] = True
            raise ConflictError("simulated CAS conflict on refs/fossils/records")
        return orig_update(self, updates)

    monkeypatch.setattr(Repo, "update_refs_atomic", _race_records_cas)
    with pytest.raises(ConflictError) as exc_e19:
        epull(repo_b_ots, Config.from_repo(repo_b_ots), strict=False, ots_backend=backend_ok)
    assert exc_e19.value.exit_code == 4
    monkeypatch.undo()
    epull(repo_b_ots, Config.from_repo(repo_b_ots), strict=True, ots_backend=backend_ok)

    # E17: G-Set monotonicity violation (fast-forward descendant records commit drops h1) ->
    # epush refuses it, and when injected on a rogue remote, epull returns deferred(0)/strict(3)
    # for BOTH existing device B and fresh empty device C!
    cur_rec_a = repo_a.resolve_ref(RECORDS_REF)
    assert cur_rec_a is not None
    stripped_commit = repo_a.commit_tree(repo_a.empty_tree_oid(), [cur_rec_a], "drop all proofs")
    repo_a.update_refs_atomic([(RECORDS_REF, stripped_commit, cur_rec_a)])
    with pytest.raises(VerificationError, match="G-Set violation"):
        epush(repo_a, Config.from_repo(repo_a))
    push_rogue_encrypted_bundle(
        dev_a,
        bare_git_repo,
        bundle_args=[RECORDS_REF, f"^{cur_rec_a}"],
        identities=[identity],
        delta_name="000002.age",
    )

    r_gset = epull(repo_b_ots, Config.from_repo(repo_b_ots), strict=False, ots_backend=backend_ok)
    assert r_gset.records_status == "deferred"
    assert h1 in load_records_map(repo_b_ots, repo_b_ots.resolve_ref(RECORDS_REF) or "").proofs
    with pytest.raises(VerificationError, match="G-Set violation") as exc_e17:
        epull(repo_b_ots, Config.from_repo(repo_b_ots), strict=True, ots_backend=backend_ok)
    assert exc_e17.value.exit_code == 3

    fresh_c = init_repo(tmp_path / "fresh_c_gset")
    write_config(
        fresh_c,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
        trusted_fingerprints=[fp],
    )
    with pytest.raises(VerificationError, match="G-Set violation") as exc_c_gset:
        epull(Repo.open(fresh_c), Config.from_repo(Repo.open(fresh_c)), strict=True, ots_backend=backend_ok)
    assert exc_c_gset.value.exit_code == 3
    assert Repo.open(fresh_c).resolve_ref(RECORDS_REF) is None

    # E16: Corrupt remote records tree (stray top-level blob) -> work still recovered, records deferred(0)/strict(3)
    bad_vault = tmp_path / "bad_vault.git"
    bad_vault.mkdir()
    git(bad_vault, "init", "--bare")
    dev_bad = init_repo(tmp_path / "dev_bad")
    commit_file(dev_bad, "manuscript.md", b"safe text\n", "v1")
    write_config(dev_bad, work_branch="main", remote=bad_vault, remote_branch="main", age_identities=[identity])
    repo_bad = Repo.open(dev_bad)
    junk = repo_bad.hash_object_write(b"junk")
    bad_tree = repo_bad.mktree([TreeEntry("100644", "blob", junk, b"stray.txt")])
    bad_rec = repo_bad.commit_tree(bad_tree, [], "corrupt")
    repo_bad.update_refs_atomic([(RECORDS_REF, bad_rec, None)])
    with pytest.raises(VerificationError):
        epush(repo_bad, Config.from_repo(repo_bad), full=True)
    push_rogue_encrypted_bundle(
        dev_bad,
        bad_vault,
        bundle_args=["refs/heads/main", RECORDS_REF],
        identities=[identity],
    )

    b_corrupt = init_repo(tmp_path / "b_corrupt")
    write_config(b_corrupt, work_branch="main", remote=bad_vault, remote_branch="main", age_identities=[identity])
    r_c = epull(Repo.open(b_corrupt), Config.from_repo(Repo.open(b_corrupt)), strict=False, ots_backend=backend_ok)
    assert r_c.records_status == "deferred"
    assert r_c.work_status == "checked_out"
    assert (b_corrupt / "manuscript.md").read_bytes() == b"safe text\n"
    assert Repo.open(b_corrupt).resolve_ref(REMOTE_RECORDS_REF) == bad_rec
    with pytest.raises(VerificationError, match="unexpected non-tree entry") as exc_e16:
        epull(Repo.open(b_corrupt), Config.from_repo(Repo.open(b_corrupt)), strict=True, ots_backend=backend_ok)
    assert exc_e16.value.exit_code == 3
    assert c1 is not None


@pytest.mark.parametrize(
    ("config_key", "config_val"),
    [
        ("branch.main.mergeOptions", "--squash"),
        ("branch.main.mergeOptions", "--no-commit"),
        ("merge.ff", "false"),
    ],
    ids=["host_mergeOptions_squash", "host_mergeOptions_no_commit", "host_merge_ff_false"],
)
def test_epull_fast_forward_resists_host_git_merge_config_and_verifies_head(
    config_key: str,
    config_val: str,
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    """Host Git merge config (e.g. branch.main.mergeOptions=--squash) must not cause false fast_forwarded."""
    _, identity = age_keypair
    dev_a = init_repo(tmp_path / "a")
    write_config(dev_a, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[identity])
    commit_file(dev_a, "doc.md", b"v1\n", "v1")
    ra = Repo.open(dev_a)
    epush(ra, Config.from_repo(ra))

    dev_b = init_repo(tmp_path / "b")
    write_config(dev_b, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[identity])
    rb = Repo.open(dev_b)
    epull(rb, Config.from_repo(rb), strict=True)

    # Poison B's repo-local Git config and push v2 from A
    git(dev_b, "config", config_key, config_val)
    c2 = commit_file(dev_a, "doc.md", b"v2\n", "v2")
    epush(ra, Config.from_repo(ra))

    res = epull(rb, Config.from_repo(rb), strict=True)
    assert res.work_status == "fast_forwarded"
    assert rb.resolve_commit("HEAD") == c2
    assert rb.resolve_commit("refs/heads/main") == c2
    assert rb.is_worktree_clean()
    assert (dev_b / "doc.md").read_bytes() == b"v2\n"

    # Follow-up strict pull and push both succeed cleanly
    assert epull(rb, Config.from_repo(rb), strict=True).work_status == "synced"
    commit_file(dev_b, "doc.md", b"v3-from-b\n", "v3")
    assert epush(rb, Config.from_repo(rb)).mode == "delta"


@pytest.mark.parametrize("initial_state", ["unborn", "behind"])
def test_epull_strict_e19_records_lock_reports_partial_state_and_recovers_on_retry(
    initial_state: str,
    tmp_path: Path,
    bare_git_repo: Path,
    ssh_ed25519_key: Path,
    age_keypair: tuple[str, Path],
) -> None:
    """E19: strict epull hitting a local RECORDS_REF lock reports partial state clearly and retries cleanly."""
    _, identity = age_keypair
    backend = FakeOtsBackend()
    fp = public_key_fingerprint(derive_public_key(ssh_ed25519_key))

    dev_a = init_repo(tmp_path / "a")
    write_config(
        dev_a,
        signing_key=ssh_ed25519_key,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )
    c1 = commit_file(dev_a, "doc.md", b"v1\n", "v1")
    admit_commit_for_test(dev_a, c1, ssh_ed25519_key, backend, block_height=886001)
    ra = Repo.open(dev_a)
    epush(ra, Config.from_repo(ra))

    dev_b = init_repo(tmp_path / "b")
    write_config(
        dev_b,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
        trusted_fingerprints=[fp],
    )
    rb = Repo.open(dev_b)

    if initial_state == "behind":
        r_init = epull(rb, Config.from_repo(rb), strict=True, ots_backend=backend)
        assert r_init.work_status == "checked_out"
        assert r_init.records_status == "initialized"
        prev_records = rb.resolve_ref(RECORDS_REF)
        target_commit = commit_file(dev_a, "doc.md", b"v2\n", "v2")
        admit_commit_for_test(dev_a, target_commit, ssh_ed25519_key, backend, block_height=886002)
        epush(ra, Config.from_repo(ra))
        expected_work_status = "fast_forwarded"
        expected_records_retry = "fast_forwarded"
    else:
        prev_records = None
        target_commit = c1
        expected_work_status = "checked_out"
        expected_records_retry = "initialized"

    # Simulate an external Git writer holding refs/fossils/records.lock
    lock_file = rb.common_dir / "refs" / "fossils" / "records.lock"
    lock_file.parent.mkdir(parents=True, exist_ok=True)
    lock_file.write_bytes(b"")

    with pytest.raises(ConflictError) as exc_info:
        epull(rb, Config.from_repo(rb), strict=True, ots_backend=backend)
    assert exc_info.value.exit_code == 4
    msg = str(exc_info.value)
    assert RECORDS_REF in msg
    assert f"was updated ({expected_work_status})" in msg
    assert "re-run `fossils epull --strict`" in msg
    assert rb.resolve_commit("refs/heads/main") == target_commit
    assert rb.resolve_ref(RECORDS_REF) == prev_records
    assert rb.resolve_ref(REMOTE_RECORDS_REF) == ra.resolve_ref(RECORDS_REF)

    # Releasing the lock and retrying completes RECORDS_REF cleanly and idempotently.
    lock_file.unlink()
    r_retry = epull(rb, Config.from_repo(rb), strict=True, ots_backend=backend)
    assert r_retry.work_status == "synced"
    assert r_retry.records_status == expected_records_retry
    assert rb.resolve_commit("refs/heads/main") == target_commit
    assert rb.resolve_ref(RECORDS_REF) == ra.resolve_ref(RECORDS_REF)


def test_epull_dirty_check_resists_host_show_untracked_files_no(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    """Host `status.showUntrackedFiles=no` must not hide untracked files from dirty-worktree protection."""
    _, identity = age_keypair
    dev_a = init_repo(tmp_path / "a")
    write_config(dev_a, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[identity])
    commit_file(dev_a, "doc.md", b"v1\n", "v1")
    epush(Repo.open(dev_a), Config.from_repo(Repo.open(dev_a)))

    dev_b = init_repo(tmp_path / "b")
    git(dev_b, "config", "status.showUntrackedFiles", "no")
    (dev_b / "unsaved.txt").write_bytes(b"keep\n")
    write_config(dev_b, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[identity])
    rb = Repo.open(dev_b)
    with pytest.raises(ConflictError, match="dirty_skipped") as exc:
        epull(rb, Config.from_repo(rb), strict=True)
    assert exc.value.exit_code == 4
    assert rb.resolve_ref("refs/heads/main") is None
    assert (dev_b / "unsaved.txt").read_bytes() == b"keep\n"
