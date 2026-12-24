"""Sync Matrix Table G — Deterministic sequences & seeded multi-device state machine (G-Seq, G01-G06)."""

from __future__ import annotations

import random
import shutil
from pathlib import Path

import pytest
from conftest import (
    FakeOtsBackend,
    admit_commit_for_test,
    commit_file,
    git,
    init_repo,
    make_age_keypair,
    write_config,
)

from fossils.config import Config
from fossils.fsck import run_fsck
from fossils.git import ConflictError, Repo, VerificationError
from fossils.records import RECORDS_REF, load_records_map
from fossils.signing import derive_public_key, public_key_fingerprint
from fossils.sync import REMOTE_RECORDS_REF, REMOTE_WORK_REF, epull, epush


def _outer_cache(repo: Repo) -> Path:
    return repo.common_dir / "fossils" / "outer_cache.git"


def _proof_keys(repo: Repo) -> set[tuple[str, str]]:
    oid = repo.resolve_ref(RECORDS_REF)
    if oid is None:
        return set()
    rmap = load_records_map(repo, oid)
    return {(h, pid) for h, pm in rmap.proofs.items() for pid in pm}


# ---------------------------------------------------------------------------
# Part 1: Deterministic Order-Sensitive Temporal Sequences (G-Seq-01 .. G-Seq-07)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("order", ["keys_then_wipe", "wipe_then_keys"], ids=["G-Seq-01", "G-Seq-02"])
def test_g_seq_01_02_dual_order_key_change_and_cache_wipe(
    order: str,
    tmp_path: Path,
    bare_git_repo: Path,
) -> None:
    """G-Seq-01 & G-Seq-02: Both (change keys -> wipe cache) and (wipe cache -> change keys) block delta."""
    _, id_a = make_age_keypair(tmp_path, f"{order}_a.key")
    pub_b, _ = make_age_keypair(tmp_path, f"{order}_b.key")
    pub_c, _ = make_age_keypair(tmp_path, f"{order}_c.key")

    dev_a = init_repo(tmp_path / f"a_{order}")
    write_config(dev_a, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[id_a], age_recipients=[pub_b])
    commit_file(dev_a, "doc.md", b"v1\n", "v1")
    ra = Repo.open(dev_a)
    epush(ra, Config.from_repo(ra))
    outer_before = git(bare_git_repo, "rev-parse", "refs/heads/main")

    if order == "keys_then_wipe":
        write_config(dev_a, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[id_a], age_recipients=[pub_b, pub_c])
        shutil.rmtree(_outer_cache(ra))
        epull(ra, Config.from_repo(ra), strict=True)
    else:
        shutil.rmtree(_outer_cache(ra))
        epull(ra, Config.from_repo(ra), strict=True)
        write_config(dev_a, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[id_a], age_recipients=[pub_b, pub_c])

    commit_file(dev_a, "doc.md", b"v2\n", "v2")
    with pytest.raises(ConflictError, match="epush --full") as exc:
        epush(ra, Config.from_repo(ra))
    assert exc.value.exit_code == 4
    assert git(bare_git_repo, "rev-parse", "refs/heads/main") == outer_before


def test_g_seq_03_remote_full_while_b_commits_offline_then_reconciles(
    tmp_path: Path,
    bare_git_repo: Path,
) -> None:
    """G-Seq-03: Remote --full rebuilds base.age while B commits offline -> B pulls, merges, pushes delta."""
    pub_a, id_a = make_age_keypair(tmp_path, "a.key")
    pub_b, id_b = make_age_keypair(tmp_path, "b.key")

    dev_a = init_repo(tmp_path / "a")
    dev_b = init_repo(tmp_path / "b")
    write_config(dev_a, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[id_a], age_recipients=[pub_b])
    write_config(dev_b, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[id_b], age_recipients=[pub_a])
    ra, rb = Repo.open(dev_a), Repo.open(dev_b)

    commit_file(dev_a, "a.md", b"v1\n", "v1")
    epush(ra, Config.from_repo(ra))
    epull(rb, Config.from_repo(rb), strict=True)

    commit_file(dev_b, "b_offline.md", b"offline\n", "b-offline")
    commit_file(dev_a, "a.md", b"v2-full\n", "a-v2")
    epush(ra, Config.from_repo(ra), full=True)

    pr = epull(rb, Config.from_repo(rb), strict=False)
    assert pr.work_status == "diverged"
    git(dev_b, "merge", "--no-edit", REMOTE_WORK_REF)
    assert epush(rb, Config.from_repo(rb)).mode == "delta"


def test_g_seq_04_fresh_device_first_pull_then_modify_recipients_blocked(
    tmp_path: Path,
    bare_git_repo: Path,
) -> None:
    """G-Seq-04: Fresh device B pulls -> modifies recipients -> delta blocked immediately."""
    pub_a, id_a = make_age_keypair(tmp_path, "a.key")
    pub_b, id_b = make_age_keypair(tmp_path, "b.key")
    pub_c, _ = make_age_keypair(tmp_path, "c.key")

    dev_a = init_repo(tmp_path / "a")
    write_config(dev_a, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[id_a], age_recipients=[pub_b])
    commit_file(dev_a, "doc.md", b"v1\n", "v1")
    epush(Repo.open(dev_a), Config.from_repo(Repo.open(dev_a)))

    dev_b = init_repo(tmp_path / "b")
    write_config(dev_b, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[id_b], age_recipients=[pub_a])
    rb = Repo.open(dev_b)
    epull(rb, Config.from_repo(rb), strict=True)

    write_config(dev_b, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[id_b], age_recipients=[pub_a, pub_c])
    commit_file(dev_b, "doc.md", b"v2\n", "v2")
    with pytest.raises(ConflictError, match="epush --full") as exc:
        epush(rb, Config.from_repo(rb))
    assert exc.value.exit_code == 4


def test_g_seq_05_crash_after_remote_push_reconciles_cleanly(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """G-Seq-05: Remote accepts push, local ref update crashes -> retry rejected -> epull reconciles -> next delta works."""
    _, identity = age_keypair
    dev_a = init_repo(tmp_path / "a")
    write_config(dev_a, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[identity])
    commit_file(dev_a, "doc.md", b"v1\n", "v1")
    ra = Repo.open(dev_a)
    epush(ra, Config.from_repo(ra))

    commit_file(dev_a, "doc.md", b"v2\n", "v2")
    orig_update = Repo.update_refs_atomic
    armed = {"crash": True}

    def _crash_local_refs(self: Repo, updates):
        if armed["crash"] and any(ref == REMOTE_WORK_REF for ref, _, _ in updates):
            armed["crash"] = False
            raise OSError("simulated interruption after remote push")
        return orig_update(self, updates)

    monkeypatch.setattr(Repo, "update_refs_atomic", _crash_local_refs)
    with pytest.raises(OSError, match="simulated interruption"):
        epush(ra, Config.from_repo(ra))
    monkeypatch.undo()

    with pytest.raises(ConflictError) as exc:
        epush(ra, Config.from_repo(ra))
    assert exc.value.exit_code == 4

    epull(ra, Config.from_repo(ra), strict=True)
    commit_file(dev_a, "doc.md", b"v3\n", "v3")
    assert epush(ra, Config.from_repo(ra)).mode == "delta"


def test_g_seq_06_deferred_records_work_continues_then_ots_returns(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
    ssh_ed25519_key: Path,
) -> None:
    """G-Seq-06: Records deferred (OTS down) -> B continues work-only delta pushes -> OTS returns -> strict epull admits proofs."""
    _, identity = age_keypair
    backend_ok = FakeOtsBackend(confirmed=True)
    backend_down = FakeOtsBackend(no_bitcoin_node=True)
    fp = public_key_fingerprint(derive_public_key(ssh_ed25519_key))

    dev_a = init_repo(tmp_path / "a")
    write_config(dev_a, signing_key=ssh_ed25519_key, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[identity])
    c1 = commit_file(dev_a, "doc.md", b"v1\n", "v1")
    h1, _ = admit_commit_for_test(dev_a, c1, ssh_ed25519_key, backend_ok, block_height=890001)
    epush(Repo.open(dev_a), Config.from_repo(Repo.open(dev_a)))

    dev_b = init_repo(tmp_path / "b")
    write_config(dev_b, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[identity], trusted_fingerprints=[fp])
    rb = Repo.open(dev_b)
    pr1 = epull(rb, Config.from_repo(rb), strict=False, ots_backend=backend_down)
    assert pr1.records_status == "deferred"
    assert pr1.work_status == "checked_out"
    assert rb.resolve_ref(RECORDS_REF) is None

    # Offline travel laptop keeps committing & pushing work-only deltas without touching remote/records!
    commit_file(dev_b, "doc.md", b"v2-offline-travel\n", "v2")
    r_travel = epush(rb, Config.from_repo(rb))
    assert r_travel.mode == "delta" and r_travel.records_untouched is True

    # Bitcoin node returns -> strict epull admits the remote proof cleanly
    pr2 = epull(rb, Config.from_repo(rb), strict=True, ots_backend=backend_ok)
    assert pr2.records_status == "initialized"
    assert pr2.work_status == "synced"
    assert any(h == h1 for h, _ in _proof_keys(rb))


def test_g_seq_07_change_work_branch_and_remote_update_never_mixes_branches(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    """G-Seq-07: Local work_branch changed while remote updates -> epull rejects branch mismatch; --full after sync works."""
    _, identity = age_keypair
    dev_a = init_repo(tmp_path / "a")
    dev_b = init_repo(tmp_path / "b")
    write_config(dev_a, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[identity])
    write_config(dev_b, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[identity])
    ra, rb = Repo.open(dev_a), Repo.open(dev_b)

    commit_file(dev_a, "doc.md", b"v1\n", "v1")
    epush(ra, Config.from_repo(ra))
    epull(rb, Config.from_repo(rb), strict=True)

    # A pushes v2 on main; B switches config to a new branch "draft" before pulling
    commit_file(dev_a, "doc.md", b"v2-main\n", "v2")
    epush(ra, Config.from_repo(ra))

    git(dev_b, "checkout", "-b", "draft")
    commit_file(dev_b, "draft.md", b"draft\n", "draft")
    write_config(dev_b, work_branch="draft", remote=bare_git_repo, remote_branch="main", age_identities=[identity])

    with pytest.raises(VerificationError, match="unexpected or duplicate ref") as exc:
        epull(rb, Config.from_repo(rb), strict=True)
    assert exc.value.exit_code == 3

    # Re-sync on main first, then switch config to draft and --full --force rebuilds cleanly
    write_config(dev_b, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[identity])
    epull(rb, Config.from_repo(rb), strict=False)
    write_config(dev_b, work_branch="draft", remote=bare_git_repo, remote_branch="main", age_identities=[identity])
    assert epush(rb, Config.from_repo(rb), full=True, force=True).mode == "full"


# ---------------------------------------------------------------------------
# Part 2: Seeded Multi-Device State Machine Model (G01 .. G06 + 4 Invariants)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("seed", [1337, 2026], ids=["G_state_machine_seed_1337", "G_state_machine_seed_2026"])
def test_g_seeded_multi_device_state_machine_invariants(
    seed: int,
    tmp_path: Path,
    bare_git_repo: Path,
    ssh_ed25519_key: Path,
) -> None:
    """Seeded multi-device random transition simulation verifying all 4 Table G global invariants."""
    rng = random.Random(seed)
    backend = FakeOtsBackend(confirmed=True)
    author_fp = public_key_fingerprint(derive_public_key(ssh_ed25519_key))

    names = ("a", "b", "c")
    pubs: dict[str, str] = {}
    keys: dict[str, Path] = {}
    dirs: dict[str, Path] = {}
    repos: dict[str, Repo] = {}
    for name in names:
        pubs[name], keys[name] = make_age_keypair(tmp_path, f"{name}.key")
        dirs[name] = init_repo(tmp_path / f"dev_{name}")
        repos[name] = Repo.open(dirs[name])

    def _apply_cfg(dev: str, target_set: frozenset[str]) -> None:
        other_recs = sorted(pubs[other] for other in target_set if other != dev)
        write_config(
            dirs[dev],
            signing_key=ssh_ed25519_key,
            trusted_fingerprints=[author_fp],
            work_branch="main",
            remote=bare_git_repo,
            remote_branch="main",
            age_identities=[keys[dev]],
            age_recipients=other_recs,
        )

    # Ground-truth reference model
    aligned_set: frozenset[str] = frozenset({"a", "b"})
    remote_base_set: frozenset[str] = aligned_set
    remote_chain_set: frozenset[str] = aligned_set
    dev_cfg: dict[str, frozenset[str]] = {n: aligned_set for n in names}
    dev_baseline_set: dict[str, frozenset[str] | None] = {n: None for n in names}
    dev_proofs: dict[str, set[tuple[str, str]]] = {n: set() for n in names}

    for n in names:
        _apply_cfg(n, aligned_set)

    # Bootstrap: A commits, stamps, pushes --full; B pulls cleanly
    c0 = commit_file(dirs["a"], "story.md", b"step-0\n", "step-0")
    h0, pid0 = admit_commit_for_test(dirs["a"], c0, ssh_ed25519_key, backend, block_height=900000)
    dev_proofs["a"].add((h0, pid0))
    epush(repos["a"], Config.from_repo(repos["a"]))
    dev_baseline_set["a"] = aligned_set
    remote_work_oid = c0
    remote_proofs: set[tuple[str, str]] = {(h0, pid0)}

    epull(repos["b"], Config.from_repo(repos["b"]), strict=True, ots_backend=backend)
    dev_baseline_set["b"] = aligned_set
    dev_proofs["b"] = _proof_keys(repos["b"])

    def _assert_all_recovery_invariants(step_label: str) -> None:
        for dev in names:
            fresh = init_repo(tmp_path / f"chk_{step_label}_{dev}")
            write_config(
                fresh,
                trusted_fingerprints=[author_fp],
                work_branch="main",
                remote=bare_git_repo,
                remote_branch="main",
                age_identities=[keys[dev]],
            )
            fr = Repo.open(fresh)
            if dev in remote_chain_set:
                epull(fr, Config.from_repo(fr), strict=True, ots_backend=backend)
                assert fr.resolve_ref("refs/heads/main") == remote_work_oid
                assert remote_proofs.issubset(_proof_keys(fr))
                fsck_res = run_fsck(
                    fr,
                    Config.from_repo(fr),
                    check_remote=True,
                    offline=True,
                    ots_backend=backend,
                )
                assert fsck_res.remote is not None
            else:
                with pytest.raises(VerificationError) as exc_unauth:
                    epull(fr, Config.from_repo(fr), strict=True, ots_backend=backend)
                assert exc_unauth.value.exit_code == 3

    block_seq = 900001
    for step in range(1, 26):
        # Active devices are those currently inside remote_chain_set (aligned writing group)
        dev = rng.choice(sorted(remote_chain_set))
        action = rng.choice(
            ["commit", "proof", "mutate_keys", "wipe_cache", "epull", "epush_delta", "epush_full"]
        )

        outer_before = git(bare_git_repo, "rev-parse", "refs/heads/main")
        rw_before = repos[dev].resolve_ref(REMOTE_WORK_REF)
        rr_before = repos[dev].resolve_ref(REMOTE_RECORDS_REF)

        if action == "commit":
            commit_file(dirs[dev], f"file_{dev}.md", f"step-{step}-{dev}\n".encode(), f"s{step}")

        elif action == "proof":
            head = repos[dev].resolve_commit("HEAD")
            if head is not None:
                h_hex, pid = admit_commit_for_test(
                    dirs[dev], head, ssh_ed25519_key, backend, block_height=block_seq
                )
                block_seq += 1
                dev_proofs[dev].add((h_hex, pid))

        elif action == "mutate_keys":
            # Toggle C in/out of this device's config (always keeping dev itself in its set)
            candidate = (
                frozenset({"a", "b", "c"})
                if dev_cfg[dev] == frozenset({"a", "b"})
                else frozenset({"a", "b"})
            )
            if dev in candidate:
                dev_cfg[dev] = candidate
                _apply_cfg(dev, candidate)

        elif action == "wipe_cache":
            cache_dir = _outer_cache(repos[dev])
            if cache_dir.exists():
                if rng.random() < 0.7:
                    shutil.rmtree(cache_dir)
                else:
                    (cache_dir / "config").write_text("<<<corrupt", encoding="utf-8")

        elif action == "epull":
            pr = epull(repos[dev], Config.from_repo(repos[dev]), strict=False, ots_backend=backend)
            if pr.work_status == "diverged":
                git(dirs[dev], "merge", "--no-edit", REMOTE_WORK_REF)
            # If dev had no baseline yet (fresh), it initialized to dev_cfg[dev].
            # If remote switched base.age since dev's baseline, dev's baseline advanced to dev_cfg[dev].
            # Otherwise (same base.age), dev's baseline MUST remain unchanged!
            if dev_baseline_set[dev] is None:
                dev_baseline_set[dev] = dev_cfg[dev]

        elif action == "epush_delta":
            has_local_drift = (
                dev_baseline_set[dev] is not None
                and dev_cfg[dev] != dev_baseline_set[dev]
            )
            try:
                res = epush(repos[dev], Config.from_repo(repos[dev]))
            except ConflictError as exc:
                # Invariant 2: rejected epush mutates neither remote nor local tracking refs!
                assert exc.exit_code == 4
                assert git(bare_git_repo, "rev-parse", "refs/heads/main") == outer_before
                assert repos[dev].resolve_ref(REMOTE_WORK_REF) == rw_before
                assert repos[dev].resolve_ref(REMOTE_RECORDS_REF) == rr_before
            else:
                # Invariant 1: delta MUST NEVER succeed when local config drifted from baseline!
                assert not has_local_drift, f"step {step}: delta succeeded despite local key drift!"
                if not res.nothing_to_push:
                    remote_work_oid = res.work_oid
                    remote_proofs |= _proof_keys(repos[dev])
                    remote_chain_set = remote_chain_set & dev_cfg[dev]

        elif action == "epush_full":
            try:
                res = epush(repos[dev], Config.from_repo(repos[dev]), full=True)
            except ConflictError as exc:
                assert exc.exit_code == 4
                assert git(bare_git_repo, "rev-parse", "refs/heads/main") == outer_before
            else:
                assert res.mode == "full"
                remote_work_oid = res.work_oid
                remote_proofs |= _proof_keys(repos[dev])
                remote_base_set = dev_cfg[dev]
                remote_chain_set = remote_base_set
                dev_baseline_set[dev] = remote_base_set
                # Align all devices in the new recipient set before they pull the new base.age
                for other in names:
                    if other != dev:
                        dev_cfg[other] = remote_base_set
                        _apply_cfg(other, remote_base_set)
                        if other in remote_base_set:
                            pr_o = epull(
                                repos[other],
                                Config.from_repo(repos[other]),
                                strict=False,
                                ots_backend=backend,
                            )
                            if pr_o.work_status == "diverged":
                                git(dirs[other], "merge", "--no-edit", REMOTE_WORK_REF)
                            dev_baseline_set[other] = remote_base_set
                        else:
                            dev_baseline_set[other] = None

        # Invariant 4 (every step, every device): G-Set formal proof monotonicity
        for n in names:
            actual = _proof_keys(repos[n])
            assert dev_proofs[n].issubset(actual), f"step {step}: proofs shrunk on {n}"
            dev_proofs[n] = actual

        if step in (10, 20):
            _assert_all_recovery_invariants(f"s{seed}_{step}")

    # Final full recovery & unauthorized-exclusion invariant check (Invariant 3)
    _assert_all_recovery_invariants(f"s{seed}_final")
