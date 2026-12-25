"""Sync Matrix Table B — `epush` keys x durable baseline x cache x recovery (B01-B20)."""

from __future__ import annotations

from pathlib import Path

import pytest
from conftest import (
    commit_file,
    git,
    init_repo,
    make_age_keypair,
    unlink_force,
    write_config,
)

from fossils.config import Config
from fossils.git import ConflictError, Repo, VerificationError, rmtree_force
from fossils.sync import REMOTE_RECIPIENTS_REF, epull, epush


def _outer_cache(repo: Repo) -> Path:
    return repo.common_dir / "fossils" / "outer_cache.git"


def _fresh_recover(
    base_dir: Path,
    label: str,
    vault: Path,
    identity: Path,
    expected_bytes: bytes,
) -> None:
    fresh = init_repo(base_dir / f"fresh_{label}")
    write_config(
        fresh,
        work_branch="main",
        remote=vault,
        remote_branch="main",
        age_identities=[identity],
    )
    res = epull(Repo.open(fresh), Config.from_repo(Repo.open(fresh)), strict=True)
    assert res.work_status == "checked_out"
    assert (fresh / "doc.md").read_bytes() == expected_bytes


def test_b01_b02_b03_unchanged_keys_across_warm_deleted_and_missing_blob_cache(
    tmp_path: Path,
    bare_git_repo: Path,
) -> None:
    _, id_a = make_age_keypair(tmp_path, "a.key")
    pub_b, id_b = make_age_keypair(tmp_path, "b.key")

    dev_a = init_repo(tmp_path / "dev_a")
    write_config(
        dev_a,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[id_a],
        age_recipients=[pub_b],
    )
    commit_file(dev_a, "doc.md", b"v1\n", "v1")
    repo_a = Repo.open(dev_a)
    r0 = epush(repo_a, Config.from_repo(repo_a))
    assert r0.mode == "full"

    # B01: warm cache + matching baseline + unchanged keys -> delta succeeds
    commit_file(dev_a, "doc.md", b"v2\n", "v2")
    r1 = epush(repo_a, Config.from_repo(repo_a))
    assert r1.mode == "delta"

    # B02: delete cache + epull --strict (same base.age) + unchanged keys -> delta succeeds
    rmtree_force(_outer_cache(repo_a))
    epull(repo_a, Config.from_repo(repo_a), strict=True)
    commit_file(dev_a, "doc.md", b"v3\n", "v3")
    r2 = epush(repo_a, Config.from_repo(repo_a))
    assert r2.mode == "delta"

    # B03: corrupt cache (delete loose base.age blob) + unchanged keys -> auto-heals & delta succeeds
    assert r2.outer_commit is not None
    base_oid = git(_outer_cache(repo_a), "rev-parse", f"{r2.outer_commit}:base.age")
    loose = _outer_cache(repo_a) / "objects" / base_oid[:2] / base_oid[2:]
    assert loose.is_file()
    unlink_force(loose)
    commit_file(dev_a, "doc.md", b"v4\n", "v4")
    r3 = epush(repo_a, Config.from_repo(repo_a))
    assert r3.mode == "delta"

    _fresh_recover(tmp_path, "a", bare_git_repo, id_a, b"v4\n")
    _fresh_recover(tmp_path, "b", bare_git_repo, id_b, b"v4\n")


@pytest.mark.parametrize(
    ("case_id", "mutation", "wipe_cache"),
    [
        ("B04", "add_c", False),
        ("B05", "add_c", True),
        ("B07", "remove_b", False),
        ("B08", "remove_b", True),
        ("B09", "rotate_a", False),
        ("B10", "rotate_a", True),
    ],
    ids=["B04", "B05", "B07", "B08", "B09", "B10"],
)
def test_b04_b05_b07_b08_b09_b10_key_changes_blocked_before_and_after_cache_wipe(
    case_id: str,
    mutation: str,
    wipe_cache: bool,
    tmp_path: Path,
    bare_git_repo: Path,
) -> None:
    _, id_a = make_age_keypair(tmp_path, f"{case_id}_a.key")
    pub_b, id_b = make_age_keypair(tmp_path, f"{case_id}_b.key")
    pub_c, id_c = make_age_keypair(tmp_path, f"{case_id}_c.key")
    _, id_a2 = make_age_keypair(tmp_path, f"{case_id}_a2.key")

    dev_a = init_repo(tmp_path / f"dev_{case_id}")
    write_config(
        dev_a,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[id_a],
        age_recipients=[pub_b],
    )
    commit_file(dev_a, "doc.md", b"v1\n", "v1")
    repo_a = Repo.open(dev_a)
    epush(repo_a, Config.from_repo(repo_a))
    outer_before = git(bare_git_repo, "rev-parse", "refs/heads/main")

    commit_file(dev_a, "doc.md", b"v2\n", "v2")
    if mutation == "add_c":
        write_config(
            dev_a,
            work_branch="main",
            remote=bare_git_repo,
            remote_branch="main",
            age_identities=[id_a],
            age_recipients=[pub_b, pub_c],
        )
    elif mutation == "remove_b":
        write_config(
            dev_a,
            work_branch="main",
            remote=bare_git_repo,
            remote_branch="main",
            age_identities=[id_a],
            age_recipients=[],
        )
    else:
        # Dual-key in-place rotation so epull can still decrypt old base when wipe_cache=True.
        id_a.write_text(
            id_a.read_text(encoding="utf-8") + id_a2.read_text(encoding="utf-8"),
            encoding="utf-8",
        )

    if wipe_cache:
        rmtree_force(_outer_cache(repo_a))
        pr = epull(repo_a, Config.from_repo(repo_a), strict=True)
        assert pr.work_status == "ahead"

    with pytest.raises(ConflictError, match="epush --full") as exc:
        epush(repo_a, Config.from_repo(repo_a))
    assert exc.value.exit_code == 4
    assert git(bare_git_repo, "rev-parse", "refs/heads/main") == outer_before

    # B16: --full heals and every intended recipient recovers independently (removed fails with exit 3)
    res_full = epush(repo_a, Config.from_repo(repo_a), full=True)
    assert res_full.mode == "full"
    _fresh_recover(tmp_path, f"{case_id}_a", bare_git_repo, id_a, b"v2\n")
    if mutation == "add_c":
        _fresh_recover(tmp_path, f"{case_id}_b", bare_git_repo, id_b, b"v2\n")
        _fresh_recover(tmp_path, f"{case_id}_c", bare_git_repo, id_c, b"v2\n")
    elif mutation == "remove_b":
        fresh_b = init_repo(tmp_path / f"fresh_{case_id}_b_removed")
        write_config(
            fresh_b,
            work_branch="main",
            remote=bare_git_repo,
            remote_branch="main",
            age_identities=[id_b],
        )
        with pytest.raises(VerificationError, match="age decryption failed") as exc_b:
            epull(Repo.open(fresh_b), Config.from_repo(Repo.open(fresh_b)), strict=True)
        assert exc_b.value.exit_code == 3
    else:
        _fresh_recover(tmp_path, f"{case_id}_a2", bare_git_repo, id_a2, b"v2\n")
        _fresh_recover(tmp_path, f"{case_id}_b", bare_git_repo, id_b, b"v2\n")


def test_b06_b11_tail_delta_epull_and_nothing_to_push_still_block_key_change(
    tmp_path: Path,
    bare_git_repo: Path,
) -> None:
    pub_a, id_a = make_age_keypair(tmp_path, "a.key")
    pub_b, id_b = make_age_keypair(tmp_path, "b.key")
    pub_c, _ = make_age_keypair(tmp_path, "c.key")

    dev_a = init_repo(tmp_path / "dev_a")
    write_config(
        dev_a,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[id_a],
        age_recipients=[pub_b],
    )
    commit_file(dev_a, "doc.md", b"v1\n", "v1")
    repo_a = Repo.open(dev_a)
    epush(repo_a, Config.from_repo(repo_a))

    # B pulls and appends a delta on the SAME base.age
    dev_b = init_repo(tmp_path / "dev_b")
    write_config(
        dev_b,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[id_b],
        age_recipients=[pub_a],
    )
    repo_b = Repo.open(dev_b)
    epull(repo_b, Config.from_repo(repo_b), strict=True)
    commit_file(dev_b, "doc.md", b"v2-from-b\n", "v2")
    epush(repo_b, Config.from_repo(repo_b))

    # A adds C, runs tail-delta epull (same base.age) -> B11 (even with NO new local commit!) & B06 MUST reject!
    write_config(
        dev_a,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[id_a],
        age_recipients=[pub_b, pub_c],
    )
    epull(repo_a, Config.from_repo(repo_a), strict=True)
    outer_before = git(bare_git_repo, "rev-parse", "refs/heads/main")

    # B11: no new commits, but recipients changed -> must NOT return nothing_to_push!
    with pytest.raises(ConflictError, match="epush --full") as exc_nop:
        epush(repo_a, Config.from_repo(repo_a))
    assert exc_nop.value.exit_code == 4

    # B06: new commit after tail-delta epull -> still rejected
    commit_file(dev_a, "doc.md", b"v3-from-a\n", "v3")
    with pytest.raises(ConflictError, match="epush --full") as exc_tail:
        epush(repo_a, Config.from_repo(repo_a))
    assert exc_tail.value.exit_code == 4
    assert git(bare_git_repo, "rev-parse", "refs/heads/main") == outer_before


@pytest.mark.parametrize(
    ("case_id", "corrupt_mode", "wipe_cache"),
    [
        ("B12", "missing", False),
        ("B13", "missing", True),
        ("B14_bad_text", "bad_text", True),
        ("B14_non_blob", "non_blob", False),
        ("B15", "stale_base_oid", False),
    ],
    ids=["B12", "B13", "B14_bad_text", "B14_non_blob", "B15"],
)
def test_b12_b13_b14_b15_unknown_or_corrupt_baseline_strictly_fail_closed(
    case_id: str,
    corrupt_mode: str,
    wipe_cache: bool,
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    _, id_a = age_keypair
    dev_a = init_repo(tmp_path / f"dev_{case_id}")
    write_config(
        dev_a,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[id_a],
    )
    c1 = commit_file(dev_a, "doc.md", b"v1\n", "v1")
    repo_a = Repo.open(dev_a)
    epush(repo_a, Config.from_repo(repo_a))
    outer_before = git(bare_git_repo, "rev-parse", "refs/heads/main")

    cur_ref = repo_a.resolve_ref(REMOTE_RECIPIENTS_REF)
    assert cur_ref is not None
    if corrupt_mode == "missing":
        repo_a.update_refs_atomic([(REMOTE_RECIPIENTS_REF, None, cur_ref)])
    elif corrupt_mode == "bad_text":
        bad = repo_a.hash_object_write(b"not-valid-baseline\n")
        repo_a.update_refs_atomic([(REMOTE_RECIPIENTS_REF, bad, cur_ref)])
    elif corrupt_mode == "non_blob":
        # Point REMOTE_RECIPIENTS_REF at a commit OID instead of a blob
        repo_a.update_refs_atomic([(REMOTE_RECIPIENTS_REF, c1, cur_ref)])
    elif corrupt_mode == "stale_base_oid":
        fake = repo_a.hash_object_write(f"{'0' * 40} {'a' * 64}\n".encode("ascii"))
        repo_a.update_refs_atomic([(REMOTE_RECIPIENTS_REF, fake, cur_ref)])

    if wipe_cache:
        rmtree_force(_outer_cache(repo_a))
        epull(repo_a, Config.from_repo(repo_a), strict=True)

    commit_file(dev_a, "doc.md", b"v2\n", "v2")
    with pytest.raises(ConflictError, match="epush --full") as exc:
        epush(repo_a, Config.from_repo(repo_a))
    assert exc.value.exit_code == 4
    assert git(bare_git_repo, "rev-parse", "refs/heads/main") == outer_before

    # --full heals and restores normal delta operation
    epush(repo_a, Config.from_repo(repo_a), full=True)
    commit_file(dev_a, "doc.md", b"v3\n", "v3")
    assert epush(repo_a, Config.from_repo(repo_a)).mode == "delta"


def test_b17_recipient_only_writer(
    tmp_path: Path,
    bare_git_repo: Path,
) -> None:
    pub_a, id_a = make_age_keypair(tmp_path, "a.key")
    pub_b, id_b = make_age_keypair(tmp_path, "b.key")
    pub_c, _ = make_age_keypair(tmp_path, "c.key")

    writer = init_repo(tmp_path / "writer")
    write_config(
        writer,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_recipients=[pub_a, pub_b],
    )
    commit_file(writer, "doc.md", b"v1\n", "v1")
    repo_w = Repo.open(writer)
    assert epush(repo_w, Config.from_repo(repo_w)).mode == "full"

    commit_file(writer, "doc.md", b"v2\n", "v2")
    assert epush(repo_w, Config.from_repo(repo_w)).mode == "delta"

    # Adding C blocks delta until --full
    write_config(
        writer,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_recipients=[pub_a, pub_b, pub_c],
    )
    commit_file(writer, "doc.md", b"v3\n", "v3")
    with pytest.raises(ConflictError, match="epush --full") as exc:
        epush(repo_w, Config.from_repo(repo_w))
    assert exc.value.exit_code == 4

    _fresh_recover(tmp_path, "a", bare_git_repo, id_a, b"v2\n")
    _fresh_recover(tmp_path, "b", bare_git_repo, id_b, b"v2\n")


def test_b18_b19_b20_multi_device_fresh_pull_partial_identity_and_new_base_transition(
    tmp_path: Path,
    bare_git_repo: Path,
) -> None:
    pub_a, id_a = make_age_keypair(tmp_path, "a.key")
    pub_b, id_b = make_age_keypair(tmp_path, "b.key")
    pub_c, id_c = make_age_keypair(tmp_path, "c.key")

    dev_a = init_repo(tmp_path / "dev_a")
    write_config(
        dev_a,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[id_a],
        age_recipients=[pub_b],
    )
    commit_file(dev_a, "doc.md", b"v1\n", "v1")
    repo_a = Repo.open(dev_a)
    epush(repo_a, Config.from_repo(repo_a))

    # B18: Fresh Device B with aligned config pulls and pushes delta cleanly (no ping-pong --full)
    dev_b = init_repo(tmp_path / "dev_b")
    write_config(
        dev_b,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[id_b],
        age_recipients=[pub_a],
    )
    repo_b = Repo.open(dev_b)
    epull(repo_b, Config.from_repo(repo_b), strict=True)
    commit_file(dev_b, "doc.md", b"v2-from-b\n", "v2")
    assert epush(repo_b, Config.from_repo(repo_b)).mode == "delta"

    # B19: Partial-identity Device B2 pulls with age_recipients=[] (omitting pub_a) ->
    # epull warns (recipients_mismatch=True) and stores sealed authoritative {A, B};
    # misaligned delta is rejected (exit 4), aligning pub_a allows delta without --full,
    # and adding unaligned pub_c is rejected (exit 4).
    dev_b2 = init_repo(tmp_path / "dev_b2")
    write_config(
        dev_b2,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[id_b],
        age_recipients=[],
    )
    repo_b2 = Repo.open(dev_b2)
    pr_b2 = epull(repo_b2, Config.from_repo(repo_b2), strict=True)
    assert pr_b2.recipients_mismatch is True
    commit_file(dev_b2, "doc.md", b"v3-b2\n", "v3")
    with pytest.raises(ConflictError, match="epush --full") as exc_b19_mis:
        epush(repo_b2, Config.from_repo(repo_b2))
    assert exc_b19_mis.value.exit_code == 4

    write_config(
        dev_b2,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[id_b],
        age_recipients=[pub_a],
    )
    assert epush(repo_b2, Config.from_repo(repo_b2)).mode == "delta"

    write_config(
        dev_b2,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[id_b],
        age_recipients=[pub_a, pub_c],
    )
    with pytest.raises(ConflictError, match="epush --full") as exc_b19_expand:
        epush(repo_b2, Config.from_repo(repo_b2))
    assert exc_b19_expand.value.exit_code == 4

    # B20: A pulls B2's delta, adds C, pushes --full (new base B2) -> B updates config, pulls B2, pushes delta -> C restores!
    epull(repo_a, Config.from_repo(repo_a), strict=True)
    write_config(
        dev_a,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[id_a],
        age_recipients=[pub_b, pub_c],
    )
    epush(repo_a, Config.from_repo(repo_a), full=True)

    write_config(
        dev_b,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[id_b],
        age_recipients=[pub_a, pub_c],
    )
    epull(repo_b, Config.from_repo(repo_b), strict=True)
    commit_file(dev_b, "doc.md", b"v3-on-b2\n", "v3")
    assert epush(repo_b, Config.from_repo(repo_b)).mode == "delta"
    _fresh_recover(tmp_path, "c_after_b2", bare_git_repo, id_c, b"v3-on-b2\n")
