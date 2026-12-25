"""Sync Matrix Table J — Compound errors & deterministic guard precedence (J01-J06)."""

from __future__ import annotations

from pathlib import Path

import pytest
from conftest import (
    FakeOtsBackend,
    admit_commit_for_test,
    commit_file,
    git,
    init_repo,
    make_age_keypair,
    unlink_force,
    write_config,
)

from fossils.config import Config
from fossils.git import ConfigError, ConflictError, Repo, VerificationError, rmtree_force
from fossils.records import RECORDS_REF
from fossils.sync import REMOTE_RECIPIENTS_REF, epull, epush

_LFS_POINTER = (
    b"version https://git-lfs.github.com/spec/v1\n"
    b"oid sha256:4d7a214614ab2935c943f9e0ff69d22eadbb8f32b1258daaa5e2ca24d17e2393\n"
    b"size 65536\n"
)


def _outer_cache(repo: Repo) -> Path:
    return repo.common_dir / "fossils" / "outer_cache.git"


def test_j01_shallow_and_lfs_pointer_shallow_wins(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    """J01: Shallow clone + Git LFS pointer -> ConfigError(2) for shallow before LFS VerificationError(3)."""
    _, identity = age_keypair
    src = init_repo(tmp_path / "src")
    commit_file(src, "doc.md", b"v1\n", "v1")
    commit_file(src, "asset.bin", _LFS_POINTER, "add lfs")

    shallow = tmp_path / "shallow"
    git(tmp_path, "clone", "--depth=1", src.as_uri(), str(shallow))
    write_config(
        shallow,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )
    repo = Repo.open(shallow)
    with pytest.raises(ConfigError, match="shallow") as exc:
        epush(repo, Config.from_repo(repo))
    assert exc.value.exit_code == 2
    assert git(bare_git_repo, "for-each-ref") == ""


def test_j02_j03_missing_or_corrupt_cache_plus_changed_recipients(
    tmp_path: Path,
    bare_git_repo: Path,
) -> None:
    """J02 & J03: Missing cache or missing loose blob + changed recipients -> ConflictError(4), remote untouched."""
    _, id_a = make_age_keypair(tmp_path, "a.key")
    pub_b, _ = make_age_keypair(tmp_path, "b.key")

    dev_a = init_repo(tmp_path / "a")
    write_config(dev_a, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[id_a])
    commit_file(dev_a, "doc.md", b"v1\n", "v1")
    ra = Repo.open(dev_a)
    r1 = epush(ra, Config.from_repo(ra))
    assert r1.outer_commit is not None
    outer_before = git(bare_git_repo, "rev-parse", "refs/heads/main")
    baseline_before = ra.resolve_ref(REMOTE_RECIPIENTS_REF)

    # J03: delete loose base.age blob in outer_cache.git AND add recipient B -> auto-heal then baseline blocks delta!
    base_oid = git(_outer_cache(ra), "rev-parse", f"{r1.outer_commit}:base.age")
    unlink_force(_outer_cache(ra) / "objects" / base_oid[:2] / base_oid[2:])
    write_config(dev_a, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[id_a], age_recipients=[pub_b])
    commit_file(dev_a, "doc.md", b"v2\n", "v2")
    with pytest.raises(ConflictError, match="epush --full") as exc_j03:
        epush(ra, Config.from_repo(ra))
    assert exc_j03.value.exit_code == 4
    assert git(bare_git_repo, "rev-parse", "refs/heads/main") == outer_before
    assert ra.resolve_ref(REMOTE_RECIPIENTS_REF) == baseline_before

    # J02: delete entire outer_cache.git AND recipients changed -> demands epull first (exit 4), remote & baseline untouched
    rmtree_force(_outer_cache(ra))
    with pytest.raises(ConflictError, match="run epull first") as exc_j02:
        epush(ra, Config.from_repo(ra))
    assert exc_j02.value.exit_code == 4
    assert git(bare_git_repo, "rev-parse", "refs/heads/main") == outer_before
    assert ra.resolve_ref(REMOTE_RECIPIENTS_REF) == baseline_before


def test_j04_epull_strict_dirty_worktree_and_untrusted_records_precedence(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
    ssh_ed25519_key: Path,
) -> None:
    """J04: Dirty worktree + untrusted_pending records under --strict -> VerificationError(3) wins over ConflictError(4)."""
    _, identity = age_keypair
    backend = FakeOtsBackend(confirmed=True)

    dev_a = init_repo(tmp_path / "a")
    write_config(dev_a, signing_key=ssh_ed25519_key, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[identity])
    c1 = commit_file(dev_a, "doc.md", b"v1\n", "v1")
    admit_commit_for_test(dev_a, c1, ssh_ed25519_key, backend, block_height=888001)
    epush(Repo.open(dev_a), Config.from_repo(Repo.open(dev_a)))

    dev_b = init_repo(tmp_path / "b")
    (dev_b / "dirty.txt").write_bytes(b"unsaved\n")
    write_config(dev_b, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[identity])
    rb = Repo.open(dev_b)
    with pytest.raises(VerificationError, match="untrusted signing key") as exc:
        epull(rb, Config.from_repo(rb), strict=True, ots_backend=backend)
    assert exc.value.exit_code == 3
    assert rb.resolve_ref(RECORDS_REF) is None
    assert (dev_b / "dirty.txt").read_bytes() == b"unsaved\n"


def test_j05_missing_config_checked_before_unreachable_remote(
    tmp_path: Path,
    age_keypair: tuple[str, Path],
) -> None:
    """J05: Missing local config + unreachable remote -> ConfigError(2) before network call."""
    _, identity = age_keypair
    unreachable = tmp_path / "definitely_missing_remote.git"

    dev = init_repo(tmp_path / "dev")
    commit_file(dev, "doc.md", b"v1\n", "v1")
    write_config(dev, work_branch=None, remote=unreachable, remote_branch="main", age_identities=[identity])
    repo = Repo.open(dev)
    with pytest.raises(ConfigError) as exc_push:
        epush(repo, Config.from_repo(repo))
    assert exc_push.value.exit_code == 2
    with pytest.raises(ConfigError) as exc_pull:
        epull(repo, Config.from_repo(repo))
    assert exc_pull.value.exit_code == 2


def test_j06_remote_advanced_and_corrupted_baseline_precedence(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    """J06: Remote advanced + corrupted local baseline -> epush asks epull first, then STILL rejects delta until --full."""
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
    commit_file(dev_b, "doc.md", b"v2-from-b\n", "v2")
    epush(rb, Config.from_repo(rb))
    outer_after_b = git(bare_git_repo, "rev-parse", "refs/heads/main")

    # Corrupt A's local baseline while remote has already advanced
    cur_ref = ra.resolve_ref(REMOTE_RECIPIENTS_REF)
    assert cur_ref is not None
    bad_blob = ra.hash_object_write(b"corrupted-baseline\n")
    ra.update_refs_atomic([(REMOTE_RECIPIENTS_REF, bad_blob, cur_ref)])

    # First epush hits stale remote/cache guard ("run epull first")
    with pytest.raises(ConflictError, match="run epull first") as exc1:
        epush(ra, Config.from_repo(ra))
    assert exc1.value.exit_code == 4

    # After epull (which refuses to heal corrupted baseline), epush delta STILL fails closed until --full!
    epull(ra, Config.from_repo(ra), strict=True)
    commit_file(dev_a, "doc.md", b"v3-from-a\n", "v3")
    with pytest.raises(ConflictError, match="epush --full") as exc2:
        epush(ra, Config.from_repo(ra))
    assert exc2.value.exit_code == 4
    assert git(bare_git_repo, "rev-parse", "refs/heads/main") == outer_after_b

    assert epush(ra, Config.from_repo(ra), full=True).mode == "full"
