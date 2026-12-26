"""Sync Matrix Table C — `epush` full 60-cell work x records topology Cartesian product (C01-C20)."""

from __future__ import annotations

import shutil
from dataclasses import dataclass
from pathlib import Path

import pytest
from conftest import (
    commit_file,
    git,
    init_repo,
    make_age_keypair,
    write_config,
)

from fossils.config import Config
from fossils.git import ConflictError, Repo
from fossils.records import RECORDS_REF
from fossils.sync import REMOTE_RECORDS_REF, REMOTE_WORK_REF, epull, epush

_WORK_RELS = ("synced", "ahead", "behind", "diverged")
_RECORDS_RELS = ("synced", "ahead", "behind", "local_absent", "diverged")
_MODES = ("delta", "full", "force")


def _expected_outcome(mode: str, work_rel: str, records_rel: str) -> tuple[str, bool, bool]:
    """Return `(outcome, nothing_to_push, records_untouched)` for any of the 60 Table C cells."""
    if mode == "delta":
        if work_rel in ("behind", "diverged") or records_rel == "diverged":
            return ("conflict", False, False)
        records_untouched = records_rel in ("behind", "local_absent")
        push_work = work_rel == "ahead"
        push_records = (not records_untouched) and (records_rel == "ahead")
        if not push_work and not push_records:
            return ("noop", True, records_untouched)
        return ("push_delta", False, records_untouched)

    # --full and --full --force NEVER allow missing/unmerged/diverged remote records.
    if records_rel in ("behind", "local_absent", "diverged"):
        return ("conflict", False, False)
    if mode == "full" and work_rel in ("behind", "diverged"):
        return ("conflict", False, False)
    return ("push_full", False, False)


def _commit_empty_records_child(repo: Repo, parent: str | None, msg: str) -> str:
    empty_tree = repo.empty_tree_oid()
    parents = [parent] if parent is not None else []
    return repo.commit_tree(empty_tree, parents, msg)


_ALL_60_CASES = [
    pytest.param(mode, work_rel, records_rel, id=f"C_{mode}_{work_rel}_{records_rel}")
    for mode in _MODES
    for work_rel in _WORK_RELS
    for records_rel in _RECORDS_RELS
]


@dataclass(frozen=True)
class _TableCBaseline:
    """Pre-built Table C baseline repo + bare remote copied per cell for isolation."""

    dev_dir: Path
    vault_dir: Path
    identity_path: Path
    w0: str
    w1: str
    r0: str
    r1: str
    outer_before: str


@pytest.fixture(scope="module")
def _table_c_baseline(tmp_path_factory: pytest.TempPathFactory) -> _TableCBaseline:
    """Build the common `(w0 -> w1, r0 -> r1)` + initial `epush --full` baseline once per worker."""
    root = tmp_path_factory.mktemp("table-c-baseline")
    vault = root / "remote.git"
    vault.mkdir()
    git(vault, "init", "--bare")
    _, identity = make_age_keypair(root)
    dev = init_repo(root / "dev")
    write_config(
        dev,
        work_branch="main",
        remote=vault,
        remote_branch="main",
        age_identities=[identity],
    )

    w0 = commit_file(dev, "doc.md", b"w0\n", "w0")
    w1 = commit_file(dev, "doc.md", b"w1\n", "w1")
    repo = Repo.open(dev)
    r0 = _commit_empty_records_child(repo, None, "r0")
    r1 = _commit_empty_records_child(repo, r0, "r1")
    repo.update_refs_atomic([(RECORDS_REF, r1, None)])
    epush(repo, Config.from_repo(repo), full=True)

    outer_before = git(vault, "rev-parse", "refs/heads/main")
    assert repo.resolve_ref(REMOTE_WORK_REF) == w1
    assert repo.resolve_ref(REMOTE_RECORDS_REF) == r1
    return _TableCBaseline(
        dev_dir=dev,
        vault_dir=vault,
        identity_path=identity,
        w0=w0,
        w1=w1,
        r0=r0,
        r1=r1,
        outer_before=outer_before,
    )


@pytest.mark.parametrize(("mode", "work_rel", "records_rel"), _ALL_60_CASES)
def test_table_c_epush_60_topology_cells(
    mode: str,
    work_rel: str,
    records_rel: str,
    tmp_path: Path,
    _table_c_baseline: _TableCBaseline,
) -> None:
    """Verify all 4 x 5 x 3 = 60 Table C work x records x mode combinations."""
    base = _table_c_baseline
    bare_git_repo = tmp_path / "remote.git"
    dev = tmp_path / "dev"
    identity = tmp_path / "age.key"
    shutil.copytree(base.vault_dir, bare_git_repo)
    shutil.copytree(base.dev_dir, dev)
    shutil.copy2(base.identity_path, identity)
    write_config(
        dev,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )

    repo = Repo.open(dev)
    w0, w1, r0, r1, outer_before = base.w0, base.w1, base.r0, base.r1, base.outer_before

    # Shape local work_branch relative to remote/work (w1)
    if work_rel == "ahead":
        local_work = commit_file(dev, "doc.md", b"w2-ahead\n", "w2")
    elif work_rel == "behind":
        git(dev, "reset", "--hard", w0)
        local_work = w0
    elif work_rel == "diverged":
        git(dev, "reset", "--hard", w0)
        local_work = commit_file(dev, "doc.md", b"w-diverged\n", "w-div")
    else:
        local_work = w1

    # Shape local refs/fossils/records relative to remote/records (r1)
    if records_rel == "ahead":
        local_rec: str | None = _commit_empty_records_child(repo, r1, "r2-ahead")
        repo.update_refs_atomic([(RECORDS_REF, local_rec, r1)])
    elif records_rel == "behind":
        local_rec = r0
        repo.update_refs_atomic([(RECORDS_REF, r0, r1)])
    elif records_rel == "local_absent":
        local_rec = None
        repo.update_refs_atomic([(RECORDS_REF, None, r1)])
    elif records_rel == "diverged":
        local_rec = _commit_empty_records_child(repo, r0, "r-diverged")
        repo.update_refs_atomic([(RECORDS_REF, local_rec, r1)])
    else:
        local_rec = r1

    outcome, want_noop, want_untouched = _expected_outcome(mode, work_rel, records_rel)
    push_kwargs = {
        "delta": mode == "delta",
        "full": mode in ("full", "force"),
        "force": mode == "force",
    }

    if outcome == "conflict":
        with pytest.raises(ConflictError) as exc:
            epush(repo, Config.from_repo(repo), **push_kwargs)
        assert exc.value.exit_code == 4
        assert git(bare_git_repo, "rev-parse", "refs/heads/main") == outer_before
        assert repo.resolve_ref(REMOTE_WORK_REF) == w1
        assert repo.resolve_ref(REMOTE_RECORDS_REF) == r1
        return

    res = epush(repo, Config.from_repo(repo), **push_kwargs)
    assert res.nothing_to_push is want_noop
    assert res.records_untouched is want_untouched

    if outcome == "noop":
        assert res.outer_commit is None
        assert git(bare_git_repo, "rev-parse", "refs/heads/main") == outer_before
        assert repo.resolve_ref(REMOTE_RECORDS_REF) == r1
        return

    assert res.outer_commit is not None
    assert git(bare_git_repo, "rev-parse", "refs/heads/main") == res.outer_commit
    expected_remote_records = r1 if want_untouched else local_rec
    assert repo.resolve_ref(REMOTE_WORK_REF) == local_work
    assert repo.resolve_ref(REMOTE_RECORDS_REF) == expected_remote_records

    if outcome == "push_full":
        assert res.mode == "full"
        assert res.package_name == "base.age"
        assert git(bare_git_repo, "ls-tree", "-r", "--name-only", "refs/heads/main").splitlines() == [
            "base.age"
        ]
    else:
        assert res.mode == "delta"
        assert res.package_name == "delta/000001.age"

    # Independent fresh empty-repo recovery must reproduce exact work & records OIDs.
    fresh = init_repo(tmp_path / "fresh")
    write_config(
        fresh,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )
    fresh_repo = Repo.open(fresh)
    epull(fresh_repo, Config.from_repo(fresh_repo), strict=True)
    assert fresh_repo.resolve_ref("refs/heads/main") == local_work
    assert fresh_repo.resolve_ref(RECORDS_REF) == expected_remote_records
