"""Sync Matrix Table A — `epush` pre-flight guards, config, and mode legality (A01-A16)."""

from __future__ import annotations

from pathlib import Path

import pytest
from conftest import (
    commit_file,
    git,
    init_repo,
    write_config,
)

from fossils.config import Config
from fossils.git import ConfigError, ConflictError, Repo, TreeEntry, VerificationError, WorkRepo, rmtree_force
from fossils.records import RECORDS_REF, ensure_records_root
from fossils.sync import (
    REMOTE_RECIPIENTS_REF,
    REMOTE_RECORDS_REF,
    REMOTE_WORK_REF,
    SYNCED_HEAD_REF,
    epull,
    epush,
)

_LFS_POINTER = (
    b"version https://git-lfs.github.com/spec/v1\n"
    b"oid sha256:4d7a214614ab2935c943f9e0ff69d22eadbb8f32b1258daaa5e2ca24d17e2393\n"
    b"size 65536\n"
)


def _outer_cache(repo: Repo) -> Path:
    return repo.common_dir / "fossils" / "outer_cache.git"


@pytest.mark.parametrize(
    ("case_id", "kwargs"),
    [
        ("A01", {"full": True, "delta": True}),
        ("A02", {"force": True}),
    ],
    ids=["A01", "A02"],
)
def test_a01_a02_invalid_flag_combinations(
    case_id: str,
    kwargs: dict[str, bool],
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    _, identity = age_keypair
    dev = init_repo(tmp_path / f"dev_{case_id}")
    write_config(
        dev,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )
    commit_file(dev, "doc.md", b"v1\n", "v1")
    repo = Repo.open(dev)
    with pytest.raises(ConfigError) as exc:
        epush(repo, Config.from_repo(repo), **kwargs)
    assert exc.value.exit_code == 2


@pytest.mark.parametrize(
    ("case_id", "cfg_kwargs"),
    [
        ("A03_no_work_branch", {"work_branch": None, "remote": "REMOTE", "remote_branch": "main"}),
        ("A03_no_remote", {"work_branch": "main", "remote": None, "remote_branch": "main"}),
        ("A03_no_remote_branch", {"work_branch": "main", "remote": "REMOTE", "remote_branch": None}),
        ("A04_no_keys", {"work_branch": "main", "remote": "REMOTE", "remote_branch": "main", "keys": "none"}),
        ("A04_missing_key_file", {"work_branch": "main", "remote": "REMOTE", "remote_branch": "main", "keys": "missing"}),
    ],
    ids=["A03_no_work_branch", "A03_no_remote", "A03_no_remote_branch", "A04_no_keys", "A04_missing_key_file"],
)
def test_a03_a04_missing_config_or_keys(
    case_id: str,
    cfg_kwargs: dict[str, object],
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    _, identity = age_keypair
    dev = init_repo(tmp_path / case_id)
    commit_file(dev, "doc.md", b"v1\n", "v1")

    keys_mode = cfg_kwargs.get("keys", "valid")
    if keys_mode == "none":
        ids: list[Path] = []
    elif keys_mode == "missing":
        ids = [tmp_path / "does_not_exist.key"]
    else:
        ids = [identity]

    remote = bare_git_repo if cfg_kwargs["remote"] == "REMOTE" else None
    write_config(
        dev,
        work_branch=cfg_kwargs["work_branch"],  # type: ignore[arg-type]
        remote=remote,
        remote_branch=cfg_kwargs["remote_branch"],  # type: ignore[arg-type]
        age_identities=ids,
    )
    repo = Repo.open(dev)
    with pytest.raises(ConfigError) as exc:
        epush(repo, Config.from_repo(repo))
    assert exc.value.exit_code == 2


def test_a05_unborn_work_branch_rejected(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    _, identity = age_keypair
    dev = init_repo(tmp_path / "unborn")
    write_config(
        dev,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )
    repo = Repo.open(dev)
    with pytest.raises(ConfigError) as exc:
        epush(repo, Config.from_repo(repo))
    assert exc.value.exit_code == 2


def test_a06_shallow_repo_rejected(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    _, identity = age_keypair
    src = init_repo(tmp_path / "src")
    commit_file(src, "doc.md", b"v1\n", "v1")
    commit_file(src, "doc.md", b"v2\n", "v2")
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


def test_a07_split_fetch_push_url_rejected(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    _, identity = age_keypair
    other_bare = tmp_path / "other.git"
    other_bare.mkdir()
    git(other_bare, "init", "--bare")

    dev = init_repo(tmp_path / "dev")
    commit_file(dev, "doc.md", b"v1\n", "v1")
    git(dev, "remote", "add", "vault", str(bare_git_repo))
    git(dev, "remote", "set-url", "--push", "vault", str(other_bare))
    write_config(
        dev,
        work_branch="main",
        remote="vault",
        remote_branch="main",
        age_identities=[identity],
    )
    repo = Repo.open(dev)
    with pytest.raises(ConfigError) as exc:
        epush(repo, Config.from_repo(repo))
    assert exc.value.exit_code == 2
    assert git(bare_git_repo, "for-each-ref") == ""
    assert git(other_bare, "for-each-ref") == ""


def test_a08_a09_empty_remote_delta_rejected_and_auto_full_succeeds(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    _, identity = age_keypair
    dev = init_repo(tmp_path / "dev")
    c1 = commit_file(dev, "doc.md", b"v1\n", "v1")
    write_config(
        dev,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )
    repo = Repo.open(dev)

    # A08: --delta on empty remote fails with ConfigError (exit 2)
    with pytest.raises(ConfigError) as exc:
        epush(repo, Config.from_repo(repo), delta=True)
    assert exc.value.exit_code == 2
    assert git(bare_git_repo, "for-each-ref") == ""

    # A09: auto mode on empty remote runs full push and writes durable tracking + baseline refs
    res = epush(repo, Config.from_repo(repo))
    assert res.mode == "full"
    assert res.package_name == "base.age"
    assert repo.resolve_ref(RECORDS_REF) is not None
    assert repo.resolve_ref(REMOTE_WORK_REF) == c1
    assert repo.resolve_ref(REMOTE_RECORDS_REF) == repo.resolve_ref(RECORDS_REF)
    assert repo.resolve_ref(REMOTE_RECIPIENTS_REF) is not None


def test_a10_a11_missing_tracking_refs_or_stale_cache_blocks_all_modes(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    _, identity = age_keypair
    dev = init_repo(tmp_path / "dev")
    commit_file(dev, "doc.md", b"v1\n", "v1")
    write_config(
        dev,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )
    repo = Repo.open(dev)
    epush(repo, Config.from_repo(repo))
    outer_before = git(bare_git_repo, "rev-parse", "refs/heads/main")
    commit_file(dev, "doc.md", b"v2\n", "v2")

    # A10: delete remote/work while cache still exists -> ConflictError (exit 4)
    old_rw = repo.resolve_ref(REMOTE_WORK_REF)
    assert old_rw is not None
    repo.update_refs_atomic([(REMOTE_WORK_REF, None, old_rw)])
    for kwargs in ({}, {"delta": True}, {"full": True}):
        with pytest.raises(ConflictError) as exc:
            epush(repo, Config.from_repo(repo), **kwargs)
        assert exc.value.exit_code == 4
    repo.update_refs_atomic([(REMOTE_WORK_REF, old_rw, None)])

    # A11: delete outer_cache.git -> ConflictError (exit 4) even with --full --force
    rmtree_force(_outer_cache(repo))
    for kwargs in ({}, {"delta": True}, {"full": True}, {"full": True, "force": True}):
        with pytest.raises(ConflictError) as exc:
            epush(repo, Config.from_repo(repo), **kwargs)
        assert exc.value.exit_code == 4
    assert git(bare_git_repo, "rev-parse", "refs/heads/main") == outer_before


def test_a12_non_fossils_remote_branch_rejected(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    _, identity = age_keypair
    code = init_repo(tmp_path / "code")
    commit_file(code, "app.py", b"print('safe')\n", "init")
    git(code, "push", str(bare_git_repo), "HEAD:refs/heads/main")
    code_head = git(bare_git_repo, "rev-parse", "refs/heads/main")

    dev = init_repo(tmp_path / "dev")
    c1 = commit_file(dev, "notes.md", b"v1\n", "v1")
    write_config(
        dev,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )
    repo = Repo.open(dev)
    rec = ensure_records_root(repo)
    repo.update_refs_atomic([(REMOTE_WORK_REF, c1, None), (REMOTE_RECORDS_REF, rec, None)])
    cache_repo = Repo.init_bare(_outer_cache(repo))
    git(cache_repo.toplevel, "fetch", "--depth=1", str(bare_git_repo), f"refs/heads/main:{SYNCED_HEAD_REF}")

    for full_flag in (False, True):
        with pytest.raises(VerificationError, match="invalid outer encrypted branch layout") as exc:
            epush(repo, Config.from_repo(repo), full=full_flag)
        assert exc.value.exit_code == 3
    assert git(bare_git_repo, "rev-parse", "refs/heads/main") == code_head


def test_a13_a14_work_branch_change_blocks_delta_and_allows_full(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    _, identity = age_keypair
    dev = init_repo(tmp_path / "dev")
    commit_file(dev, "doc.md", b"v1\n", "v1")
    write_config(
        dev,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )
    repo = Repo.open(dev)
    epush(repo, Config.from_repo(repo))
    outer_before = git(bare_git_repo, "rev-parse", "refs/heads/main")

    git(dev, "checkout", "-b", "writing")
    commit_file(dev, "doc.md", b"v2-writing\n", "v2")
    write_config(
        dev,
        work_branch="writing",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )

    # A13: delta rejected on work_branch change
    with pytest.raises(ConflictError, match="work_branch changed") as exc:
        epush(repo, Config.from_repo(repo))
    assert exc.value.exit_code == 4
    assert git(bare_git_repo, "rev-parse", "refs/heads/main") == outer_before

    # A14: --full succeeds for descendant branch and recovers cleanly on fresh device
    res = epush(repo, Config.from_repo(repo), full=True)
    assert res.mode == "full"
    fresh = init_repo(tmp_path / "fresh")
    write_config(
        fresh,
        work_branch="writing",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )
    epull(Repo.open(fresh), Config.from_repo(Repo.open(fresh)), strict=True)
    assert (fresh / "doc.md").read_bytes() == b"v2-writing\n"


def test_a15_lfs_pointer_rejected_on_full_and_delta(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    _, identity = age_keypair
    # Full push with LFS pointer on empty remote must NOT create local refs/fossils/records!
    dev_full = init_repo(tmp_path / "dev_full")
    commit_file(dev_full, "big.bin", _LFS_POINTER, "lfs")
    write_config(
        dev_full,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="full-lfs",
        age_identities=[identity],
    )
    repo_full = Repo.open(dev_full)
    with pytest.raises(VerificationError, match="Git LFS") as exc_f:
        epush(repo_full, Config.from_repo(repo_full))
    assert exc_f.value.exit_code == 3
    assert git(bare_git_repo, "for-each-ref") == ""
    assert repo_full.resolve_ref(RECORDS_REF) is None

    # Delta push introducing LFS pointer
    dev_delta = init_repo(tmp_path / "dev_delta")
    commit_file(dev_delta, "doc.md", b"clean\n", "v1")
    write_config(
        dev_delta,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="delta-lfs",
        age_identities=[identity],
    )
    repo_d = Repo.open(dev_delta)
    epush(repo_d, Config.from_repo(repo_d))
    outer_before = git(bare_git_repo, "rev-parse", "refs/heads/delta-lfs")

    commit_file(dev_delta, "asset.bin", _LFS_POINTER, "add lfs")
    with pytest.raises(VerificationError, match="Git LFS") as exc_d:
        epush(repo_d, Config.from_repo(repo_d))
    assert exc_d.value.exit_code == 3
    assert git(bare_git_repo, "rev-parse", "refs/heads/delta-lfs") == outer_before

    # Cross-platform unsafe paths are rejected on both initial full push and delta push.
    # Build these commits via Git plumbing so Windows NTFS (ADS/reserved names) does not intercept them.
    dev_bad_path = init_repo(tmp_path / "dev_bad_path")
    write_config(
        dev_bad_path,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="full-bad-path",
        age_identities=[identity],
    )
    repo_bp = Repo.open(dev_bad_path)
    colon_blob = repo_bp.hash_object_write(b"colon\n")
    colon_tree = repo_bp.mktree([TreeEntry("100644", "blob", colon_blob, b"notes:2026.md")])
    colon_commit = repo_bp.commit_tree(colon_tree, [], "bad-path")
    repo_bp.update_refs_atomic([("refs/heads/main", colon_commit, None)])
    with pytest.raises(VerificationError, match="disallowed cross-platform character") as exc_bp:
        epush(repo_bp, Config.from_repo(repo_bp))
    assert exc_bp.value.exit_code == 3
    assert repo_bp.resolve_ref(RECORDS_REF) is None

    dev_delta_bad = init_repo(tmp_path / "dev_delta_bad")
    ok_oid = commit_file(dev_delta_bad, "ok.md", b"ok\n", "ok")
    write_config(
        dev_delta_bad,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="delta-bad-path",
        age_identities=[identity],
    )
    repo_db = Repo.open(dev_delta_bad)
    epush(repo_db, Config.from_repo(repo_db))
    outer_db_before = git(bare_git_repo, "rev-parse", "refs/heads/delta-bad-path")
    res_blob = repo_db.hash_object_write(b"reserved\n")
    sub_tree = repo_db.mktree([TreeEntry("100644", "blob", res_blob, b"CON.txt")])
    bad_tree = repo_db.mktree(
        [*repo_db.ls_tree(ok_oid), TreeEntry("040000", "tree", sub_tree, b"sub")]
    )
    bad_delta_commit = repo_db.commit_tree(bad_tree, [ok_oid], "bad-delta")
    repo_db.update_refs_atomic([("refs/heads/main", bad_delta_commit, ok_oid)])
    with pytest.raises(VerificationError, match="Windows reserved device name") as exc_db:
        epush(repo_db, Config.from_repo(repo_db))
    assert exc_db.value.exit_code == 3
    assert git(bare_git_repo, "rev-parse", "refs/heads/delta-bad-path") == outer_db_before


def test_a16_concurrent_remote_cas_and_local_bundle_race(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, identity = age_keypair
    dev_a = init_repo(tmp_path / "dev_a")
    commit_file(dev_a, "doc.md", b"v1\n", "v1")
    write_config(
        dev_a,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )
    repo_a = Repo.open(dev_a)
    epush(repo_a, Config.from_repo(repo_a))

    dev_b = init_repo(tmp_path / "dev_b")
    write_config(
        dev_b,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )
    repo_b = Repo.open(dev_b)
    epull(repo_b, Config.from_repo(repo_b), strict=True)

    # Part 1: Local work_ref moves during bundle_create -> bundle_list_heads mismatch -> ConflictError (4)
    commit_file(dev_a, "doc.md", b"v2a\n", "v2a")
    orig_bundle_create = WorkRepo.bundle_create
    moved = {"done": False}

    def _race_local_commit(self: WorkRepo, bundle_path: Path, args: list[str]) -> None:
        if not moved["done"]:
            moved["done"] = True
            commit_file(dev_a, "doc.md", b"v2a-raced\n", "raced")
        orig_bundle_create(self, bundle_path, args)

    monkeypatch.setattr(WorkRepo, "bundle_create", _race_local_commit)
    with pytest.raises(ConflictError, match="changed while creating bundle") as exc_race:
        epush(repo_a, Config.from_repo(repo_a))
    assert exc_race.value.exit_code == 4
    monkeypatch.undo()

    # Part 2: Remote advances via B right before A's push_ref -> --force-with-lease ConflictError (4)
    commit_file(dev_b, "b.md", b"from-b\n", "b1")
    orig_push = Repo.push_ref
    raced_remote = {"done": False}
    b_outer = {"oid": ""}

    def _race_remote_push(self: Repo, remote_url: str, refspec: str, **kwargs: object) -> None:
        if not raced_remote["done"]:
            raced_remote["done"] = True
            res_b = epush(repo_b, Config.from_repo(repo_b))
            b_outer["oid"] = res_b.outer_commit or ""
        orig_push(self, remote_url, refspec, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Repo, "push_ref", _race_remote_push)
    with pytest.raises(ConflictError) as exc_cas:
        epush(repo_a, Config.from_repo(repo_a))
    assert exc_cas.value.exit_code == 4
    monkeypatch.undo()
    assert git(bare_git_repo, "rev-parse", "refs/heads/main") == b_outer["oid"]
