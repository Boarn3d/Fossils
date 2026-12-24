"""Integration tests for staged outer cache rebuilds and transient fetch resilience."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

import pytest
from conftest import (
    commit_file as _commit,
    git as _git,
    init_repo as _init_dev,
)

import fossils.sync as sync_mod
from fossils.git import FossilsError, find_repo, load_config, resolve_ref
from fossils.sync import (
    SYNCED_HEAD_REF,
    _TMP_OUTER_CACHE_PREFIX,
    _fetch_outer_head,
    _open_outer_cache,
    _outer_cache_dir,
    epull,
    epush,
)


def _tmp_outer_cache_entries(repo_common_dir: Path) -> list[Path]:
    fossils_dir = repo_common_dir / "fossils"
    if not fossils_dir.is_dir():
        return []
    return [p for p in fossils_dir.iterdir() if p.name.startswith(_TMP_OUTER_CACHE_PREFIX)]


def test_fetch_outer_head_unreachable_remote_preserves_cache_and_cleans_temp(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    """Failed _fetch_outer_head must leave outer_cache.git, synced/head, and blobs intact."""
    recipient, identity = age_keypair
    dev_a = _init_dev(tmp_path / "dev_a")
    _git(dev_a, "config", "--local", "fossils.remote", str(bare_git_repo))
    _git(dev_a, "config", "--local", "fossils.ageRecipient", recipient)
    _git(dev_a, "config", "--local", "fossils.ageIdentity", str(identity))
    _commit(dev_a, "book.md", b"v1\n", "v1")
    repo_a = find_repo(dev_a)
    res1 = epush(repo_a, load_config(repo_a))
    assert res1.outer_commit is not None

    cache_a = _outer_cache_dir(repo_a)
    base_blob_oid = _git(cache_a, "rev-parse", f"{res1.outer_commit}:base.age")
    loose_blob = cache_a / "objects" / base_blob_oid[:2] / base_blob_oid[2:]
    assert loose_blob.is_file()
    blob_bytes = loose_blob.read_bytes()

    outer_repo = _open_outer_cache(repo_a, create=False)
    assert outer_repo is not None
    assert resolve_ref(outer_repo, SYNCED_HEAD_REF) == res1.outer_commit

    unreachable = str(tmp_path / "unreachable_remote.git")
    missing_oid = "0" * 40 if res1.outer_commit != "0" * 40 else "1" * 40
    with pytest.raises(FossilsError):
        _fetch_outer_head(repo_a, outer_repo, unreachable, "main", missing_oid)

    assert cache_a.is_dir()
    assert resolve_ref(outer_repo, SYNCED_HEAD_REF) == res1.outer_commit
    assert loose_blob.is_file()
    assert loose_blob.read_bytes() == blob_bytes
    assert _tmp_outer_cache_entries(repo_a.common_dir) == []


def test_epull_transient_fetch_failure_preserves_incremental_tail_delta_replay(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """After a transient fetch failure in epull, recovery replays only new tail deltas."""
    recipient, identity = age_keypair
    dev_a = _init_dev(tmp_path / "dev_a")
    _git(dev_a, "config", "--local", "fossils.remote", str(bare_git_repo))
    _git(dev_a, "config", "--local", "fossils.ageRecipient", recipient)
    _git(dev_a, "config", "--local", "fossils.ageIdentity", str(identity))
    repo_a = find_repo(dev_a)

    _commit(dev_a, "book.md", b"v1\n", "v1")
    epush(repo_a, load_config(repo_a))
    _commit(dev_a, "book.md", b"v2\n", "v2")
    res2 = epush(repo_a, load_config(repo_a))
    assert res2.outer_commit is not None

    dev_b = _init_dev(tmp_path / "dev_b")
    _git(dev_b, "config", "--local", "fossils.remote", str(bare_git_repo))
    _git(dev_b, "config", "--local", "fossils.ageIdentity", str(identity))
    repo_b = find_repo(dev_b)
    epull(repo_b, load_config(repo_b))
    assert (dev_b / "book.md").read_bytes() == b"v2\n"

    cache_b = _outer_cache_dir(repo_b)
    base_blob_oid = _git(cache_b, "rev-parse", f"{res2.outer_commit}:base.age")
    outer_b = _open_outer_cache(repo_b, create=False)
    assert outer_b is not None
    assert resolve_ref(outer_b, SYNCED_HEAD_REF) == res2.outer_commit

    # Device A pushes delta 2 while Device B is about to hit a transient fetch outage.
    _commit(dev_a, "book.md", b"v3\n", "v3")
    res3 = epush(repo_a, load_config(repo_a))
    assert res3.mode == "delta"

    real_run_git = sync_mod.run_git

    def failing_fetch_run_git(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        if args and args[0] == "fetch":
            if kwargs.get("check", True):
                raise FossilsError("simulated transient fetch failure")
            return subprocess.CompletedProcess(
                args=["git", *args],
                returncode=128,
                stdout=b"",
                stderr=b"fatal: unable to access remote",
            )
        return real_run_git(args, **kwargs)

    monkeypatch.setattr(sync_mod, "run_git", failing_fetch_run_git)
    with pytest.raises(FossilsError, match="simulated transient fetch failure"):
        epull(repo_b, load_config(repo_b))

    # Cache, synced/head, and base.age blob must all remain intact with no temp leftovers.
    assert cache_b.is_dir()
    assert resolve_ref(outer_b, SYNCED_HEAD_REF) == res2.outer_commit
    assert _git(cache_b, "cat-file", "-t", base_blob_oid) == "blob"
    assert _tmp_outer_cache_entries(repo_b.common_dir) == []

    # Network recovers: next epull must replay ONLY delta/000002.age, not base.age.
    monkeypatch.undo()
    decrypted_oid_batches: list[list[str]] = []
    real_decrypt = sync_mod.decrypt_git_blobs_to_file

    def spy_decrypt(
        outer_repo: Any,
        blob_oids: list[str],
        output_path: Path,
        **kwargs: Any,
    ) -> None:
        decrypted_oid_batches.append(list(blob_oids))
        real_decrypt(outer_repo, blob_oids, output_path, **kwargs)

    monkeypatch.setattr(sync_mod, "decrypt_git_blobs_to_file", spy_decrypt)
    pull_res = epull(repo_b, load_config(repo_b))
    assert pull_res.skipped_download is False
    assert (dev_b / "book.md").read_bytes() == b"v3\n"
    assert len(decrypted_oid_batches) == 1
    assert base_blob_oid not in decrypted_oid_batches[0]
    assert _tmp_outer_cache_entries(repo_b.common_dir) == []


def test_epush_transient_fetch_failure_preserves_synced_head_and_avoids_conflict(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """After a transient fetch failure in epush, retry succeeds without ConflictError."""
    recipient, identity = age_keypair
    dev_a = _init_dev(tmp_path / "dev_a")
    _git(dev_a, "config", "--local", "fossils.remote", str(bare_git_repo))
    _git(dev_a, "config", "--local", "fossils.ageRecipient", recipient)
    _git(dev_a, "config", "--local", "fossils.ageIdentity", str(identity))
    repo_a = find_repo(dev_a)

    _commit(dev_a, "book.md", b"v1\n", "v1")
    res1 = epush(repo_a, load_config(repo_a))
    assert res1.outer_commit is not None

    # Remove a loose blob so epush must fetch from remote to self-heal, then simulate outage.
    cache_a = _outer_cache_dir(repo_a)
    base_blob_oid = _git(cache_a, "rev-parse", f"{res1.outer_commit}:base.age")
    loose_blob = cache_a / "objects" / base_blob_oid[:2] / base_blob_oid[2:]
    assert loose_blob.is_file()
    loose_blob.unlink()

    _commit(dev_a, "book.md", b"v2\n", "v2")

    real_run_git = sync_mod.run_git

    def failing_fetch_run_git(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        if args and args[0] == "fetch":
            if kwargs.get("check", True):
                raise FossilsError("simulated transient fetch failure")
            return subprocess.CompletedProcess(
                args=["git", *args],
                returncode=128,
                stdout=b"",
                stderr=b"fatal: unable to access remote",
            )
        return real_run_git(args, **kwargs)

    monkeypatch.setattr(sync_mod, "run_git", failing_fetch_run_git)
    with pytest.raises(FossilsError, match="simulated transient fetch failure"):
        epush(repo_a, load_config(repo_a))

    outer_a = _open_outer_cache(repo_a, create=False)
    assert outer_a is not None
    assert resolve_ref(outer_a, SYNCED_HEAD_REF) == res1.outer_commit
    assert _tmp_outer_cache_entries(repo_a.common_dir) == []

    # Connectivity recovers: epush self-heals via staged rebuild and pushes delta without ConflictError.
    monkeypatch.undo()
    res2 = epush(repo_a, load_config(repo_a))
    assert res2.mode == "delta"
    assert _tmp_outer_cache_entries(repo_a.common_dir) == []

    dev_b = _init_dev(tmp_path / "dev_b")
    _git(dev_b, "config", "--local", "fossils.ageIdentity", str(identity))
    epull(find_repo(dev_b), load_config(find_repo(dev_b)), remote=str(bare_git_repo))
    assert (dev_b / "book.md").read_bytes() == b"v2\n"


def test_staged_rebuild_preserves_synced_head_and_cleans_stale_temps(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    """Staged rebuild preserves valid synced/head and _sync_lock cleans stale temp dirs."""
    recipient, identity = age_keypair
    dev_a = _init_dev(tmp_path / "dev_a")
    _git(dev_a, "config", "--local", "fossils.remote", str(bare_git_repo))
    _git(dev_a, "config", "--local", "fossils.ageRecipient", recipient)
    _git(dev_a, "config", "--local", "fossils.ageIdentity", str(identity))
    repo_a = find_repo(dev_a)

    _commit(dev_a, "book.md", b"v1\n", "v1")
    res1 = epush(repo_a, load_config(repo_a))
    assert res1.outer_commit is not None

    cache_a = _outer_cache_dir(repo_a)
    base_blob_oid = _git(cache_a, "rev-parse", f"{res1.outer_commit}:base.age")
    loose_blob = cache_a / "objects" / base_blob_oid[:2] / base_blob_oid[2:]
    loose_blob.unlink()

    outer_a = _open_outer_cache(repo_a, create=False)
    assert outer_a is not None
    healed = _fetch_outer_head(repo_a, outer_a, str(bare_git_repo), "main", res1.outer_commit)
    assert resolve_ref(healed, SYNCED_HEAD_REF) == res1.outer_commit
    assert _git(cache_a, "cat-file", "-t", base_blob_oid) == "blob"
    assert _tmp_outer_cache_entries(repo_a.common_dir) == []

    # Simulate leftover temporary rebuild and backup directories from an interrupted process.
    fossils_dir = repo_a.common_dir / "fossils"
    stale_stage = fossils_dir / f"{_TMP_OUTER_CACHE_PREFIX}interrupted"
    stale_backup = fossils_dir / f"{_TMP_OUTER_CACHE_PREFIX}interrupted.old"
    (stale_stage / "objects").mkdir(parents=True)
    (stale_backup / "objects").mkdir(parents=True)

    pull_res = epull(repo_a, load_config(repo_a))
    assert pull_res.skipped_download is True
    assert not stale_stage.exists()
    assert not stale_backup.exists()
    assert _tmp_outer_cache_entries(repo_a.common_dir) == []


def test_staged_rebuild_sha256_outer_remote(
    tmp_path: Path,
    age_keypair: tuple[str, Path],
) -> None:
    """Staged rebuild preserves SHA-256 object format for SHA-256 outer remotes."""
    recipient, identity = age_keypair
    sha256_bare = tmp_path / "remote_sha256.git"
    sha256_bare.mkdir()
    _git(sha256_bare, "init", "--bare", "--object-format=sha256")

    dev_a = _init_dev(tmp_path / "dev_a")
    _git(dev_a, "config", "--local", "fossils.remote", str(sha256_bare))
    _git(dev_a, "config", "--local", "fossils.ageRecipient", recipient)
    _git(dev_a, "config", "--local", "fossils.ageIdentity", str(identity))
    repo_a = find_repo(dev_a)

    _commit(dev_a, "book.md", b"v1\n", "v1")
    res1 = epush(repo_a, load_config(repo_a))
    assert res1.outer_commit is not None
    assert len(res1.outer_commit) == 64

    cache_a = _outer_cache_dir(repo_a)
    base_blob_oid = _git(cache_a, "rev-parse", f"{res1.outer_commit}:base.age")
    loose_blob = cache_a / "objects" / base_blob_oid[:2] / base_blob_oid[2:]
    loose_blob.unlink()

    _commit(dev_a, "book.md", b"v2\n", "v2")
    res2 = epush(repo_a, load_config(repo_a))
    assert res2.mode == "delta"
    assert res2.outer_commit is not None
    assert len(res2.outer_commit) == 64
    assert _git(cache_a, "rev-parse", "--show-object-format") == "sha256"
    assert _tmp_outer_cache_entries(repo_a.common_dir) == []
