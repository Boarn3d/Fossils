"""Sync Matrix Table F — Exhaustive 16-cell physical format matrix + F17 transition (F01-F17)."""

from __future__ import annotations

import os
import shutil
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
from fossils.fsck import run_fsck
from fossils.git import ConflictError, Repo
from fossils.records import RECORDS_REF
from fossils.sync import _read_recipient_baseline, epull, epush

_ALL_16_FORMATS = [
    pytest.param(
        inner_fmt,
        outer_fmt,
        base_chunked,
        delta_chunked,
        id=f"F{idx:02d}_{inner_fmt}_{outer_fmt}_b{'part' if base_chunked else 'single'}_d{'part' if delta_chunked else 'single'}",
    )
    for idx, (inner_fmt, outer_fmt, base_chunked, delta_chunked) in enumerate(
        (
            (i, o, b, d)
            for i in ("sha1", "sha256")
            for o in ("sha1", "sha256")
            for b in (False, True)
            for d in (False, True)
        ),
        start=1,
    )
]


@pytest.mark.parametrize(
    ("inner_fmt", "outer_fmt", "base_chunked", "delta_chunked"),
    _ALL_16_FORMATS,
)
def test_f01_to_f16_exhaustive_physical_format_combinations(
    inner_fmt: str,
    outer_fmt: str,
    base_chunked: bool,
    delta_chunked: bool,
    tmp_path: Path,
    age_keypair: tuple[str, Path],
) -> None:
    """Exhaustively verify all 2 x 2 x 2 x 2 = 16 static format/chunking combinations."""
    _, identity = age_keypair
    vault = tmp_path / "vault.git"
    vault.mkdir()
    git(vault, "init", "--bare", f"--object-format={outer_fmt}")

    dev_a = init_repo(tmp_path / "dev_a", object_format=inner_fmt)
    write_config(
        dev_a,
        work_branch="main",
        remote=vault,
        remote_branch="main",
        age_identities=[identity],
    )
    v1_bytes = os.urandom(6 * 1024)
    commit_file(dev_a, "payload.bin", v1_bytes, "v1")
    repo_a = Repo.open(dev_a)
    r_full = epush(
        repo_a,
        Config.from_repo(repo_a),
        full=True,
        chunk_size_bytes=1024 if base_chunked else 1024 * 1024,
    )
    assert r_full.mode == "full" and r_full.outer_commit is not None

    # Verify outer base.age structure matches single blob vs .part tree AND baseline OID length matches outer_fmt
    base_type = git(vault, "cat-file", "-t", f"{r_full.outer_commit}:base.age")
    assert base_type == ("tree" if base_chunked else "blob")
    base_oid = git(vault, "rev-parse", f"{r_full.outer_commit}:base.age")
    expected_oid_len = 64 if outer_fmt == "sha256" else 40
    assert len(base_oid) == expected_oid_len
    baseline = _read_recipient_baseline(repo_a)
    assert baseline is not None and baseline[0] == base_oid

    # Push delta with requested single vs .part chunking
    v2_bytes = os.urandom(6 * 1024)
    c2 = commit_file(dev_a, "payload.bin", v2_bytes, "v2")
    r_delta = epush(
        repo_a,
        Config.from_repo(repo_a),
        chunk_size_bytes=1024 if delta_chunked else 1024 * 1024,
    )
    assert r_delta.mode == "delta" and r_delta.outer_commit is not None
    delta_type = git(vault, "cat-file", "-t", f"{r_delta.outer_commit}:delta/000001.age")
    assert delta_type == ("tree" if delta_chunked else "blob")

    # Fresh empty-repo strict recovery & byte-for-byte check + fsck --remote --offline
    fresh = init_repo(tmp_path / "fresh", object_format=inner_fmt)
    write_config(
        fresh,
        work_branch="main",
        remote=vault,
        remote_branch="main",
        age_identities=[identity],
    )
    fresh_repo = Repo.open(fresh)
    epull(fresh_repo, Config.from_repo(fresh_repo), strict=True)
    assert (fresh / "payload.bin").read_bytes() == v2_bytes
    assert fresh_repo.resolve_ref("refs/heads/main") == c2
    assert fresh_repo.resolve_ref(RECORDS_REF) == repo_a.resolve_ref(RECORDS_REF)

    fsck_rep = run_fsck(fresh_repo, Config.from_repo(fresh_repo), check_remote=True, offline=True)
    assert fsck_rep.remote is not None
    assert fsck_rep.remote.replay.inner_object_format == inner_fmt
    assert fsck_rep.remote.replay.delta_count == 1
    assert fsck_rep.remote.work_relation == "synced"


def test_f17_dynamic_transition_chunked_tree_to_single_blob_base_with_key_change(
    tmp_path: Path,
) -> None:
    """F17: sha256/sha256 transition from .part tree base.age -> --full single blob + cache wipe key guard."""
    _, id_a = make_age_keypair(tmp_path, "a.key")
    pub_b, id_b = make_age_keypair(tmp_path, "b.key")

    vault = tmp_path / "vault.git"
    vault.mkdir()
    git(vault, "init", "--bare", "--object-format=sha256")

    dev_a = init_repo(tmp_path / "dev_a", object_format="sha256")
    write_config(
        dev_a,
        work_branch="main",
        remote=vault,
        remote_branch="main",
        age_identities=[id_a],
    )
    commit_file(dev_a, "data.bin", os.urandom(6 * 1024), "v1")
    repo_a = Repo.open(dev_a)

    # Start with chunked base.age (tree OID)
    r1 = epush(repo_a, Config.from_repo(repo_a), full=True, chunk_size_bytes=1024)
    assert r1.outer_commit is not None
    assert git(vault, "cat-file", "-t", f"{r1.outer_commit}:base.age") == "tree"
    tree_base_oid = git(vault, "rev-parse", f"{r1.outer_commit}:base.age")
    assert len(tree_base_oid) == 64

    # Add recipient B, wipe cache, epull -> delta still blocked against tree_base_oid!
    write_config(
        dev_a,
        work_branch="main",
        remote=vault,
        remote_branch="main",
        age_identities=[id_a],
        age_recipients=[pub_b],
    )
    shutil.rmtree(repo_a.common_dir / "fossils" / "outer_cache.git")
    epull(repo_a, Config.from_repo(repo_a), strict=True)
    commit_file(dev_a, "data.bin", b"small-v2\n", "v2")
    with pytest.raises(ConflictError, match="epush --full") as exc:
        epush(repo_a, Config.from_repo(repo_a))
    assert exc.value.exit_code == 4

    # Transition via --full to single-blob base.age (blob OID)
    r2 = epush(repo_a, Config.from_repo(repo_a), full=True, chunk_size_bytes=1024 * 1024)
    assert r2.outer_commit is not None
    assert git(vault, "cat-file", "-t", f"{r2.outer_commit}:base.age") == "blob"
    blob_base_oid = git(vault, "rev-parse", f"{r2.outer_commit}:base.age")
    assert blob_base_oid != tree_base_oid
    baseline = _read_recipient_baseline(repo_a)
    assert baseline is not None and baseline[0] == blob_base_oid

    # Subsequent delta works and Device B restores cleanly
    commit_file(dev_a, "data.bin", b"small-v3\n", "v3")
    assert epush(repo_a, Config.from_repo(repo_a)).mode == "delta"
    fresh_b = init_repo(tmp_path / "fresh_b", object_format="sha256")
    write_config(
        fresh_b,
        work_branch="main",
        remote=vault,
        remote_branch="main",
        age_identities=[id_b],
    )
    epull(Repo.open(fresh_b), Config.from_repo(Repo.open(fresh_b)), strict=True)
    assert (fresh_b / "data.bin").read_bytes() == b"small-v3\n"
