"""Sync Matrix Table I — Multi-device recipient alignment & misalignment boundaries (I01-I07)."""

from __future__ import annotations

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
from fossils.git import ConflictError, Repo, VerificationError
from fossils.sync import REMOTE_WORK_REF, epull, epush


def _fresh_pull(base: Path, name: str, vault: Path, identity: Path) -> Path:
    dest = init_repo(base / name)
    write_config(
        dest,
        work_branch="main",
        remote=vault,
        remote_branch="main",
        age_identities=[identity],
    )
    epull(Repo.open(dest), Config.from_repo(Repo.open(dest)), strict=True)
    return dest


def test_i01_all_devices_aligned_alternating_deltas_and_full_recovery(
    tmp_path: Path,
    bare_git_repo: Path,
) -> None:
    """I01: A, B, C configured with identical effective recipient set {A, B, C}."""
    pub_a, id_a = make_age_keypair(tmp_path, "a.key")
    pub_b, id_b = make_age_keypair(tmp_path, "b.key")
    pub_c, id_c = make_age_keypair(tmp_path, "c.key")

    dev_a = init_repo(tmp_path / "a")
    dev_b = init_repo(tmp_path / "b")
    dev_c = init_repo(tmp_path / "c")
    write_config(dev_a, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[id_a], age_recipients=[pub_b, pub_c])
    write_config(dev_b, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[id_b], age_recipients=[pub_a, pub_c])
    write_config(dev_c, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[id_c], age_recipients=[pub_a, pub_b])

    ra, rb, rc = Repo.open(dev_a), Repo.open(dev_b), Repo.open(dev_c)
    commit_file(dev_a, "doc.md", b"v1-a\n", "v1")
    assert epush(ra, Config.from_repo(ra)).mode == "full"

    epull(rb, Config.from_repo(rb), strict=True)
    commit_file(dev_b, "doc.md", b"v2-b\n", "v2")
    assert epush(rb, Config.from_repo(rb)).mode == "delta"

    epull(rc, Config.from_repo(rc), strict=True)
    commit_file(dev_c, "doc.md", b"v3-c\n", "v3")
    assert epush(rc, Config.from_repo(rc)).mode == "delta"

    for label, key in (("a", id_a), ("b", id_b), ("c", id_c)):
        restored = _fresh_pull(tmp_path, f"fresh_{label}", bare_git_repo, key)
        assert (restored / "doc.md").read_bytes() == b"v3-c\n"


def test_i02_misconfigured_fresh_device_omitting_other_recipient_anonymous_age_boundary(
    tmp_path: Path,
    bare_git_repo: Path,
) -> None:
    """I02: Documented anonymous-age boundary when fresh B omits A's pubkey before initial epull/epush."""
    _, id_a = make_age_keypair(tmp_path, "a.key")
    pub_b, id_b = make_age_keypair(tmp_path, "b.key")

    dev_a = init_repo(tmp_path / "a")
    write_config(dev_a, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[id_a], age_recipients=[pub_b])
    commit_file(dev_a, "doc.md", b"v1\n", "v1")
    epush(Repo.open(dev_a), Config.from_repo(Repo.open(dev_a)))

    # B intentionally misconfigures ONLY b.key (omitting a_pub), pulls, and pushes delta.
    dev_b = init_repo(tmp_path / "b")
    write_config(dev_b, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[id_b], age_recipients=[])
    rb = Repo.open(dev_b)
    epull(rb, Config.from_repo(rb), strict=True)
    commit_file(dev_b, "doc.md", b"v2-b-only\n", "v2")
    assert epush(rb, Config.from_repo(rb)).mode == "delta"

    # B still recovers; A fails fresh recovery & fsck --remote with exit 3 due to anonymous age stanzas.
    restored_b = _fresh_pull(tmp_path, "fresh_b", bare_git_repo, id_b)
    assert (restored_b / "doc.md").read_bytes() == b"v2-b-only\n"

    fresh_a = init_repo(tmp_path / "fresh_a")
    write_config(fresh_a, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[id_a])
    with pytest.raises(VerificationError, match="age decryption failed") as exc_pull:
        epull(Repo.open(fresh_a), Config.from_repo(Repo.open(fresh_a)), strict=True)
    assert exc_pull.value.exit_code == 3
    with pytest.raises(VerificationError, match="age decryption failed") as exc_fsck:
        run_fsck(Repo.open(fresh_a), Config.from_repo(Repo.open(fresh_a)), check_remote=True, offline=True)
    assert exc_fsck.value.exit_code == 3


def test_i03_i04_stale_config_after_full_and_readonly_recovery_device(
    tmp_path: Path,
    bare_git_repo: Path,
) -> None:
    """I03 + I04: Stale B after A's --full for {A,B,C}, and read-only C expanding into a writer."""
    pub_a, id_a = make_age_keypair(tmp_path, "a.key")
    pub_b, id_b = make_age_keypair(tmp_path, "b.key")
    pub_c, id_c = make_age_keypair(tmp_path, "c.key")

    dev_a = init_repo(tmp_path / "a")
    write_config(dev_a, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[id_a], age_recipients=[pub_b])
    commit_file(dev_a, "doc.md", b"v1\n", "v1")
    ra = Repo.open(dev_a)
    epush(ra, Config.from_repo(ra))

    dev_b = init_repo(tmp_path / "b")
    write_config(dev_b, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[id_b], age_recipients=[pub_a])
    rb = Repo.open(dev_b)
    epull(rb, Config.from_repo(rb), strict=True)

    # A adds C and runs --full (B2 for {A, B, C})
    write_config(dev_a, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[id_a], age_recipients=[pub_b, pub_c])
    epush(ra, Config.from_repo(ra), full=True)

    # I04: Fresh read-only C (age_recipients=[]) runs epull --strict & fsck --remote --offline cleanly;
    # later adding a_pub/b_pub blocks delta (exit 4) until --full.
    dev_c = init_repo(tmp_path / "c")
    write_config(dev_c, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[id_c], age_recipients=[])
    rc = Repo.open(dev_c)
    epull(rc, Config.from_repo(rc), strict=True)
    assert run_fsck(rc, Config.from_repo(rc), check_remote=True, offline=True).remote is not None
    write_config(dev_c, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[id_c], age_recipients=[pub_a, pub_b])
    commit_file(dev_c, "doc.md", b"c-edit\n", "c-edit")
    with pytest.raises(ConflictError, match="epush --full") as exc_i04:
        epush(rc, Config.from_repo(rc))
    assert exc_i04.value.exit_code == 4

    # I03: Stale B (still only {B, A}) pulls B2 and pushes delta -> C cannot decrypt B's delta (exit 3);
    # once B later adds C to config, B's local baseline catches drift and requires --full!
    epull(rb, Config.from_repo(rb), strict=True)
    commit_file(dev_b, "doc.md", b"b-stale-delta\n", "b-stale")
    assert epush(rb, Config.from_repo(rb)).mode == "delta"

    fresh_c = init_repo(tmp_path / "fresh_c")
    write_config(fresh_c, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[id_c])
    with pytest.raises(VerificationError, match="age decryption failed") as exc_c:
        epull(Repo.open(fresh_c), Config.from_repo(Repo.open(fresh_c)), strict=True)
    assert exc_c.value.exit_code == 3

    write_config(dev_b, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[id_b], age_recipients=[pub_a, pub_c])
    commit_file(dev_b, "doc.md", b"b-fixed\n", "b-fixed")
    with pytest.raises(ConflictError, match="epush --full") as exc_b_fix:
        epush(rb, Config.from_repo(rb))
    assert exc_b_fix.value.exit_code == 4
    epush(rb, Config.from_repo(rb), full=True)
    restored_c = _fresh_pull(tmp_path, "fresh_c_ok", bare_git_repo, id_c)
    assert (restored_c / "doc.md").read_bytes() == b"b-fixed\n"


def test_i05_offline_write_during_key_rotation_merges_and_pushes_cleanly(
    tmp_path: Path,
    bare_git_repo: Path,
) -> None:
    """I05: A rotates keys & pushes --full while B commits offline -> B updates keys, pulls, merges, pushes delta."""
    pub_a, id_a = make_age_keypair(tmp_path, "a.key")
    pub_b, id_b = make_age_keypair(tmp_path, "b.key")
    pub_c, id_c = make_age_keypair(tmp_path, "c.key")

    dev_a = init_repo(tmp_path / "a")
    write_config(dev_a, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[id_a], age_recipients=[pub_b])
    commit_file(dev_a, "a.md", b"v1\n", "v1")
    ra = Repo.open(dev_a)
    epush(ra, Config.from_repo(ra))

    dev_b = init_repo(tmp_path / "b")
    write_config(dev_b, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[id_b], age_recipients=[pub_a])
    rb = Repo.open(dev_b)
    epull(rb, Config.from_repo(rb), strict=True)

    # B commits offline while A adds C and runs --full
    commit_file(dev_b, "b_offline.md", b"offline-b\n", "b-offline")
    commit_file(dev_a, "a.md", b"v2-a\n", "a-v2")
    write_config(dev_a, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[id_a], age_recipients=[pub_b, pub_c])
    epush(ra, Config.from_repo(ra), full=True)

    # B updates config to aligned {B, A, C}, pulls (advances baseline to B2, work diverged), merges, pushes delta
    write_config(dev_b, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[id_b], age_recipients=[pub_a, pub_c])
    pr = epull(rb, Config.from_repo(rb), strict=False)
    assert pr.work_status == "diverged"
    git(dev_b, "merge", "--no-edit", REMOTE_WORK_REF)
    assert epush(rb, Config.from_repo(rb)).mode == "delta"

    restored_c = _fresh_pull(tmp_path, "fresh_c", bare_git_repo, id_c)
    assert (restored_c / "a.md").read_bytes() == b"v2-a\n"
    assert (restored_c / "b_offline.md").read_bytes() == b"offline-b\n"


def test_i06_concurrent_recipient_changes_and_full_pushes_protected_by_cas(
    tmp_path: Path,
    bare_git_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """I06: Concurrent --full pushes from A and B against same outer_head -> second fails with ConflictError(4)."""
    pub_a, id_a = make_age_keypair(tmp_path, "a.key")
    pub_b, id_b = make_age_keypair(tmp_path, "b.key")
    pub_c, _ = make_age_keypair(tmp_path, "c.key")
    pub_d, _ = make_age_keypair(tmp_path, "d.key")

    dev_a = init_repo(tmp_path / "a")
    write_config(dev_a, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[id_a], age_recipients=[pub_b])
    commit_file(dev_a, "doc.md", b"v1\n", "v1")
    ra = Repo.open(dev_a)
    epush(ra, Config.from_repo(ra))

    dev_b = init_repo(tmp_path / "b")
    write_config(dev_b, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[id_b], age_recipients=[pub_a])
    rb = Repo.open(dev_b)
    epull(rb, Config.from_repo(rb), strict=True)

    # Both change recipients independently and race --full against the same outer_head
    write_config(dev_a, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[id_a], age_recipients=[pub_b, pub_c])
    write_config(dev_b, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[id_b], age_recipients=[pub_a, pub_d])

    orig_push = Repo.push_ref
    raced = {"done": False}
    winner = {"oid": ""}

    def _race_full_push(self: Repo, remote_url: str, refspec: str, **kwargs: object) -> None:
        if not raced["done"]:
            raced["done"] = True
            res_b = epush(rb, Config.from_repo(rb), full=True)
            winner["oid"] = res_b.outer_commit or ""
        orig_push(self, remote_url, refspec, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Repo, "push_ref", _race_full_push)
    with pytest.raises(ConflictError) as exc:
        epush(ra, Config.from_repo(ra), full=True)
    assert exc.value.exit_code == 4
    monkeypatch.undo()
    assert git(bare_git_repo, "rev-parse", "refs/heads/main") == winner["oid"]


def test_i07_equivalent_recipient_representation_change_conservatively_requires_full(
    tmp_path: Path,
    bare_git_repo: Path,
) -> None:
    """I07: Adding own pubkey redundantly to age_recipients changes targets_digest -> fail-closed exit 4."""
    pub_a, id_a = make_age_keypair(tmp_path, "a.key")
    pub_b, _ = make_age_keypair(tmp_path, "b.key")

    dev_a = init_repo(tmp_path / "a")
    write_config(dev_a, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[id_a], age_recipients=[pub_b])
    commit_file(dev_a, "doc.md", b"v1\n", "v1")
    ra = Repo.open(dev_a)
    epush(ra, Config.from_repo(ra))

    # Same effective set {A, B}, written with redundant a_pub in age_recipients
    write_config(dev_a, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[id_a], age_recipients=[pub_a, pub_b])
    commit_file(dev_a, "doc.md", b"v2\n", "v2")
    with pytest.raises(ConflictError, match="epush --full") as exc:
        epush(ra, Config.from_repo(ra))
    assert exc.value.exit_code == 4
