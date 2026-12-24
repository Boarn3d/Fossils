"""Sync Matrix Table I — Multi-device recipient alignment & sealed enforcement (I01-I07)."""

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

from fossils.cli import main as cli_main
from fossils.config import Config
from fossils.fsck import run_fsck
from fossils.git import ConflictError, Repo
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


def test_i02_misconfigured_fresh_device_warns_on_epull_and_blocks_delta(
    tmp_path: Path,
    bare_git_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """I02: Fresh B omitting A's pubkey gets an explicit epull warning and is blocked from delta epush."""
    pub_a, id_a = make_age_keypair(tmp_path, "a.key")
    pub_b, id_b = make_age_keypair(tmp_path, "b.key")

    dev_a = init_repo(tmp_path / "a")
    write_config(dev_a, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[id_a], age_recipients=[pub_b])
    commit_file(dev_a, "doc.md", b"v1\n", "v1")
    epush(Repo.open(dev_a), Config.from_repo(Repo.open(dev_a)))
    outer_before = git(bare_git_repo, "rev-parse", "refs/heads/main")

    # B intentionally misconfigures ONLY b.key (omitting a_pub): epull recovers with explicit CLI warning.
    dev_b = init_repo(tmp_path / "b")
    write_config(dev_b, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[id_b], age_recipients=[])
    monkeypatch.chdir(dev_b)
    assert cli_main(["epull", "--strict"]) == 0
    captured = capsys.readouterr()
    assert "warning: local age encryption recipients do not match the remote base.age" in captured.out
    assert (dev_b / "doc.md").read_bytes() == b"v1\n"

    # B cannot push an unaligned delta that would lock out A!
    rb = Repo.open(dev_b)
    commit_file(dev_b, "doc.md", b"v2-b\n", "v2")
    with pytest.raises(ConflictError, match="epush --full") as exc_block:
        epush(rb, Config.from_repo(rb))
    assert exc_block.value.exit_code == 4
    assert git(bare_git_repo, "rev-parse", "refs/heads/main") == outer_before

    # Once B adds a_pub, epull warning clears and delta succeeds; both A and B recover cleanly.
    write_config(dev_b, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[id_b], age_recipients=[pub_a])
    assert epull(rb, Config.from_repo(rb), strict=True).recipients_mismatch is False
    assert epush(rb, Config.from_repo(rb)).mode == "delta"

    for label, key in (("fresh_a", id_a), ("fresh_b", id_b)):
        restored = _fresh_pull(tmp_path, label, bare_git_repo, key)
        assert (restored / "doc.md").read_bytes() == b"v2-b\n"
        assert run_fsck(Repo.open(restored), Config.from_repo(Repo.open(restored)), check_remote=True, offline=True).remote is not None


def test_i03_i04_stale_config_after_full_and_readonly_recovery_device(
    tmp_path: Path,
    bare_git_repo: Path,
) -> None:
    """I03 + I04: Stale B after A's --full for {A,B,C}, and read-only C expanding into a writer."""
    pub_a, id_a = make_age_keypair(tmp_path, "a.key")
    pub_b, id_b = make_age_keypair(tmp_path, "b.key")
    pub_c, id_c = make_age_keypair(tmp_path, "c.key")
    pub_d, _ = make_age_keypair(tmp_path, "d.key")

    dev_a = init_repo(tmp_path / "a")
    write_config(dev_a, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[id_a], age_recipients=[pub_b])
    commit_file(dev_a, "doc.md", b"v1\n", "v1")
    ra = Repo.open(dev_a)
    epush(ra, Config.from_repo(ra))

    dev_b = init_repo(tmp_path / "b")
    write_config(dev_b, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[id_b], age_recipients=[pub_a])
    rb = Repo.open(dev_b)
    assert epull(rb, Config.from_repo(rb), strict=True).recipients_mismatch is False

    # A adds C and runs --full (B2 for {A, B, C})
    write_config(dev_a, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[id_a], age_recipients=[pub_b, pub_c])
    epush(ra, Config.from_repo(ra), full=True)
    outer_b2 = git(bare_git_repo, "rev-parse", "refs/heads/main")

    # I04: Fresh read-only C (age_recipients=[]) runs epull --strict (warning) & fsck --remote --offline cleanly;
    # delta is blocked while read-only, succeeds once aligned to {A, B, C}, and blocks if adding unaligned D.
    dev_c = init_repo(tmp_path / "c")
    write_config(dev_c, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[id_c], age_recipients=[])
    rc = Repo.open(dev_c)
    pr_c = epull(rc, Config.from_repo(rc), strict=True)
    assert pr_c.recipients_mismatch is True
    assert run_fsck(rc, Config.from_repo(rc), check_remote=True, offline=True).remote is not None
    commit_file(dev_c, "doc.md", b"c-edit\n", "c-edit")
    with pytest.raises(ConflictError, match="epush --full") as exc_c_ro:
        epush(rc, Config.from_repo(rc))
    assert exc_c_ro.value.exit_code == 4

    write_config(dev_c, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[id_c], age_recipients=[pub_a, pub_b, pub_d])
    with pytest.raises(ConflictError, match="epush --full") as exc_c_d:
        epush(rc, Config.from_repo(rc))
    assert exc_c_d.value.exit_code == 4

    # I03: Stale B (still only {B, A}) pulls B2 -> warns (recipients_mismatch=True) and is BLOCKED from pushing delta!
    pr_b = epull(rb, Config.from_repo(rb), strict=True)
    assert pr_b.recipients_mismatch is True
    commit_file(dev_b, "doc.md", b"b-stale-delta\n", "b-stale")
    with pytest.raises(ConflictError, match="epush --full") as exc_b_stale:
        epush(rb, Config.from_repo(rb))
    assert exc_b_stale.value.exit_code == 4
    assert git(bare_git_repo, "rev-parse", "refs/heads/main") == outer_b2

    # Once B adds C to config (matching sealed B2), B pushes delta cleanly without redundant --full, and C recovers!
    write_config(dev_b, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[id_b], age_recipients=[pub_a, pub_c])
    assert epush(rb, Config.from_repo(rb)).mode == "delta"
    restored_c = _fresh_pull(tmp_path, "fresh_c_ok", bare_git_repo, id_c)
    assert (restored_c / "doc.md").read_bytes() == b"b-stale-delta\n"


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


def test_i07_equivalent_recipient_representation_canonicalizes_to_same_digest(
    tmp_path: Path,
    bare_git_repo: Path,
) -> None:
    """I07: Equivalent recipient set forms (redundant own pubkey / reordered) yield the same canonical digest."""
    pub_a, id_a = make_age_keypair(tmp_path, "a.key")
    pub_b, id_b = make_age_keypair(tmp_path, "b.key")

    dev_a = init_repo(tmp_path / "a")
    write_config(dev_a, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[id_a], age_recipients=[pub_b])
    commit_file(dev_a, "doc.md", b"v1\n", "v1")
    ra = Repo.open(dev_a)
    epush(ra, Config.from_repo(ra))

    # Same effective set {A, B}, written with redundant own a_pub and reversed order -> delta succeeds!
    write_config(dev_a, work_branch="main", remote=bare_git_repo, remote_branch="main", age_identities=[id_a], age_recipients=[pub_b, pub_a])
    commit_file(dev_a, "doc.md", b"v2\n", "v2")
    assert epush(ra, Config.from_repo(ra)).mode == "delta"
    restored_b = _fresh_pull(tmp_path, "fresh_b", bare_git_repo, id_b)
    assert (restored_b / "doc.md").read_bytes() == b"v2\n"
