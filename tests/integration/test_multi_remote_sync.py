"""Integration tests for per-remote sync tracking refs, isolated outer caches, and legacy migration."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest
from conftest import FakeOtsBackend, admit_commit_for_test

from fossils import sync as sync_mod
from fossils.cli import main
from fossils.git import (
    find_repo,
    load_config,
    resolve_ref,
    resolve_sync_remote_url,
    update_refs_atomic,
)
from fossils.records import RECORDS_REF
from fossils.signing import derive_public_key, public_key_fingerprint
from fossils.status import collect_status, format_status
from fossils.sync import (
    REMOTE_RECORDS_REF,
    REMOTE_WORK_REF,
    SYNCED_HEAD_REF,
    _legacy_outer_cache_dir,
    _outer_cache_dir,
    epull,
    epush,
    remote_records_ref,
    remote_sync_key,
    remote_work_ref,
)


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=cwd,
        check=True,
        capture_output=True,
        text=True,
    )
    return proc.stdout.strip()


def _init_device(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    _git(path, "init", "-b", "main")
    _git(path, "config", "user.name", "Fossils Tester")
    _git(path, "config", "user.email", "tester@example.invalid")
    return path


def _init_bare(path: Path, *, object_format: str = "sha1") -> Path:
    path.mkdir(parents=True, exist_ok=True)
    _git(path, "init", "--bare", f"--object-format={object_format}")
    return path


def _commit_file(repo_dir: Path, rel_path: str, content: bytes, msg: str) -> str:
    target = repo_dir / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(content)
    _git(repo_dir, "add", rel_path)
    _git(repo_dir, "commit", "-m", msg)
    return _git(repo_dir, "rev-parse", "HEAD")


def test_two_remote_epull_preserves_origin_state_status_and_delta_epush(
    tmp_path: Path,
    age_keypair: tuple[str, Path],
) -> None:
    """Pulling a secondary remote must not clobber origin refs, cache, status, or epush."""
    recipient, identity = age_keypair
    origin_bare = _init_bare(tmp_path / "origin.git")
    backup_bare = _init_bare(tmp_path / "backup.git")

    # Set up primary device with both `origin` (configured primary) and `backup` (secondary).
    dev = _init_device(tmp_path / "dev")
    _git(dev, "remote", "add", "origin", str(origin_bare))
    _git(dev, "remote", "add", "backup", str(backup_bare))
    _git(dev, "config", "--local", "fossils.remote", "origin")
    _git(dev, "config", "--local", "fossils.ageRecipient", recipient)
    _git(dev, "config", "--local", "fossils.ageIdentity", str(identity))
    c_base = _commit_file(dev, "main.md", b"base\n", "base")

    repo = find_repo(dev)
    push_0 = epush(repo, load_config(repo))
    assert push_0.mode == "full"

    # Seed `backup` from a peer device that started from `origin` and diverged on work.
    peer = _init_device(tmp_path / "peer")
    _git(peer, "remote", "add", "origin", str(origin_bare))
    _git(peer, "remote", "add", "backup", str(backup_bare))
    _git(peer, "config", "--local", "fossils.remote", "backup")
    _git(peer, "config", "--local", "fossils.ageRecipient", recipient)
    _git(peer, "config", "--local", "fossils.ageIdentity", str(identity))
    peer_repo = find_repo(peer)
    epull(peer_repo, load_config(peer_repo), remote="origin")
    assert _git(peer, "rev-parse", "HEAD") == c_base
    c_backup_1 = _commit_file(peer, "notes.md", b"from-backup-1\n", "backup-1")
    epush(peer_repo, load_config(peer_repo))

    # Advance primary device on `origin` so `origin` and `backup` are diverged.
    c_origin_1 = _commit_file(dev, "main.md", b"origin-1\n", "origin-1")
    push_1 = epush(repo, load_config(repo))
    assert push_1.mode == "delta"
    assert push_1.outer_commit is not None

    origin_key = remote_sync_key(resolve_sync_remote_url(repo, "origin"), "main")
    backup_key = remote_sync_key(resolve_sync_remote_url(repo, "backup"), "main")
    assert origin_key != backup_key

    origin_work_ref = remote_work_ref(origin_key)
    origin_records_ref = remote_records_ref(origin_key)
    origin_cache = _outer_cache_dir(repo, origin_key)
    origin_records_before = resolve_ref(repo, origin_records_ref)
    assert resolve_ref(repo, origin_work_ref) == c_origin_1
    assert resolve_ref(repo, REMOTE_WORK_REF) == c_origin_1
    assert origin_records_before is not None
    assert _git(origin_cache, "rev-parse", SYNCED_HEAD_REF) == push_1.outer_commit

    # Pull from `backup` (diverged from `origin`).
    pull_backup = epull(repo, load_config(repo), remote="backup")
    assert pull_backup.skipped_download is False
    assert pull_backup.work_status == "diverged"
    assert pull_backup.work_ref == remote_work_ref(backup_key)
    assert pull_backup.records_ref == remote_records_ref(backup_key)
    assert resolve_ref(repo, pull_backup.work_ref) == c_backup_1

    # Origin's scoped refs, outer cache SYNCED_HEAD_REF, and legacy refs/fossils/remote/* are untouched!
    assert resolve_ref(repo, origin_work_ref) == c_origin_1
    assert resolve_ref(repo, origin_records_ref) == origin_records_before
    assert resolve_ref(repo, REMOTE_WORK_REF) == c_origin_1
    assert resolve_ref(repo, REMOTE_RECORDS_REF) == origin_records_before
    assert _git(origin_cache, "rev-parse", SYNCED_HEAD_REF) == push_1.outer_commit

    # `fossils status` still reports exact synced state against `origin`.
    st_after_backup = collect_status(dev)
    assert st_after_backup.work_sync is not None and st_after_backup.work_sync.state == "synced"
    assert st_after_backup.records_sync is not None and st_after_backup.records_sync.state == "synced"

    # Make a new local commit -> status reports ahead 1, and `epush` pushes a delta to `origin` cleanly!
    c_origin_2 = _commit_file(dev, "main.md", b"origin-2\n", "origin-2")
    st_ahead = collect_status(dev)
    assert st_ahead.work_sync is not None
    assert (st_ahead.work_sync.state, st_ahead.work_sync.ahead) == ("ahead", 1)

    push_2 = epush(repo, load_config(repo))
    assert push_2.mode == "delta"
    assert push_2.package_name == "delta/000002.age"
    assert resolve_ref(repo, origin_work_ref) == c_origin_2
    assert resolve_ref(repo, REMOTE_WORK_REF) == c_origin_2
    st_after_push = collect_status(dev)
    assert st_after_push.work_sync is not None and st_after_push.work_sync.state == "synced"
    assert st_after_push.records_sync is not None and st_after_push.records_sync.state == "synced"
    # Backup's scoped ref is still intact.
    assert resolve_ref(repo, remote_work_ref(backup_key)) == c_backup_1


def test_secondary_remote_repeated_epull_skips_and_replays_tail_deltas_only(
    tmp_path: Path,
    age_keypair: tuple[str, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Repeated epull on secondary remote skips when unchanged and replays only tail deltas."""
    recipient, identity = age_keypair
    origin_bare = _init_bare(tmp_path / "origin.git")
    backup_bare = _init_bare(tmp_path / "backup.git")

    peer = _init_device(tmp_path / "peer")
    _git(peer, "config", "--local", "fossils.remote", str(backup_bare))
    _git(peer, "config", "--local", "fossils.ageRecipient", recipient)
    _git(peer, "config", "--local", "fossils.ageIdentity", str(identity))
    c_b1 = _commit_file(peer, "b.md", b"b1\n", "b1")
    peer_repo = find_repo(peer)
    epush(peer_repo, load_config(peer_repo))

    dev = _init_device(tmp_path / "dev")
    _git(dev, "remote", "add", "origin", str(origin_bare))
    _git(dev, "remote", "add", "backup", str(backup_bare))
    _git(dev, "config", "--local", "fossils.remote", "origin")
    _git(dev, "config", "--local", "fossils.ageRecipient", recipient)
    _git(dev, "config", "--local", "fossils.ageIdentity", str(identity))
    _commit_file(dev, "a.md", b"a1\n", "a1")
    repo = find_repo(dev)
    epush(repo, load_config(repo))

    # First pull from `backup`: downloads base.age.
    p1 = epull(repo, load_config(repo), remote="backup")
    assert p1.skipped_download is False
    assert resolve_ref(repo, p1.work_ref) == c_b1

    # Second pull from `backup` (unchanged): skips download.
    p2 = epull(repo, load_config(repo), remote="backup")
    assert p2.skipped_download is True
    assert p2.outer_commit == p1.outer_commit

    # Calling epull with raw URL AND relative path maps to the exact same remote key and skips download!
    p_raw = epull(repo, load_config(repo), remote=str(backup_bare))
    assert p_raw.skipped_download is True
    assert p_raw.work_ref == p1.work_ref
    assert p_raw.records_ref == p1.records_ref

    rel_path = os.path.relpath(backup_bare, dev)
    p_rel = epull(repo, load_config(repo), remote=rel_path)
    assert p_rel.skipped_download is True
    assert p_rel.work_ref == p1.work_ref

    # Advance `backup` with a delta; verify next epull replays ONLY the 1 new tail delta (not base.age)!
    c_b2 = _commit_file(peer, "b.md", b"b2\n", "b2")
    peer_delta = epush(peer_repo, load_config(peer_repo))
    assert peer_delta.mode == "delta"

    decrypted_calls = 0
    real_decrypt = sync_mod.decrypt_git_blobs_to_file

    def _counting_decrypt(*args, **kwargs):
        nonlocal decrypted_calls
        decrypted_calls += 1
        return real_decrypt(*args, **kwargs)

    monkeypatch.setattr(sync_mod, "decrypt_git_blobs_to_file", _counting_decrypt)
    p3 = epull(repo, load_config(repo), remote="backup")
    assert p3.skipped_download is False
    assert decrypted_calls == 1
    assert resolve_ref(repo, p3.work_ref) == c_b2


def test_sha1_and_sha256_remotes_coexist_with_isolated_caches(
    tmp_path: Path,
    age_keypair: tuple[str, Path],
) -> None:
    """SHA-1 primary remote and SHA-256 secondary remote coexist without cache format clobbering."""
    recipient, identity = age_keypair
    sha1_bare = _init_bare(tmp_path / "origin_sha1.git", object_format="sha1")
    sha256_bare = _init_bare(tmp_path / "backup_sha256.git", object_format="sha256")

    peer = _init_device(tmp_path / "peer")
    _git(peer, "config", "--local", "fossils.remote", str(sha256_bare))
    _git(peer, "config", "--local", "fossils.ageRecipient", recipient)
    _git(peer, "config", "--local", "fossils.ageIdentity", str(identity))
    c_peer = _commit_file(peer, "sha256.md", b"from-sha256\n", "s1")
    epush(find_repo(peer), load_config(find_repo(peer)))

    dev = _init_device(tmp_path / "dev")
    _git(dev, "remote", "add", "origin", str(sha1_bare))
    _git(dev, "remote", "add", "backup256", str(sha256_bare))
    _git(dev, "config", "--local", "fossils.remote", "origin")
    _git(dev, "config", "--local", "fossils.ageRecipient", recipient)
    _git(dev, "config", "--local", "fossils.ageIdentity", str(identity))
    _commit_file(dev, "sha1.md", b"v1\n", "v1")
    repo = find_repo(dev)
    p1 = epush(repo, load_config(repo))
    assert p1.outer_commit is not None and len(p1.outer_commit) == 40

    # Pull SHA-256 secondary remote.
    pull_256 = epull(repo, load_config(repo), remote="backup256")
    assert len(pull_256.outer_commit) == 64
    assert resolve_ref(repo, pull_256.work_ref) == c_peer

    origin_key = remote_sync_key(resolve_sync_remote_url(repo, "origin"), "main")
    backup_key = remote_sync_key(resolve_sync_remote_url(repo, "backup256"), "main")
    assert _git(_outer_cache_dir(repo, origin_key), "rev-parse", "--show-object-format") == "sha1"
    assert _git(_outer_cache_dir(repo, backup_key), "rev-parse", "--show-object-format") == "sha256"

    # Primary SHA-1 delta push still works cleanly without rebuilding or conflict!
    _commit_file(dev, "sha1.md", b"v2\n", "v2")
    p2 = epush(repo, load_config(repo))
    assert p2.mode == "delta"
    assert p2.outer_commit is not None and len(p2.outer_commit) == 40


def test_legacy_singleton_repo_status_secondary_pull_and_lazy_migration(
    tmp_path: Path,
    age_keypair: tuple[str, Path],
) -> None:
    """Legacy repos with refs/fossils/remote/* and outer_cache.git work and migrate lazily."""
    recipient, identity = age_keypair
    origin_bare = _init_bare(tmp_path / "origin.git")
    backup_bare = _init_bare(tmp_path / "backup.git")

    peer = _init_device(tmp_path / "peer")
    _git(peer, "config", "--local", "fossils.remote", str(backup_bare))
    _git(peer, "config", "--local", "fossils.ageRecipient", recipient)
    _git(peer, "config", "--local", "fossils.ageIdentity", str(identity))
    _commit_file(peer, "peer.md", b"peer\n", "p1")
    epush(find_repo(peer), load_config(find_repo(peer)))

    dev = _init_device(tmp_path / "dev")
    _git(dev, "remote", "add", "origin", str(origin_bare))
    _git(dev, "remote", "add", "backup", str(backup_bare))
    _git(dev, "config", "--local", "fossils.remote", "origin")
    _git(dev, "config", "--local", "fossils.ageRecipient", recipient)
    _git(dev, "config", "--local", "fossils.ageIdentity", str(identity))
    c1 = _commit_file(dev, "doc.md", b"v1\n", "v1")
    repo = find_repo(dev)
    push_1 = epush(repo, load_config(repo))

    # Convert repo into a pre-migration legacy layout:
    # - move outer_caches/<origin_key>.git -> outer_cache.git
    # - delete refs/fossils/remotes/<origin_key>/* while keeping refs/fossils/remote/*
    origin_key = remote_sync_key(resolve_sync_remote_url(repo, "origin"), "main")
    scoped_work = remote_work_ref(origin_key)
    scoped_records = remote_records_ref(origin_key)
    origin_cache = _outer_cache_dir(repo, origin_key)
    legacy_cache = _legacy_outer_cache_dir(repo)
    shutil.move(str(origin_cache), str(legacy_cache))
    update_refs_atomic(
        repo,
        [
            (scoped_work, None, resolve_ref(repo, scoped_work)),
            (scoped_records, None, resolve_ref(repo, scoped_records)),
        ],
    )
    assert not origin_cache.exists()
    assert legacy_cache.is_dir()
    assert resolve_ref(repo, scoped_work) is None
    assert resolve_ref(repo, REMOTE_WORK_REF) == c1

    # 1. `fossils status` falls back to legacy singletons before migration.
    st_before = collect_status(dev)
    assert st_before.work_sync is not None and st_before.work_sync.state == "synced"
    assert "synced" in format_status(st_before)

    # 2. Pulling `backup` on an unmigrated legacy repo does NOT touch legacy origin refs/cache!
    epull(repo, load_config(repo), remote="backup")
    assert legacy_cache.is_dir()
    assert not origin_cache.exists()
    assert resolve_ref(repo, REMOTE_WORK_REF) == c1
    assert collect_status(dev).work_sync is not None
    assert collect_status(dev).work_sync.state == "synced"  # type: ignore[union-attr]

    # 3. `epull` against `origin` skips download AND lazily migrates refs + outer cache!
    pull_origin = epull(repo, load_config(repo))
    assert pull_origin.skipped_download is True
    assert pull_origin.outer_commit == push_1.outer_commit
    assert origin_cache.is_dir()
    assert not legacy_cache.exists()
    assert resolve_ref(repo, scoped_work) == c1
    assert resolve_ref(repo, scoped_records) is not None

    # 4. Subsequent `epush` pushes a delta to `origin` seamlessly.
    c2 = _commit_file(dev, "doc.md", b"v2\n", "v2")
    push_2 = epush(repo, load_config(repo))
    assert push_2.mode == "delta"
    assert resolve_ref(repo, scoped_work) == c2
    assert resolve_ref(repo, REMOTE_WORK_REF) == c2


def test_unconfigured_remote_recovery_and_cli_diverged_untrusted_ref_messages(
    tmp_path: Path,
    age_keypair: tuple[str, Path],
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """CLI epull prints exact per-remote refs; unconfigured recovery updates primary aliases too."""
    recipient, identity = age_keypair
    backend = FakeOtsBackend(block_height=820000, confirmed=True)
    author_fp = public_key_fingerprint(derive_public_key(ssh_ed25519_key))

    origin_bare = _init_bare(tmp_path / "origin.git")
    backup_bare = _init_bare(tmp_path / "backup.git")

    # Peer pushes a stamped commit to `backup`.
    peer = _init_device(tmp_path / "peer")
    _git(peer, "config", "--local", "fossils.remote", str(backup_bare))
    _git(peer, "config", "--local", "fossils.ageRecipient", recipient)
    _git(peer, "config", "--local", "fossils.ageIdentity", str(identity))
    _git(peer, "config", "--local", "fossils.signingKey", str(ssh_ed25519_key))
    c_peer = _commit_file(peer, "story.md", b"peer-story\n", "peer")
    peer_repo = find_repo(peer)
    admit_commit_for_test(peer, c_peer, ssh_ed25519_key, backend, block_height=820000)
    epush(peer_repo, load_config(peer_repo))

    # Scenario 3: fresh unconfigured device (no fossils.remote) recovers via `epull <url>`.
    fresh = _init_device(tmp_path / "fresh")
    _git(fresh, "config", "--local", "fossils.ageIdentity", str(identity))
    fresh_repo = find_repo(fresh)
    p_fresh = epull(fresh_repo, load_config(fresh_repo), remote=str(backup_bare), ots_backend=backend)
    assert p_fresh.work_status == "checked_out"
    assert p_fresh.records_status == "untrusted_pending"
    assert resolve_ref(fresh_repo, p_fresh.work_ref) == c_peer
    assert resolve_ref(fresh_repo, REMOTE_WORK_REF) == c_peer
    assert resolve_ref(fresh_repo, REMOTE_RECORDS_REF) == resolve_ref(fresh_repo, p_fresh.records_ref)
    assert (fresh / "story.md").read_bytes() == b"peer-story\n"

    # Configured device pulls diverged + untrusted `backup` via CLI and checks exact ref output.
    dev = _init_device(tmp_path / "dev")
    _git(dev, "remote", "add", "origin", str(origin_bare))
    _git(dev, "remote", "add", "backup", str(backup_bare))
    _git(dev, "config", "--local", "fossils.remote", "origin")
    _git(dev, "config", "--local", "fossils.ageRecipient", recipient)
    _git(dev, "config", "--local", "fossils.ageIdentity", str(identity))
    _commit_file(dev, "local.md", b"local\n", "local")
    dev_repo = find_repo(dev)
    epush(dev_repo, load_config(dev_repo))

    backup_key = remote_sync_key(resolve_sync_remote_url(dev_repo, "backup"), "main")
    expected_work_ref = remote_work_ref(backup_key)
    expected_records_ref = remote_records_ref(backup_key)
    assert str(backup_bare) not in expected_work_ref
    assert str(backup_bare) not in str(_outer_cache_dir(dev_repo, backup_key))

    monkeypatch.chdir(dev)
    assert main(["epull", "backup"]) == 0
    out = capsys.readouterr().out
    assert expected_work_ref in out
    assert expected_records_ref in out
    assert author_fp in out
    assert "refs/fossils/remote/work" not in out
    assert "refs/fossils/remote/records" not in out
    assert resolve_ref(dev_repo, RECORDS_REF) is not None


def test_legacy_lazy_migration_on_direct_epush_and_remote_key_never_leaks_credentials(
    tmp_path: Path,
    age_keypair: tuple[str, Path],
) -> None:
    """Direct epush on an unmigrated legacy repo pushes a delta and migrates cache + refs."""
    recipient, identity = age_keypair
    origin_bare = _init_bare(tmp_path / "origin.git")

    dev = _init_device(tmp_path / "dev")
    _git(dev, "remote", "add", "origin", str(origin_bare))
    _git(dev, "config", "--local", "fossils.remote", "origin")
    _git(dev, "config", "--local", "fossils.ageRecipient", recipient)
    _git(dev, "config", "--local", "fossils.ageIdentity", str(identity))
    _commit_file(dev, "doc.md", b"v1\n", "v1")
    repo = find_repo(dev)
    epush(repo, load_config(repo))

    # Simulate legacy layout (only outer_cache.git and refs/fossils/remote/*).
    origin_key = remote_sync_key(resolve_sync_remote_url(repo, "origin"), "main")
    scoped_work = remote_work_ref(origin_key)
    scoped_records = remote_records_ref(origin_key)
    origin_cache = _outer_cache_dir(repo, origin_key)
    legacy_cache = _legacy_outer_cache_dir(repo)
    shutil.move(str(origin_cache), str(legacy_cache))
    update_refs_atomic(
        repo,
        [
            (scoped_work, None, resolve_ref(repo, scoped_work)),
            (scoped_records, None, resolve_ref(repo, scoped_records)),
        ],
    )

    # Make a new commit and run `epush` directly (no prior epull).
    c2 = _commit_file(dev, "doc.md", b"v2\n", "v2")
    push_2 = epush(repo, load_config(repo))
    assert push_2.mode == "delta"
    assert origin_cache.is_dir()
    assert not legacy_cache.exists()
    assert resolve_ref(repo, scoped_work) == c2
    assert resolve_ref(repo, REMOTE_WORK_REF) == c2

    # Key derivation never embeds URLs or credentials and separates distinct branches.
    secret_url = "https://alice:super-secret-token@example.com/vault.git"
    k_main = remote_sync_key(secret_url, "main")
    k_alt = remote_sync_key(secret_url, "alt")
    assert len(k_main) == 64
    assert k_main != k_alt
    for forbidden in ("alice", "super-secret-token", "example.com", "vault.git"):
        assert forbidden not in k_main
        assert forbidden not in remote_work_ref(k_main)
        assert forbidden not in str(_outer_cache_dir(repo, k_main))

