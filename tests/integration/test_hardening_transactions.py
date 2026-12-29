"""Hardening Matrix Table T — atomic transaction boundaries, OS faults, read-only media & locking."""

from __future__ import annotations

import errno
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from conftest import FakeOtsBackend, git, init_repo, write_config
from fossils.config import Config
from fossils.export import export_proof, verify_proof_dir
from fossils.fsck import run_fsck
from fossils.git import ConfigError, ConflictError, VerificationError, WorkRepo
from fossils.records import RECORDS_REF
from fossils.search import search_repo
from fossils.signing import derive_public_key, public_key_fingerprint
import fossils.stamp as stamp_mod
from fossils.stamp import stamp
from fossils.status import collect_status
import fossils.sync as sync_mod
from fossils.sync import epull, epush


def _gen_ssh_keypair(tmp_path: Path, name: str = "id_ed25519") -> tuple[Path, str]:
    key_path = tmp_path / name
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key_path)],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=True,
    )
    return key_path, public_key_fingerprint(derive_public_key(key_path))


def _gen_age_keypair(tmp_path: Path, name: str = "age.key") -> tuple[Path, str]:
    key_path = tmp_path / name
    proc = subprocess.run(
        ["age-keygen", "-o", str(key_path)],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=True,
    )
    combined = (proc.stdout + proc.stderr).decode("utf-8", errors="replace")
    match = re.search(r"(age1[0-9a-z]+)", combined)
    assert match is not None
    return key_path, match.group(1)


def _init_bare(path: Path, *, branch: str = "vault") -> Path:
    path.mkdir(parents=True, exist_ok=True)
    git(path, "init", "--bare", "-b", branch)
    return path


def _set_tree_writable(root: Path, *, writable: bool) -> None:
    for cur, _dirs, files in os.walk(root, topdown=writable):
        if writable:
            cp = Path(cur)
            cp.chmod(cp.stat().st_mode | 0o200)
        for fn in files:
            p = Path(cur) / fn
            if not p.is_symlink():
                mode = p.stat().st_mode
                p.chmod((mode | 0o200) if writable else (mode & ~0o222))
        if not writable:
            cp = Path(cur)
            cp.chmod(cp.stat().st_mode & ~0o222)


def test_t01_t02_t03_pending_enospc_crash_idempotency_and_cas_conflict(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cover T01 (ENOSPC during pending write/upgrade), T02 (post-admit crash idempotency), T03 (CAS conflict)."""
    ssh_key, fp = _gen_ssh_keypair(tmp_path)
    rdir = init_repo(tmp_path / "repo")
    (rdir / "a.txt").write_text("v1\n", encoding="utf-8")
    git(rdir, "add", "a.txt")
    git(rdir, "commit", "-m", "v1")
    write_config(rdir, signing_key=ssh_key, trusted_fingerprints=(fp,))

    repo = WorkRepo.open(rdir)
    cfg = Config.from_repo(repo)
    ots = FakeOtsBackend(confirmed=False)

    req1 = stamp(repo, cfg, ots_backend=ots).created_request_id
    assert req1 is not None
    pdir1 = rdir / ".git" / "fossils" / "pending" / req1
    ots_path = pdir1 / "signed.ots"
    orig_ots = ots_path.read_bytes()

    # T01a: ENOSPC during upgrade leaves existing valid `signed.ots` untouched
    ots.confirmed = True

    def _raise_enospc(*_a: object, **_kw: object) -> None:
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(stamp_mod, "commit_admitted_proof", _raise_enospc)
    rep_err = stamp(repo, cfg, update_only=True, ots_backend=ots)
    assert len(rep_err.admitted) == 0 and len(rep_err.upgrade_errors) == 1
    assert ots_path.read_bytes() == orig_ots

    # T03: Concurrent CAS conflict on `refs/fossils/records` must raise ConflictError (never swallowed)
    def _raise_cas_conflict(*_a: object, **_kw: object) -> None:
        raise ConflictError("simulated records CAS conflict")

    monkeypatch.setattr(stamp_mod, "commit_admitted_proof", _raise_cas_conflict)
    with pytest.raises(ConflictError, match="CAS conflict"):
        stamp(repo, cfg, update_only=True, ots_backend=ots)
    assert pdir1.is_dir() and ots_path.read_bytes() == orig_ots
    monkeypatch.undo()

    # T02: Process killed AFTER records admits proof, BEFORE pending dir/ref cleanup -> idempotent convergence
    backup_dir = tmp_path / "pending_backup"
    shutil.copytree(pdir1, backup_dir)
    pref1 = f"refs/fossils/pending/{req1}"
    pref1_oid = repo.resolve_commit(pref1)
    assert pref1_oid is not None

    upd1 = stamp(repo, cfg, update_only=True, ots_backend=ots)
    assert len(upd1.admitted) == 1
    rec_after_1 = repo.resolve_ref(RECORDS_REF)
    assert not pdir1.exists()

    # Restore pending entry + ref to simulate crash right before post-commit cleanup
    shutil.copytree(backup_dir, pdir1)
    repo.update_refs_atomic([(pref1, pref1_oid, None)])
    upd2 = stamp(repo, cfg, update_only=True, ots_backend=ots)
    assert len(upd2.admitted) == 1
    assert not pdir1.exists()
    assert repo.resolve_ref(pref1) is None
    assert repo.resolve_ref(RECORDS_REF) == rec_after_1

    # T01b: ENOSPC while writing a brand-new pending cleans `.tmp-*` stage and pending ref
    (rdir / "b.txt").write_text("v2\n", encoding="utf-8")
    git(rdir, "add", "b.txt")
    git(rdir, "commit", "-m", "v2")
    orig_write_bytes = Path.write_bytes

    def _fail_ots_write(self: Path, data: bytes) -> int:
        if self.name == "signed.ots":
            raise OSError(errno.ENOSPC, "No space left on device")
        return orig_write_bytes(self, data)

    monkeypatch.setattr(Path, "write_bytes", _fail_ots_write)
    with pytest.raises(OSError) as exc_info:
        stamp(repo, cfg, ots_backend=FakeOtsBackend(confirmed=False))
    assert exc_info.value.errno == errno.ENOSPC
    monkeypatch.undo()

    pending_root = rdir / ".git" / "fossils" / "pending"
    assert not any(p.name.startswith(".tmp-") for p in pending_root.iterdir())
    assert repo.list_refs("refs/fossils/pending/") == {}


def test_t07_epull_mid_replay_enospc_rolls_back_and_recovers(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cover T07: ENOSPC mid-way through replaying deltas cleans temp refs and leaves local state untouched."""
    age_key, age_pub = _gen_age_keypair(tmp_path)
    dev_a = init_repo(tmp_path / "dev_a")
    dev_b = init_repo(tmp_path / "dev_b")
    rem = _init_bare(tmp_path / "vault.git")

    (dev_a / "a.txt").write_text("v1\n", encoding="utf-8")
    git(dev_a, "add", "a.txt")
    git(dev_a, "commit", "-m", "v1")
    write_config(dev_a, age_identities=(age_key,), age_recipients=(age_pub,), work_branch="main", remote=rem, remote_branch="vault")
    write_config(dev_b, age_identities=(age_key,), age_recipients=(age_pub,), work_branch="main", remote=rem, remote_branch="vault")

    ra = WorkRepo.open(dev_a)
    epush(ra, Config.from_repo(ra), full=True)
    for i in range(2, 5):
        (dev_a / "a.txt").write_text(f"v{i}\n", encoding="utf-8")
        git(dev_a, "add", "a.txt")
        git(dev_a, "commit", "-m", f"v{i}")
        epush(ra, Config.from_repo(ra))

    rb = WorkRepo.open(dev_b)
    orig_decrypt = sync_mod.decrypt_git_blobs_to_file
    calls = 0

    def _fail_third(*args: object, **kwargs: object) -> object:
        nonlocal calls
        calls += 1
        if calls == 3:
            raise OSError(errno.ENOSPC, "No space left on device")
        return orig_decrypt(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(sync_mod, "decrypt_git_blobs_to_file", _fail_third)
    with pytest.raises(OSError) as exc_info:
        epull(rb, Config.from_repo(rb), strict=True)
    assert exc_info.value.errno == errno.ENOSPC
    monkeypatch.undo()

    assert rb.list_refs("refs/fossils/tmp") == {}
    assert rb.resolve_ref("refs/fossils/remote/work") is None
    assert rb.resolve_ref("refs/heads/main") is None

    res = epull(rb, Config.from_repo(rb), strict=True)
    assert res.work_status == "checked_out"
    assert (dev_b / "a.txt").read_text(encoding="utf-8") == "v4\n"


def test_t08_t09_export_stage_in_dest_parent_exdev_and_readonly_target(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cover T08 (stage in dest.parent + EXDEV cleanup) and T09 (refuse overwriting non-empty read-only target)."""
    ssh_key, fp = _gen_ssh_keypair(tmp_path)
    rdir = init_repo(tmp_path / "repo")
    (rdir / "a.txt").write_text("evidence\n", encoding="utf-8")
    git(rdir, "add", "a.txt")
    git(rdir, "commit", "-m", "v1")
    c1 = git(rdir, "rev-parse", "HEAD")
    write_config(rdir, signing_key=ssh_key, trusted_fingerprints=(fp,))

    repo = WorkRepo.open(rdir)
    cfg = Config.from_repo(repo)
    ots = FakeOtsBackend(confirmed=True)
    stamp(repo, cfg, ots_backend=ots)
    stamp(repo, cfg, update_only=True, ots_backend=ots)

    # T08: Staging dir is created in `dest.parent` (same filesystem) and cleaned up if replace raises EXDEV
    dest_parent = tmp_path / "other_mount"
    dest_parent.mkdir()
    dest = dest_parent / "bundle"
    seen_stage_parent: list[Path] = []

    def _fail_exdev(self: Path, _target: Path) -> Path:
        seen_stage_parent.append(self.parent)
        raise OSError(errno.EXDEV, "Invalid cross-device link")

    monkeypatch.setattr(Path, "replace", _fail_exdev)
    with pytest.raises(ConfigError, match="unavailable"):
        export_proof(repo, cfg, version=c1, dest=dest, ots_backend=ots)
    monkeypatch.undo()

    assert seen_stage_parent == [dest_parent.resolve()]
    assert list(dest_parent.iterdir()) == []

    # T09: Existing non-empty target containing read-only file is never deleted or modified
    existing = tmp_path / "existing_ro"
    existing.mkdir()
    sentinel = existing / "keep.txt"
    sentinel.write_text("precious\n", encoding="utf-8")
    sentinel.chmod(0o444)
    try:
        with pytest.raises(ConfigError, match="empty directory"):
            export_proof(repo, cfg, version=c1, dest=existing, ots_backend=ots)
        assert sentinel.read_text(encoding="utf-8") == "precious\n"
    finally:
        sentinel.chmod(0o644)


def test_t11_pending_symlink_and_corrupt_entries_isolated(tmp_path: Path) -> None:
    """Cover T11: symlink or corrupt entries under `pending/` are isolated without blocking healthy siblings."""
    ssh_key, fp = _gen_ssh_keypair(tmp_path)
    rdir = init_repo(tmp_path / "repo")
    (rdir / "a.txt").write_text("v1\n", encoding="utf-8")
    git(rdir, "add", "a.txt")
    git(rdir, "commit", "-m", "v1")
    write_config(rdir, signing_key=ssh_key, trusted_fingerprints=(fp,))

    repo = WorkRepo.open(rdir)
    cfg = Config.from_repo(repo)
    ots = FakeOtsBackend(confirmed=False)
    req_ok = stamp(repo, cfg, ots_backend=ots).created_request_id
    assert req_ok is not None

    pending_root = rdir / ".git" / "fossils" / "pending"
    bad_dir = pending_root / "corrupt-bad-meta"
    bad_dir.mkdir()
    (bad_dir / "meta.json").write_bytes(b"{not-json")

    expected_errors = {"corrupt-bad-meta"}
    if os.name == "posix":
        (pending_root / "evil-symlink").symlink_to(tmp_path)
        expected_errors.add("evil-symlink")

    st = collect_status(rdir)
    by_id = {item.request_id: item.unreadable for item in st.pending_items}
    assert by_id[req_ok] is False
    for bad_id in expected_errors:
        assert by_id[bad_id] is True

    ots.confirmed = True
    upd = stamp(repo, cfg, update_only=True, ots_backend=ots)
    assert len(upd.admitted) == 1
    assert {e.request_id for e in upd.upgrade_errors} == expected_errors
    with pytest.raises(VerificationError, match="corrupted local pending"):
        run_fsck(repo, cfg, check_local=True, offline=True)


@pytest.mark.skipif(os.name != "posix", reason="POSIX read-only directory permissions")
def test_t12_readonly_repository_allows_reads_and_fails_writes_cleanly(tmp_path: Path) -> None:
    """Cover T12: read-only repo permits status/search/fsck(local+remote)/export and fails writes cleanly."""
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        pytest.skip("root bypasses POSIX read-only permissions")

    ssh_key, fp = _gen_ssh_keypair(tmp_path)
    age_key, age_pub = _gen_age_keypair(tmp_path)
    rdir = init_repo(tmp_path / "repo_ro")
    rem = _init_bare(tmp_path / "vault.git")
    (rdir / "novel.md").write_text("immutable\n", encoding="utf-8")
    git(rdir, "add", "novel.md")
    git(rdir, "commit", "-m", "v1")
    c1 = git(rdir, "rev-parse", "HEAD")
    write_config(
        rdir,
        signing_key=ssh_key,
        trusted_fingerprints=(fp,),
        age_identities=(age_key,),
        age_recipients=(age_pub,),
        work_branch="main",
        remote=rem,
        remote_branch="vault",
    )

    repo = WorkRepo.open(rdir)
    cfg = Config.from_repo(repo)
    ots = FakeOtsBackend(confirmed=True)
    stamp(repo, cfg, ots_backend=ots)
    stamp(repo, cfg, update_only=True, ots_backend=ots)
    epush(repo, cfg, full=True)

    _set_tree_writable(rdir, writable=False)
    try:
        assert len(collect_status(rdir).confirmed_items) == 1
        assert len(search_repo(WorkRepo.open(rdir), c1).entries) == 1
        fsck = run_fsck(
            WorkRepo.open(rdir),
            Config.from_repo(WorkRepo.open(rdir)),
            check_local=True,
            check_remote=True,
            offline=True,
        )
        assert fsck.local is not None and fsck.remote is not None
        out_dir = tmp_path / "writable_export"
        export_proof(
            WorkRepo.open(rdir),
            Config.from_repo(WorkRepo.open(rdir)),
            version=c1,
            dest=out_dir,
            ots_backend=ots,
        )
        assert verify_proof_dir(out_dir / "proof", work_dir=out_dir / "work", ots_backend=ots).work_verified

        env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[2] / "src"))
        proc = subprocess.run(
            [sys.executable, "-m", "fossils", "stamp", "--json"],
            cwd=rdir,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=15,
            check=False,
        )
        assert proc.returncode == 1
        payload = json.loads(proc.stdout.decode("utf-8"))
        assert payload["ok"] is False and payload["error"]["message"]
    finally:
        _set_tree_writable(rdir, writable=True)


def test_t13_t14_multiprocess_lock_contention_and_abrupt_kill_recovery(tmp_path: Path) -> None:
    """Cover T13 (real cross-process mutual exclusion) and T14 (immediate recovery after holder is killed)."""
    rdir = init_repo(tmp_path / "repo_lock")
    (rdir / "a.txt").write_text("v1\n", encoding="utf-8")
    git(rdir, "add", "a.txt")
    git(rdir, "commit", "-m", "v1")

    env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[2] / "src"))
    holder_code = (
        "import time\n"
        "from pathlib import Path\n"
        "from fossils.git import WorkRepo\n"
        f"r = WorkRepo.open(Path({str(rdir)!r}))\n"
        "with r.lock('sync.lock'):\n"
        "    print('LOCKED', flush=True)\n"
        "    time.sleep(30)\n"
    )
    waiter_code = (
        "from pathlib import Path\n"
        "from fossils.git import WorkRepo\n"
        f"r = WorkRepo.open(Path({str(rdir)!r}))\n"
        "with r.lock('sync.lock'):\n"
        "    print('ACQUIRED', flush=True)\n"
    )

    p1 = subprocess.Popen(
        [sys.executable, "-c", holder_code],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    p2: subprocess.Popen[str] | None = None
    try:
        assert p1.stdout is not None and p1.stdout.readline().strip() == "LOCKED"
        p2 = subprocess.Popen(
            [sys.executable, "-c", waiter_code],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        time.sleep(0.35)
        # T13: second process must remain blocked while p1 holds the exclusive lock
        assert p2.poll() is None

        # T14: abruptly kill p1 (SIGKILL on POSIX, TerminateProcess on Windows) -> OS releases lock, p2 proceeds
        p1.kill()
        p1.wait(timeout=5)
        out2, err2 = p2.communicate(timeout=10)
        assert p2.returncode == 0 and out2.strip() == "ACQUIRED", f"waiter failed: {out2!r} {err2!r}"
        assert (rdir / ".git" / "fossils" / "sync.lock").is_file()
    finally:
        for proc in (p1, p2):
            if proc is not None and proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
