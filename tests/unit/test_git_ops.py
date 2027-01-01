"""Unit tests for fossils.git (`Repo`, `WorkRepo`, lifecycle factories, and Git plumbing)."""

from __future__ import annotations

import errno
import importlib.util
import io
import os
import stat
import subprocess
import sys
import types
from collections.abc import Callable
from pathlib import Path

import pytest
from conftest import commit_file, git

from fossils.merkle import reject_git_lfs_pointers
from fossils.git import (
    ConfigError,
    ConflictError,
    FossilsError,
    Repo,
    TreeEntry,
    VerificationError,
    WorkRepo,
    hash_tree_entries,
    iter_blob_chunks,
    ls_remote_head,
    rmtree_force,
    temp_dir,
)


def test_update_refs_atomic_create_update_delete_and_rollback(tmp_git_repo: Path) -> None:
    c1 = commit_file(tmp_git_repo, "a.txt", b"1", "c1")
    c2 = commit_file(tmp_git_repo, "a.txt", b"2", "c2")
    repo = Repo.open(tmp_git_repo)

    # Atomic batch create.
    repo.update_refs_atomic(
        [
            ("refs/fossils/r1", c1, None),
            ("refs/fossils/r2", c1, None),
        ]
    )
    assert repo.resolve_ref("refs/fossils/r1") == c1
    assert repo.resolve_ref("refs/fossils/r2") == c1

    # CAS mismatch on second item must roll back the entire batch (r1 stays at c1).
    with pytest.raises(ConflictError) as exc_info:
        repo.update_refs_atomic(
            [
                ("refs/fossils/r1", c2, c1),
                ("refs/fossils/r2", c2, c2),  # wrong old OID (actual is c1)
            ]
        )
    assert exc_info.value.exit_code == 4
    assert repo.resolve_ref("refs/fossils/r1") == c1
    assert repo.resolve_ref("refs/fossils/r2") == c1

    # Duplicate create must also reject and roll back new refs in the same batch.
    with pytest.raises(ConflictError):
        repo.update_refs_atomic(
            [
                ("refs/fossils/r3", c2, None),
                ("refs/fossils/r1", c2, None),  # already exists
            ]
        )
    assert repo.resolve_ref("refs/fossils/r3") is None
    assert repo.resolve_ref("refs/fossils/r1") == c1

    # Valid CAS update + CAS delete in one atomic batch.
    repo.update_refs_atomic(
        [
            ("refs/fossils/r1", c2, c1),
            ("refs/fossils/r2", None, c1),
        ]
    )
    assert repo.resolve_ref("refs/fossils/r1") == c2
    assert repo.resolve_ref("refs/fossils/r2") is None

    # Unconditional update (old_oid="") and unconditional delete (old_oid=None).
    repo.update_refs_atomic([("refs/fossils/r1", c1, "")])
    assert repo.resolve_ref("refs/fossils/r1") == c1
    repo.update_refs_atomic([("refs/fossils/r1", None, None)])
    assert repo.resolve_ref("refs/fossils/r1") is None


def test_ahead_behind_all_relations(tmp_git_repo: Path) -> None:
    c1 = commit_file(tmp_git_repo, "file.txt", b"v1", "c1")
    c2 = commit_file(tmp_git_repo, "file.txt", b"v2", "c2")
    c3 = commit_file(tmp_git_repo, "file.txt", b"v3", "c3")

    git(tmp_git_repo, "checkout", "-b", "other", c1)
    c4 = commit_file(tmp_git_repo, "other.txt", b"side", "c4")
    git(tmp_git_repo, "checkout", "main")

    repo = Repo.open(tmp_git_repo)
    assert repo.ahead_behind(c3, c3) == (0, 0)
    assert repo.ahead_behind(c3, c1) == (2, 0)
    assert repo.ahead_behind(c1, c3) == (0, 2)
    assert repo.ahead_behind(c3, c4) == (2, 1)
    assert repo.ahead_behind(c2, c4) == (1, 1)


@pytest.mark.parametrize("initial", ["main", "master"])
def test_initial_checkout_preserves_concurrently_created_branch(tmp_git_repo: Path, initial: str) -> None:
    git(tmp_git_repo, "symbolic-ref", "HEAD", f"refs/heads/{initial}")
    repo = Repo.open(tmp_git_repo)
    tree = repo.mktree([])
    remote = repo.commit_tree(tree, [], "remote")
    concurrent = repo.commit_tree(tree, [], "concurrent")
    assert repo.resolve_commit("HEAD") is None
    repo.update_refs_atomic([("refs/heads/main", concurrent, None)])
    with pytest.raises(ConflictError):
        repo.checkout_branch("main", remote)
    assert repo.resolve_ref("refs/heads/main") == concurrent
    assert repo.current_branch_ref() == f"refs/heads/{initial}"


def test_extract_blobs_keeps_existing_file_on_collision(tmp_git_repo: Path, tmp_path: Path) -> None:
    repo = Repo.open(tmp_git_repo)
    oid = repo.hash_object_write(b"new")
    first, existing = tmp_path / "first", tmp_path / "existing"
    existing.write_bytes(b"original")
    with pytest.raises(FileExistsError):
        repo.extract_blobs_batch([(oid, first), (oid, existing)])
    assert not first.exists()
    assert existing.read_bytes() == b"original"


def test_stream_blobs_batch_edge_cases(tmp_git_repo: Path) -> None:
    c1 = commit_file(tmp_git_repo, "a.txt", b"hello", "c1")
    repo = Repo.open(tmp_git_repo)

    def _unexpected_blob(*_args: object) -> None:
        pytest.fail("on_blob callback should not be invoked")

    repo.stream_blobs_batch([], _unexpected_blob)

    with pytest.raises(FossilsError):
        repo.stream_blobs_batch([c1], _unexpected_blob)  # commit, not blob

    with pytest.raises(FossilsError):
        repo.stream_blobs_batch(["0" * 40], _unexpected_blob)  # missing object


def test_cat_file_batch_cleanup_and_error_handling(
    tmp_git_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`read_tree_dag` and `stream_blobs_batch` clean up processes/pipes and raise `FossilsError`."""
    c1 = commit_file(tmp_git_repo, "a.txt", b"hello", "c1")
    tree_oid = git(tmp_git_repo, "rev-parse", f"{c1}^{{tree}}")
    blob_oid = git(tmp_git_repo, "rev-parse", f"{c1}:a.txt")
    repo = Repo.open(tmp_git_repo)

    # Exception inside `on_blob` must kill/reap the real subprocess and close all pipes.
    real_popen = subprocess.Popen
    spawned: list[subprocess.Popen[bytes]] = []

    def _track_popen(*args: object, **kwargs: object) -> subprocess.Popen[bytes]:
        proc = real_popen(*args, **kwargs)
        spawned.append(proc)
        return proc

    def _boom(*_args: object) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(subprocess, "Popen", _track_popen)
    with pytest.raises(RuntimeError, match="boom"):
        repo.stream_blobs_batch([blob_oid], _boom)
    proc = spawned[0]
    assert proc.poll() is not None
    assert proc.stdin and proc.stdin.closed
    assert proc.stdout and proc.stdout.closed
    assert proc.stderr and proc.stderr.closed

    # Non-zero exit from `git cat-file --batch` raises FossilsError with redacted stderr.
    class _FailingProc:
        def __init__(self, stdout_bytes: bytes) -> None:
            self.stdin = io.BytesIO()
            self.stdout = io.BytesIO(stdout_bytes)
            self.stderr = io.BytesIO(b"fatal: https://user:secret@example.com/repo.git failed\n")

        def poll(self) -> int:
            return 128

        def wait(self) -> int:
            return 128

        def kill(self) -> None:
            pass

    raw_tree = b"100644 a.txt\x00" + bytes.fromhex(blob_oid)
    cases = (
        (
            f"{blob_oid} blob 5\n".encode("ascii") + b"hello\n",
            lambda: repo.stream_blobs_batch([blob_oid], lambda _i, _o, s, st: st.read(s)),
        ),
        (
            f"{tree_oid} tree {len(raw_tree)}\n".encode("ascii") + raw_tree + b"\n",
            lambda: repo.read_tree_dag([tree_oid]),
        ),
    )
    for payload, call in cases:
        fake = _FailingProc(payload)
        monkeypatch.setattr(subprocess, "Popen", lambda *_a, _f=fake, **_kw: _f)
        with pytest.raises(FossilsError, match=r"git cat-file --batch failed \(exit 128\)") as exc:
            call()
        assert "secret" not in str(exc.value)
        assert "https://***@example.com/repo.git" in str(exc.value)
        assert fake.stdin.closed and fake.stdout.closed and fake.stderr.closed


def test_hash_files_write_batch_and_errors(tmp_git_repo: Path, tmp_path: Path) -> None:
    repo = Repo.open(tmp_git_repo)

    assert repo.hash_files_write([]) == []

    files = [
        (tmp_path / "first.bin", b"alpha\r\n"),
        (tmp_path / "-leading-dash.bin", b"beta\x00bytes"),
        (tmp_path / "third.bin", b"gamma"),
    ]
    for path, payload in files:
        path.write_bytes(payload)

    oids = repo.hash_files_write([path for path, _ in files])
    assert oids == [repo.hash_object_write(payload) for _, payload in files]
    assert repo.objects_exist(oids)

    with pytest.raises(FossilsError):
        repo.hash_files_write([files[0][0], tmp_path / "missing.bin"])


def test_iter_blob_chunks() -> None:
    oid = "a" * 40

    # Zero-byte blob yields nothing and preserves trailing delimiter.
    empty_stream = io.BytesIO(b"\n")
    assert list(iter_blob_chunks(empty_stream, 0, oid)) == []
    assert empty_stream.read() == b"\n"

    # Multi-chunk blob reads exact bytes and preserves trailing delimiter and subsequent data.
    payload = b"x" * 70_000 + b"y" * 70_000
    multi_stream = io.BytesIO(payload + b"\nnext")
    chunks = list(iter_blob_chunks(multi_stream, len(payload), oid))
    assert len(chunks) > 1
    assert b"".join(chunks) == payload
    assert multi_stream.read() == b"\nnext"

    # Truncated stream raises FossilsError with the expected message.
    truncated_stream = io.BytesIO(b"short")
    with pytest.raises(FossilsError, match=f"truncated blob stream for {oid}"):
        list(iter_blob_chunks(truncated_stream, 10, oid))


@pytest.mark.parametrize(
    "bad_oid",
    [
        "abc\ndef",
        "0" * 40 + "\x00delete refs/heads/main\x00\x00",
        "not-a-hex-oid",
        "g" * 40,
        "a" * 39,
        "a" * 41,
        "a" * 40 + "\n",
    ],
)
def test_update_refs_atomic_rejects_invalid_oids(tmp_git_repo: Path, bad_oid: str) -> None:
    c1 = commit_file(tmp_git_repo, "a.txt", b"1", "c1")
    repo = Repo.open(tmp_git_repo)

    # Invalid new_oid must raise FossilsError (NOT ConflictError).
    with pytest.raises(FossilsError) as exc_new:
        repo.update_refs_atomic([("refs/fossils/bad", bad_oid, None)])
    assert not isinstance(exc_new.value, ConflictError)
    assert exc_new.value.exit_code == 1

    # Invalid old_oid on update and delete must also raise FossilsError (NOT ConflictError).
    with pytest.raises(FossilsError) as exc_old_upd:
        repo.update_refs_atomic([("refs/fossils/bad", c1, bad_oid)])
    assert not isinstance(exc_old_upd.value, ConflictError)
    assert exc_old_upd.value.exit_code == 1

    with pytest.raises(FossilsError) as exc_old_del:
        repo.update_refs_atomic([("refs/fossils/bad", None, bad_oid)])
    assert not isinstance(exc_old_del.value, ConflictError)
    assert exc_old_del.value.exit_code == 1

    # Empty string new_oid is also invalid.
    with pytest.raises(FossilsError) as exc_empty:
        repo.update_refs_atomic([("refs/fossils/bad", "", None)])
    assert not isinstance(exc_empty.value, ConflictError)
    assert repo.resolve_ref("refs/fossils/bad") is None
    assert repo.resolve_ref("refs/heads/main") == c1


def test_run_git_disables_terminal_prompts_and_stdin(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """_run_git must isolate stdin and set GIT_TERMINAL_PROMPT=0 so commands never hang."""
    from fossils import git as git_mod

    seen: list[dict[str, object]] = []

    def _fake_run(cmd, **kwargs):
        seen.append({"cmd": cmd, **kwargs})
        return subprocess.CompletedProcess(cmd, 0, b"ok\n", b"")

    monkeypatch.setenv("GIT_TERMINAL_PROMPT", "1")
    monkeypatch.setattr(subprocess, "run", _fake_run)
    git_mod._run_git(["status"])
    assert seen[0]["stdin"] == subprocess.DEVNULL
    assert isinstance(seen[0]["env"], dict)
    assert seen[0]["env"]["GIT_TERMINAL_PROMPT"] == "0"
    assert "GIT_DIR" not in seen[0]["env"]

    git_mod._run_git(["hash-object", "--stdin"], input_bytes=b"abc")
    assert seen[1]["stdin"] is None
    assert seen[1]["input"] == b"abc"
    assert seen[1]["env"]["GIT_TERMINAL_PROMPT"] == "0"
    assert seen[1]["env"]["GIT_NO_REPLACE_OBJECTS"] == "1"


def test_repo_open_ignores_foreign_git_dir_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Host GIT_DIR pointing to another repo must never cross-contaminate Repo.open."""
    from conftest import init_repo

    repo_a = init_repo(tmp_path / "repo_a")
    repo_b = init_repo(tmp_path / "repo_b")
    monkeypatch.setenv("GIT_DIR", str(repo_b / ".git"))
    monkeypatch.setenv("GIT_WORK_TREE", str(repo_b))

    found = Repo.open(repo_a)
    assert isinstance(found, WorkRepo)
    assert found.toplevel == repo_a.resolve()
    assert found.common_dir == (repo_a / ".git").resolve()


def test_repo_factories_open_bare_and_temporary_lifecycle(
    tmp_git_repo: Path,
    tmp_path: Path,
) -> None:
    """Repo.open returns WorkRepo; open_bare and temporary return bare Repo with managed cleanup."""
    work = Repo.open(tmp_git_repo)
    assert isinstance(work, WorkRepo)

    bare_dir = tmp_path / "cache.git"
    bare = Repo.init_bare(bare_dir, git_config={"core.compression": "0"})
    assert type(bare) is Repo
    assert not isinstance(bare, WorkRepo)
    assert git(bare_dir, "config", "--local", "core.compression") == "0"
    assert Repo.open_bare(bare_dir) == bare

    temp_path: Path | None = None
    with Repo.temporary() as temp_repo:
        assert type(temp_repo) is Repo
        temp_path = temp_repo.toplevel
        assert temp_path.is_dir()
        assert git(temp_path, "config", "--local", "gc.auto") == "0"
        assert git(temp_path, "config", "--local", "maintenance.auto") == "false"
        oid = temp_repo.hash_object_write(b"ephemeral")
        assert temp_repo.objects_exist([oid]) is True
    assert temp_path is not None and not temp_path.exists()


def test_remote_url_rejects_option_injection(tmp_git_repo: Path) -> None:
    """Leading `-` URLs like `--upload-pack=false:x` must be rejected with ConfigError."""
    repo = Repo.open(tmp_git_repo)
    for bad_url in ("--upload-pack=false:x", "--receive-pack=id:x", "-oProxyCommand=id:x"):
        with pytest.raises(ConfigError):
            repo.resolve_remote_url(bad_url)
        with pytest.raises(ConfigError):
            repo.resolve_sync_remote_url(bad_url)
        with pytest.raises(ConfigError):
            ls_remote_head(bad_url, "main")


def test_resolve_sync_remote_url_aliases_local_paths_and_invalid_inputs(
    tmp_git_repo: Path,
    tmp_path: Path,
) -> None:
    """Sync remote resolution enforces matching fetch/push URLs, normalizes paths, and redacts errors."""
    repo = Repo.open(tmp_git_repo)
    bare_a = tmp_path / "bare_a.git"
    bare_b = tmp_path / "bare_b.git"

    # Matching fetch/push alias resolves to the normalized target.
    git(tmp_git_repo, "remote", "add", "matching", str(bare_a))
    assert repo.resolve_sync_remote_url("matching") == str(bare_a.resolve())

    # Split fetch/push alias raises ConfigError.
    git(tmp_git_repo, "remote", "add", "split", str(bare_a))
    git(tmp_git_repo, "remote", "set-url", "--push", "split", str(bare_b))
    with pytest.raises(ConfigError, match="separate fetch and push URLs"):
        repo.resolve_sync_remote_url("split")

    # Push-only alias fails closed as a split URL instead of falling back to a local path.
    git(tmp_git_repo, "config", "--local", "remote.pushonly.pushurl", str(bare_b))
    with pytest.raises(ConfigError, match="separate fetch and push URLs"):
        repo.resolve_sync_remote_url("pushonly")

    # Raw relative local path normalizes against the repo toplevel.
    assert repo.resolve_sync_remote_url("../bare_a.git") == str(
        (repo.toplevel / "../bare_a.git").resolve()
    )

    # Empty input and control characters fail with ConfigError and redact embedded URL credentials.
    with pytest.raises(ConfigError, match="invalid remote target"):
        repo.resolve_sync_remote_url("")

    secret_bad = "https://alice:ghp_SecretToken999@example.com/org/repo.git\n"
    with pytest.raises(ConfigError) as exc_info:
        repo.resolve_sync_remote_url(secret_bad)
    assert "ghp_SecretToken999" not in str(exc_info.value)
    assert "https://***@example.com/org/repo.git" in str(exc_info.value)


def test_bundle_list_heads_valid_utf8_and_rejects_non_utf8_ref(
    tmp_git_repo: Path,
    tmp_path: Path,
) -> None:
    """Valid UTF-8 bundle heads parse normally; non-UTF-8 refnames fail closed with exit code 3."""
    c1 = commit_file(tmp_git_repo, "a.txt", b"1", "c1")
    repo = Repo.open(tmp_git_repo)

    utf8_ref = "refs/heads/café"
    git(tmp_git_repo, "update-ref", utf8_ref, c1)
    valid_bundle = tmp_path / "valid.bundle"
    git(tmp_git_repo, "bundle", "create", str(valid_bundle), "refs/heads/main", utf8_ref)
    repo.bundle_verify(valid_bundle)
    assert set(repo.bundle_list_heads(valid_bundle)) == {
        (c1, "refs/heads/main"),
        (c1, utf8_ref),
    }

    bad_bundle = tmp_path / "bad.bundle"
    # Patch the bundle header bytes directly (avoids OS/FS non-UTF-8 filename restrictions on APFS/NTFS).
    raw_bundle = valid_bundle.read_bytes()
    patched = raw_bundle.replace(b"refs/heads/main\n", b"refs/heads/bad-\xff-ref\n", 1)
    assert patched != raw_bundle
    bad_bundle.write_bytes(patched)
    repo.bundle_verify(bad_bundle)
    with pytest.raises(VerificationError) as exc_info:
        repo.bundle_list_heads(bad_bundle)
    assert exc_info.value.exit_code == 3


@pytest.mark.parametrize(
    "stdout",
    [
        b"deadbeef\n",
        b"\xff" * 40 + b" refs/heads/main\n",
        b"a" * 40 + b" refs/heads/bad-\xff-ref\n",
        b"not-a-hex-oid refs/heads/main\n",
        b"a" * 40 + b" \n",
    ],
)
def test_bundle_list_heads_rejects_malformed_lines(
    tmp_git_repo: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    stdout: bytes,
) -> None:
    """Malformed list-heads lines must raise VerificationError (exit code 3)."""
    from fossils import git as git_mod

    repo = Repo.open(tmp_git_repo)
    monkeypatch.setattr(
        git_mod,
        "_run_git",
        lambda args, **kwargs: subprocess.CompletedProcess(args, 0, stdout, b""),
    )
    with pytest.raises(VerificationError) as exc_info:
        repo.bundle_list_heads(tmp_path / "dummy.bundle")
    assert exc_info.value.exit_code == 3


def test_repo_lock_creates_lockfile_and_releases_on_exit_and_exception(tmp_git_repo: Path) -> None:
    """repo.lock creates `<common_dir>/fossils/<filename>` and releases lock on exit/error."""
    repo = Repo.open(tmp_git_repo)
    lock_path = repo.common_dir / "fossils" / "test.lock"
    assert not lock_path.exists()

    def _try_nonblocking_lock() -> bool:
        with lock_path.open("a+b") as probe:
            if sys.platform == "win32":
                import msvcrt

                probe.seek(0)
                try:
                    msvcrt.locking(probe.fileno(), msvcrt.LK_NBLCK, 1)
                except OSError:
                    return False
                probe.seek(0)
                msvcrt.locking(probe.fileno(), msvcrt.LK_UNLCK, 1)
                return True
            import fcntl

            try:
                fcntl.flock(probe.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return False
            fcntl.flock(probe.fileno(), fcntl.LOCK_UN)
            return True

    with repo.lock("test.lock"):
        assert lock_path.is_file()
        assert not _try_nonblocking_lock()
    assert _try_nonblocking_lock()

    with pytest.raises(RuntimeError, match="boom"):
        with repo.lock("test.lock"):
            assert not _try_nonblocking_lock()
            raise RuntimeError("boom")
    assert _try_nonblocking_lock()


def _load_windows_git_module(
    monkeypatch: pytest.MonkeyPatch,
    locking: Callable[[int, int, int], None],
) -> types.ModuleType:
    from fossils import git as git_mod

    fake_msvcrt = types.SimpleNamespace(LK_LOCK=1, LK_UNLCK=0, locking=locking)
    monkeypatch.setitem(sys.modules, "fcntl", None)
    monkeypatch.setitem(sys.modules, "msvcrt", fake_msvcrt)
    assert git_mod.__file__ is not None
    spec = importlib.util.spec_from_file_location("_test_fossils_git_win", git_mod.__file__)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, module)
    spec.loader.exec_module(module)
    return module


def test_windows_lock_file_fails_closed_on_eacces(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Windows `_lock_file` must propagate `EACCES` immediately instead of retrying."""
    attempts = 0

    def fake_locking(fd: int, mode: int, nbytes: int) -> None:
        nonlocal attempts
        attempts += 1
        if attempts > 5:
            raise AssertionError("unbounded retry loop on EACCES")
        raise OSError(errno.EACCES, "Permission denied")

    win_git = _load_windows_git_module(monkeypatch, fake_locking)
    with (tmp_path / "test.lock").open("a+b") as handle:
        with pytest.raises(OSError) as exc_info:
            win_git._lock_file(handle)
    assert exc_info.value.errno == errno.EACCES
    assert attempts == 1


def test_windows_lock_file_retries_edeadlk_until_acquired(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Windows `_lock_file` must retry transient `EDEADLK` contention until acquired."""
    attempts = 0

    def fake_locking(fd: int, mode: int, nbytes: int) -> None:
        nonlocal attempts
        attempts += 1
        if attempts < 3:
            raise OSError(errno.EDEADLK, "Resource deadlock avoided")

    win_git = _load_windows_git_module(monkeypatch, fake_locking)
    with (tmp_path / "test.lock").open("a+b") as handle:
        win_git._lock_file(handle)
    assert attempts == 3


def test_rmtree_force_and_temp_dir_clean_readonly_files(tmp_path: Path) -> None:
    """`rmtree_force` and `temp_dir` remove directories containing read-only files cleanly."""
    ro_dir = tmp_path / "ro_tree"
    nested = ro_dir / "objects" / "pack"
    nested.mkdir(parents=True)
    ro_file = nested / "pack-test.idx"
    ro_file.write_bytes(b"pack")
    os.chmod(ro_file, stat.S_IREAD)
    rmtree_force(ro_dir)
    assert not ro_dir.exists()

    with temp_dir(prefix="fossils-ro-", dir=tmp_path) as td:
        f = td / "readonly.bin"
        f.write_bytes(b"data")
        os.chmod(f, stat.S_IREAD)
        created = td
    assert not created.exists()


def test_push_ref_with_lease_enforces_exact_expected_remote_tip(
    tmp_git_repo: Path,
    tmp_path: Path,
) -> None:
    """`push_ref` with lease covers initial creation, concurrent advance, rollback, and deletion."""
    c1 = commit_file(tmp_git_repo, "a.txt", b"1", "c1")
    c2 = commit_file(tmp_git_repo, "a.txt", b"2", "c2")
    c3 = commit_file(tmp_git_repo, "a.txt", b"3", "c3")

    bare = tmp_path / "remote.git"
    bare.mkdir()
    git(bare, "init", "--bare")
    repo = Repo.open(tmp_git_repo)
    ref = "refs/heads/main"

    # Initial creation with empty lease succeeds; repeating empty lease after creation fails.
    repo.push_ref(str(bare), f"{c1}:{ref}", lease=(ref, None))
    assert git(bare, "rev-parse", ref) == c1
    with pytest.raises(ConflictError) as exc_create:
        repo.push_ref(str(bare), f"{c2}:{ref}", lease=(ref, None))
    assert exc_create.value.exit_code == 4

    # Matching lease advances c1 -> c2; stale lease c1 after advance fails.
    repo.push_ref(str(bare), f"{c2}:{ref}", lease=(ref, c1))
    assert git(bare, "rev-parse", ref) == c2
    with pytest.raises(ConflictError) as exc_adv:
        repo.push_ref(str(bare), f"{c3}:{ref}", lease=(ref, c1))
    assert exc_adv.value.exit_code == 4

    # Rollback remote c2 -> c1: even though c1 -> c3 is fast-forward, lease expecting c2 MUST fail.
    git(bare, "update-ref", ref, c1, c2)
    with pytest.raises(ConflictError) as exc_rollback:
        repo.push_ref(str(bare), f"{c3}:{ref}", lease=(ref, c2))
    assert exc_rollback.value.exit_code == 4
    assert git(bare, "rev-parse", ref) == c1

    # Deletion of remote ref: lease expecting c1 MUST fail instead of recreating the branch.
    git(bare, "update-ref", "-d", ref)
    with pytest.raises(ConflictError) as exc_del:
        repo.push_ref(str(bare), f"{c3}:{ref}", lease=(ref, c1))
    assert exc_del.value.exit_code == 4
    assert ls_remote_head(str(bare), "main") is None


def test_list_small_blobs_handles_carriage_return_utf8_filename(tmp_git_repo: Path) -> None:
    """`list_small_blobs` must split rev-list output on LF only, preserving CR+UTF-8 paths."""
    repo = Repo.open(tmp_git_repo)
    raw_path = b"foo\r" + "über.txt".encode("utf-8")

    def _commit_blob(content: bytes, message: str) -> str:
        blob_oid = git(tmp_git_repo, "hash-object", "-w", "--stdin", input_bytes=content)
        tree_entry = b"100644 blob " + blob_oid.encode("ascii") + b"\t" + raw_path + b"\x00"
        tree_oid = git(tmp_git_repo, "mktree", "-z", input_bytes=tree_entry)
        commit_oid = git(tmp_git_repo, "commit-tree", tree_oid, "-m", message)
        git(tmp_git_repo, "update-ref", "HEAD", commit_oid)
        return blob_oid

    normal_oid = _commit_blob(b"hello\n", "normal blob with CR filename")
    assert repo.list_small_blobs(["HEAD"], max_bytes=1024) == [(normal_oid, raw_path)]
    reject_git_lfs_pointers(repo, ["HEAD"])

    lfs_pointer = (
        b"version https://git-lfs.github.com/spec/v1\n"
        b"oid sha256:" + b"a" * 64 + b"\n"
        b"size 123\n"
    )
    lfs_oid = _commit_blob(lfs_pointer, "lfs pointer with CR filename")
    assert repo.list_small_blobs(["HEAD"], max_bytes=1024) == [(lfs_oid, raw_path)]
    with pytest.raises(VerificationError) as exc_info:
        reject_git_lfs_pointers(repo, ["HEAD"])
    assert exc_info.value.exit_code == 3


def test_ls_remote_head_ignores_unrelated_non_utf8_refs(
    tmp_git_repo: Path,
    bare_git_repo: Path,
) -> None:
    """`ls_remote_head` must ignore non-UTF-8 suffix-matching refs and resolve exact UTF-8 heads."""
    c_main = commit_file(tmp_git_repo, "a.txt", b"main", "main commit")
    c_other = commit_file(tmp_git_repo, "b.txt", b"other", "other commit")
    git(tmp_git_repo, "push", str(bare_git_repo), f"{c_main}:refs/heads/main")
    git(tmp_git_repo, "push", str(bare_git_repo), f"{c_other}:refs/heads/café")

    # Add a non-UTF-8 ref that matches the `refs/heads/main` suffix and sorts before it.
    # Write directly to `packed-refs` so it works on filesystems that enforce UTF-8 filenames (APFS/NTFS).
    packed_refs = bare_git_repo / "packed-refs"
    packed_refs.write_bytes(
        b"# pack-refs with: peeled fully-peeled sorted\n"
        + f"{c_other} ".encode("ascii")
        + b"refs/heads/a\xff/refs/heads/main\n"
    )

    assert ls_remote_head(str(bare_git_repo), "main") == c_main
    assert ls_remote_head(str(bare_git_repo), "café") == c_other

    # When `refs/heads/main` is absent, the non-UTF-8 suffix-matching ref must still yield None.
    git(bare_git_repo, "update-ref", "-d", "refs/heads/main")
    assert ls_remote_head(str(bare_git_repo), "main") is None


def test_list_commit_refs(tmp_git_repo: Path) -> None:
    """`list_commit_refs` resolves direct commits and peeled commit tags, ignoring non-commits."""
    c1 = commit_file(tmp_git_repo, "a.txt", b"one", "c1")
    c2 = commit_file(tmp_git_repo, "a.txt", b"two", "c2")
    repo = Repo.open(tmp_git_repo)

    # Direct commit refs inside and outside the target prefix.
    git(tmp_git_repo, "update-ref", "refs/fossils/pending/direct", c1)
    git(tmp_git_repo, "update-ref", "refs/fossils/other/ignored", c2)

    # Annotated tag pointing to a commit under the prefix must peel to c2.
    commit_tag = git(
        tmp_git_repo,
        "mktag",
        input_bytes=(
            f"object {c2}\n"
            "type commit\n"
            "tag annotated-commit\n"
            "tagger Test <test@example.com> 1700000000 +0000\n\n"
            "annotated tag to commit\n"
        ).encode("ascii"),
    )
    git(tmp_git_repo, "update-ref", "refs/fossils/pending/tag-commit", commit_tag)

    # Non-commit refs (blob, tree, and annotated tag pointing to a blob) must be omitted.
    blob_oid = git(tmp_git_repo, "hash-object", "-w", "--stdin", input_bytes=b"payload")
    tree_oid = git(tmp_git_repo, "rev-parse", f"{c1}^{{tree}}")
    blob_tag = git(
        tmp_git_repo,
        "mktag",
        input_bytes=(
            f"object {blob_oid}\n"
            "type blob\n"
            "tag annotated-blob\n"
            "tagger Test <test@example.com> 1700000000 +0000\n\n"
            "annotated tag to blob\n"
        ).encode("ascii"),
    )
    git(tmp_git_repo, "update-ref", "refs/fossils/pending/blob-ref", blob_oid)
    git(tmp_git_repo, "update-ref", "refs/fossils/pending/tree-ref", tree_oid)
    git(tmp_git_repo, "update-ref", "refs/fossils/pending/tag-blob", blob_tag)

    assert repo.list_commit_refs("refs/fossils/pending/") == {
        "refs/fossils/pending/direct": c1,
        "refs/fossils/pending/tag-commit": c2,
    }
    assert repo.list_commit_refs("refs/fossils/missing/") == {}
    assert repo.list_commit_refs("") == {}
    assert repo.list_commit_refs("refs/fossils/pending/\x00bad") == {}
    assert repo.list_commit_refs("refs/fossils/pending/\nbad") == {}
    assert repo.list_commit_refs("refs/fossils/pending/\rbad") == {}


def test_is_local_path_distinguishes_windows_paths_from_urls() -> None:
    from fossils.git import is_local_path

    for local in (
        "/tmp/vault.git",
        "../vault.git",
        "./dir:with:colon/vault.git",
        r"C:\Users\alice\vault.git",
        "D:/repos/vault.git",
        r"\\server\share\vault.git",
    ):
        assert is_local_path(local) is True, local

    for remote in (
        "https://example.com/org/repo.git",
        "ssh://git@example.com/org/repo.git",
        "file:///C:/Users/alice/vault.git",
        "git@github.com:org/repo.git",
        "g:repo.git",
        "myhost:repos/vault.git",
        "[2001:db8::1]:repos/vault.git",
    ):
        assert is_local_path(remote) is False, remote


def test_list_refs_and_repo_identity_invariants(tmp_git_repo: Path, tmp_path: Path) -> None:
    """`list_refs` returns all object types under a prefix; `object_format` & `is_ancestor` behave consistently."""
    c1 = commit_file(tmp_git_repo, "a.txt", b"1", "c1")
    repo = Repo.open(tmp_git_repo)
    assert repo.object_format() == "sha1"
    assert repo.is_ancestor(c1, c1) is True

    blob_oid = repo.hash_object_write(b"meta\n")
    repo.update_refs_atomic(
        [
            ("refs/fossils/remote/work", c1, None),
            ("refs/fossils/remote/recipients", blob_oid, None),
        ]
    )
    assert repo.list_refs("refs/fossils/remote/") == {
        "refs/fossils/remote/work": c1,
        "refs/fossils/remote/recipients": blob_oid,
    }
    assert repo.list_refs("refs/fossils/absent/") == {}
    assert repo.list_refs("refs/fossils/remote/\nbad") == {}

    bare256 = Repo.init_bare(tmp_path / "b256.git", object_format="sha256")
    assert bare256.object_format() == "sha256"
    reopened = Repo.open_bare(tmp_path / "b256.git", object_format="sha256")
    assert reopened.object_format() == "sha256"
    assert reopened == bare256


def test_open_bare_and_init_bare_are_non_destructive(tmp_path: Path) -> None:
    """`open_bare` strictly opens existing bare repos and `init_bare` refuses existing paths."""
    missing = tmp_path / "missing.git"
    with pytest.raises(ConfigError, match="not a valid bare Git repository"):
        Repo.open_bare(missing)
    assert not missing.exists()

    bare_dir = tmp_path / "b256.git"
    Repo.init_bare(bare_dir, object_format="sha256")
    sentinel = bare_dir / "sentinel.txt"
    sentinel.write_text("keep", encoding="utf-8")

    # Existing path refuses init_bare without deleting files.
    with pytest.raises(ConfigError, match="existing path"):
        Repo.init_bare(bare_dir, object_format="sha1")
    assert sentinel.read_text(encoding="utf-8") == "keep"

    # Object-format mismatch and corrupt config fail closed in open_bare without deleting files.
    with pytest.raises(ConfigError, match="object format mismatch"):
        Repo.open_bare(bare_dir, object_format="sha1")
    assert sentinel.read_text(encoding="utf-8") == "keep"

    (bare_dir / "config").write_text("<<<corrupted", encoding="utf-8")
    with pytest.raises(ConfigError, match="not a valid bare Git repository"):
        Repo.open_bare(bare_dir)
    assert sentinel.read_text(encoding="utf-8") == "keep"

    # Existing non-bare directory without HEAD is preserved by both open_bare and init_bare.
    partial_dir = tmp_path / "partial.git"
    partial_dir.mkdir()
    partial_file = partial_dir / "keep.txt"
    partial_file.write_text("keep", encoding="utf-8")
    with pytest.raises(ConfigError, match="not a valid bare Git repository"):
        Repo.open_bare(partial_dir)
    with pytest.raises(ConfigError, match="existing path"):
        Repo.init_bare(partial_dir)
    assert partial_file.read_text(encoding="utf-8") == "keep"


def test_read_tree_dag_returns_tree_entries_and_hash_tree_entries_matches_mktree(
    tmp_git_repo: Path,
    tmp_path: Path,
) -> None:
    """`read_tree_dag` returns `TreeEntry` lists and `hash_tree_entries` matches `mktree`."""
    for repo, oid_len in (
        (Repo.open(tmp_git_repo), 20),
        (Repo.init_bare(tmp_path / "sha256.git", object_format="sha256"), 32),
    ):
        blob_oid = repo.hash_object_write(b"payload\n")
        sub_entries = [TreeEntry("100755", "blob", blob_oid, b"run.sh")]
        sub_oid = repo.mktree(sub_entries)
        root_entries = [
            TreeEntry("100644", "blob", blob_oid, b"note.md"),
            TreeEntry("040000", "tree", sub_oid, b"scripts"),
        ]
        root_oid = repo.mktree(root_entries)

        dag = repo.read_tree_dag([root_oid])
        assert dag == {root_oid: root_entries, sub_oid: sub_entries}
        assert all(isinstance(e, TreeEntry) for entries in dag.values() for e in entries)
        assert hash_tree_entries([], oid_len) == repo.empty_tree_oid()
        assert hash_tree_entries(sub_entries, oid_len) == sub_oid
        assert hash_tree_entries(root_entries, oid_len) == root_oid

    with pytest.raises(FossilsError, match="unsupported Git OID byte length"):
        hash_tree_entries([], 16)


def test_normalize_url_key_handles_ipv6_scp_and_rejects_malformed_brackets() -> None:
    """Bracketed IPv6 SCP URLs normalize identically to `ssh://` and `https://` URLs."""
    from fossils.git import normalize_url_key

    expected = normalize_url_key("https://[2001:db8::1]/org/vault.git")
    assert normalize_url_key("ssh://git@[2001:db8::1]/org/vault.git") == expected
    assert normalize_url_key("git@[2001:db8::1]:org/vault.git") == expected
    assert normalize_url_key("[2001:db8::1]:org/vault.git") == expected
    assert normalize_url_key("git@[2001:db8::1]:/org/vault.git") == expected

    with pytest.raises(ConfigError, match="invalid URL"):
        normalize_url_key("git@[2001:db8::1/org/vault.git")


def test_git_env_isolates_locale_and_host_gpg_push_merge_settings(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Git subprocesses force English messages (preserving `LC_CTYPE`) and ignore host push/merge GPG rules."""
    from fossils.git import _git_env

    isolated = _git_env({"LC_ALL": "zh_CN.UTF-8", "LANG": "zh_CN.UTF-8", "LANGUAGE": "zh_CN"})
    assert "LC_ALL" not in isolated
    assert isolated["LC_CTYPE"] == "zh_CN.UTF-8"
    assert isolated["LC_MESSAGES"] == "C"
    assert isolated["LANGUAGE"] == "C"

    # Host global push.gpgSign=true and merge.verifySignatures=true must not break push_ref or merge_ff_only.
    host_cfg = tmp_path / "host.gitconfig"
    host_cfg.write_text(
        "[push]\n\tgpgSign = true\n[merge]\n\tverifySignatures = true\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(host_cfg))

    bare = Repo.init_bare(tmp_path / "remote.git")
    work_dir = tmp_path / "work"
    git(tmp_path, "init", "-b", "main", str(work_dir))
    git(work_dir, "config", "user.name", "Tester")
    git(work_dir, "config", "user.email", "tester@example.com")
    c1 = commit_file(work_dir, "a.txt", b"v1\n", "c1")
    c2 = commit_file(work_dir, "a.txt", b"v2\n", "c2")

    repo = Repo.open(work_dir)
    repo.push_ref(str(bare.common_dir), f"{c1}:refs/heads/main", lease=("refs/heads/main", None))
    # Reset HEAD back to c1 and fast-forward to c2 despite host merge.verifySignatures=true.
    git(work_dir, "reset", "--hard", c1)
    repo.merge_ff_only(c2)
    assert repo.resolve_commit("refs/heads/main") == c2


def test_push_ref_distinguishes_concurrent_conflict_from_remote_server_rejection(
    tmp_git_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`push_ref` classifies `[remote rejected]` server/ruleset errors as `FossilsError` (1), not `ConflictError` (4)."""
    import subprocess

    repo = Repo.open(tmp_git_repo)
    c1 = commit_file(tmp_git_repo, "a.txt", b"v1\n", "c1")

    def _fake_stderr(stderr_bytes: bytes) -> None:
        monkeypatch.setattr(
            Repo,
            "_git",
            lambda _self, *_a, **_k: subprocess.CompletedProcess(["git"], 1, b"", stderr_bytes),
        )

    # Server/ruleset failure must NOT be misclassified as a concurrent update conflict.
    _fake_stderr(
        b"remote: fatal error in commit_refs_rules\n"
        b" ! [remote rejected] abc -> proofs (fatal error in commit_refs_rules)\n"
    )
    with pytest.raises(FossilsError, match="rejected by remote") as exc_srv:
        repo.push_ref("https://example.com/org/repo.git", f"{c1}:refs/heads/proofs", context="public branch")
    assert not isinstance(exc_srv.value, ConflictError)
    assert exc_srv.value.exit_code == 1

    # Lease / fast-forward rejection raises ConflictError (exit 4).
    _fake_stderr(b" ! [rejected] abc -> proofs (stale info)\n")
    with pytest.raises(ConflictError, match="concurrent update") as exc_lease:
        repo.push_ref("https://example.com/org/repo.git", f"{c1}:refs/heads/proofs", context="public branch")
    assert exc_lease.value.exit_code == 4

    # Remote-side non-fast-forward rejection still raises ConflictError (exit 4).
    _fake_stderr(b" ! [remote rejected] abc -> proofs (non-fast-forward)\n")
    with pytest.raises(ConflictError, match="concurrent update"):
        repo.push_ref("https://example.com/org/repo.git", f"{c1}:refs/heads/proofs", context="public branch")

