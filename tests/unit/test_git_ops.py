"""Unit tests for fossils.git_ops."""

from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from fossils.git import (
    ConflictError,
    FossilsError,
    ahead_behind,
    find_repo,
    hash_blobs_batch,
    hash_object_write,
    resolve_ref,
    stream_blobs_batch,
    update_refs_atomic,
)
from fossils.subproc import DEFAULT_MAX_STDERR_BYTES, CancelToken, StreamingSubprocess


def _git(repo_dir: Path, *args: str) -> str:
    proc = subprocess.run(["git", *args], cwd=repo_dir, check=True, capture_output=True)
    return proc.stdout.decode("ascii").strip()


def _commit(repo_dir: Path, filename: str, content: str, msg: str) -> str:
    (repo_dir / filename).write_text(content, encoding="utf-8")
    _git(repo_dir, "add", filename)
    _git(repo_dir, "commit", "-m", msg)
    return _git(repo_dir, "rev-parse", "HEAD")


def test_update_refs_atomic_create_update_delete_and_rollback(tmp_git_repo: Path) -> None:
    c1 = _commit(tmp_git_repo, "a.txt", "1", "c1")
    c2 = _commit(tmp_git_repo, "a.txt", "2", "c2")
    repo = find_repo(tmp_git_repo)

    # Atomic batch create.
    update_refs_atomic(
        repo,
        [
            ("refs/fossils/r1", c1, None),
            ("refs/fossils/r2", c1, None),
        ],
    )
    assert resolve_ref(repo, "refs/fossils/r1") == c1
    assert resolve_ref(repo, "refs/fossils/r2") == c1

    # CAS mismatch on second item must roll back the entire batch (r1 stays at c1).
    with pytest.raises(ConflictError) as exc_info:
        update_refs_atomic(
            repo,
            [
                ("refs/fossils/r1", c2, c1),
                ("refs/fossils/r2", c2, c2),  # wrong old OID (actual is c1)
            ],
        )
    assert exc_info.value.exit_code == 4
    assert resolve_ref(repo, "refs/fossils/r1") == c1
    assert resolve_ref(repo, "refs/fossils/r2") == c1

    # Duplicate create must also reject and roll back new refs in the same batch.
    with pytest.raises(ConflictError):
        update_refs_atomic(
            repo,
            [
                ("refs/fossils/r3", c2, None),
                ("refs/fossils/r1", c2, None),  # already exists
            ],
        )
    assert resolve_ref(repo, "refs/fossils/r3") is None
    assert resolve_ref(repo, "refs/fossils/r1") == c1

    # Valid CAS update + CAS delete in one atomic batch.
    update_refs_atomic(
        repo,
        [
            ("refs/fossils/r1", c2, c1),
            ("refs/fossils/r2", None, c1),
        ],
    )
    assert resolve_ref(repo, "refs/fossils/r1") == c2
    assert resolve_ref(repo, "refs/fossils/r2") is None

    # Unconditional update (old_oid="") and unconditional delete (old_oid=None).
    update_refs_atomic(repo, [("refs/fossils/r1", c1, "")])
    assert resolve_ref(repo, "refs/fossils/r1") == c1
    update_refs_atomic(repo, [("refs/fossils/r1", None, None)])
    assert resolve_ref(repo, "refs/fossils/r1") is None


def test_ahead_behind_all_relations(tmp_git_repo: Path) -> None:
    c1 = _commit(tmp_git_repo, "file.txt", "v1", "c1")
    c2 = _commit(tmp_git_repo, "file.txt", "v2", "c2")
    c3 = _commit(tmp_git_repo, "file.txt", "v3", "c3")

    _git(tmp_git_repo, "checkout", "-b", "other", c1)
    c4 = _commit(tmp_git_repo, "other.txt", "side", "c4")
    _git(tmp_git_repo, "checkout", "main")

    repo = find_repo(tmp_git_repo)
    assert ahead_behind(repo, c3, c3) == (0, 0)
    assert ahead_behind(repo, c3, c1) == (2, 0)
    assert ahead_behind(repo, c1, c3) == (0, 2)
    assert ahead_behind(repo, c3, c4) == (2, 1)
    assert ahead_behind(repo, c2, c4) == (1, 1)


def test_hash_blobs_batch_edge_cases(tmp_git_repo: Path) -> None:
    c1 = _commit(tmp_git_repo, "a.txt", "hello", "c1")
    repo = find_repo(tmp_git_repo)

    assert hash_blobs_batch(repo, []) == {}

    with pytest.raises(FossilsError):
        hash_blobs_batch(repo, [c1])  # commit, not blob

    with pytest.raises(FossilsError):
        hash_blobs_batch(repo, ["0" * 40])  # missing object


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
    c1 = _commit(tmp_git_repo, "a.txt", "1", "c1")
    repo = find_repo(tmp_git_repo)

    # Invalid new_oid must raise FossilsError (NOT ConflictError).
    with pytest.raises(FossilsError) as exc_new:
        update_refs_atomic(repo, [("refs/fossils/bad", bad_oid, None)])
    assert not isinstance(exc_new.value, ConflictError)
    assert exc_new.value.exit_code == 1

    # Invalid old_oid on update and delete must also raise FossilsError (NOT ConflictError).
    with pytest.raises(FossilsError) as exc_old_upd:
        update_refs_atomic(repo, [("refs/fossils/bad", c1, bad_oid)])
    assert not isinstance(exc_old_upd.value, ConflictError)
    assert exc_old_upd.value.exit_code == 1

    with pytest.raises(FossilsError) as exc_old_del:
        update_refs_atomic(repo, [("refs/fossils/bad", None, bad_oid)])
    assert not isinstance(exc_old_del.value, ConflictError)
    assert exc_old_del.value.exit_code == 1

    # Empty string new_oid is also invalid.
    with pytest.raises(FossilsError) as exc_empty:
        update_refs_atomic(repo, [("refs/fossils/bad", "", None)])
    assert not isinstance(exc_empty.value, ConflictError)
    assert resolve_ref(repo, "refs/fossils/bad") is None
    assert resolve_ref(repo, "refs/heads/main") == c1


def test_run_git_disables_terminal_prompts_and_stdin(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """run_git must isolate stdin and set GIT_TERMINAL_PROMPT=0 so commands never hang."""
    from fossils import git as git_mod

    seen: list[dict[str, object]] = []

    def _fake_run(cmd, **kwargs):
        seen.append({"cmd": cmd, **kwargs})
        return subprocess.CompletedProcess(cmd, 0, b"ok\n", b"")

    monkeypatch.setenv("GIT_TERMINAL_PROMPT", "1")
    monkeypatch.setattr(subprocess, "run", _fake_run)
    git_mod.run_git(["status"])
    assert seen[0]["stdin"] == subprocess.DEVNULL
    assert isinstance(seen[0]["env"], dict)
    assert seen[0]["env"]["GIT_TERMINAL_PROMPT"] == "0"
    assert "GIT_DIR" not in seen[0]["env"]

    git_mod.run_git(["hash-object", "--stdin"], input_bytes=b"abc")
    assert seen[1]["stdin"] is None
    assert seen[1]["input"] == b"abc"
    assert seen[1]["env"]["GIT_TERMINAL_PROMPT"] == "0"
    assert seen[1]["env"]["GIT_NO_REPLACE_OBJECTS"] == "1"


def test_find_repo_ignores_foreign_git_dir_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Host GIT_DIR pointing to another repo must never cross-contaminate find_repo/load_config."""
    from conftest import init_repo

    repo_a = init_repo(tmp_path / "repo_a")
    repo_b = init_repo(tmp_path / "repo_b")
    monkeypatch.setenv("GIT_DIR", str(repo_b / ".git"))
    monkeypatch.setenv("GIT_WORK_TREE", str(repo_b))

    found = find_repo(repo_a)
    assert found.toplevel == repo_a.resolve()
    assert found.common_dir == (repo_a / ".git").resolve()


def test_remote_url_rejects_option_injection(tmp_git_repo: Path) -> None:
    """Leading `-` URLs like `--upload-pack=false:x` must be rejected with ConfigError."""
    from fossils.git import ConfigError, ls_remote_head, resolve_remote_url, resolve_sync_remote_url

    repo = find_repo(tmp_git_repo)
    for bad_url in ("--upload-pack=false:x", "--receive-pack=id:x", "-oProxyCommand=id:x"):
        with pytest.raises(ConfigError):
            resolve_remote_url(repo, bad_url)
        with pytest.raises(ConfigError):
            resolve_sync_remote_url(repo, bad_url)
        with pytest.raises(ConfigError):
            ls_remote_head(bad_url, "main")


def _write_executable(path: Path, script: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"#!{sys.executable}\n{script}", encoding="utf-8")
    path.chmod(0o755)
    return path


def _wait_process_gone(pid: int, timeout: float = 2.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        time.sleep(0.02)
    return False


def test_stream_blobs_batch_large_stderr_does_not_deadlock_and_redacts_on_error(
    tmp_path: Path,
    tmp_git_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """stream_blobs_batch must drain >128 KiB stderr without hanging and redact URLs on failure."""
    repo = find_repo(tmp_git_repo)
    payload = b"blob content under heavy stderr\n"
    oid = hash_object_write(repo, payload)

    mock_bin = tmp_path / "bin"
    _write_executable(
        mock_bin / "git",
        f"""
import os, sys

if sys.argv[1:3] != ["cat-file", "--batch"]:
    sys.exit(2)

# Emit >128 KiB to stderr (with a credential URL prefix) before responding on stdout.
sys.stderr.buffer.write(
    b"warning: https://alice:topsecret@example.com/repo.git\\n" + b"G" * (256 * 1024)
)
sys.stderr.buffer.flush()

payload = {payload!r}
for raw_line in sys.stdin.buffer:
    req_oid = raw_line.strip()
    if not req_oid:
        continue
    sys.stdout.buffer.write(req_oid + b" blob " + str(len(payload)).encode("ascii") + b"\\n")
    sys.stdout.buffer.write(payload + b"\\n")
    sys.stdout.buffer.flush()

if os.environ.get("MOCK_GIT_FAIL") == "1":
    sys.exit(1)
""",
    )

    monkeypatch.setenv("PATH", f"{mock_bin}{os.pathsep}{os.environ.get('PATH', '')}")

    seen: list[tuple[int, str, bytes]] = []

    def _on_blob(idx: int, blob_oid: str, size: int, stream) -> None:
        seen.append((idx, blob_oid, stream.read(size)))

    start = time.monotonic()
    stream_blobs_batch(repo, [oid], _on_blob)
    assert time.monotonic() - start < 5.0
    assert seen == [(0, oid, payload)]

    # Non-zero exit must surface redacted, bounded stderr.
    monkeypatch.setenv("MOCK_GIT_FAIL", "1")
    with pytest.raises(FossilsError, match=r"git cat-file --batch failed \(exit 1\):") as exc_info:
        stream_blobs_batch(repo, [oid], lambda _i, _o, size, stream: stream.read(size))
    msg = str(exc_info.value)
    assert "https://***@example.com/repo.git" in msg
    assert "alice:topsecret" not in msg
    assert len(msg.encode("utf-8")) <= DEFAULT_MAX_STDERR_BYTES + 256


def test_stream_blobs_batch_cooperative_cancel_kills_stalled_git(
    tmp_path: Path,
    tmp_git_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Triggering CancelToken must kill a stalled git cat-file --batch and unblock promptly."""
    repo = find_repo(tmp_git_repo)
    oid = hash_object_write(repo, b"data")
    git_pid_file = tmp_path / "stalled_git.pid"

    mock_bin = tmp_path / "bin"
    _write_executable(
        mock_bin / "git",
        f"""
import os, sys, time
from pathlib import Path

if sys.argv[1:3] == ["cat-file", "--batch"]:
    Path({str(git_pid_file)!r}).write_text(str(os.getpid()), encoding="ascii")
    time.sleep(60)
sys.exit(2)
""",
    )
    monkeypatch.setenv("PATH", f"{mock_bin}{os.pathsep}{os.environ.get('PATH', '')}")

    cancel = CancelToken()

    def _cancel_once_started() -> None:
        deadline = time.monotonic() + 2.0
        while not git_pid_file.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        cancel.cancel()

    canceller = threading.Thread(target=_cancel_once_started, daemon=True)
    canceller.start()

    start = time.monotonic()
    with pytest.raises(FossilsError, match="cancelled"):
        stream_blobs_batch(
            repo,
            [oid],
            lambda _i, _o, size, stream: stream.read(size),
            cancel=cancel,
        )
    elapsed = time.monotonic() - start
    canceller.join(timeout=2.0)

    assert elapsed < 1.5
    assert git_pid_file.exists()
    git_pid = int(git_pid_file.read_text(encoding="ascii").strip())
    assert _wait_process_gone(git_pid), f"stalled git process {git_pid} still alive"


def test_streaming_subprocess_bounds_stderr_memory() -> None:
    """StreamingSubprocess must drain excess stderr to EOF while capping retained bytes."""
    cmd = [
        sys.executable,
        "-c",
        "import sys; sys.stderr.buffer.write(b'X' * (256 * 1024)); sys.stderr.buffer.flush()",
    ]
    with StreamingSubprocess(cmd, max_stderr_bytes=1024) as runner:
        runner.stdin.close()
        assert runner.stdout.read() == b""
        rc = runner.wait()
        assert rc == 0
        assert len(runner.stderr_bytes()) == 1024
        assert runner.stderr_truncated is True
