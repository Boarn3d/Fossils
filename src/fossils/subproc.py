"""Shared streaming subprocess runner with bounded stderr draining and cooperative cancellation."""

from __future__ import annotations

import contextlib
import subprocess
import threading
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, BinaryIO

DEFAULT_MAX_STDERR_BYTES = 64 * 1024
_STDERR_READ_CHUNK = 65536
_THREAD_JOIN_TIMEOUT = 5.0


class CancelToken:
    """Thread-safe cooperative cancellation handle for streaming subprocesses."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._cancelled = False
        self._callbacks: list[Callable[[], None]] = []

    @property
    def cancelled(self) -> bool:
        with self._lock:
            return self._cancelled

    def cancel(self) -> None:
        """Trigger cancellation and invoke all registered callbacks once."""
        with self._lock:
            if self._cancelled:
                return
            self._cancelled = True
            callbacks = list(self._callbacks)
            self._callbacks.clear()
        for callback in callbacks:
            with contextlib.suppress(BaseException):
                callback()

    def register(self, callback: Callable[[], None]) -> Callable[[], None]:
        """Register a callback to run on cancel, invoking immediately if already cancelled."""
        invoke_now = False
        with self._lock:
            if self._cancelled:
                invoke_now = True
            else:
                self._callbacks.append(callback)
        if invoke_now:
            with contextlib.suppress(BaseException):
                callback()
            return lambda: None

        def _unregister() -> None:
            with self._lock:
                with contextlib.suppress(ValueError):
                    self._callbacks.remove(callback)

        return _unregister


def _drain_stderr(
    stream: BinaryIO,
    buf: bytearray,
    lock: threading.Lock,
    max_bytes: int,
    truncated_flag: list[bool],
) -> None:
    """Continuously drain `stream` until EOF, retaining at most `max_bytes` in memory."""
    try:
        while True:
            chunk = stream.read(_STDERR_READ_CHUNK)
            if not chunk:
                break
            with lock:
                remaining = max_bytes - len(buf)
                if remaining > 0:
                    buf.extend(chunk[:remaining])
                    if len(chunk) > remaining:
                        truncated_flag[0] = True
                else:
                    truncated_flag[0] = True
    except (OSError, ValueError):
        pass
    finally:
        with contextlib.suppress(OSError, ValueError):
            stream.close()


class StreamingSubprocess:
    """Manage a piped subprocess with bounded background stderr draining and idempotent cleanup."""

    def __init__(
        self,
        cmd: Sequence[str],
        *,
        cwd: Path | None = None,
        env: Mapping[str, str] | None = None,
        start_new_session: bool = False,
        max_stderr_bytes: int = DEFAULT_MAX_STDERR_BYTES,
        cancel: CancelToken | None = None,
        feeder_cancel: CancelToken | None = None,
        join_timeout: float = _THREAD_JOIN_TIMEOUT,
    ) -> None:
        if max_stderr_bytes < 0:
            raise ValueError(f"max_stderr_bytes must be non-negative, got {max_stderr_bytes}")

        self._join_timeout = join_timeout
        self._feeder_cancel = feeder_cancel
        self._kill_lock = threading.Lock()
        self._reaped = False
        self._closed = False
        self._stderr_lock = threading.Lock()
        self._stderr_buf = bytearray()
        self._stderr_truncated_flag = [False]
        self._stderr_joined = False
        self._feeder_thread: threading.Thread | None = None
        self._feeder_joined = False

        self.proc = subprocess.Popen(
            list(cmd),
            cwd=cwd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            start_new_session=start_new_session,
        )
        assert (
            self.proc.stdin is not None
            and self.proc.stdout is not None
            and self.proc.stderr is not None
        )
        self.stdin: BinaryIO = self.proc.stdin
        self.stdout: BinaryIO = self.proc.stdout
        self._stderr_stream: BinaryIO = self.proc.stderr

        self._unregister_cancel: Callable[[], None] = (
            cancel.register(self.kill) if cancel is not None else (lambda: None)
        )

        self._stderr_thread = threading.Thread(
            target=_drain_stderr,
            args=(
                self._stderr_stream,
                self._stderr_buf,
                self._stderr_lock,
                max_stderr_bytes,
                self._stderr_truncated_flag,
            ),
            daemon=True,
        )
        self._stderr_thread.start()

    def __enter__(self) -> StreamingSubprocess:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def start_feeder(
        self,
        target: Callable[..., Any],
        args: tuple[Any, ...] = (),
    ) -> threading.Thread:
        """Start a daemon feeder thread managed by this runner's cleanup lifecycle."""
        if self._feeder_thread is not None:
            raise RuntimeError("feeder thread already started")
        thread = threading.Thread(target=target, args=args, daemon=True)
        self._feeder_thread = thread
        thread.start()
        return thread

    def kill(self) -> None:
        """Terminate the child process immediately if it is still running."""
        with self._kill_lock:
            if self._reaped:
                return
            if self.proc.poll() is None:
                with contextlib.suppress(ProcessLookupError, OSError):
                    self.proc.kill()

    def _close_stdin(self) -> None:
        with contextlib.suppress(OSError, ValueError):
            if not self.stdin.closed:
                self.stdin.close()

    def _join_feeder(self) -> None:
        if self._feeder_thread is not None and not self._feeder_joined:
            self._feeder_joined = True
            self._feeder_thread.join(timeout=self._join_timeout)

    def _join_stderr(self) -> None:
        if not self._stderr_joined:
            self._stderr_joined = True
            self._stderr_thread.join(timeout=self._join_timeout)

    def _mark_reaped(self) -> None:
        with self._kill_lock:
            self._reaped = True
        self._unregister_cancel()

    def wait(self) -> int:
        """Wait for the child process to exit, cancelling any feeder on non-zero exit."""
        rc = self.proc.wait()
        self._mark_reaped()
        if rc != 0:
            if self._feeder_cancel is not None:
                self._feeder_cancel.cancel()
            self._close_stdin()
        self._join_feeder()
        self._join_stderr()
        return rc

    def stderr_bytes(self) -> bytes:
        """Return a snapshot of the bounded stderr bytes captured so far."""
        with self._stderr_lock:
            return bytes(self._stderr_buf)

    def stderr_text(self) -> str:
        """Return captured stderr decoded as stripped UTF-8."""
        return self.stderr_bytes().decode("utf-8", errors="replace").strip()

    @property
    def stderr_truncated(self) -> bool:
        """Return True if child stderr exceeded `max_stderr_bytes` and excess was discarded."""
        with self._stderr_lock:
            return self._stderr_truncated_flag[0]

    def close(self) -> None:
        """Idempotently cancel feeders, kill/reap the child, join threads once, and close pipes."""
        if self._closed:
            return
        self._closed = True

        self._unregister_cancel()
        if self._feeder_cancel is not None:
            self._feeder_cancel.cancel()

        if self.proc.poll() is None:
            self.kill()
            self.proc.wait()
        self._mark_reaped()

        self._close_stdin()
        self._join_feeder()
        self._join_stderr()

        with contextlib.suppress(OSError, ValueError):
            if not self.stdout.closed:
                self.stdout.close()
        if not self._stderr_thread.is_alive():
            with contextlib.suppress(OSError, ValueError):
                if not self._stderr_stream.closed:
                    self._stderr_stream.close()
