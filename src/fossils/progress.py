"""Scoped progress reporting channel for long-running verification loops."""

from __future__ import annotations

import contextlib
import contextvars
from collections.abc import Callable, Iterator

ProgressSink = Callable[[str], None]
_sink_var: contextvars.ContextVar[ProgressSink | None] = contextvars.ContextVar(
    "fossils_progress_sink", default=None
)


@contextlib.contextmanager
def progress_scope(sink: ProgressSink | None) -> Iterator[None]:
    """Bind `sink` as the active progress reporter within this dynamic scope."""
    token = _sink_var.set(sink)
    try:
        yield
    finally:
        _sink_var.reset(token)


@contextlib.contextmanager
def progress_prefix(prefix: str) -> Iterator[None]:
    """Temporarily prefix progress messages (preserving empty clear signals) when active."""
    parent = _sink_var.get()
    if parent is None:
        yield
        return

    def _prefixed(message: str) -> None:
        parent(f"{prefix}: {message}" if message else "")

    token = _sink_var.set(_prefixed)
    try:
        yield
    finally:
        _sink_var.reset(token)


def report_progress(message: str) -> None:
    """Report a transient progress message (or `""` to clear) to the active sink, if any."""
    sink = _sink_var.get()
    if sink is not None:
        sink(message)
