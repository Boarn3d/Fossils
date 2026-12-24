"""Streaming `age` encryption/decryption with `.part` chunk splitting and reassembly."""

from __future__ import annotations

import contextlib
import os
import re
import shutil
import subprocess
import threading
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import BinaryIO, IO, TypeVar

from fossils.git import ConfigError, FossilsError, Repo, VerificationError, stream_blobs_batch

_IO_CHUNK = 65536
_PART_RE = re.compile(r"\A(\d{6})\.part\Z")
_T = TypeVar("_T")


def ordered_part_items(items: Iterable[tuple[str, _T]], context: str) -> list[_T]:
    """Validate `000001.part`..`NNNNNN.part` consecutive numbering and return ordered values."""
    indexed: list[tuple[int, _T]] = []
    for name, value in items:
        match = _PART_RE.fullmatch(name)
        if match is None:
            raise VerificationError(f"unexpected file in ciphertext {context}: {name!r}")
        indexed.append((int(match.group(1)), value))
    indexed.sort(key=lambda item: item[0])
    if not indexed or [num for num, _ in indexed] != list(range(1, len(indexed) + 1)):
        raise VerificationError(
            f"ciphertext chunks must be numbered consecutively from 000001.part: {context}"
        )
    return [value for _, value in indexed]


def _pump_stream(src: BinaryIO, dst: BinaryIO, errors: list[BaseException]) -> None:
    try:
        while chunk := src.read(_IO_CHUNK):
            dst.write(chunk)
    except BrokenPipeError:
        pass
    except BaseException as exc:
        errors.append(exc)
    finally:
        with contextlib.suppress(OSError):
            dst.close()


def _pump_git_blobs(
    repo: Repo,
    blob_oids: Sequence[str],
    dst: BinaryIO,
    errors: list[BaseException],
) -> None:
    def _forward_blob(_idx: int, oid: str, size: int, stream: IO[bytes]) -> None:
        remaining = size
        while remaining > 0:
            chunk = stream.read(min(_IO_CHUNK, remaining))
            if not chunk:
                raise FossilsError(f"truncated blob stream for {oid}")
            dst.write(chunk)
            remaining -= len(chunk)

    try:
        stream_blobs_batch(repo, blob_oids, _forward_blob)
    except BrokenPipeError:
        pass
    except BaseException as exc:
        errors.append(exc)
    finally:
        with contextlib.suppress(OSError):
            dst.close()


def encrypt_stream_to_tree(
    src_stream: BinaryIO,
    dest_dir: Path,
    name: str,
    *,
    recipients: Sequence[str],
    chunk_size_bytes: int,
    age_bin: str = "age",
) -> None:
    """Encrypt `src_stream` with `age`, writing either a single file or `000001.part` directory."""
    if not recipients:
        raise ConfigError("no age recipients configured")
    if chunk_size_bytes <= 0:
        raise ConfigError(f"chunk_size_bytes must be positive, got {chunk_size_bytes}")
    if not name or "/" in name or "\\" in name or name in (".", ".."):
        raise ConfigError(f"invalid encrypted output name: {name!r}")

    dest_dir.mkdir(parents=True, exist_ok=True)
    cmd = [age_bin, "-e"]
    for recipient in recipients:
        cmd.extend(["-r", recipient])

    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
    except FileNotFoundError as exc:
        raise FossilsError(f"age executable not found: {age_bin}") from exc

    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
    feed_errors: list[BaseException] = []
    feeder = threading.Thread(
        target=_pump_stream,
        args=(src_stream, proc.stdin, feed_errors),
        daemon=True,
    )
    feeder.start()

    tmp_single = dest_dir / f".tmp-{name}"
    tmp_dir = dest_dir / f".tmp-{name}-parts"
    chunked = False
    part_num = 1
    written_in_cur = 0
    out_file: BinaryIO | None = None

    try:
        out_file = tmp_single.open("wb")
        while chunk := proc.stdout.read(_IO_CHUNK):
            view = memoryview(chunk)
            while view:
                space = chunk_size_bytes - written_in_cur
                if space == 0:
                    out_file.close()
                    if not chunked:
                        tmp_dir.mkdir()
                        os.replace(tmp_single, tmp_dir / "000001.part")
                        chunked = True
                    part_num += 1
                    out_file = (tmp_dir / f"{part_num:06d}.part").open("wb")
                    written_in_cur = 0
                    space = chunk_size_bytes

                take = min(len(view), space)
                out_file.write(view[:take])
                written_in_cur += take
                view = view[take:]

        out_file.close()
        out_file = None

        stderr_bytes = proc.stderr.read()
        rc = proc.wait()
        feeder.join(timeout=5)
        if rc != 0 or feed_errors:
            stderr = stderr_bytes.decode("utf-8", errors="replace").strip()
            detail = stderr or (str(feed_errors[0]) if feed_errors else f"exit {rc}")
            raise FossilsError(f"age encryption failed (exit {rc}): {detail}")

        target = dest_dir / name
        if target.is_dir() and not target.is_symlink():
            shutil.rmtree(target)
        elif target.exists() or target.is_symlink():
            target.unlink()
        os.replace(tmp_dir if chunked else tmp_single, target)
    except BaseException:
        if out_file is not None:
            out_file.close()
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        feeder.join(timeout=5)
        tmp_single.unlink(missing_ok=True)
        shutil.rmtree(tmp_dir, ignore_errors=True)
        raise
    finally:
        proc.stdout.close()
        proc.stderr.close()


def decrypt_git_blobs_to_file(
    repo: Repo,
    blob_oids: Sequence[str],
    dest_file: Path,
    *,
    identities: Sequence[str],
    age_bin: str = "age",
) -> None:
    """Stream ciphertext blobs directly from a Git object store through `age -d` to `dest_file`."""
    if not blob_oids:
        raise VerificationError("empty ciphertext blob list")
    if not identities:
        raise ConfigError("no age identities configured")

    cmd = [age_bin, "-d"]
    for raw_id in identities:
        id_path = Path(raw_id).expanduser()
        if not id_path.is_file():
            raise ConfigError(f"age identity file not found: {id_path}")
        cmd.extend(["-i", str(id_path)])

    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
    except FileNotFoundError as exc:
        raise FossilsError(f"age executable not found: {age_bin}") from exc

    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
    feed_errors: list[BaseException] = []
    feeder = threading.Thread(
        target=_pump_git_blobs,
        args=(repo, blob_oids, proc.stdin, feed_errors),
        daemon=True,
    )
    feeder.start()

    dest_file.parent.mkdir(parents=True, exist_ok=True)
    try:
        with dest_file.open("wb") as out:
            while chunk := proc.stdout.read(_IO_CHUNK):
                out.write(chunk)

        stderr_bytes = proc.stderr.read()
        rc = proc.wait()
        feeder.join(timeout=5)
        if rc != 0 or feed_errors:
            stderr = stderr_bytes.decode("utf-8", errors="replace").strip()
            detail = stderr or (str(feed_errors[0]) if feed_errors else f"exit {rc}")
            raise VerificationError(f"age decryption failed (exit {rc}): {detail}")
    except BaseException:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        feeder.join(timeout=5)
        dest_file.unlink(missing_ok=True)
        raise
    finally:
        proc.stdout.close()
        proc.stderr.close()
