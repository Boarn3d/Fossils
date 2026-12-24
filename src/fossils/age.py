"""Streaming `age` encryption/decryption with `.part` chunk splitting and reassembly."""

from __future__ import annotations

import contextlib
import os
import re
import shutil
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import BinaryIO, TypeVar

from fossils.git import ConfigError, FossilsError, Repo, VerificationError, stream_blobs_batch
from fossils.subproc import CancelToken, StreamingSubprocess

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


def _pump_stream(
    src: BinaryIO,
    dst: BinaryIO,
    errors: list[BaseException],
    cancel: CancelToken,
) -> None:
    try:
        while not cancel.cancelled:
            chunk = src.read(_IO_CHUNK)
            if not chunk:
                break
            dst.write(chunk)
    except BrokenPipeError:
        pass
    except BaseException as exc:
        if not cancel.cancelled:
            errors.append(exc)
    finally:
        with contextlib.suppress(OSError, ValueError):
            dst.close()


def _pump_git_blobs(
    repo: Repo,
    blob_oids: Sequence[str],
    dst: BinaryIO,
    errors: list[BaseException],
    cancel: CancelToken,
) -> None:
    def _forward_blob(_idx: int, oid: str, size: int, stream: BinaryIO) -> None:
        remaining = size
        while remaining > 0:
            if cancel.cancelled:
                return
            chunk = stream.read(min(_IO_CHUNK, remaining))
            if not chunk:
                if cancel.cancelled:
                    return
                raise FossilsError(f"truncated blob stream for {oid}")
            dst.write(chunk)
            remaining -= len(chunk)

    try:
        stream_blobs_batch(repo, blob_oids, _forward_blob, cancel=cancel)
    except BrokenPipeError:
        pass
    except BaseException as exc:
        if not cancel.cancelled:
            errors.append(exc)
    finally:
        with contextlib.suppress(OSError, ValueError):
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

    feeder_cancel = CancelToken()
    try:
        runner = StreamingSubprocess(
            cmd,
            start_new_session=True,
            feeder_cancel=feeder_cancel,
        )
    except FileNotFoundError as exc:
        raise FossilsError(f"age executable not found: {age_bin}") from exc

    feed_errors: list[BaseException] = []
    tmp_single = dest_dir / f".tmp-{name}"
    tmp_dir = dest_dir / f".tmp-{name}-parts"
    chunked = False
    part_num = 1
    written_in_cur = 0
    out_file: BinaryIO | None = None

    try:
        with runner:
            runner.start_feeder(_pump_stream, (src_stream, runner.stdin, feed_errors, feeder_cancel))
            out_file = tmp_single.open("wb")
            while chunk := runner.stdout.read(_IO_CHUNK):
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

            rc = runner.wait()
            if rc != 0 or feed_errors:
                stderr = runner.stderr_text()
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
        tmp_single.unlink(missing_ok=True)
        shutil.rmtree(tmp_dir, ignore_errors=True)
        raise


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

    feeder_cancel = CancelToken()
    try:
        runner = StreamingSubprocess(
            cmd,
            start_new_session=True,
            feeder_cancel=feeder_cancel,
        )
    except FileNotFoundError as exc:
        raise FossilsError(f"age executable not found: {age_bin}") from exc

    feed_errors: list[BaseException] = []
    dest_file.parent.mkdir(parents=True, exist_ok=True)
    try:
        with runner:
            runner.start_feeder(
                _pump_git_blobs,
                (repo, blob_oids, runner.stdin, feed_errors, feeder_cancel),
            )
            with dest_file.open("wb") as out:
                while chunk := runner.stdout.read(_IO_CHUNK):
                    out.write(chunk)

            rc = runner.wait()
            if rc != 0 or feed_errors:
                stderr = runner.stderr_text()
                detail = stderr or (str(feed_errors[0]) if feed_errors else f"exit {rc}")
                raise VerificationError(f"age decryption failed (exit {rc}): {detail}")
    except BaseException:
        dest_file.unlink(missing_ok=True)
        raise
