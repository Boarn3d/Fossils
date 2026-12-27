"""Streaming `age` encryption/decryption with `.part` chunk splitting and reassembly."""

from __future__ import annotations

import contextlib
import functools
import hashlib
import re
import subprocess
import threading
from collections.abc import Callable, Iterable, Iterator, Sequence
from pathlib import Path
from typing import BinaryIO, IO

from fossils.git import (
    ConfigError,
    FossilsError,
    Repo,
    VerificationError,
    iter_blob_chunks,
    non_interactive_popen_kwargs,
    temp_dir,
)

_IO_CHUNK = 65536
_PART_RE = re.compile(r"\A([0-9]{6})\.part\Z")
_SSH_RECIPIENT_PREFIXES = ("ssh-ed25519 ", "ssh-rsa ")


def _resolve_age_keygen_bin(age_bin: str) -> str:
    """Resolve `age-keygen` next to an explicit `age_bin` path, falling back to PATH."""
    age_path = Path(age_bin)
    if age_path.parent != Path(".") or "/" in age_bin or "\\" in age_bin:
        sibling = age_path.with_name(f"age-keygen{age_path.suffix}")
        if sibling.is_file():
            return str(sibling)
    return "age-keygen"


def _canonical_recipient_token(recipient: str) -> bytes:
    stripped = recipient.strip()
    if stripped.startswith(_SSH_RECIPIENT_PREFIXES):
        parts = stripped.split(None, 2)
        if len(parts) >= 2:
            return b"r:" + f"{parts[0]} {parts[1]}".encode("utf-8")
    return b"r:" + stripped.encode("utf-8")


@functools.lru_cache(maxsize=64)
def _derive_recipients_cached(
    resolved_path: str,
    mtime_ns: int,
    size: int,
    age_keygen_bin: str,
) -> tuple[str, ...]:
    del mtime_ns, size
    try:
        raw = Path(resolved_path).read_bytes()
    except OSError as exc:
        raise ConfigError(f"cannot read age identity file {resolved_path}: {exc}") from exc
    try:
        proc = subprocess.run(
            [age_keygen_bin, "-y"],
            input=raw,
            capture_output=True,
            check=False,
            **non_interactive_popen_kwargs(),
        )
    except FileNotFoundError as exc:
        raise ConfigError(
            f"age-keygen executable not found ({age_keygen_bin!r}); "
            "required to derive canonical recipients from age identity files"
        ) from exc
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", errors="replace").strip() or f"exit {proc.returncode}"
        raise ConfigError(
            f"cannot derive canonical age recipient(s) from {resolved_path} via "
            f"{age_keygen_bin} -y ({detail}); only native age identity files supported by "
            "`age-keygen -y` are allowed for encrypted sync"
        )
    try:
        stdout_text = proc.stdout.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ConfigError(
            f"cannot decode age recipient(s) from {resolved_path} via {age_keygen_bin} -y "
            f"(non-UTF-8 output: {exc})"
        ) from exc
    recipients = [
        line.strip()
        for line in stdout_text.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    if not recipients:
        raise ConfigError(
            f"no age recipients derived from identity file {resolved_path} via {age_keygen_bin} -y"
        )
    return tuple(recipients)


def resolve_age_identity_path(repo: Repo, identity_path: str) -> Path:
    """Resolve a `[keys].age_identities` entry relative to the repository root if not absolute."""
    candidate = Path(identity_path).expanduser()
    return candidate if candidate.is_absolute() else (repo.toplevel / candidate)


def derive_age_recipients(path_str: str, *, age_bin: str = "age") -> tuple[str, ...]:
    """Validate a native `age` identity file via `age-keygen -y` and return its recipients."""
    id_path = Path(path_str).expanduser()
    try:
        st = id_path.stat()
    except OSError as exc:
        raise ConfigError(f"age identity file not found: {id_path}") from exc
    return _derive_recipients_cached(
        str(id_path.resolve()),
        st.st_mtime_ns,
        st.st_size,
        _resolve_age_keygen_bin(age_bin),
    )


def generate_age_key(key_path: Path, *, age_bin: str = "age") -> tuple[str, ...]:
    """Generate a new native `age` identity file via `age-keygen -o` and return its recipients."""
    if key_path.exists() or key_path.is_symlink():
        raise ConfigError(f"refusing to overwrite existing age identity file: {key_path}")
    if not key_path.parent.exists():
        key_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    age_keygen_bin = _resolve_age_keygen_bin(age_bin)
    try:
        proc = subprocess.run(
            [age_keygen_bin, "-o", str(key_path)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
            **non_interactive_popen_kwargs(),
        )
    except FileNotFoundError as exc:
        raise FossilsError(
            f"age-keygen executable not found ({age_keygen_bin!r}); install `age` first"
        ) from exc
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", errors="replace").strip() or f"exit {proc.returncode}"
        raise FossilsError(f"age-keygen failed: {detail}")
    with contextlib.suppress(OSError):
        key_path.chmod(0o600)
    return derive_age_recipients(str(key_path), age_bin=age_bin)


def age_recipient_targets_digest(
    recipients: Sequence[str],
    identity_paths: Sequence[str],
    *,
    age_bin: str = "age",
) -> str:
    """Return a cross-device SHA-256 digest of the canonical effective `age` recipient set."""
    items: set[bytes] = {_canonical_recipient_token(r) for r in recipients}
    for path_str in identity_paths:
        items.update(
            _canonical_recipient_token(r)
            for r in derive_age_recipients(path_str, age_bin=age_bin)
        )
    hasher = hashlib.sha256(b"fossils-age-targets-v2\n")
    for item in sorted(items):
        hasher.update(str(len(item)).encode("ascii") + b"\x00" + item + b"\n")
    return hasher.hexdigest()


def ordered_part_items[T](items: Iterable[tuple[str, T]], context: str) -> list[T]:
    """Validate `000001.part`..`NNNNNN.part` consecutive numbering and return ordered values."""
    indexed: list[tuple[int, T]] = []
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


@contextlib.contextmanager
def _run_age_pipeline(
    cmd: Sequence[str],
    *,
    age_bin: str,
    feed: Callable[[IO[bytes]], None],
    error_cls: type[FossilsError],
    error_prefix: str,
) -> Iterator[IO[bytes]]:
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            **non_interactive_popen_kwargs(),
        )
    except FileNotFoundError as exc:
        raise FossilsError(f"age executable not found: {age_bin}") from exc

    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
    feed_errors: list[BaseException] = []
    broken_pipe = False

    def _run_feeder(dst: IO[bytes]) -> None:
        nonlocal broken_pipe
        try:
            feed(dst)
        except BrokenPipeError:
            broken_pipe = True
        except BaseException as exc:
            feed_errors.append(exc)
        finally:
            with contextlib.suppress(OSError):
                dst.close()

    feeder = threading.Thread(target=_run_feeder, args=(proc.stdin,), daemon=True)
    feeder.start()

    try:
        yield proc.stdout

        stderr_bytes = proc.stderr.read()
        rc = proc.wait()
        feeder.join(timeout=5)
        if rc != 0 or feed_errors or broken_pipe:
            stderr = stderr_bytes.decode("utf-8", errors="replace").strip()
            detail = (
                stderr
                or (str(feed_errors[0]) if feed_errors else None)
                or ("input stream truncated before EOF" if broken_pipe else f"exit {rc}")
            )
            raise error_cls(f"{error_prefix} (exit {rc}): {detail}")
    except BaseException:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        feeder.join(timeout=5)
        raise
    finally:
        proc.stdout.close()
        proc.stderr.close()


def _build_age_cmd(
    age_bin: str,
    mode_flag: str,
    identities: Sequence[str],
    recipients: Sequence[str] = (),
) -> list[str]:
    cmd = [age_bin, mode_flag]
    for raw_id in identities:
        id_path = Path(raw_id).expanduser()
        if not id_path.is_file():
            raise ConfigError(f"age identity file not found: {id_path}")
        cmd.extend(["-i", str(id_path)])
    for recipient in recipients:
        cmd.extend(["-r", recipient])
    return cmd


def encrypt_stream_to_tree(
    src_stream: BinaryIO,
    dest_dir: Path,
    name: str,
    *,
    recipients: Sequence[str] = (),
    identities: Sequence[str] = (),
    chunk_size_bytes: int,
    age_bin: str = "age",
) -> None:
    """Encrypt `src_stream` with `age`, writing either a single file or `000001.part` directory."""
    if not recipients and not identities:
        raise ConfigError("no age identities or recipients configured")
    if chunk_size_bytes <= 0:
        raise ConfigError(f"chunk_size_bytes must be positive, got {chunk_size_bytes}")
    if not name or "/" in name or "\\" in name or name in (".", ".."):
        raise ConfigError(f"invalid encrypted output name: {name!r}")

    cmd = _build_age_cmd(age_bin, "-e", identities, recipients)

    dest_dir.mkdir(parents=True, exist_ok=True)

    def _feed_stream(dst: IO[bytes]) -> None:
        while chunk := src_stream.read(_IO_CHUNK):
            dst.write(chunk)

    with temp_dir(prefix=f".tmp-{name}-", dir=dest_dir) as stage_dir:
        tmp_single = stage_dir / "output"
        tmp_parts = stage_dir / "parts"
        chunked = False
        part_num = 1
        written_in_cur = 0
        out_file: BinaryIO | None = None

        try:
            with _run_age_pipeline(
                cmd,
                age_bin=age_bin,
                feed=_feed_stream,
                error_cls=FossilsError,
                error_prefix="age encryption failed",
            ) as stdout:
                out_file = tmp_single.open("wb")
                while chunk := stdout.read(_IO_CHUNK):
                    view = memoryview(chunk)
                    while view:
                        space = chunk_size_bytes - written_in_cur
                        if space == 0:
                            out_file.close()
                            out_file = None
                            if not chunked:
                                tmp_parts.mkdir()
                                tmp_single.replace(tmp_parts / "000001.part")
                                chunked = True
                            part_num += 1
                            out_file = (tmp_parts / f"{part_num:06d}.part").open("wb")
                            written_in_cur = 0
                            space = chunk_size_bytes

                        take = min(len(view), space)
                        out_file.write(view[:take])
                        written_in_cur += take
                        view = view[take:]
        finally:
            if out_file is not None:
                out_file.close()

        staged = tmp_parts if chunked else tmp_single
        target = dest_dir / name
        target_exists = target.exists() or target.is_symlink()
        target_is_dir = target.is_dir() and not target.is_symlink()
        if not target_exists or (not chunked and not target_is_dir):
            staged.replace(target)
        else:
            backup = stage_dir / "prev_target"
            target.replace(backup)
            try:
                staged.replace(target)
            except BaseException:
                if (
                    (backup.exists() or backup.is_symlink())
                    and not (target.exists() or target.is_symlink())
                ):
                    with contextlib.suppress(OSError):
                        backup.replace(target)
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

    cmd = _build_age_cmd(age_bin, "-d", identities)

    def _feed_git_blobs(dst: IO[bytes]) -> None:
        def _forward_blob(_idx: int, oid: str, size: int, stream: IO[bytes]) -> None:
            for chunk in iter_blob_chunks(stream, size, oid):
                dst.write(chunk)

        repo.stream_blobs_batch(blob_oids, _forward_blob)

    try:
        with _run_age_pipeline(
            cmd,
            age_bin=age_bin,
            feed=_feed_git_blobs,
            error_cls=VerificationError,
            error_prefix="age decryption failed",
        ) as stdout:
            dest_file.parent.mkdir(parents=True, exist_ok=True)
            with dest_file.open("wb") as out:
                while chunk := stdout.read(_IO_CHUNK):
                    out.write(chunk)
    except BaseException:
        dest_file.unlink(missing_ok=True)
        raise
