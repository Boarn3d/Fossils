"""Streaming `age` encryption/decryption with `.part` chunk splitting and reassembly."""

from __future__ import annotations

import contextlib
import hashlib
import re
import shutil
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
)

_IO_CHUNK = 65536
_PART_RE = re.compile(r"\A([0-9]{6})\.part\Z")
_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_GEN = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
_X25519_P = (1 << 255) - 19
_X25519_A24 = 121665
_SSH_RECIPIENT_PREFIXES = ("ssh-ed25519 ", "ssh-rsa ")


def _bech32_polymod(values: Sequence[int]) -> int:
    chk = 1
    for value in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ value
        for i in range(5):
            if (top >> i) & 1:
                chk ^= _BECH32_GEN[i]
    return chk


def _bech32_hrp_expand(hrp: str) -> list[int]:
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def _convert_bits(data: Sequence[int], from_bits: int, to_bits: int, *, pad: bool) -> bytes | None:
    acc = 0
    bits = 0
    out = bytearray()
    maxv = (1 << to_bits) - 1
    for value in data:
        if value < 0 or (value >> from_bits):
            return None
        acc = (acc << from_bits) | value
        bits += from_bits
        while bits >= to_bits:
            bits -= to_bits
            out.append((acc >> bits) & maxv)
    if pad:
        if bits:
            out.append((acc << (to_bits - bits)) & maxv)
    elif bits >= from_bits or ((acc << (to_bits - bits)) & maxv):
        return None
    return bytes(out)


def _bech32_decode(text: str) -> tuple[str, bytes] | None:
    if not text or any(ord(c) < 33 or ord(c) > 126 for c in text):
        return None
    if text.lower() != text and text.upper() != text:
        return None
    lower = text.lower()
    pos = lower.rfind("1")
    if pos < 1 or pos + 7 > len(lower):
        return None
    hrp = lower[:pos]
    data: list[int] = []
    for ch in lower[pos + 1 :]:
        idx = _BECH32_CHARSET.find(ch)
        if idx == -1:
            return None
        data.append(idx)
    if _bech32_polymod(_bech32_hrp_expand(hrp) + data) != 1:
        return None
    payload = _convert_bits(data[:-6], 5, 8, pad=False)
    if payload is None:
        return None
    return hrp, payload


def _bech32_encode(hrp: str, payload: bytes) -> str:
    five_bit = _convert_bits(payload, 8, 5, pad=True)
    assert five_bit is not None
    values = list(five_bit)
    mod = _bech32_polymod(_bech32_hrp_expand(hrp) + values + [0, 0, 0, 0, 0, 0]) ^ 1
    checksum = [(mod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(_BECH32_CHARSET[d] for d in values + checksum)


def _x25519_public_key(secret_key: bytes) -> bytes:
    """Compute the RFC 7748 X25519 public key from a 32-byte scalar."""
    k_bytes = bytearray(secret_key)
    k_bytes[0] &= 248
    k_bytes[31] &= 127
    k_bytes[31] |= 64
    k = int.from_bytes(k_bytes, "little")

    p = _X25519_P
    x_1 = 9
    x_2, z_2 = 1, 0
    x_3, z_3 = 9, 1
    swap = 0
    for t in range(254, -1, -1):
        k_t = (k >> t) & 1
        swap ^= k_t
        if swap:
            x_2, x_3 = x_3, x_2
            z_2, z_3 = z_3, z_2
        swap = k_t

        a = (x_2 + z_2) % p
        aa = (a * a) % p
        b = (x_2 - z_2) % p
        bb = (b * b) % p
        e = (aa - bb) % p
        c = (x_3 + z_3) % p
        d = (x_3 - z_3) % p
        da = (d * a) % p
        cb = (c * b) % p
        x_3 = pow(da + cb, 2, p)
        z_3 = (x_1 * pow(da - cb, 2, p)) % p
        x_2 = (aa * bb) % p
        z_2 = (e * (aa + _X25519_A24 * e)) % p
    if swap:
        x_2, x_3 = x_3, x_2
        z_2, z_3 = z_3, z_2
    return ((x_2 * pow(z_2, p - 2, p)) % p).to_bytes(32, "little")


def _derive_native_age_recipient(secret_line: bytes) -> str | None:
    try:
        text = secret_line.decode("ascii")
    except UnicodeDecodeError:
        return None
    decoded = _bech32_decode(text)
    if decoded is None:
        return None
    hrp, scalar = decoded
    if hrp != "age-secret-key-" or len(scalar) != 32:
        return None
    return _bech32_encode("age", _x25519_public_key(scalar))


def _canonical_recipient_token(recipient: str) -> bytes:
    stripped = recipient.strip()
    if stripped.startswith("age1"):
        decoded = _bech32_decode(stripped)
        if decoded is not None and decoded[0] == "age" and len(decoded[1]) == 32:
            return b"r:" + stripped.encode("ascii")
    if stripped.startswith(_SSH_RECIPIENT_PREFIXES):
        parts = stripped.split(None, 2)
        if len(parts) >= 2:
            return b"r:" + f"{parts[0]} {parts[1]}".encode("utf-8")
    return b"r:" + stripped.encode("utf-8")


def age_recipient_targets_digest(
    recipients: Sequence[str],
    identity_paths: Sequence[str],
) -> str:
    """Return a cross-device SHA-256 digest of the canonical effective `age` recipient set."""
    items: set[bytes] = {_canonical_recipient_token(r) for r in recipients}
    for path_str in identity_paths:
        raw = Path(path_str).read_bytes()
        lines = [
            line.strip()
            for line in raw.splitlines()
            if line.strip() and not line.lstrip().startswith(b"#")
        ]
        derived: list[str] = []
        if lines:
            for line in lines:
                pub = _derive_native_age_recipient(line)
                if pub is None:
                    derived = []
                    break
                derived.append(pub)
        if derived:
            for pub in derived:
                items.add(b"r:" + pub.encode("ascii"))
        else:
            items.add(b"i:" + hashlib.sha256(b"\n".join(lines)).digest())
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
            start_new_session=True,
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

    cmd = [age_bin, "-e"]
    for raw_id in identities:
        id_path = Path(raw_id).expanduser()
        if not id_path.is_file():
            raise ConfigError(f"age identity file not found: {id_path}")
        cmd.extend(["-i", str(id_path)])
    for recipient in recipients:
        cmd.extend(["-r", recipient])

    dest_dir.mkdir(parents=True, exist_ok=True)

    def _feed_stream(dst: IO[bytes]) -> None:
        while chunk := src_stream.read(_IO_CHUNK):
            dst.write(chunk)

    tmp_single = dest_dir / f".tmp-{name}"
    tmp_dir = dest_dir / f".tmp-{name}-parts"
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
                        if not chunked:
                            tmp_dir.mkdir()
                            tmp_single.replace(tmp_dir / "000001.part")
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

        target = dest_dir / name
        if target.is_dir() and not target.is_symlink():
            shutil.rmtree(target)
        elif target.exists() or target.is_symlink():
            target.unlink()
        (tmp_dir if chunked else tmp_single).replace(target)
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
