"""OpenTimestamps Protocol boundary and official `ots` CLI backend."""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from fossils.git import FossilsError, VerificationError

MAX_OTS_BYTES = 1024 * 1024
_OTS_TIMEOUT_SECONDS = 60
# Fixed 33-byte OpenTimestamps v1 header + OpSHA256 file hash opcode (0x08).
_OTS_V1_SHA256_PREFIX = (
    b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94\x01\x08"
)
_INFO_SHA256_RE = re.compile(r"^File sha256 hash:\s+([0-9a-f]{64})\s*$", re.MULTILINE)
_INFO_BTC_RE = re.compile(r"(?m)^[^\n']*verify BitcoinBlockHeaderAttestation\((\d+)\)\s*$")
_VERIFY_BTC_RE = re.compile(r"(?m)^Success!\s+Bitcoin block (\d+) attests existence\b")


def _validate_ots_header(ots_bytes: bytes) -> None:
    if not ots_bytes:
        raise VerificationError("empty OTS proof")
    if len(ots_bytes) < len(_OTS_V1_SHA256_PREFIX) + 32 or not ots_bytes.startswith(
        _OTS_V1_SHA256_PREFIX
    ):
        raise VerificationError("OTS proof must use v1 SHA-256 header")


def validate_ots_receipt_prefix(signed_bytes: bytes, ots_bytes: bytes) -> None:
    """Validate OTS v1 SHA-256 header and root digest against `signed_bytes` (pure offline)."""
    _validate_ots_header(ots_bytes)
    prefix_len = len(_OTS_V1_SHA256_PREFIX)
    embedded_root = ots_bytes[prefix_len : prefix_len + 32]
    if embedded_root != hashlib.sha256(signed_bytes).digest():
        raise VerificationError("OTS root digest does not match SHA-256 of signed bytes")


def _read_bounded_ots(path: Path) -> bytes:
    size = path.stat().st_size
    if size > MAX_OTS_BYTES:
        raise VerificationError(
            f"OTS proof size {size} exceeds maximum allowed {MAX_OTS_BYTES} bytes"
        )
    return path.read_bytes()


@dataclass(frozen=True)
class OtsResult:
    """Verified OpenTimestamps attestation metadata."""

    block_height: int


class PendingOtsError(VerificationError):
    """Raised when an `.ots` receipt has no complete Bitcoin block attestation yet."""


class OtsBackend(Protocol):
    """Injectable OpenTimestamps client boundary."""

    def stamp(self, signed_bytes: bytes) -> bytes: ...

    def upgrade(self, ots_bytes: bytes) -> bytes: ...

    def verify_strict(self, signed_bytes: bytes, ots_bytes: bytes) -> OtsResult: ...

    def inspect_structure(
        self,
        ots_bytes: bytes,
        *,
        expected_signed_sha256: bytes | None = None,
    ) -> OtsResult: ...


class CliOtsBackend:
    """OpenTimestamps backend delegating all binary parsing and verification to official `ots`."""

    def __init__(self, ots_bin: str = "ots") -> None:
        self.ots_bin = ots_bin

    def _run_ots(
        self,
        args: list[str],
        *,
        cwd: Path,
        env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[bytes]:
        try:
            return subprocess.run(
                [self.ots_bin, *args],
                cwd=cwd,
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=_OTS_TIMEOUT_SECONDS,
                start_new_session=True,
                check=False,
            )
        except FileNotFoundError as exc:
            raise FossilsError(f"ots executable not found: {self.ots_bin}") from exc
        except subprocess.TimeoutExpired as exc:
            raise FossilsError(f"ots {' '.join(args)} timed out") from exc

    def inspect_structure(
        self,
        ots_bytes: bytes,
        *,
        expected_signed_sha256: bytes | None = None,
    ) -> OtsResult:
        """Offline-parse `.ots` via official `ots info` and return earliest Bitcoin height."""
        _validate_ots_header(ots_bytes)

        with tempfile.TemporaryDirectory(prefix="fossils-ots-info-") as tmpdir:
            tmp_path = Path(tmpdir)
            ots_path = tmp_path / "proof.ots"
            ots_path.write_bytes(ots_bytes)
            proc = self._run_ots(["info", str(ots_path)], cwd=tmp_path)

        stdout = proc.stdout.decode("utf-8", errors="replace")
        stderr = proc.stderr.decode("utf-8", errors="replace")
        if proc.returncode != 0:
            detail = (stderr or stdout).strip()
            raise VerificationError(f"ots info failed (exit {proc.returncode}): {detail}")

        hash_match = _INFO_SHA256_RE.search(stdout)
        if hash_match is None:
            raise VerificationError("OTS proof does not use SHA-256 file hash")

        if (
            expected_signed_sha256 is not None
            and hash_match.group(1) != expected_signed_sha256.hex()
        ):
            raise VerificationError("OTS root digest does not match SHA-256 of signed bytes")

        heights = [int(h) for h in _INFO_BTC_RE.findall(stdout)]
        if not heights:
            raise PendingOtsError("OTS proof contains no complete Bitcoin block attestation")

        min_height = min(heights)
        if min_height <= 0:
            raise VerificationError(f"invalid Bitcoin block height in OTS proof: {min_height}")
        return OtsResult(block_height=min_height)

    def stamp(self, signed_bytes: bytes) -> bytes:
        with tempfile.TemporaryDirectory(prefix="fossils-ots-stamp-") as tmpdir:
            tmp_path = Path(tmpdir)
            signed_path = tmp_path / "signed"
            signed_path.write_bytes(signed_bytes)
            proc = self._run_ots(["stamp", str(signed_path)], cwd=tmp_path)
            if proc.returncode != 0:
                stderr = proc.stderr.decode("utf-8", errors="replace").strip()
                raise FossilsError(f"ots stamp failed (exit {proc.returncode}): {stderr}")
            ots_path = tmp_path / "signed.ots"
            if not ots_path.is_file():
                raise FossilsError("ots stamp did not create signed.ots")
            return _read_bounded_ots(ots_path)

    def upgrade(self, ots_bytes: bytes) -> bytes:
        with tempfile.TemporaryDirectory(prefix="fossils-ots-upgrade-") as tmpdir:
            tmp_path = Path(tmpdir)
            copy_path = tmp_path / "copy.ots"
            copy_path.write_bytes(ots_bytes)
            proc = self._run_ots(["upgrade", str(copy_path)], cwd=tmp_path)
            if proc.returncode != 0:
                stderr = proc.stderr.decode("utf-8", errors="replace").strip()
                raise FossilsError(f"ots upgrade failed (exit {proc.returncode}): {stderr}")
            return _read_bounded_ots(copy_path)

    def verify_strict(self, signed_bytes: bytes, ots_bytes: bytes) -> OtsResult:
        _validate_ots_header(ots_bytes)

        with tempfile.TemporaryDirectory(prefix="fossils-ots-verify-") as tmpdir:
            tmp_path = Path(tmpdir)
            cache_dir = tmp_path / "cache"
            cache_dir.mkdir()
            signed_path = tmp_path / "signed"
            ots_path = tmp_path / "signed.ots"
            signed_path.write_bytes(signed_bytes)
            ots_path.write_bytes(ots_bytes)

            # Isolate OTS cache via XDG_CACHE_HOME without altering HOME
            # so `ots` can still locate `~/.bitcoin/bitcoin.conf` and `.cookie`.
            env = os.environ.copy()
            env["XDG_CACHE_HOME"] = str(cache_dir)

            proc = self._run_ots(
                ["--no-default-whitelist", "verify", "-f", str(signed_path), str(ots_path)],
                cwd=tmp_path,
                env=env,
            )

            combined = (
                proc.stdout.decode("utf-8", errors="replace")
                + "\n"
                + proc.stderr.decode("utf-8", errors="replace")
            )
            if proc.returncode != 0:
                if "Pending confirmation" in combined:
                    raise PendingOtsError("OTS proof is still pending Bitcoin confirmation")
                raise VerificationError(
                    f"ots verify failed (exit {proc.returncode}): {combined.strip()}"
                )

            matches = _VERIFY_BTC_RE.findall(combined)
            if not matches:
                if "Pending confirmation" in combined:
                    raise PendingOtsError("OTS proof is still pending Bitcoin confirmation")
                raise VerificationError(
                    "ots verify did not report a confirmed Bitcoin block attestation: "
                    f"{combined.strip()}"
                )
            min_height = min(int(height) for height in matches)
            if min_height <= 0:
                raise VerificationError(
                    f"invalid Bitcoin block height in OTS verify: {min_height}"
                )

            info_proc = self._run_ots(["info", str(ots_path)], cwd=tmp_path)

        info_stdout = info_proc.stdout.decode("utf-8", errors="replace")
        info_stderr = info_proc.stderr.decode("utf-8", errors="replace")
        if info_proc.returncode != 0:
            detail = (info_stderr or info_stdout).strip()
            raise VerificationError(f"ots info failed (exit {info_proc.returncode}): {detail}")

        info_heights = {int(height) for height in _INFO_BTC_RE.findall(info_stdout)}
        if not info_heights:
            raise VerificationError("ots info reported no Bitcoin block attestations")
        lower_unverified = sorted(h for h in info_heights if h < min_height)
        if lower_unverified:
            unverified_list = ", ".join(str(height) for height in lower_unverified)
            raise VerificationError(
                f"OTS proof contains unverified Bitcoin block attestations: {unverified_list}"
            )
        return OtsResult(block_height=min_height)
