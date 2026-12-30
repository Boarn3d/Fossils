"""OpenSSH Ed25519 signing, verification, public key normalization, and trust set."""

from __future__ import annotations

import base64
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from fossils.config import Config
from fossils.git import (
    ConfigError,
    FossilsError,
    Repo,
    VerificationError,
    non_interactive_popen_kwargs,
)

SIGNATURE_NAMESPACE = "fossils-v2"
_KEY_TYPE = b"ssh-ed25519"
_ED25519_BLOB_PREFIX = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"
_ED25519_BLOB_LEN = len(_ED25519_BLOB_PREFIX) + 32
_B64_RE = re.compile(rb"\A[A-Za-z0-9+/]+=*\Z")
_SSH_TIMEOUT_SECONDS = 30


def _non_interactive_ssh_env() -> dict[str, str]:
    env = os.environ.copy()
    env["SSH_ASKPASS"] = shutil.which("false") or "fossils-no-askpass"
    env["SSH_ASKPASS_REQUIRE"] = "force"
    env["DISPLAY"] = ""
    return env


def _run_ssh_keygen(
    args: list[str],
    *,
    input_bytes: bytes | None = None,
) -> subprocess.CompletedProcess[bytes]:
    try:
        return subprocess.run(
            ["ssh-keygen", *args],
            input=input_bytes,
            stdin=None if input_bytes is not None else subprocess.DEVNULL,
            capture_output=True,
            timeout=_SSH_TIMEOUT_SECONDS,
            env=_non_interactive_ssh_env(),
            check=False,
            **non_interactive_popen_kwargs(),
        )
    except FileNotFoundError as exc:
        raise FossilsError("ssh-keygen executable not found in PATH") from exc
    except subprocess.TimeoutExpired as exc:
        raise FossilsError("ssh-keygen timed out") from exc


def _parse_ed25519_key(raw: bytes) -> tuple[bytes, bytes]:
    if not raw or b"\x00" in raw:
        raise VerificationError("invalid OpenSSH public key: empty or contains NUL")

    line = raw
    if line.endswith(b"\n"):
        line = line[:-1]
    if line.endswith(b"\r"):
        line = line[:-1]
    if b"\n" in line or b"\r" in line:
        raise VerificationError("invalid OpenSSH public key: must be a single line")

    if not line.startswith(_KEY_TYPE + b" "):
        raise VerificationError("invalid OpenSSH public key: expected ssh-ed25519")

    rest = line[len(_KEY_TYPE) + 1 :]
    key_b64 = rest.split(b" ", 1)[0].split(b"\t", 1)[0]
    if not key_b64 or not _B64_RE.fullmatch(key_b64):
        raise VerificationError("invalid OpenSSH public key: malformed base64 key data")

    try:
        blob = base64.b64decode(key_b64, validate=True)
    except ValueError as exc:
        raise VerificationError("invalid OpenSSH public key: base64 decode failed") from exc

    if base64.b64encode(blob) != key_b64:
        raise VerificationError("invalid OpenSSH public key: non-canonical base64 encoding")

    if len(blob) != _ED25519_BLOB_LEN or not blob.startswith(_ED25519_BLOB_PREFIX):
        raise VerificationError("invalid OpenSSH Ed25519 public key wire format")

    return _KEY_TYPE + b" " + key_b64 + b"\n", blob


def _fingerprint_from_blob(blob: bytes) -> str:
    digest_b64 = base64.b64encode(hashlib.sha256(blob).digest()).rstrip(b"=").decode("ascii")
    return f"SHA256:{digest_b64}"


@dataclass(frozen=True)
class AuthorPublicKey:
    """Strictly normalized OpenSSH Ed25519 public key (valid by construction)."""

    raw: bytes
    fingerprint: str

    @classmethod
    def parse_strict(cls, raw: bytes) -> AuthorPublicKey:
        """Parse and enforce strictly normalized `ssh-ed25519 <base64>\\n` bytes."""
        normalized, blob = _parse_ed25519_key(raw)
        if raw != normalized:
            raise VerificationError(
                "author.pub must be strictly normalized (`ssh-ed25519 <base64>\\n` without comment)"
            )
        return cls(raw=normalized, fingerprint=_fingerprint_from_blob(blob))

    def verify_signature(self, digest_bytes: bytes, work_sig: bytes) -> None:
        """Verify a detached OpenSSH signature against this validated key and `digest_bytes`."""
        if not work_sig:
            raise VerificationError("empty signature")

        with tempfile.TemporaryDirectory(prefix="fossils-verify-") as tmpdir:
            tmp_path = Path(tmpdir)
            allowed = tmp_path / "allowed_signers"
            sig_file = tmp_path / "work.sig"
            allowed.write_bytes(b"writer " + self.raw)
            sig_file.write_bytes(work_sig)

            proc = _run_ssh_keygen(
                [
                    "-Y",
                    "verify",
                    "-f",
                    str(allowed),
                    "-I",
                    "writer",
                    "-n",
                    SIGNATURE_NAMESPACE,
                    "-s",
                    str(sig_file),
                ],
                input_bytes=digest_bytes,
            )

        if proc.returncode != 0:
            stderr = proc.stderr.decode("utf-8", errors="replace").strip()
            raise VerificationError(f"OpenSSH signature verification failed: {stderr}")


def normalize_public_key(raw: bytes) -> bytes:
    """Validate and normalize an OpenSSH Ed25519 public key to `ssh-ed25519 <base64>\\n`."""
    normalized, _ = _parse_ed25519_key(raw)
    return normalized


def public_key_fingerprint(author_pub: bytes) -> str:
    """Return the OpenSSH `SHA256:...` fingerprint of an Ed25519 public key (pure Python)."""
    _, blob = _parse_ed25519_key(author_pub)
    return _fingerprint_from_blob(blob)


def _read_normalized_pub_file(pub_path: Path) -> bytes:
    try:
        raw_pub = pub_path.read_bytes()
    except OSError as exc:
        raise ConfigError(f"cannot read public key {pub_path}: {exc}") from exc
    try:
        return normalize_public_key(raw_pub)
    except VerificationError as exc:
        raise ConfigError(f"invalid Ed25519 signing key {pub_path}: {exc}") from exc


def derive_public_key(signing_key: Path) -> bytes:
    """Derive and normalize the Ed25519 public key bytes for a `.pub` or private signing key."""
    if not signing_key.is_file():
        raise ConfigError(f"signing key not found: {signing_key}")

    if signing_key.name.endswith(".pub"):
        return _read_normalized_pub_file(signing_key)

    # Prefer deriving directly from the private key (avoids trusting a stale/tampered `.pub`),
    # falling back to companion `.pub` only when non-interactive derivation fails (e.g. passphrase).
    proc = _run_ssh_keygen(["-y", "-f", str(signing_key)])
    if proc.returncode == 0:
        try:
            return normalize_public_key(proc.stdout)
        except VerificationError as exc:
            raise ConfigError(
                f"signing key is not a valid Ed25519 key ({signing_key}): {exc}"
            ) from exc

    pub_path = signing_key.with_name(f"{signing_key.name}.pub")
    if pub_path.is_file():
        return _read_normalized_pub_file(pub_path)

    stderr = proc.stderr.decode("utf-8", errors="replace").strip()
    raise ConfigError(f"failed to derive public key from {signing_key}: {stderr}")


def generate_signing_key(key_path: Path) -> bytes:
    """Interactively generate a new Ed25519 SSH signing key via `ssh-keygen` and return its pubkey."""
    pub_path = key_path.with_name(f"{key_path.name}.pub")
    if key_path.exists() or key_path.is_symlink():
        raise ConfigError(f"refusing to overwrite existing signing key: {key_path}")
    if pub_path.exists() or pub_path.is_symlink():
        raise ConfigError(f"refusing to overwrite existing public key: {pub_path}")
    if not key_path.parent.exists():
        key_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        proc = subprocess.run(
            ["ssh-keygen", "-t", "ed25519", "-f", str(key_path), "-C", "fossils-signing"],
            check=False,
        )
    except FileNotFoundError as exc:
        raise FossilsError("ssh-keygen executable not found in PATH") from exc
    if proc.returncode != 0:
        raise FossilsError(f"ssh-keygen failed with exit status {proc.returncode}")
    return derive_public_key(key_path)


def trusted_fingerprint_set(
    repo: Repo,
    config: Config,
    *,
    require_non_empty: bool = False,
) -> frozenset[str]:
    """Return the set of locally trusted author public key fingerprints."""
    trusted = set(config.trusted_fingerprints)
    if config.signing_key is not None:
        key_path = repo.resolve_path(config.signing_key)
        author_pub = derive_public_key(key_path)
        trusted.add(public_key_fingerprint(author_pub))
    if require_non_empty and not trusted:
        raise ConfigError(
            "no trusted fingerprints configured (set [keys].signing_key or "
            "[keys].trusted_fingerprints in .git/fossils/config.toml)"
        )
    return frozenset(trusted)


def _stdin_is_interactive_tty() -> bool:
    """Return True iff `sys.stdin` is a real interactive terminal (rejecting Windows `NUL`)."""
    if not sys.stdin or not sys.stdin.isatty():
        return False
    try:
        import ctypes
        import msvcrt
    except ImportError:
        return True
    try:
        mode = ctypes.c_uint32()
        handle = msvcrt.get_osfhandle(sys.stdin.fileno())
        return bool(ctypes.windll.kernel32.GetConsoleMode(handle, ctypes.byref(mode)))
    except (AttributeError, OSError, ValueError):
        return False


def sign_digest(digest_bytes: bytes, signing_key: Path) -> bytes:
    """Produce a detached OpenSSH signature for `digest_bytes` under namespace `fossils-v2`."""
    if not signing_key.is_file():
        raise ConfigError(f"signing key not found: {signing_key}")

    with tempfile.TemporaryDirectory(prefix="fossils-sign-") as tmpdir:
        msg_path = Path(tmpdir) / "digest.merkle-v1"
        msg_path.write_bytes(digest_bytes)
        args = ["-Y", "sign", "-f", str(signing_key), "-n", SIGNATURE_NAMESPACE, str(msg_path)]
        proc = _run_ssh_keygen(args)
        if proc.returncode != 0:
            stderr = proc.stderr.decode("utf-8", errors="replace").strip()
            if _stdin_is_interactive_tty() and "passphrase" in stderr.lower():
                try:
                    proc = subprocess.run(["ssh-keygen", *args], capture_output=True, check=False)
                except FileNotFoundError as exc:
                    raise FossilsError("ssh-keygen executable not found in PATH") from exc
                stderr = proc.stderr.decode("utf-8", errors="replace").strip()
            if proc.returncode != 0:
                raise FossilsError(f"ssh-keygen -Y sign failed: {stderr}")
        sig_path = Path(f"{msg_path}.sig")
        if not sig_path.is_file():
            raise FossilsError("ssh-keygen -Y sign did not produce signature file")
        return sig_path.read_bytes()


def verify_signature(digest_bytes: bytes, author_pub: bytes, work_sig: bytes) -> None:
    """Verify a detached OpenSSH signature against normalized `author_pub` and `digest_bytes`."""
    AuthorPublicKey.parse_strict(author_pub).verify_signature(digest_bytes, work_sig)
