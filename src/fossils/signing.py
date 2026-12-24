"""OpenSSH Ed25519 signing, verification, public key normalization, and trust set."""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
import re
import subprocess
import tempfile
from pathlib import Path

from fossils.git import Config, ConfigError, FossilsError, Repo, VerificationError

SIGNATURE_NAMESPACE = "fossils-v1"
SYNC_SIGNATURE_NAMESPACE = "fossils-sync-v1"
_KEY_TYPE = b"ssh-ed25519"
_ED25519_BLOB_PREFIX = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"
_ED25519_BLOB_LEN = len(_ED25519_BLOB_PREFIX) + 32
_B64_RE = re.compile(rb"\A[A-Za-z0-9+/]+=*\Z")
_SSH_TIMEOUT_SECONDS = 30


def _non_interactive_ssh_env() -> dict[str, str]:
    env = os.environ.copy()
    env["SSH_ASKPASS"] = "/bin/false"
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
            start_new_session=True,
            env=_non_interactive_ssh_env(),
            check=False,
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
    except (binascii.Error, ValueError) as exc:
        raise VerificationError("invalid OpenSSH public key: base64 decode failed") from exc

    if base64.b64encode(blob) != key_b64:
        raise VerificationError("invalid OpenSSH public key: non-canonical base64 encoding")

    if len(blob) != _ED25519_BLOB_LEN or not blob.startswith(_ED25519_BLOB_PREFIX):
        raise VerificationError("invalid OpenSSH Ed25519 public key wire format")

    return _KEY_TYPE + b" " + key_b64 + b"\n", blob


def normalize_public_key(raw: bytes) -> bytes:
    """Validate and normalize an OpenSSH Ed25519 public key to `ssh-ed25519 <base64>\\n`."""
    normalized, _ = _parse_ed25519_key(raw)
    return normalized


def public_key_fingerprint(author_pub: bytes) -> str:
    """Return the OpenSSH `SHA256:...` fingerprint of an Ed25519 public key (pure Python)."""
    _, blob = _parse_ed25519_key(author_pub)
    digest_b64 = base64.b64encode(hashlib.sha256(blob).digest()).rstrip(b"=").decode("ascii")
    return f"SHA256:{digest_b64}"


def resolve_signing_key_path(repo: Repo, signing_key: str) -> Path:
    """Resolve `fossils.signingKey` relative to the repository root if not absolute."""
    candidate = Path(signing_key).expanduser()
    return candidate if candidate.is_absolute() else (repo.toplevel / candidate)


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


def trusted_fingerprint_set(repo: Repo, config: Config) -> frozenset[str]:
    """Return the set of locally trusted author public key fingerprints."""
    trusted = set(config.trusted_fingerprints)
    if config.signing_key is not None:
        key_path = resolve_signing_key_path(repo, config.signing_key)
        author_pub = derive_public_key(key_path)
        trusted.add(public_key_fingerprint(author_pub))
    return frozenset(trusted)


def _sign_payload(payload: bytes, signing_key: Path, *, namespace: str) -> bytes:
    """Produce a detached OpenSSH signature for `payload` under `namespace`."""
    if not signing_key.is_file():
        raise ConfigError(f"signing key not found: {signing_key}")

    with tempfile.TemporaryDirectory(prefix="fossils-sign-") as tmpdir:
        msg_path = Path(tmpdir) / "payload"
        msg_path.write_bytes(payload)
        proc = _run_ssh_keygen(
            ["-Y", "sign", "-f", str(signing_key), "-n", namespace, str(msg_path)]
        )
        if proc.returncode != 0:
            stderr = proc.stderr.decode("utf-8", errors="replace").strip()
            raise FossilsError(f"ssh-keygen -Y sign failed: {stderr}")
        sig_path = Path(f"{msg_path}.sig")
        if not sig_path.is_file():
            raise FossilsError("ssh-keygen -Y sign did not produce signature file")
        return sig_path.read_bytes()


def _verify_payload_signature(
    payload: bytes,
    author_pub: bytes,
    signature: bytes,
    *,
    namespace: str,
) -> None:
    """Verify a detached OpenSSH signature against normalized `author_pub` and `payload`."""
    normalized = normalize_public_key(author_pub)
    if author_pub != normalized:
        raise VerificationError(
            "author.pub must be strictly normalized (`ssh-ed25519 <base64>\\n` without comment)"
        )
    if not signature:
        raise VerificationError("empty signature")

    with tempfile.TemporaryDirectory(prefix="fossils-verify-") as tmpdir:
        tmp_path = Path(tmpdir)
        allowed = tmp_path / "allowed_signers"
        sig_file = tmp_path / "payload.sig"
        allowed.write_bytes(b"writer " + normalized)
        sig_file.write_bytes(signature)

        proc = _run_ssh_keygen(
            [
                "-Y",
                "verify",
                "-f",
                str(allowed),
                "-I",
                "writer",
                "-n",
                namespace,
                "-s",
                str(sig_file),
            ],
            input_bytes=payload,
        )

    if proc.returncode != 0:
        stderr = proc.stderr.decode("utf-8", errors="replace").strip()
        raise VerificationError(f"OpenSSH signature verification failed: {stderr}")


def sign_digest(digest_h1: bytes, signing_key: Path) -> bytes:
    """Produce a detached OpenSSH signature for `digest_h1` under namespace `fossils-v1`."""
    return _sign_payload(digest_h1, signing_key, namespace=SIGNATURE_NAMESPACE)


def verify_signature(digest_h1: bytes, author_pub: bytes, work_sig: bytes) -> None:
    """Verify a detached OpenSSH signature against normalized `author_pub` and `digest_h1`."""
    _verify_payload_signature(digest_h1, author_pub, work_sig, namespace=SIGNATURE_NAMESPACE)


def sign_sync_manifest(manifest: bytes, signing_key: Path) -> bytes:
    """Produce a detached OpenSSH signature for a sync manifest under `fossils-sync-v1`."""
    return _sign_payload(manifest, signing_key, namespace=SYNC_SIGNATURE_NAMESPACE)


def verify_sync_signature(manifest: bytes, author_pub: bytes, signature: bytes) -> None:
    """Verify a detached OpenSSH sync signature under namespace `fossils-sync-v1`."""
    _verify_payload_signature(manifest, author_pub, signature, namespace=SYNC_SIGNATURE_NAMESPACE)
