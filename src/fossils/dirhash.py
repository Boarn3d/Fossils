"""Go dirhash (Hash1 / h1:) streaming calculation and path safety validation."""

from __future__ import annotations

import base64
import hashlib
import os
import re
import stat
from collections.abc import Sequence
from pathlib import Path
from typing import IO

from fossils.git import Repo, VerificationError, iter_blob_chunks

_CHUNK_SIZE = 65536
_ALLOWED_BLOB_MODES = frozenset({"100644", "100755"})
LFS_POINTER_MAX_BYTES = 1024
_LFS_VERSION_LINE = b"version https://git-lfs.github.com/spec/v1"
_LFS_OID_RE = re.compile(rb"\Aoid sha256:[0-9a-f]{64}\Z")
_LFS_SIZE_RE = re.compile(rb"\Asize [0-9]+\Z")
_LFS_EXT_RE = re.compile(rb"\Aext-[0-9]+-[a-z0-9.-]+ [^\r\n]+\Z")


def is_git_lfs_pointer(data: bytes) -> bool:
    """Return True iff `data` strictly matches the Git LFS v1 pointer specification."""
    if len(data) > LFS_POINTER_MAX_BYTES or not data.startswith(_LFS_VERSION_LINE + b"\n"):
        return False
    lines = data.splitlines()
    if len(lines) < 3 or lines[0] != _LFS_VERSION_LINE:
        return False
    has_oid = False
    has_size = False
    for line in lines[1:]:
        if _LFS_OID_RE.fullmatch(line):
            if has_oid:
                return False
            has_oid = True
        elif _LFS_SIZE_RE.fullmatch(line):
            if has_size:
                return False
            has_size = True
        elif not _LFS_EXT_RE.fullmatch(line):
            return False
    return has_oid and has_size


def reject_git_lfs_pointers(repo: Repo, rev_args: Sequence[str]) -> None:
    """Fail closed if any reachable blob in `rev_args` is a Git LFS v1 pointer."""
    small_blobs = repo.list_small_blobs(rev_args, max_bytes=LFS_POINTER_MAX_BYTES)
    if not small_blobs:
        return
    oids = [oid for oid, _ in small_blobs]
    blobs = repo.read_blobs_batch(oids, max_sizes={oid: LFS_POINTER_MAX_BYTES for oid in oids})
    for oid, path_b in small_blobs:
        if is_git_lfs_pointer(blobs[oid]):
            label = path_b.decode("utf-8", errors="replace") or oid
            raise VerificationError(
                f"Git LFS pointer detected in work history ({label!r}); "
                "Fossils does not support external Git LFS objects"
            )


def validate_path(raw_path: bytes, seen_casefold: set[str]) -> bytes:
    """Validate a relative file path against Fossils v1 path safety rules."""
    if not raw_path:
        raise VerificationError("empty file path is not allowed")

    if any(byte < 0x20 or byte == 0x7F for byte in raw_path):
        raise VerificationError(f"control character not allowed in path: {raw_path!r}")

    try:
        text = raw_path.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise VerificationError(f"path is not valid UTF-8: {raw_path!r}") from exc

    if text.startswith("/") or text.endswith("/"):
        raise VerificationError(f"leading or trailing '/' not allowed in path: {text!r}")

    segments = text.split("/")
    for segment in segments:
        if segment in ("", ".", ".."):
            raise VerificationError(f"invalid path segment {segment!r} in path: {text!r}")
        if segment.casefold() == ".git":
            raise VerificationError(f"reserved '.git' path component not allowed: {text!r}")

    folded_parts = [segment.casefold() for segment in segments]
    folded = "/".join(folded_parts)
    parent_prefixes = ["/".join(folded_parts[:i]) for i in range(1, len(folded_parts))]

    # File entries are stored without trailing '/'; directory prefixes with trailing '/'.
    # This detects file-vs-file, file-vs-dir, and dir-vs-file collisions regardless of order.
    if folded in seen_casefold or f"{folded}/" in seen_casefold:
        raise VerificationError(f"case-folding path collision: {text!r}")
    for prefix in parent_prefixes:
        if prefix in seen_casefold:
            raise VerificationError(f"case-folding path collision: {text!r}")

    seen_casefold.add(folded)
    for prefix in parent_prefixes:
        seen_casefold.add(f"{prefix}/")

    return raw_path


def hash_directory(root: Path) -> bytes:
    """Compute the 32-byte Go dirhash.Hash1 raw digest for a local directory."""
    if root.is_symlink() or not root.is_dir():
        raise VerificationError(f"expected non-symlink directory: {root}")

    seen_casefold: set[str] = set()
    files: list[tuple[bytes, Path]] = []
    pending: list[tuple[bytes, Path]] = [(b"", root)]

    while pending:
        prefix, current_dir = pending.pop()
        with os.scandir(current_dir) as it:
            for entry in it:
                name_bytes = os.fsencode(entry.name)
                rel_bytes = name_bytes if not prefix else prefix + b"/" + name_bytes
                entry_path = Path(entry.path)

                if entry.is_symlink():
                    raise VerificationError(f"symlink not allowed: {rel_bytes!r}")
                if entry.is_dir(follow_symlinks=False):
                    pending.append((rel_bytes, entry_path))
                elif entry.is_file(follow_symlinks=False):
                    validated = validate_path(rel_bytes, seen_casefold)
                    files.append((validated, entry_path))
                else:
                    raise VerificationError(f"unsupported non-regular file: {rel_bytes!r}")

    files.sort(key=lambda item: item[0])

    summary = hashlib.sha256()
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    for rel_bytes, file_path in files:
        file_hash = hashlib.sha256()
        try:
            fd = os.open(file_path, flags)
        except OSError as exc:
            raise VerificationError(f"cannot open regular file {rel_bytes!r}: {exc}") from exc
        with os.fdopen(fd, "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise VerificationError(f"unsupported non-regular file: {rel_bytes!r}")
            small_buf = bytearray()
            while chunk := handle.read(_CHUNK_SIZE):
                if len(small_buf) <= LFS_POINTER_MAX_BYTES:
                    small_buf.extend(chunk[: LFS_POINTER_MAX_BYTES + 1 - len(small_buf)])
                file_hash.update(chunk)
            if len(small_buf) <= LFS_POINTER_MAX_BYTES and is_git_lfs_pointer(bytes(small_buf)):
                raise VerificationError(
                    f"Git LFS pointer not allowed in work snapshot: {rel_bytes!r}; "
                    "Fossils only supports objects stored inside Git (not external Git LFS)"
                )
        summary.update(file_hash.hexdigest().encode("ascii") + b"  " + rel_bytes + b"\n")

    return summary.digest()


def hash_tree(
    repo: Repo,
    treeish: str,
    *,
    allowed_modes: frozenset[str] = _ALLOWED_BLOB_MODES,
) -> bytes:
    """Compute the 32-byte Go dirhash.Hash1 raw digest directly from a Git tree."""
    entries = repo.ls_tree_recursive(treeish)
    seen_casefold: set[str] = set()
    validated: list[tuple[bytes, str]] = []

    for entry in entries:
        if entry.mode == "120000":
            raise VerificationError(f"symlink not allowed in Git tree: {entry.path!r}")
        if entry.mode == "160000" or entry.obj_type == "commit":
            raise VerificationError(f"submodule not allowed in Git tree: {entry.path!r}")
        if entry.obj_type != "blob" or entry.mode not in allowed_modes:
            raise VerificationError(
                f"unsupported Git tree entry ({entry.mode} {entry.obj_type}): {entry.path!r}"
            )
        rel_bytes = validate_path(entry.path, seen_casefold)
        validated.append((rel_bytes, entry.oid))

    # Re-sort explicitly by full relative path UTF-8 bytes rather than trusting Git tree order.
    validated.sort(key=lambda item: item[0])

    unique_oids = list(dict.fromkeys(oid for _, oid in validated))
    oid_to_path: dict[str, bytes] = {}
    for rel_bytes, oid in validated:
        oid_to_path.setdefault(oid, rel_bytes)
    blob_hashes: dict[str, str] = {}

    def _hash_and_check(_idx: int, oid: str, size: int, stream: IO[bytes]) -> None:
        hasher = hashlib.sha256()
        small_buf = bytearray() if size <= LFS_POINTER_MAX_BYTES else None
        for chunk in iter_blob_chunks(stream, size, oid):
            if small_buf is not None:
                small_buf.extend(chunk)
            hasher.update(chunk)
        if small_buf is not None and is_git_lfs_pointer(bytes(small_buf)):
            raise VerificationError(
                f"Git LFS pointer not allowed in Git tree: {oid_to_path[oid]!r}; "
                "Fossils only supports objects stored inside Git (not external Git LFS)"
            )
        blob_hashes[oid] = hasher.hexdigest()

    repo.stream_blobs_batch(unique_oids, _hash_and_check)

    summary = hashlib.sha256()
    for rel_bytes, oid in validated:
        summary.update(blob_hashes[oid].encode("ascii") + b"  " + rel_bytes + b"\n")

    return summary.digest()


def format_h1(raw_digest: bytes) -> bytes:
    """Encode a 32-byte raw digest into the 48-byte `digest.h1` wire format."""
    if len(raw_digest) != 32:
        raise VerificationError(f"expected 32-byte digest, got {len(raw_digest)} bytes")
    return b"h1:" + base64.b64encode(raw_digest) + b"\n"


def digest_hex(raw_digest: bytes) -> str:
    """Encode a 32-byte raw digest into its 64-character lowercase hex path key `H`."""
    if len(raw_digest) != 32:
        raise VerificationError(f"expected 32-byte digest, got {len(raw_digest)} bytes")
    return raw_digest.hex()
