"""RFC 6962 deterministic Merkle Tree (`merkle-v1:`), inclusion proofs, path validation, and LFS guards."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import re
import stat
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO

from fossils.git import ConfigError, Repo, TreeEntry, VerificationError, iter_blob_chunks

_CHUNK_SIZE = 65536
_ALLOWED_BLOB_MODES = frozenset({"100644", "100755"})
LFS_POINTER_MAX_BYTES = 1024
INCLUSION_FILENAME = "inclusion.json"
INCLUSION_FORMAT = "fossils-inclusion-v2"
INCLUSION_MAX_BYTES = 16 * 1024 * 1024
DIGEST_SCHEME = "merkle-v1"
DIGEST_PREFIX = b"merkle-v1:"
DIGEST_FILENAME = "digest.merkle-v1"

_LFS_VERSION_LINE = b"version https://git-lfs.github.com/spec/v1"
_LFS_OID_RE = re.compile(rb"\Aoid sha256:[0-9a-f]{64}\Z")
_LFS_SIZE_RE = re.compile(rb"\Asize [0-9]+\Z")
_LFS_EXT_RE = re.compile(rb"\Aext-[0-9]+-[a-z0-9.-]+ [^\r\n]+\Z")
_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_WINDOWS_FORBIDDEN_CHARS = frozenset('<>:"|?*')
_WINDOWS_RESERVED_NAMES = frozenset(
    {"con", "prn", "aux", "nul"}
    | {f"com{i}" for i in range(1, 10)}
    | {f"lpt{i}" for i in range(1, 10)}
)

EMPTY_TREE_ROOT = hashlib.sha256(b"\x02").digest()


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


def validate_path(raw_path: bytes, seen_casefold: dict[str, str]) -> bytes:
    """Validate a relative file path against Fossils path safety rules."""
    if not raw_path:
        raise VerificationError("empty file path is not allowed")

    if any(byte < 0x20 or byte == 0x7F for byte in raw_path):
        raise VerificationError(f"control character not allowed in path: {raw_path!r}")

    try:
        text = raw_path.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise VerificationError(f"path is not valid UTF-8: {raw_path!r}") from exc

    if "\\" in text:
        raise VerificationError(f"backslash not allowed in path: {text!r}")

    if text.startswith("/") or text.endswith("/"):
        raise VerificationError(f"leading or trailing '/' not allowed in path: {text!r}")

    segments = text.split("/")
    for segment in segments:
        if segment in ("", ".", ".."):
            raise VerificationError(f"invalid path segment {segment!r} in path: {text!r}")
        if segment.casefold() == ".git":
            raise VerificationError(f"reserved '.git' path component not allowed: {text!r}")
        if any(ch in _WINDOWS_FORBIDDEN_CHARS for ch in segment):
            raise VerificationError(f"disallowed cross-platform character in path: {text!r}")
        if segment.endswith((" ", ".")):
            raise VerificationError(
                f"trailing space or period not allowed in path segment {segment!r}: {text!r}"
            )
        if segment.split(".", 1)[0].rstrip(" ").casefold() in _WINDOWS_RESERVED_NAMES:
            raise VerificationError(
                f"Windows reserved device name {segment!r} not allowed in path: {text!r}"
            )

    folded_parts = [segment.casefold() for segment in segments]
    folded = "/".join(folded_parts)
    parent_prefixes = [
        ("/".join(folded_parts[:i]), "/".join(segments[:i]))
        for i in range(1, len(folded_parts))
    ]

    # File entries are stored without trailing '/'; directory prefixes with trailing '/' mapped
    # to their original spelling. This detects file-vs-file, file-vs-dir, dir-vs-file, and
    # dir-vs-dir case-folding collisions (e.g. `Notes/a.md` vs `notes/b.md`) regardless of order.
    if folded in seen_casefold or f"{folded}/" in seen_casefold:
        raise VerificationError(f"case-folding path collision: {text!r}")
    for folded_prefix, raw_prefix in parent_prefixes:
        if folded_prefix in seen_casefold:
            raise VerificationError(f"case-folding path collision: {text!r}")
        existing_dir = seen_casefold.get(f"{folded_prefix}/")
        if existing_dir is not None and existing_dir != raw_prefix:
            raise VerificationError(f"case-folding path collision: {text!r}")

    seen_casefold[folded] = text
    for folded_prefix, raw_prefix in parent_prefixes:
        seen_casefold[f"{folded_prefix}/"] = raw_prefix

    return raw_path


def validate_tree_paths(repo: Repo, treeish: str) -> None:
    """Fail closed if any path in `treeish` violates Fossils cross-platform path rules."""
    seen_casefold: dict[str, str] = {}
    for entry in repo.ls_tree_recursive(treeish):
        validate_path(entry.path, seen_casefold)


def leaf_hash(path_bytes: bytes, file_sha256: bytes) -> bytes:
    """Compute domain-separated leaf digest `SHA256(0x00 || file_sha256 || path_utf8)`."""
    if len(file_sha256) != 32:
        raise VerificationError(f"expected 32-byte file SHA-256, got {len(file_sha256)} bytes")
    return hashlib.sha256(b"\x00" + file_sha256 + path_bytes).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    """Compute domain-separated internal node digest `SHA256(0x01 || left || right)`."""
    if len(left) != 32 or len(right) != 32:
        raise VerificationError("internal Merkle node children must be 32 bytes each")
    return hashlib.sha256(b"\x01" + left + right).digest()


def _largest_pow2_less_than(n: int) -> int:
    return 1 << ((n - 1).bit_length() - 1)


def _inclusion_sides(index: int, tree_size: int) -> list[str]:
    """Return top-down sibling sides (`'R'` or `'L'`) for RFC 6962 inclusion verification."""
    if tree_size <= 0 or not (0 <= index < tree_size):
        raise VerificationError(
            f"invalid Merkle leaf index {index} for tree_size {tree_size}"
        )
    sides: list[str] = []
    lo, hi = 0, tree_size
    while hi - lo > 1:
        k = _largest_pow2_less_than(hi - lo)
        if index < lo + k:
            sides.append("R")
            hi = lo + k
        else:
            sides.append("L")
            lo = lo + k
    return sides


@dataclass(frozen=True)
class MerkleLeaf:
    """Single sorted file leaf in a snapshot Merkle Tree."""

    path: bytes
    file_sha256: bytes
    digest: bytes


@dataclass(frozen=True)
class MerkleTree:
    """Deterministic RFC 6962 binary Merkle Tree over a snapshot's sorted files."""

    leaves: tuple[MerkleLeaf, ...]
    root: bytes
    _subtrees: dict[tuple[int, int], bytes] = field(repr=False, compare=False)

    def inclusion_proof(self, index: int) -> tuple[bytes, ...]:
        """Return bottom-up sibling hashes proving membership of leaf `index`."""
        n = len(self.leaves)
        if n == 0 or not (0 <= index < n):
            raise VerificationError(f"invalid Merkle leaf index {index} for tree_size {n}")
        siblings: list[bytes] = []
        lo, hi = 0, n
        while hi - lo > 1:
            k = _largest_pow2_less_than(hi - lo)
            if index < lo + k:
                siblings.append(self._subtrees[(lo + k, hi)])
                hi = lo + k
            else:
                siblings.append(self._subtrees[(lo, lo + k)])
                lo = lo + k
        siblings.reverse()
        return tuple(siblings)


def build_merkle_tree(sorted_files: Sequence[tuple[bytes, bytes]]) -> MerkleTree:
    """Build an RFC 6962 Merkle Tree from pre-sorted `(path_bytes, file_sha256)` pairs."""
    leaves = tuple(
        MerkleLeaf(path=path_b, file_sha256=f_sha, digest=leaf_hash(path_b, f_sha))
        for path_b, f_sha in sorted_files
    )
    n = len(leaves)
    if n == 0:
        return MerkleTree(leaves=(), root=EMPTY_TREE_ROOT, _subtrees={})

    subtrees: dict[tuple[int, int], bytes] = {}

    def _compute(lo: int, hi: int) -> bytes:
        if hi - lo == 1:
            d = leaves[lo].digest
            subtrees[(lo, hi)] = d
            return d
        k = _largest_pow2_less_than(hi - lo)
        d = node_hash(_compute(lo, lo + k), _compute(lo + k, hi))
        subtrees[(lo, hi)] = d
        return d

    root = _compute(0, n)
    return MerkleTree(leaves=leaves, root=root, _subtrees=subtrees)


def verify_inclusion_proof(
    path_bytes: bytes,
    file_sha256: bytes,
    *,
    index: int,
    tree_size: int,
    audit_path: Sequence[bytes],
    expected_root: bytes,
) -> None:
    """Strictly verify an RFC 6962 Merkle inclusion proof against `expected_root`."""
    sides = _inclusion_sides(index, tree_size)
    if len(audit_path) != len(sides):
        raise VerificationError(
            f"Merkle audit_path length mismatch for {path_bytes!r}: "
            f"expected {len(sides)}, got {len(audit_path)}"
        )
    acc = leaf_hash(path_bytes, file_sha256)
    for sibling, side in zip(audit_path, reversed(sides), strict=True):
        acc = node_hash(acc, sibling) if side == "R" else node_hash(sibling, acc)
    if acc != expected_root:
        raise VerificationError(
            f"Merkle inclusion proof mismatch for {path_bytes.decode('utf-8', errors='replace')!r}"
        )


@contextlib.contextmanager
def open_regular_file(path: Path, display: str | bytes | None = None) -> Iterator[IO[bytes]]:
    """Open a non-symlink regular file read-only without blocking, failing closed."""
    label = repr(display) if display is not None else str(path)
    if path.is_symlink():
        raise VerificationError(f"symlink not allowed: {label}")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise VerificationError(f"cannot open regular file {label}: {exc}") from exc
    try:
        handle = os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise
    with handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise VerificationError(f"unsupported non-regular file: {label}")
        yield handle


def hash_regular_file(file_path: Path, display_path: bytes) -> bytes:
    """Read a regular non-symlink file, reject Git LFS pointers, and return its 32-byte SHA-256."""
    file_hash = hashlib.sha256()
    with open_regular_file(file_path, display_path) as handle:
        small_buf = bytearray()
        while chunk := handle.read(_CHUNK_SIZE):
            if len(small_buf) <= LFS_POINTER_MAX_BYTES:
                small_buf.extend(chunk[: LFS_POINTER_MAX_BYTES + 1 - len(small_buf)])
            file_hash.update(chunk)
        if len(small_buf) <= LFS_POINTER_MAX_BYTES and is_git_lfs_pointer(bytes(small_buf)):
            raise VerificationError(
                f"Git LFS pointer not allowed in work snapshot: {display_path!r}; "
                "Fossils only supports objects stored inside Git (not external Git LFS)"
            )
    return file_hash.digest()


def scan_directory_files(root: Path) -> list[tuple[bytes, Path]]:
    """Walk `root`, enforce path/file safety rules, and return UTF-8 sorted `(rel_bytes, Path)`."""
    if root.is_symlink() or not root.is_dir():
        raise VerificationError(f"expected non-symlink directory: {root}")

    seen_casefold: dict[str, str] = {}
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
    return files


def merkle_from_directory(root: Path) -> MerkleTree:
    """Compute the RFC 6962 Merkle Tree for a local directory."""
    files = scan_directory_files(root)
    hashed = [(rel_bytes, hash_regular_file(file_path, rel_bytes)) for rel_bytes, file_path in files]
    return build_merkle_tree(hashed)


def _validate_tree_entries(
    entries: Iterable[TreeEntry],
    allowed_modes: frozenset[str],
) -> list[tuple[bytes, str]]:
    seen_casefold: dict[str, str] = {}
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
    return validated


def _hash_blobs_checked(
    repo: Repo,
    unique_oids: Sequence[str],
    *,
    raise_on_lfs_paths: dict[str, bytes] | None = None,
) -> dict[str, bytes]:
    """Hash `unique_oids` in one `cat-file --batch` pass, rejecting or omitting LFS pointers."""
    blob_hashes: dict[str, bytes] = {}

    def _hash_and_check(_idx: int, oid: str, size: int, stream: IO[bytes]) -> None:
        hasher = hashlib.sha256()
        small_buf = bytearray() if size <= LFS_POINTER_MAX_BYTES else None
        for chunk in iter_blob_chunks(stream, size, oid):
            if small_buf is not None:
                small_buf.extend(chunk)
            hasher.update(chunk)
        if small_buf is not None and is_git_lfs_pointer(bytes(small_buf)):
            if raise_on_lfs_paths is not None:
                raise VerificationError(
                    f"Git LFS pointer not allowed in Git tree: {raise_on_lfs_paths[oid]!r}; "
                    "Fossils only supports objects stored inside Git (not external Git LFS)"
                )
            return
        blob_hashes[oid] = hasher.digest()

    repo.stream_blobs_batch(unique_oids, _hash_and_check)
    return blob_hashes


def merkle_from_tree(
    repo: Repo,
    treeish: str,
    *,
    allowed_modes: frozenset[str] = _ALLOWED_BLOB_MODES,
    reject_empty_subtrees: bool = False,
) -> MerkleTree:
    """Compute the RFC 6962 Merkle Tree directly from a Git tree."""
    if reject_empty_subtrees:
        empty_oid = repo.empty_tree_oid()
        leaf_entries: list[TreeEntry] = []
        for entry in repo.ls_tree_recursive_with_trees(treeish):
            if entry.obj_type == "tree":
                if entry.mode != "040000":
                    raise VerificationError(
                        f"unsupported tree mode in Git tree ({entry.mode}): {entry.path!r}"
                    )
                if entry.oid == empty_oid:
                    raise VerificationError(
                        f"empty subtree not allowed in Git tree: {entry.path!r}"
                    )
                continue
            leaf_entries.append(entry)
        entries: Iterable[TreeEntry] = leaf_entries
    else:
        entries = repo.ls_tree_recursive(treeish)
    validated = _validate_tree_entries(entries, allowed_modes)
    unique_oids = list(dict.fromkeys(oid for _, oid in validated))
    oid_to_path: dict[str, bytes] = {}
    for rel_bytes, oid in validated:
        oid_to_path.setdefault(oid, rel_bytes)
    blob_hashes = _hash_blobs_checked(repo, unique_oids, raise_on_lfs_paths=oid_to_path)
    return build_merkle_tree([(rel_bytes, blob_hashes[oid]) for rel_bytes, oid in validated])


def _iter_dag_entries(
    dag: Mapping[str, Sequence[TreeEntry]],
    root_oid: str,
) -> Iterator[TreeEntry]:
    """Stream leaf `TreeEntry` items for one tree in `dag` without caching flattened lists."""
    stack: list[tuple[bytes, str]] = [(b"", root_oid)]
    while stack:
        prefix, tid = stack.pop()
        for entry in reversed(dag[tid]):
            rel = entry.path if not prefix else prefix + b"/" + entry.path
            if entry.obj_type == "tree":
                stack.append((rel, entry.oid))
            else:
                yield TreeEntry(mode=entry.mode, obj_type=entry.obj_type, oid=entry.oid, path=rel)


def merkle_roots_for_trees(
    repo: Repo,
    tree_oids: Sequence[str],
    *,
    tree_dag: Mapping[str, Sequence[TreeEntry]] | None = None,
) -> dict[str, str]:
    """Compute `merkle-v1` hex roots for many trees with O(unique tree nodes + F) peak memory.

    Trees containing unsupported entries (symlinks, submodules, invalid paths, or LFS pointers)
    are skipped cleanly rather than aborting reverse lookup.
    """
    unique = list(dict.fromkeys(tree_oids))
    if not unique:
        return {}
    dag = tree_dag if tree_dag is not None else repo.read_tree_dag(unique)

    # Pass 1: validate one tree at a time and collect unique blob OIDs without retaining O(C*F) lists.
    valid_tree_oids: list[str] = []
    all_blob_oids: list[str] = []
    seen_blobs: set[str] = set()
    for tree_oid in unique:
        try:
            validated = _validate_tree_entries(
                _iter_dag_entries(dag, tree_oid), _ALLOWED_BLOB_MODES
            )
        except VerificationError:
            continue
        valid_tree_oids.append(tree_oid)
        for _, oid in validated:
            if oid not in seen_blobs:
                seen_blobs.add(oid)
                all_blob_oids.append(oid)

    if not valid_tree_oids:
        return {}

    blob_hashes = _hash_blobs_checked(repo, all_blob_oids)

    # Pass 2: build each tree's Merkle root one at a time and discard its temporary leaf list immediately.
    roots: dict[str, str] = {}
    for tree_oid in valid_tree_oids:
        leaves: list[tuple[bytes, bytes]] = []
        has_lfs = False
        for entry in _iter_dag_entries(dag, tree_oid):
            file_hash = blob_hashes.get(entry.oid)
            if file_hash is None:
                has_lfs = True
                break
            leaves.append((entry.path, file_hash))
        if has_lfs:
            continue
        leaves.sort(key=lambda item: item[0])
        roots[tree_oid] = digest_hex(build_merkle_tree(leaves).root)
    return roots


def format_merkle_v1(raw_digest: bytes) -> bytes:
    """Encode a 32-byte raw Merkle root into the 55-byte `digest.merkle-v1` wire format."""
    if len(raw_digest) != 32:
        raise VerificationError(f"expected 32-byte digest, got {len(raw_digest)} bytes")
    return DIGEST_PREFIX + base64.b64encode(raw_digest) + b"\n"


def digest_hex(raw_digest: bytes) -> str:
    """Encode a 32-byte raw digest into its 64-character lowercase hex path key `M`."""
    if len(raw_digest) != 32:
        raise VerificationError(f"expected 32-byte digest, got {len(raw_digest)} bytes")
    return raw_digest.hex()


@dataclass(frozen=True)
class InclusionEntry:
    """Merkle inclusion proof for a single disclosed file."""

    path: bytes
    index: int
    audit_path: tuple[bytes, ...]


@dataclass(frozen=True)
class InclusionProof:
    """Selective-disclosure proof bundle (`proof/inclusion.json`)."""

    digest_merkle_v1: bytes
    tree_size: int
    files: tuple[InclusionEntry, ...]


def select_snapshot_indices(all_paths: Sequence[bytes], selectors: Sequence[str]) -> list[int]:
    """Resolve `--only` file/directory selectors into sorted unique leaf indices (fail-closed)."""
    if not selectors:
        raise ConfigError("at least one --only path is required for selective export")

    selected: set[int] = set()
    for raw_sel in selectors:
        trimmed = raw_sel.rstrip("/")
        if not trimmed:
            raise ConfigError(f"invalid --only path selector: {raw_sel!r}")
        try:
            sel_bytes = validate_path(trimmed.encode("utf-8"), {})
        except (UnicodeEncodeError, VerificationError) as exc:
            raise ConfigError(f"invalid --only path selector {raw_sel!r}: {exc}") from exc

        prefix = sel_bytes + b"/"
        matched = [
            idx
            for idx, path_b in enumerate(all_paths)
            if path_b == sel_bytes or path_b.startswith(prefix)
        ]
        if not matched:
            raise ConfigError(f"--only selector matched no files in snapshot: {raw_sel!r}")
        selected.update(matched)

    return sorted(selected)


def build_inclusion_proof(tree: MerkleTree, indices: Sequence[int]) -> InclusionProof:
    """Build a canonical `InclusionProof` for the selected leaf indices of `tree`."""
    if not indices:
        raise ConfigError("selective disclosure requires at least one selected file")
    unique_sorted = sorted(set(indices))
    entries = tuple(
        InclusionEntry(
            path=tree.leaves[idx].path,
            index=idx,
            audit_path=tree.inclusion_proof(idx),
        )
        for idx in unique_sorted
    )
    return InclusionProof(
        digest_merkle_v1=format_merkle_v1(tree.root),
        tree_size=len(tree.leaves),
        files=entries,
    )


def encode_inclusion_json(proof: InclusionProof) -> bytes:
    """Serialize an `InclusionProof` into canonical UTF-8 JSON bytes."""
    payload = {
        "format": INCLUSION_FORMAT,
        "digest": proof.digest_merkle_v1.decode("ascii").rstrip("\n"),
        "tree_size": proof.tree_size,
        "files": [
            {
                "path": entry.path.decode("utf-8"),
                "index": entry.index,
                "audit_path": [h.hex() for h in entry.audit_path],
            }
            for entry in proof.files
        ],
    }
    encoded = (json.dumps(payload, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    if len(encoded) > INCLUSION_MAX_BYTES:
        raise ConfigError(
            f"selective disclosure {INCLUSION_FILENAME} ({len(encoded)} bytes) exceeds "
            f"maximum allowed {INCLUSION_MAX_BYTES} bytes; use a full export instead of --only"
        )
    return encoded


def parse_inclusion_json(raw: bytes, *, expected_digest: bytes) -> InclusionProof:
    """Strictly parse and validate `proof/inclusion.json` against `expected_digest`."""
    if len(raw) > INCLUSION_MAX_BYTES:
        raise VerificationError(
            f"{INCLUSION_FILENAME} exceeds maximum allowed {INCLUSION_MAX_BYTES} bytes"
        )
    try:
        obj = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise VerificationError(f"invalid {INCLUSION_FILENAME}: {exc}") from exc

    if not isinstance(obj, dict):
        raise VerificationError(f"invalid {INCLUSION_FILENAME}: expected JSON object")
    if set(obj) != {"format", "digest", "tree_size", "files"}:
        raise VerificationError(f"invalid {INCLUSION_FILENAME}: unexpected or missing fields")
    if obj["format"] != INCLUSION_FORMAT:
        raise VerificationError(
            f"unsupported {INCLUSION_FILENAME} format: {obj['format']!r}"
        )

    digest_str = obj["digest"]
    if not isinstance(digest_str, str):
        raise VerificationError(f"invalid {INCLUSION_FILENAME}: digest must be a string")
    expected_str = expected_digest.decode("ascii").rstrip("\n")
    if digest_str != expected_str:
        raise VerificationError(
            f"{INCLUSION_FILENAME} digest {digest_str!r} does not match "
            f"{DIGEST_FILENAME} {expected_str!r}"
        )

    tree_size = obj["tree_size"]
    if type(tree_size) is not int or tree_size < 1:
        raise VerificationError(
            f"invalid {INCLUSION_FILENAME}: tree_size must be a positive integer"
        )

    raw_files = obj["files"]
    if not isinstance(raw_files, list) or not raw_files:
        raise VerificationError(
            f"invalid {INCLUSION_FILENAME}: files must be a non-empty list"
        )

    seen_casefold: dict[str, str] = {}
    seen_indices: set[int] = set()
    entries: list[InclusionEntry] = []
    for item in raw_files:
        if not isinstance(item, dict) or set(item) != {"path", "index", "audit_path"}:
            raise VerificationError(f"invalid file entry in {INCLUSION_FILENAME}")
        path_str = item["path"]
        idx = item["index"]
        raw_audit = item["audit_path"]
        if not isinstance(path_str, str):
            raise VerificationError(f"invalid path in {INCLUSION_FILENAME}")
        try:
            raw_path = path_str.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise VerificationError(
                f"invalid UTF-8 path in {INCLUSION_FILENAME}: {path_str!r}"
            ) from exc
        path_bytes = validate_path(raw_path, seen_casefold)
        if type(idx) is not int or not (0 <= idx < tree_size):
            raise VerificationError(
                f"invalid leaf index {idx!r} for tree_size {tree_size} in {INCLUSION_FILENAME}"
            )
        if idx in seen_indices:
            raise VerificationError(f"duplicate leaf index {idx} in {INCLUSION_FILENAME}")
        seen_indices.add(idx)

        if not isinstance(raw_audit, list):
            raise VerificationError(f"invalid audit_path for {path_str!r} in {INCLUSION_FILENAME}")
        expected_depth = len(_inclusion_sides(idx, tree_size))
        if len(raw_audit) != expected_depth:
            raise VerificationError(
                f"audit_path length mismatch for {path_str!r}: "
                f"expected {expected_depth}, got {len(raw_audit)}"
            )
        audit_hashes: list[bytes] = []
        for h_str in raw_audit:
            if not isinstance(h_str, str) or not _HEX64_RE.fullmatch(h_str):
                raise VerificationError(
                    f"invalid sibling hash in {INCLUSION_FILENAME} for {path_str!r}"
                )
            audit_hashes.append(bytes.fromhex(h_str))
        entries.append(InclusionEntry(path=path_bytes, index=idx, audit_path=tuple(audit_hashes)))

    return InclusionProof(
        digest_merkle_v1=expected_digest,
        tree_size=tree_size,
        files=tuple(entries),
    )
