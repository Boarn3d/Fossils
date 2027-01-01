"""Formal records store (`refs/fossils/records`), proof validation, and G-Set merge."""

from __future__ import annotations

import base64
import hashlib
import os
import re
from collections.abc import Iterable, Mapping, Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import TypeAlias, TypeVar

from fossils.config import Config
from fossils.merkle import (
    DIGEST_FILENAME,
    DIGEST_PREFIX,
    DIGEST_SCHEME,
    MerkleTree,
    build_merkle_tree,
    digest_hex,
    hash_tree_blobs,
    merkle_from_tree,
    merkle_roots_for_trees,
    open_regular_file,
)
from fossils.git import (
    CommitSummary,
    ConfigError,
    ConflictError,
    FossilsError,
    Repo,
    TreeEntry,
    VerificationError,
    hash_tree_entries,
)
from fossils.ots import MAX_OTS_BYTES, OtsBackend, OtsResult, build_ots_backend
from fossils.progress import report_progress
from fossils.signing import (
    AuthorPublicKey,
    public_key_fingerprint,
    trusted_fingerprint_set,
)

ProofVerifier: TypeAlias = OtsBackend

RECORDS_REF = "refs/fossils/records"
PROOF_FILENAMES = (DIGEST_FILENAME, "author.pub", "work.sig", "signed.ots")
PROOF_MAX_SIZES: dict[str, int] = {
    DIGEST_FILENAME: 64,
    "author.pub": 1024,
    "work.sig": 65536,
    "signed.ots": MAX_OTS_BYTES,
}

_SCHEME_BYTES = DIGEST_SCHEME.encode("ascii")
_DIGEST_FILENAME_BYTES = DIGEST_FILENAME.encode("ascii")
_DIGEST_MERKLE_V1_RE = re.compile(rb"\Amerkle-v1:[A-Za-z0-9+/]{43}=\n\Z")
_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_HEX64_BYTES_RE = re.compile(rb"\A[0-9a-f]{64}\Z")
_PINNED_HEX_RE = re.compile(r"\A[0-9a-fA-F]{8,64}\Z")
_ALLOWED_CONTAINER_PATHS = frozenset(
    {
        b"proofs",
        b"proofs/" + _SCHEME_BYTES,
        b"snapshots",
        b"snapshots/" + _SCHEME_BYTES,
    }
)
_PROOFS_DIGEST_DIR_PREFIX = b"proofs/" + _SCHEME_BYTES + b"/"
_PROOF_FILENAMES_BYTES = frozenset(name.encode("ascii") for name in PROOF_FILENAMES)
_PROOF_MAX_SIZES_BYTES = {k.encode("ascii"): v for k, v in PROOF_MAX_SIZES.items()}
_CANONICAL_MODES = frozenset({"100644"})
_SUBJECT_MAX_CHARS = 60


@dataclass(frozen=True)
class ProofMaterials:
    """The four immutable, size-bounded files comprising a single `fossils-v2` proof."""

    digest_merkle_v1: bytes
    author_pub: bytes
    work_sig: bytes
    signed_ots: bytes

    def __post_init__(self) -> None:
        for fname, data in (
            (DIGEST_FILENAME, self.digest_merkle_v1),
            ("author.pub", self.author_pub),
            ("work.sig", self.work_sig),
            ("signed.ots", self.signed_ots),
        ):
            max_bytes = PROOF_MAX_SIZES[fname]
            if len(data) > max_bytes:
                raise VerificationError(
                    f"proof file {fname!r} size {len(data)} exceeds maximum allowed {max_bytes} bytes"
                )

    @property
    def signed_bytes(self) -> bytes:
        return self.digest_merkle_v1 + self.work_sig


def read_bounded_regular_file(path: Path, max_bytes: int) -> bytes:
    """Read a non-symlink regular file up to `max_bytes`, failing closed on pipes/oversize."""
    with open_regular_file(path) as handle:
        if os.fstat(handle.fileno()).st_size > max_bytes:
            raise VerificationError(
                f"proof file {path.name!r} exceeds maximum allowed {max_bytes} bytes"
            )
        data = handle.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise VerificationError(
            f"proof file {path.name!r} exceeds maximum allowed {max_bytes} bytes"
        )
    return data


def read_proof_dir(proof_dir: Path) -> ProofMaterials:
    """Read and size-cap the 4 regular proof files from a non-symlink directory."""
    if proof_dir.is_symlink() or not proof_dir.is_dir():
        raise VerificationError(f"proof directory does not exist: {proof_dir}")
    raw_files = {
        fname: read_bounded_regular_file(proof_dir / fname, PROOF_MAX_SIZES[fname])
        for fname in PROOF_FILENAMES
    }
    return ProofMaterials(
        digest_merkle_v1=raw_files[DIGEST_FILENAME],
        author_pub=raw_files["author.pub"],
        work_sig=raw_files["work.sig"],
        signed_ots=raw_files["signed.ots"],
    )


@dataclass(frozen=True)
class RecordsMap:
    """Deeply immutable top-level mapping of a `refs/fossils/records` root tree."""

    snapshots: Mapping[str, str]
    proofs: Mapping[str, Mapping[str, str]]
    proof_blobs: Mapping[tuple[str, str], Mapping[bytes, str]] = field(
        default_factory=dict, repr=False, compare=False
    )

    def __post_init__(self) -> None:
        object.__setattr__(self, "snapshots", MappingProxyType(dict(self.snapshots)))
        object.__setattr__(
            self,
            "proofs",
            MappingProxyType(
                {m: MappingProxyType(dict(pm)) for m, pm in self.proofs.items()}
            ),
        )
        object.__setattr__(
            self,
            "proof_blobs",
            MappingProxyType(
                {key: MappingProxyType(dict(blobs)) for key, blobs in self.proof_blobs.items()}
            ),
        )


def validate_digest_merkle_v1(data: bytes) -> str:
    """Validate 55-byte `digest.merkle-v1` wire format and return lowercase hex digest `M`."""
    if not _DIGEST_MERKLE_V1_RE.fullmatch(data):
        if b"\r\n" in data:
            raise VerificationError(
                f"invalid {DIGEST_FILENAME} format: CRLF line endings detected "
                "(re-clone with `git clone -c core.autocrlf=false` or re-export with `fossils export`)"
            )
        raise VerificationError(f"invalid {DIGEST_FILENAME} format")
    b64_part = data[len(DIGEST_PREFIX) : -1]
    try:
        raw = base64.b64decode(b64_part, validate=True)
    except ValueError as exc:
        raise VerificationError(f"invalid {DIGEST_FILENAME} base64 encoding") from exc
    if len(raw) != 32 or base64.b64encode(raw) != b64_part:
        raise VerificationError(
            f"invalid {DIGEST_FILENAME} decoded length or non-canonical base64"
        )
    return raw.hex()


def _frame(data: bytes) -> bytes:
    return str(len(data)).encode("ascii") + b"\x00" + data


def compute_proof_id(materials: ProofMaterials) -> str:
    """Compute canonical `proof-id` from the four framed proof files."""
    payload = (
        b"fossils-proof-v2\n"
        + _frame(materials.digest_merkle_v1)
        + _frame(materials.author_pub)
        + _frame(materials.work_sig)
        + _frame(materials.signed_ots)
    )
    return hashlib.sha256(payload).hexdigest()


def list_record_digests(repo: Repo) -> set[str]:
    """Return all valid 64-hex `merkle-v1` digest keys under `refs/fossils/records`."""
    scheme_oid = repo.resolve_ref(f"{RECORDS_REF}:proofs/{DIGEST_SCHEME}/")
    if scheme_oid is None:
        return set()
    return {
        name
        for entry in repo.ls_tree(scheme_oid)
        if entry.obj_type == "tree"
        and _HEX64_RE.fullmatch(name := entry.path.decode("ascii", errors="replace"))
    }


def count_record_proofs(repo: Repo) -> dict[str, int]:
    """Return `{m_hex: proof_count}` for valid 64-hex proof directories under `refs/fossils/records`."""
    scheme_oid = repo.resolve_ref(f"{RECORDS_REF}:proofs/{DIGEST_SCHEME}/")
    if scheme_oid is None:
        return {}
    counts: dict[str, int] = {}
    for entry in repo.ls_tree_recursive_with_trees(scheme_oid):
        if entry.mode != "040000" or entry.obj_type != "tree":
            continue
        parts = entry.path.split(b"/")
        if (
            len(parts) == 2
            and _HEX64_BYTES_RE.fullmatch(parts[0])
            and _HEX64_BYTES_RE.fullmatch(parts[1])
        ):
            m_hex = parts[0].decode("ascii")
            counts[m_hex] = counts.get(m_hex, 0) + 1
    return counts


def parse_version_selector(
    repo: Repo,
    selector: str,
    *,
    digest_candidates: Iterable[str] | None = None,
) -> str:
    """Resolve a pinned version selector (Git tag, `refs/tags/<tag>`, or 8+ char hex) into `M` hex.

    When `digest_candidates` is omitted, searches digest keys in `refs/fossils/records`.
    Rejects moving refs (`HEAD`, `HEAD~1`, branches), `merkle-v1:<base64>`, `<8`-char prefixes,
    and ambiguous selectors matching multiple distinct digests.
    """
    if not selector:
        raise ConfigError("empty version selector")

    if selector.startswith("refs/tags/"):
        tag_commit = repo.resolve_tag_commit(selector)
        if tag_commit is None:
            raise ConfigError(f"Git tag not found: {selector!r}")
        return digest_hex(merkle_from_tree(repo, tag_commit).root)

    tag_commit = repo.resolve_tag_commit(selector)
    tag_m = digest_hex(merkle_from_tree(repo, tag_commit).root) if tag_commit is not None else None

    if not _PINNED_HEX_RE.fullmatch(selector):
        if tag_m is not None:
            return tag_m
        raise ConfigError(
            f"invalid version selector {selector!r}: specify a Git tag "
            "(e.g. 'v0.1.0' or 'refs/tags/v0.1.0') or an 8+ character commit/digest hex prefix "
            "(moving refs like HEAD/main and merkle-v1:... are not accepted)"
        )

    commit_oid = repo.resolve_commit_prefix(selector)
    commit_m = digest_hex(merkle_from_tree(repo, commit_oid).root) if commit_oid is not None else None
    candidates = (
        list_record_digests(repo)
        if digest_candidates is None
        else {name for name in digest_candidates if _HEX64_RE.fullmatch(name)}
    )
    low = selector.lower()
    hits = sorted(name for name in candidates if name.startswith(low))
    if len(hits) > 1:
        raise ConfigError(f"ambiguous merkle-v1 digest prefix: {selector!r}")
    record_m = hits[0] if hits else None

    matches: list[tuple[str, str]] = []
    if tag_m is not None:
        matches.append((f"tag 'refs/tags/{selector}'", tag_m))
    if commit_m is not None:
        assert commit_oid is not None
        matches.append((f"commit {commit_oid[:8]}", commit_m))
    if record_m is not None:
        matches.append((f"proof digest {record_m[:8]}", record_m))

    if len({m for _, m in matches}) > 1:
        desc = " and ".join(label for label, _ in matches)
        hint = (
            f" (use 'refs/tags/{selector}' or a longer hex prefix)"
            if tag_m is not None
            else ""
        )
        raise ConfigError(f"ambiguous version selector {selector!r}: matches {desc}{hint}")
    if matches:
        return matches[0][1]
    raise ConfigError(
        f"cannot resolve version selector {selector!r} as a Git tag, commit, or formal proof digest"
    )


@dataclass(frozen=True)
class AlignedDigest:
    """One `merkle-v1` digest aligned with its matching repository commits (newest first)."""

    digest_hex: str
    commits: tuple[CommitSummary, ...] = ()


def _load_snapshot_tree_oids(repo: Repo) -> dict[str, str]:
    """Return `{m_hex: snap_tree_oid}` from `refs/fossils/records` snapshots, if present."""
    snaps_oid = repo.resolve_ref(f"{RECORDS_REF}:snapshots/{DIGEST_SCHEME}/")
    if snaps_oid is None:
        return {}
    return {
        entry.path.decode("ascii", errors="replace"): entry.oid
        for entry in repo.ls_tree(snaps_oid)
        if entry.obj_type == "tree"
    }


def align_digests_to_commits(
    repo: Repo,
    target_digests: AbstractSet[str],
) -> tuple[AlignedDigest, ...]:
    """Align `merkle-v1` hex digests to matching non-Fossils commits, ranked newest first."""
    if not target_digests:
        return ()
    work_commits = repo.list_work_commits()
    if not work_commits:
        return tuple(AlignedDigest(digest_hex=m_hex) for m_hex in sorted(target_digests))

    by_tree: dict[str, list[CommitSummary]] = {}
    for commit in work_commits:
        by_tree.setdefault(commit.tree_oid, []).append(commit)

    order = {commit.oid: idx for idx, commit in enumerate(work_commits)}
    matched: dict[str, list[CommitSummary]] = {}
    dag: dict[str, list[TreeEntry]] | None = None

    # Normalize work trees in memory (100755 -> 100644, drop empty subtrees) so snapshot_tree_oids
    # matches every commit with identical work identity (including mode-only changes) without reading blobs.
    snapshot_tree_oids = _load_snapshot_tree_oids(repo)
    snap_resolved: set[str] = set()
    if snapshot_tree_oids:
        known_snaps = {m: snapshot_tree_oids[m] for m in target_digests if m in snapshot_tree_oids}
        if known_snaps:
            dag = repo.read_tree_dag(list(by_tree))
            norm_by_tree = _normalize_tree_dag_oids(list(by_tree), dag)
            commits_by_norm: dict[str, list[CommitSummary]] = {}
            for tree_oid, norm_oid in norm_by_tree.items():
                if norm_oid is not None:
                    commits_by_norm.setdefault(norm_oid, []).extend(by_tree[tree_oid])
            for m_hex, snap_oid in known_snaps.items():
                snap_resolved.add(m_hex)
                if snap_oid in commits_by_norm:
                    hits = list(commits_by_norm[snap_oid])
                    hits.sort(key=lambda c: order[c.oid])
                    matched[m_hex] = hits

    remaining = set(target_digests) - snap_resolved
    if remaining:
        tree_to_m = merkle_roots_for_trees(repo, list(by_tree), tree_dag=dag)
        for tree_oid, m_hex in tree_to_m.items():
            if m_hex in remaining:
                matched.setdefault(m_hex, []).extend(by_tree[tree_oid])
        for m_hex in remaining:
            if m_hex in matched:
                matched[m_hex].sort(key=lambda c: order[c.oid])

    unmatched_rank = len(work_commits)
    ranked = sorted(
        target_digests,
        key=lambda m_hex: (
            order[matched[m_hex][0].oid] if m_hex in matched else unmatched_rank,
            m_hex,
        ),
    )
    return tuple(
        AlignedDigest(digest_hex=m_hex, commits=tuple(matched.get(m_hex, ())))
        for m_hex in ranked
    )


def _truncate_subject(subject: str, limit: int = _SUBJECT_MAX_CHARS) -> str:
    if len(subject) <= limit:
        return subject
    return subject[: limit - 3].rstrip() + "..."


def format_aligned_commit(
    short_id: str,
    commit: CommitSummary,
    *,
    subject_limit: int = _SUBJECT_MAX_CHARS,
) -> str:
    """Format a Style-C aligned line: `<8hex>  [<8commit>] (tag)  <subject>`."""
    head = f"{short_id}  [{commit.short_oid}]"
    if commit.tags:
        head += f" ({', '.join(commit.tags)})"
    subj = _truncate_subject(commit.subject, subject_limit) if commit.subject else ""
    return f"{head}  {subj}" if subj else head


def _normalize_snapshot_entry(entry: TreeEntry) -> TreeEntry:
    """Validate one snapshot tree entry and rewrite executable `100755` blobs to `100644`."""
    if entry.mode == "040000" and entry.obj_type == "tree":
        return entry
    if entry.mode == "100644" and entry.obj_type == "blob":
        return entry
    if entry.mode == "100755" and entry.obj_type == "blob":
        return TreeEntry("100644", "blob", entry.oid, entry.path)
    if entry.mode == "120000":
        raise VerificationError(f"symlink not allowed in snapshot tree: {entry.path!r}")
    if entry.mode == "160000" or entry.obj_type == "commit":
        raise VerificationError(f"submodule not allowed in snapshot tree: {entry.path!r}")
    raise VerificationError(
        f"unsupported entry in snapshot tree ({entry.mode} {entry.obj_type}): {entry.path!r}"
    )


def _normalize_tree_dag_oids(
    tree_oids: Sequence[str],
    dag: Mapping[str, Sequence[TreeEntry]],
) -> dict[str, str | None]:
    """Compute canonical all-`100644` Git tree OIDs from a preloaded tree DAG (zero blob I/O).

    Returns `None` for any tree containing unsupported entries (symlinks, submodules, etc.).
    """
    unique = list(dict.fromkeys(tree_oids))
    if not unique:
        return {}
    oid_len = len(unique[0]) // 2
    empty_oid = hash_tree_entries((), oid_len)
    memo: dict[str, str | None] = {}

    def _norm(tid: str) -> str | None:
        if tid in memo:
            return memo[tid]
        changed = False
        normalized: list[TreeEntry] = []
        for entry in dag[tid]:
            try:
                norm = _normalize_snapshot_entry(entry)
            except VerificationError:
                memo[tid] = None
                return None
            if norm.obj_type == "tree":
                sub_oid = _norm(norm.oid)
                if sub_oid is None:
                    memo[tid] = None
                    return None
                if sub_oid == empty_oid:
                    changed = True
                    continue
                if sub_oid != norm.oid:
                    changed = True
                normalized.append(TreeEntry("040000", "tree", sub_oid, norm.path))
            else:
                if norm != entry:
                    changed = True
                normalized.append(norm)
        result = tid if not changed else hash_tree_entries(normalized, oid_len)
        memo[tid] = result
        return result

    out: dict[str, str | None] = {}
    for tid in unique:
        try:
            out[tid] = _norm(tid)
        except RecursionError:
            out[tid] = None
    return out


def _normalize_tree_recursive(
    repo: Repo,
    tree_oid: str,
    empty_oid: str,
    dag: Mapping[str, list[TreeEntry]],
    memo: dict[str, str],
) -> str:
    if (cached := memo.get(tree_oid)) is not None:
        return cached

    changed = False
    normalized: list[TreeEntry] = []

    for entry in dag[tree_oid]:
        norm = _normalize_snapshot_entry(entry)
        if norm.obj_type == "tree":
            sub_oid = _normalize_tree_recursive(repo, norm.oid, empty_oid, dag, memo)
            if sub_oid == empty_oid:
                changed = True
                continue
            if sub_oid != norm.oid:
                changed = True
            normalized.append(TreeEntry("040000", "tree", sub_oid, norm.path))
        else:
            if norm != entry:
                changed = True
            normalized.append(norm)

    result = tree_oid if not changed else repo.mktree(normalized)
    memo[tree_oid] = result
    return result


def normalize_snapshot_tree(repo: Repo, tree_oid: str) -> str:
    """Normalize a commit/tree into a canonical all-`100644` Git tree, reusing unchanged trees."""
    resolved_tree = repo.resolve_ref(f"{tree_oid}^{{tree}}")
    if resolved_tree is None:
        raise VerificationError(f"cannot resolve tree object: {tree_oid!r}")
    dag = repo.read_tree_dag([resolved_tree])
    try:
        return _normalize_tree_recursive(repo, resolved_tree, repo.empty_tree_oid(), dag, {})
    except RecursionError as exc:
        raise VerificationError("snapshot tree is too deep") from exc


def verify_proof_materials(
    materials: ProofMaterials,
    *,
    trusted_fps: frozenset[str] | None,
    ots_backend: OtsBackend,
    strict_ots: bool,
    expected_m: str | None = None,
    expected_pid: str | None = None,
) -> tuple[str, str, OtsResult]:
    """Verify digest, public key format/trust, OpenSSH signature, and OTS attestation."""
    m_hex = validate_digest_merkle_v1(materials.digest_merkle_v1)
    if expected_m is not None and m_hex != expected_m:
        raise VerificationError(
            f"proof digest {m_hex} does not match directory key {expected_m}"
        )
    proof_id = compute_proof_id(materials)
    if expected_pid is not None and proof_id != expected_pid:
        raise VerificationError(
            f"proof-id {proof_id} does not match directory name {expected_pid}"
        )
    author_key = AuthorPublicKey.parse_strict(materials.author_pub)
    if trusted_fps is not None and author_key.fingerprint not in trusted_fps:
        raise VerificationError(
            f"untrusted author public key fingerprint: {author_key.fingerprint}"
        )

    author_key.verify_signature(materials.digest_merkle_v1, materials.work_sig)

    if strict_ots:
        ots_result = ots_backend.verify_strict(materials.signed_bytes, materials.signed_ots)
    else:
        expected_sha256 = hashlib.sha256(materials.signed_bytes).digest()
        ots_result = ots_backend.inspect_structure(
            materials.signed_ots,
            expected_signed_sha256=expected_sha256,
        )

    return m_hex, proof_id, ots_result


def _expect_single_dir(entries: list[TreeEntry], expected_name: bytes, context: str) -> str:
    if (
        len(entries) != 1
        or entries[0].path != expected_name
        or entries[0].mode != "040000"
        or entries[0].obj_type != "tree"
    ):
        raise VerificationError(f"expected single directory {expected_name!r} under {context}")
    return entries[0].oid


def _decode_hex64(raw_name: bytes, context: str) -> str:
    """Decode and validate a 64-character lowercase hexadecimal Git tree entry name."""
    try:
        name = raw_name.decode("ascii")
    except UnicodeDecodeError as exc:
        raise VerificationError(f"non-ASCII directory name under {context}: {raw_name!r}") from exc
    if not _HEX64_RE.fullmatch(name):
        raise VerificationError(f"invalid 64-hex directory name under {context}: {name!r}")
    return name


def _collect_proof_dir_entry(
    entry: TreeEntry,
    rel_parts: list[bytes],
    m_hex: str,
    pid_trees: dict[str, str],
    blob_oids: dict[str, dict[bytes, str]],
) -> None:
    """Validate and record one `<proof-id>` or `<proof-id>/<file>` entry under `proofs/<scheme>/<M>/`."""
    depth = len(rel_parts)
    if depth == 1:
        if entry.mode != "040000" or entry.obj_type != "tree":
            raise VerificationError(
                f"expected proof directory under proofs/{DIGEST_SCHEME}/{m_hex}/: {entry.path!r}"
            )
        pid = _decode_hex64(rel_parts[0], f"proofs/{DIGEST_SCHEME}/{m_hex}/")
        pid_trees[pid] = entry.oid
        blob_oids[pid] = {}
    elif depth == 2:
        if (
            entry.mode != "100644"
            or entry.obj_type != "blob"
            or rel_parts[1] not in _PROOF_FILENAMES_BYTES
        ):
            raise VerificationError(
                f"invalid entry in proof directory ({entry.mode} {entry.obj_type}): "
                f"{entry.path!r}"
            )
        pid = _decode_hex64(rel_parts[0], f"proofs/{DIGEST_SCHEME}/{m_hex}/")
        blob_oids.setdefault(pid, {})[rel_parts[1]] = entry.oid
    else:
        raise VerificationError(
            f"unexpected nested entry under proofs/{DIGEST_SCHEME}/{m_hex}/: {entry.path!r}"
        )


def _require_complete_m_proofs(
    m_hex: str,
    pid_trees: dict[str, str],
    blob_oids: dict[str, dict[bytes, str]],
) -> None:
    """Enforce that `proofs/<scheme>/<M>/` has >= 1 proof and every proof has exact 4 files."""
    if not pid_trees:
        raise VerificationError(
            f"proofs/{DIGEST_SCHEME}/{m_hex}/ must contain at least one proof"
        )
    for pid in pid_trees:
        if set(blob_oids.get(pid, {})) != _PROOF_FILENAMES_BYTES:
            raise VerificationError(
                f"proof directory proofs/{DIGEST_SCHEME}/{m_hex}/{pid}/ "
                "must contain exact 4 proof files"
            )


def _scan_proofs_subtree(
    repo: Repo,
    proofs_tree_oid: str,
) -> tuple[dict[str, dict[str, str]], dict[tuple[str, str], dict[bytes, str]]]:
    """Parse an entire `proofs/` tree in ONE `git ls-tree -r -t -z` subprocess."""
    try:
        entries = repo.ls_tree_recursive_with_trees(proofs_tree_oid)
    except FossilsError as exc:
        raise VerificationError(f"cannot read proofs/ tree: {exc}") from exc
    seen_scheme = False
    proofs: dict[str, dict[str, str]] = {}
    blobs_by_m: dict[str, dict[str, dict[bytes, str]]] = {}

    for entry in entries:
        parts = entry.path.split(b"/")
        depth = len(parts)
        if depth == 1:
            if parts[0] != _SCHEME_BYTES or entry.mode != "040000" or entry.obj_type != "tree":
                raise VerificationError(
                    f"expected single directory {_SCHEME_BYTES!r} under proofs/: {entry.path!r}"
                )
            seen_scheme = True
        elif depth == 2:
            if parts[0] != _SCHEME_BYTES or entry.mode != "040000" or entry.obj_type != "tree":
                raise VerificationError(
                    f"expected directory under proofs/{DIGEST_SCHEME}/: {entry.path!r}"
                )
            m_hex = _decode_hex64(parts[1], f"proofs/{DIGEST_SCHEME}/")
            proofs.setdefault(m_hex, {})
        else:
            if parts[0] != _SCHEME_BYTES:
                raise VerificationError(f"unexpected nested entry under proofs/: {entry.path!r}")
            m_hex = _decode_hex64(parts[1], f"proofs/{DIGEST_SCHEME}/")
            _collect_proof_dir_entry(
                entry,
                parts[2:],
                m_hex,
                proofs.setdefault(m_hex, {}),
                blobs_by_m.setdefault(m_hex, {}),
            )

    if not seen_scheme:
        raise VerificationError(f"expected single directory {_SCHEME_BYTES!r} under proofs/")
    if not proofs:
        raise VerificationError(f"proofs/{DIGEST_SCHEME}/ must contain at least one digest")
    blob_oids: dict[tuple[str, str], dict[bytes, str]] = {}
    for m_hex, pid_map in proofs.items():
        m_blobs = blobs_by_m.get(m_hex, {})
        _require_complete_m_proofs(m_hex, pid_map, m_blobs)
        for pid in pid_map:
            blob_oids[(m_hex, pid)] = m_blobs[pid]
    return proofs, blob_oids


_K = TypeVar("_K")


def _read_proof_materials_batch(
    repo: Repo,
    blob_oids: Mapping[_K, Mapping[bytes, str]],
    keys: Sequence[_K],
) -> dict[_K, ProofMaterials]:
    """Batch-read 4-file proof blobs for `keys` with per-file size caps."""
    max_sizes: dict[str, int] = {}
    all_oids: list[str] = []
    for key in keys:
        for fname, oid in blob_oids[key].items():
            all_oids.append(oid)
            cap = _PROOF_MAX_SIZES_BYTES[fname]
            prev = max_sizes.get(oid)
            max_sizes[oid] = cap if prev is None else min(prev, cap)

    raw_blobs = repo.read_blobs_batch(all_oids, max_sizes=max_sizes)
    return {
        key: ProofMaterials(
            digest_merkle_v1=raw_blobs[blob_oids[key][_DIGEST_FILENAME_BYTES]],
            author_pub=raw_blobs[blob_oids[key][b"author.pub"]],
            work_sig=raw_blobs[blob_oids[key][b"work.sig"]],
            signed_ots=raw_blobs[blob_oids[key][b"signed.ots"]],
        )
        for key in keys
    }


def _scan_digest_proofs_tree(
    repo: Repo,
    m_tree_oid: str,
    m_hex: str,
) -> tuple[dict[str, str], dict[str, dict[bytes, str]]]:
    """Scan and validate `proofs/<scheme>/<M>/` in one `git ls-tree -r -t -z` call."""
    try:
        entries = repo.ls_tree_recursive_with_trees(m_tree_oid)
    except FossilsError as exc:
        raise VerificationError(
            f"expected directory under proofs/{DIGEST_SCHEME}/{m_hex}/: {exc}"
        ) from exc
    pid_trees: dict[str, str] = {}
    blob_oids: dict[str, dict[bytes, str]] = {}
    for entry in entries:
        _collect_proof_dir_entry(entry, entry.path.split(b"/"), m_hex, pid_trees, blob_oids)
    _require_complete_m_proofs(m_hex, pid_trees, blob_oids)
    return pid_trees, blob_oids


def read_digest_proofs(repo: Repo, m_hex: str) -> dict[str, ProofMaterials]:
    """Read all 4-file proof materials for one digest under `refs/fossils/records` in one batch."""
    if not _HEX64_RE.fullmatch(m_hex):
        raise VerificationError(
            f"invalid 64-hex directory name under proofs/{DIGEST_SCHEME}/: {m_hex!r}"
        )
    m_tree_oid = repo.resolve_ref(f"{RECORDS_REF}:proofs/{DIGEST_SCHEME}/{m_hex}")
    if m_tree_oid is None:
        return {}
    pid_trees, blob_oids = _scan_digest_proofs_tree(repo, m_tree_oid, m_hex)
    return _read_proof_materials_batch(repo, blob_oids, sorted(pid_trees))


def read_proofs_subtree_batch(
    repo: Repo,
    proofs_tree_oid: str,
) -> tuple[dict[tuple[str, str], str], dict[tuple[str, str], ProofMaterials]]:
    """Read all proof trees + 4-file materials under `proofs/` in 2 Git subprocesses total."""
    proofs, blob_oids = _scan_proofs_subtree(repo, proofs_tree_oid)
    keys = [(m_hex, pid) for m_hex, pid_map in proofs.items() for pid in pid_map]
    materials = _read_proof_materials_batch(repo, blob_oids, keys)
    tree_oids = {(m_hex, pid): proofs[m_hex][pid] for m_hex, pid in keys}
    return tree_oids, materials


def build_proofs_subtree(repo: Repo, proofs_by_hash: Mapping[str, Mapping[str, str]]) -> str:
    """Build a `proofs/` tree (`merkle-v1/<M>/<proof-id>`) from `{M: {proof_id: tree_oid}}`."""
    if not proofs_by_hash:
        raise VerificationError("cannot build empty proofs tree")
    m_entries: list[TreeEntry] = []
    for m_hex in sorted(proofs_by_hash):
        pid_map = proofs_by_hash[m_hex]
        if not pid_map:
            raise VerificationError(f"cannot build proofs tree: no proofs for {m_hex}")
        pid_entries = [
            TreeEntry("040000", "tree", pid_map[pid], pid.encode("ascii"))
            for pid in sorted(pid_map)
        ]
        m_entries.append(
            TreeEntry("040000", "tree", repo.mktree(pid_entries), m_hex.encode("ascii"))
        )
    scheme_tree = repo.mktree(m_entries)
    return repo.mktree([TreeEntry("040000", "tree", scheme_tree, _SCHEME_BYTES)])


def load_records_map(repo: Repo, treeish: str) -> RecordsMap:
    """Parse and structurally validate top-level `proofs/merkle-v1/*/*` and `snapshots/merkle-v1/*` trees."""
    root_entries = repo.ls_tree(treeish)
    if not root_entries:
        return RecordsMap(snapshots={}, proofs={})

    by_name: dict[bytes, TreeEntry] = {}
    for entry in root_entries:
        if entry.mode != "040000" or entry.obj_type != "tree":
            raise VerificationError(f"unexpected non-tree entry in records root: {entry.path!r}")
        by_name[entry.path] = entry

    if set(by_name) != {b"proofs", b"snapshots"}:
        raise VerificationError(
            f"records root must contain only proofs/ and snapshots/, got {sorted(by_name)!r}"
        )

    proofs, proof_blobs = _scan_proofs_subtree(repo, by_name[b"proofs"].oid)
    snaps_scheme_oid = _expect_single_dir(
        repo.ls_tree(by_name[b"snapshots"].oid), _SCHEME_BYTES, "snapshots/"
    )

    snapshots: dict[str, str] = {}
    for entry in repo.ls_tree(snaps_scheme_oid):
        if entry.mode != "040000" or entry.obj_type != "tree":
            raise VerificationError(
                f"expected snapshot tree under snapshots/{DIGEST_SCHEME}/: {entry.path!r}"
            )
        snapshots[_decode_hex64(entry.path, f"snapshots/{DIGEST_SCHEME}/")] = entry.oid

    if set(snapshots) != set(proofs):
        raise VerificationError(
            f"mismatch between proofs/{DIGEST_SCHEME}/ and snapshots/{DIGEST_SCHEME}/ digest sets"
        )
    return RecordsMap(snapshots=snapshots, proofs=proofs, proof_blobs=proof_blobs)


def write_proof_tree(repo: Repo, materials: ProofMaterials) -> str:
    """Store the 4 canonical proof blobs and return their `100644` leaf tree OID."""
    blobs = {
        b"author.pub": materials.author_pub,
        _DIGEST_FILENAME_BYTES: materials.digest_merkle_v1,
        b"signed.ots": materials.signed_ots,
        b"work.sig": materials.work_sig,
    }
    entries = [
        TreeEntry("100644", "blob", repo.hash_object_write(data), name)
        for name, data in blobs.items()
    ]
    return repo.mktree(entries)


def select_earliest_proof(
    repo: Repo,
    m_tree_oid: str,
    m_hex: str,
    *,
    trusted_fps: frozenset[str],
    ots_backend: OtsBackend,
    strict_ots: bool,
    signer_fp: str | None = None,
) -> tuple[str, ProofMaterials, int]:
    """Scan and verify all proofs under `proofs/merkle-v1/<M>/` in 2 Git calls and return the earliest."""
    pid_trees, blob_oids = _scan_digest_proofs_tree(repo, m_tree_oid, m_hex)

    sorted_pids = sorted(pid_trees)
    materials_by_pid = _read_proof_materials_batch(repo, blob_oids, sorted_pids)
    candidates: list[tuple[int, str, ProofMaterials, str]] = []
    for pid in sorted_pids:
        materials = materials_by_pid[pid]
        _, _, ots_res = verify_proof_materials(
            materials,
            trusted_fps=trusted_fps,
            ots_backend=ots_backend,
            strict_ots=strict_ots,
            expected_m=m_hex,
            expected_pid=pid,
        )
        fp = public_key_fingerprint(materials.author_pub)
        candidates.append((ots_res.block_height, pid, materials, fp))

    if signer_fp is not None:
        matched = [item for item in candidates if item[3] == signer_fp]
        if not matched:
            available = ", ".join(sorted({item[3] for item in candidates}))
            raise VerificationError(
                f"no formal proof for {DIGEST_SCHEME}/{m_hex} signed by {signer_fp} "
                f"(available signers: {available})"
            )
        candidates = matched

    candidates.sort(key=lambda item: (item[0], item[1]))
    height, chosen_pid, chosen_materials, _ = candidates[0]
    return chosen_pid, chosen_materials, height


def _merge_rmaps(base: RecordsMap, extra: RecordsMap) -> tuple[RecordsMap, bool]:
    """G-Set merge two validated RecordsMaps, raising VerificationError on any conflict."""
    snapshots = dict(base.snapshots)
    proofs = {m: dict(pm) for m, pm in base.proofs.items()}
    changed = False

    for m_hex, snap_oid in extra.snapshots.items():
        if m_hex in snapshots:
            if snapshots[m_hex] != snap_oid:
                raise VerificationError(
                    f"conflicting normalized snapshot tree for {DIGEST_SCHEME}/{m_hex}"
                )
        else:
            snapshots[m_hex] = snap_oid
            changed = True

    for m_hex, pm in extra.proofs.items():
        target_pm = proofs.setdefault(m_hex, {})
        for pid, ptree_oid in pm.items():
            if pid in target_pm:
                if target_pm[pid] != ptree_oid:
                    raise VerificationError(
                        f"conflicting proof bytes for {DIGEST_SCHEME}/{m_hex}/{pid}"
                    )
            else:
                target_pm[pid] = ptree_oid
                changed = True

    return RecordsMap(snapshots=snapshots, proofs=proofs), changed


def _build_records_tree(repo: Repo, rmap: RecordsMap) -> str:
    if not rmap.snapshots and not rmap.proofs:
        return repo.mktree([])
    if set(rmap.snapshots) != set(rmap.proofs):
        raise VerificationError("cannot build records tree with mismatched snapshot/proof keys")

    proofs_tree = build_proofs_subtree(repo, rmap.proofs)
    snap_m_entries = [
        TreeEntry("040000", "tree", rmap.snapshots[m_hex], m_hex.encode("ascii"))
        for m_hex in sorted(rmap.snapshots)
    ]
    snaps_tree = repo.mktree(
        [TreeEntry("040000", "tree", repo.mktree(snap_m_entries), _SCHEME_BYTES)]
    )
    return repo.mktree(
        [
            TreeEntry("040000", "tree", proofs_tree, b"proofs"),
            TreeEntry("040000", "tree", snaps_tree, b"snapshots"),
        ]
    )


def validate_normalized_snapshot(
    repo: Repo,
    snap_tree_oid: str,
    expected_hex: str,
) -> MerkleTree:
    """Validate that a snapshot tree contains only canonical `100644` blobs and non-empty `040000` subtrees matching `expected_hex`, returning its `MerkleTree`."""
    empty_oid = repo.empty_tree_oid()
    leaf_entries: list[TreeEntry] = []
    try:
        entries = repo.ls_tree_recursive_with_trees(snap_tree_oid)
    except FossilsError as exc:
        raise VerificationError(f"cannot read snapshot tree {snap_tree_oid}: {exc}") from exc
    for entry in entries:
        if entry.obj_type == "tree":
            if entry.mode != "040000":
                raise VerificationError(
                    f"unsupported tree mode in snapshot ({entry.mode}): {entry.path!r}"
                )
            if entry.oid == empty_oid:
                raise VerificationError(
                    f"empty subtree not allowed in normalized snapshot: {entry.path!r}"
                )
            continue
        leaf_entries.append(entry)
    tree = build_merkle_tree(hash_tree_blobs(repo, leaf_entries, allowed_modes=_CANONICAL_MODES))
    actual_hex = digest_hex(tree.root)
    if actual_hex != expected_hex:
        raise VerificationError(
            f"snapshot digest mismatch: directory key {expected_hex}, actual {actual_hex}"
        )
    return tree


def _is_allowed_records_container_path(path: bytes) -> bool:
    if path in _ALLOWED_CONTAINER_PATHS:
        return True
    if path.startswith(_PROOFS_DIGEST_DIR_PREFIX):
        return bool(_HEX64_BYTES_RE.fullmatch(path[len(_PROOFS_DIGEST_DIR_PREFIX) :]))
    return False


def _fingerprints_from_pub_oids(repo: Repo, pub_oids: Sequence[str]) -> tuple[str, ...]:
    """Batch-read `author.pub` blobs by OID and return deduplicated Ed25519 fingerprints."""
    if not pub_oids:
        return ()
    cap = PROOF_MAX_SIZES["author.pub"]
    blobs = repo.read_blobs_batch(pub_oids, max_sizes={oid: cap for oid in pub_oids})
    return tuple(dict.fromkeys(public_key_fingerprint(blobs[oid]) for oid in pub_oids))


def collect_tree_fingerprints(repo: Repo, tree_oid: str) -> tuple[str, ...]:
    """Collect deduplicated Ed25519 fingerprints of all `author.pub` blobs under `tree_oid`."""
    pub_oids = [
        entry.oid
        for entry in repo.ls_tree_recursive(tree_oid)
        if entry.mode == "100644"
        and entry.obj_type == "blob"
        and entry.path.endswith(b"/author.pub")
    ]
    return _fingerprints_from_pub_oids(repo, pub_oids)


@dataclass(frozen=True)
class RecordsCommit:
    """Resolved, structurally validated, deeply immutable commit on `refs/fossils/records`."""

    repo: Repo
    oid: str
    tree: RecordsMap

    @property
    def snapshots(self) -> Mapping[str, str]:
        return self.tree.snapshots

    @property
    def proofs(self) -> Mapping[str, Mapping[str, str]]:
        return self.tree.proofs

    @classmethod
    def load(cls, repo: Repo, rev: str) -> RecordsCommit:
        """Resolve `rev` to a commit OID and strictly validate its `proofs/` + `snapshots/` trees."""
        oid = repo.resolve_commit(rev)
        if oid is None:
            raise VerificationError(f"cannot resolve records commit: {rev}")
        return cls(repo=repo, oid=oid, tree=load_records_map(repo, oid))

    def validate_history(self, *, since: str | None = None) -> None:
        """Verify every reachable commit edge preserves prior proofs and snapshots."""
        rev_args = [self.oid]
        if since is not None:
            since_oid = self.repo.resolve_commit(since)
            if since_oid is None:
                raise VerificationError(f"cannot resolve records floor commit: {since}")
            rev_args.append(f"^{since_oid}")

        for src_mode, dst_mode, status, path in self.repo.log_raw_non_additions(rev_args):
            if (
                status == "M"
                and src_mode == "040000"
                and dst_mode == "040000"
                and _is_allowed_records_container_path(path)
            ):
                continue
            path_display = path.decode("utf-8", errors="replace")
            raise VerificationError(
                f"records history G-Set violation: status={status} "
                f"modes={src_mode}->{dst_mode} path={path_display!r}"
            )

    def _verify_subset(
        self,
        *,
        snapshots: Sequence[tuple[str, str]],
        proof_keys: Sequence[tuple[str, str]],
        trusted_fps: frozenset[str],
        ots_backend: OtsBackend,
        strict_ots: bool,
    ) -> None:
        if not snapshots and not proof_keys:
            return
        for h_hex, snap_oid in snapshots:
            validate_normalized_snapshot(self.repo, snap_oid, h_hex)
        if not proof_keys:
            return

        missing = sorted(key for key in proof_keys if key not in self.tree.proof_blobs)
        if missing:
            m_hex, pid = missing[0]
            raise VerificationError(
                f"requested proof missing from records commit: "
                f"proofs/{DIGEST_SCHEME}/{m_hex}/{pid}/"
            )
        materials_by_key = _read_proof_materials_batch(
            self.repo,
            self.tree.proof_blobs,
            proof_keys,
        )
        total = len(proof_keys)
        try:
            for idx, (m_hex, pid) in enumerate(proof_keys, 1):
                report_progress(f"verifying records {idx}/{total}...")
                verify_proof_materials(
                    materials_by_key[(m_hex, pid)],
                    trusted_fps=trusted_fps,
                    ots_backend=ots_backend,
                    strict_ots=strict_ots,
                    expected_m=m_hex,
                    expected_pid=pid,
                )
        finally:
            report_progress("")

    def validate_proofs(
        self,
        *,
        trusted_fps: frozenset[str],
        ots_backend: OtsBackend,
        strict_ots: bool = True,
    ) -> None:
        """Enforce all Fossils snapshot, signature, trust, and OTS rules on every record in this commit."""
        self._verify_subset(
            snapshots=sorted(self.snapshots.items()),
            proof_keys=sorted(
                (h_hex, pid) for h_hex, pid_map in self.proofs.items() for pid in pid_map
            ),
            trusted_fps=trusted_fps,
            ots_backend=ots_backend,
            strict_ots=strict_ots,
        )

    def fingerprints(self) -> tuple[str, ...]:
        """Collect deduplicated author public key fingerprints present in this commit (batched)."""
        pub_oids = [
            blobs[b"author.pub"]
            for _, blobs in sorted(self.tree.proof_blobs.items())
            if b"author.pub" in blobs
        ]
        return _fingerprints_from_pub_oids(self.repo, pub_oids)

    def merge_from(
        self,
        remote: RecordsCommit,
        *,
        trusted_fps: frozenset[str],
        ots_backend: OtsBackend,
    ) -> str:
        """G-Set merge `remote` into `self`, enforcing monotonicity and 2-parent merge commits."""
        if self.oid == remote.oid:
            return self.oid

        merged, _ = _merge_rmaps(self.tree, remote.tree)

        if self.repo.is_ancestor(remote.oid, self.oid):
            if merged != self.tree:
                raise VerificationError(
                    "local records commit is missing proofs from ancestor remote records "
                    "(G-Set violation)"
                )
            return self.oid

        # Fail fast before expensive OTS verification if a fast-forward remote dropped old proofs.
        remote_is_ff = self.repo.is_ancestor(self.oid, remote.oid)
        if remote_is_ff and merged != remote.tree:
            raise VerificationError(
                "remote records commit dropped existing proofs (G-Set violation)"
            )

        new_snapshots = [
            (h_hex, snap_oid)
            for h_hex, snap_oid in sorted(remote.snapshots.items())
            if h_hex not in self.snapshots
        ]
        new_proofs = [
            (h_hex, pid)
            for h_hex, pid_map in sorted(remote.proofs.items())
            for pid in sorted(pid_map)
            if pid not in self.proofs.get(h_hex, {})
        ]

        remote._verify_subset(
            snapshots=new_snapshots,
            proof_keys=new_proofs,
            trusted_fps=trusted_fps,
            ots_backend=ots_backend,
            strict_ots=True,
        )

        if remote_is_ff:
            return remote.oid

        merged_tree = _build_records_tree(self.repo, merged)
        return self.repo.commit_tree(
            merged_tree, [self.oid, remote.oid], "fossils: merge records"
        )


def create_records_root(repo: Repo) -> str:
    """Create an empty records root, raising ConflictError if the ref already exists."""
    root_commit = repo.commit_tree(repo.mktree([]), [], "fossils: initialize records")
    repo.update_refs_atomic([(RECORDS_REF, root_commit, None)])
    return root_commit


def ensure_records_root(repo: Repo) -> str:
    """Return current `refs/fossils/records` OID, initializing an empty root commit if absent."""
    existing = repo.resolve_ref(RECORDS_REF)
    if existing is not None:
        return existing

    try:
        return create_records_root(repo)
    except ConflictError:
        concurrent = repo.resolve_ref(RECORDS_REF)
        if concurrent is None:
            raise
        return concurrent


def commit_admitted_proof(
    repo: Repo,
    *,
    commit_oid: str,
    materials: ProofMaterials,
    m_hex: str,
    proof_id: str,
) -> None:
    """Atomically append a verified proof + normalized snapshot into `refs/fossils/records`."""
    snap_tree_oid = normalize_snapshot_tree(repo, commit_oid)
    validate_normalized_snapshot(repo, snap_tree_oid, m_hex)
    extra = RecordsMap(
        snapshots={m_hex: snap_tree_oid},
        proofs={m_hex: {proof_id: write_proof_tree(repo, materials)}},
    )

    old_oid = ensure_records_root(repo)
    merged, changed = _merge_rmaps(RecordsCommit.load(repo, old_oid).tree, extra)
    if not changed:
        return

    new_commit = repo.commit_tree(
        _build_records_tree(repo, merged),
        [old_oid],
        f"fossils: admit proof {DIGEST_SCHEME}/{m_hex}/{proof_id[:12]}",
    )
    repo.update_refs_atomic([(RECORDS_REF, new_commit, old_oid)])


@dataclass(frozen=True)
class PulledRecordsPlan:
    """Validated update plan for local `refs/fossils/records` from a pulled remote commit."""

    status: str
    expected_local_oid: str | None = None
    target_oid: str | None = None
    untrusted_fingerprints: tuple[str, ...] = ()


def prepare_pulled_records(
    repo: Repo,
    config: Config,
    remote_records: str,
    *,
    ots_backend: OtsBackend | None = None,
) -> PulledRecordsPlan:
    """Verify and prepare a `refs/fossils/records` update plan without mutating the ref."""
    local_records = repo.resolve_ref(RECORDS_REF)
    if local_records is not None and local_records == remote_records:
        return PulledRecordsPlan(status="synced", expected_local_oid=local_records)

    remote = RecordsCommit.load(repo, remote_records)
    local = RecordsCommit.load(repo, local_records) if local_records is not None else None
    remote.validate_history(since=local.oid if local is not None else None)

    if local is None and not remote.proofs:
        return PulledRecordsPlan(
            status="initialized",
            expected_local_oid=None,
            target_oid=remote.oid,
        )

    has_new_proofs = any(
        pid not in (local.proofs.get(h, {}) if local is not None else {})
        for h, pid_map in remote.proofs.items()
        for pid in pid_map
    )

    trusted_fps: frozenset[str] = frozenset()
    if has_new_proofs:
        trusted_fps = trusted_fingerprint_set(repo, config)
        if not trusted_fps:
            return PulledRecordsPlan(
                status="untrusted_pending",
                expected_local_oid=local.oid if local is not None else None,
                untrusted_fingerprints=remote.fingerprints(),
            )

    backend = ots_backend if ots_backend is not None else build_ots_backend(config)

    if local is None:
        remote.validate_proofs(
            trusted_fps=trusted_fps,
            ots_backend=backend,
        )
        return PulledRecordsPlan(
            status="initialized",
            expected_local_oid=None,
            target_oid=remote.oid,
        )

    target_oid = local.merge_from(
        remote,
        trusted_fps=trusted_fps,
        ots_backend=backend,
    )
    if target_oid == local.oid:
        return PulledRecordsPlan(status="ahead", expected_local_oid=local.oid)
    status = "fast_forwarded" if target_oid == remote.oid else "merged"
    return PulledRecordsPlan(
        status=status,
        expected_local_oid=local.oid,
        target_oid=target_oid,
    )
