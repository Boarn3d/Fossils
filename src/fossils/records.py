"""Formal records store (`refs/fossils/records`), proof validation, and G-Set merge."""

from __future__ import annotations

import base64
import hashlib
import os
import re
import stat
from collections.abc import Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass
from pathlib import Path
from typing import TypeVar

from fossils.config import Config
from fossils.dirhash import digest_hex, hash_tree
from fossils.git import (
    ConfigError,
    ConflictError,
    FossilsError,
    Repo,
    TreeEntry,
    VerificationError,
)
from fossils.ots import MAX_OTS_BYTES, CliOtsBackend, OtsBackend
from fossils.signing import (
    normalize_public_key,
    public_key_fingerprint,
    trusted_fingerprint_set,
    verify_signature,
)

RECORDS_REF = "refs/fossils/records"
PROOF_FILENAMES = ("digest.h1", "author.pub", "work.sig", "signed.ots")
PROOF_MAX_SIZES: dict[str, int] = {
    "digest.h1": 64,
    "author.pub": 1024,
    "work.sig": 65536,
    "signed.ots": MAX_OTS_BYTES,
}

_DIGEST_H1_RE = re.compile(rb"\Ah1:[A-Za-z0-9+/]{43}=\n\Z")
_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_PROOF_FILENAMES_BYTES = frozenset(name.encode("ascii") for name in PROOF_FILENAMES)
_PROOF_MAX_SIZES_BYTES = {k.encode("ascii"): v for k, v in PROOF_MAX_SIZES.items()}
_CANONICAL_MODES = frozenset({"100644"})


@dataclass(frozen=True)
class ProofMaterials:
    """The four immutable files comprising a single `fossils-v1` proof."""

    digest_h1: bytes
    author_pub: bytes
    work_sig: bytes
    signed_ots: bytes

    @property
    def signed_bytes(self) -> bytes:
        return self.digest_h1 + self.work_sig


def _read_bounded_regular_file(path: Path, max_bytes: int) -> bytes:
    if path.is_symlink():
        raise VerificationError(f"symlink not allowed in proof directory: {path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise VerificationError(f"missing or unreadable proof file: {path}") from exc
    with os.fdopen(fd, "rb") as handle:
        st = os.fstat(handle.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise VerificationError(f"proof file must be a regular file: {path}")
        if st.st_size > max_bytes:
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
        fname: _read_bounded_regular_file(proof_dir / fname, PROOF_MAX_SIZES[fname])
        for fname in PROOF_FILENAMES
    }
    return ProofMaterials(
        digest_h1=raw_files["digest.h1"],
        author_pub=raw_files["author.pub"],
        work_sig=raw_files["work.sig"],
        signed_ots=raw_files["signed.ots"],
    )


@dataclass(frozen=True)
class RecordsMap:
    """Parsed top-level mapping of a `refs/fossils/records` root tree."""

    snapshots: dict[str, str]
    proofs: dict[str, dict[str, str]]


def validate_digest_h1(data: bytes) -> str:
    """Validate 48-byte `digest.h1` wire format and return lowercase hex digest `H`."""
    if not _DIGEST_H1_RE.fullmatch(data):
        raise VerificationError("invalid digest.h1 format")
    b64_part = data[3:-1]
    try:
        raw = base64.b64decode(b64_part, validate=True)
    except ValueError as exc:
        raise VerificationError("invalid digest.h1 base64 encoding") from exc
    if len(raw) != 32 or base64.b64encode(raw) != b64_part:
        raise VerificationError("invalid digest.h1 decoded length or non-canonical base64")
    return raw.hex()


def _frame(data: bytes) -> bytes:
    return str(len(data)).encode("ascii") + b"\x00" + data


def compute_proof_id(materials: ProofMaterials) -> str:
    """Compute canonical `proof-id` from the four framed proof files."""
    payload = (
        b"fossils-proof-v1\n"
        + _frame(materials.digest_h1)
        + _frame(materials.author_pub)
        + _frame(materials.work_sig)
        + _frame(materials.signed_ots)
    )
    return hashlib.sha256(payload).hexdigest()


def parse_version_selector(repo: Repo, selector: str) -> str:
    """Resolve `h1:<base64>` or a Git commit ref into lowercase hex digest `H`."""
    if not selector:
        raise ConfigError("empty version selector")

    if selector.startswith("h1:"):
        try:
            h_hex = validate_digest_h1(selector.encode("ascii") + b"\n")
        except (UnicodeEncodeError, VerificationError) as exc:
            raise ConfigError(f"invalid h1 version selector: {selector!r}") from exc
        return h_hex

    commit_oid = repo.resolve_commit(selector)
    if commit_oid is None:
        raise ConfigError(f"cannot resolve Git commit for version selector: {selector!r}")
    return digest_hex(hash_tree(repo, commit_oid))


def _normalize_tree_recursive(repo: Repo, tree_oid: str, empty_oid: str) -> str:
    changed = False
    normalized: list[TreeEntry] = []

    for entry in repo.ls_tree(tree_oid):
        if entry.mode == "040000" and entry.obj_type == "tree":
            sub_oid = _normalize_tree_recursive(repo, entry.oid, empty_oid)
            if sub_oid == empty_oid:
                changed = True
                continue
            if sub_oid != entry.oid:
                changed = True
            normalized.append(TreeEntry("040000", "tree", sub_oid, entry.path))
        elif entry.mode == "100644" and entry.obj_type == "blob":
            normalized.append(entry)
        elif entry.mode == "100755" and entry.obj_type == "blob":
            changed = True
            normalized.append(TreeEntry("100644", "blob", entry.oid, entry.path))
        elif entry.mode == "120000":
            raise VerificationError(f"symlink not allowed in snapshot tree: {entry.path!r}")
        elif entry.mode == "160000" or entry.obj_type == "commit":
            raise VerificationError(f"submodule not allowed in snapshot tree: {entry.path!r}")
        else:
            raise VerificationError(
                f"unsupported entry in snapshot tree ({entry.mode} {entry.obj_type}): "
                f"{entry.path!r}"
            )

    return tree_oid if not changed else repo.mktree(normalized)


def normalize_snapshot_tree(repo: Repo, tree_oid: str) -> str:
    """Normalize a commit/tree into a canonical all-`100644` Git tree, reusing unchanged trees."""
    resolved_tree = repo.resolve_ref(f"{tree_oid}^{{tree}}")
    if resolved_tree is None:
        raise VerificationError(f"cannot resolve tree object: {tree_oid!r}")
    try:
        return _normalize_tree_recursive(repo, resolved_tree, repo.empty_tree_oid())
    except RecursionError as exc:
        raise VerificationError("snapshot tree is too deep") from exc


def _validate_proof_sizes(materials: ProofMaterials) -> None:
    for fname, data in (
        ("digest.h1", materials.digest_h1),
        ("author.pub", materials.author_pub),
        ("work.sig", materials.work_sig),
        ("signed.ots", materials.signed_ots),
    ):
        max_bytes = PROOF_MAX_SIZES[fname]
        if len(data) > max_bytes:
            raise VerificationError(
                f"proof file {fname!r} size {len(data)} exceeds maximum allowed {max_bytes} bytes"
            )


def verify_proof_materials(
    materials: ProofMaterials,
    *,
    trusted_fps: frozenset[str] | None,
    ots_backend: OtsBackend,
    strict_ots: bool,
    expected_h: str | None = None,
    expected_pid: str | None = None,
) -> tuple[str, str, int]:
    """Verify digest, public key format/trust, OpenSSH signature, and OTS attestation."""
    _validate_proof_sizes(materials)
    h_hex = validate_digest_h1(materials.digest_h1)
    if expected_h is not None and h_hex != expected_h:
        raise VerificationError(
            f"proof digest {h_hex} does not match directory key {expected_h}"
        )
    proof_id = compute_proof_id(materials)
    if expected_pid is not None and proof_id != expected_pid:
        raise VerificationError(
            f"proof-id {proof_id} does not match directory name {expected_pid}"
        )
    if materials.author_pub != normalize_public_key(materials.author_pub):
        raise VerificationError("author.pub must be strictly normalized without comments")

    if trusted_fps is not None:
        fp = public_key_fingerprint(materials.author_pub)
        if fp not in trusted_fps:
            raise VerificationError(f"untrusted author public key fingerprint: {fp}")

    verify_signature(materials.digest_h1, materials.author_pub, materials.work_sig)

    if strict_ots:
        ots_result = ots_backend.verify_strict(materials.signed_bytes, materials.signed_ots)
    else:
        expected_sha256 = hashlib.sha256(materials.signed_bytes).digest()
        ots_result = ots_backend.inspect_structure(
            materials.signed_ots,
            expected_signed_sha256=expected_sha256,
        )

    return h_hex, proof_id, ots_result.block_height


def _expect_single_dir(entries: list[TreeEntry], expected_name: bytes, context: str) -> str:
    if (
        len(entries) != 1
        or entries[0].path != expected_name
        or entries[0].mode != "040000"
        or entries[0].obj_type != "tree"
    ):
        raise VerificationError(f"expected single directory {expected_name!r} under {context}")
    return entries[0].oid


def decode_hex64(raw_name: bytes, context: str) -> str:
    """Decode and validate a 64-character lowercase hexadecimal Git tree entry name."""
    try:
        name = raw_name.decode("ascii")
    except UnicodeDecodeError as exc:
        raise VerificationError(f"non-ASCII directory name under {context}: {raw_name!r}") from exc
    if not _HEX64_RE.fullmatch(name):
        raise VerificationError(f"invalid 64-hex directory name under {context}: {name!r}")
    return name


def _scan_proofs_subtree(
    repo: Repo,
    proofs_tree_oid: str,
) -> tuple[dict[str, dict[str, str]], dict[tuple[str, str], dict[bytes, str]]]:
    """Parse an entire `proofs/` tree in ONE `git ls-tree -r -t -z` subprocess."""
    entries = repo.ls_tree_recursive_with_trees(proofs_tree_oid)
    seen_h1 = False
    proofs: dict[str, dict[str, str]] = {}
    blob_oids: dict[tuple[str, str], dict[bytes, str]] = {}

    for entry in entries:
        parts = entry.path.split(b"/")
        depth = len(parts)
        if depth == 1:
            if parts[0] != b"h1" or entry.mode != "040000" or entry.obj_type != "tree":
                raise VerificationError(
                    f"expected single directory b'h1' under proofs/: {entry.path!r}"
                )
            seen_h1 = True
        elif depth == 2:
            if parts[0] != b"h1" or entry.mode != "040000" or entry.obj_type != "tree":
                raise VerificationError(f"expected directory under proofs/h1/: {entry.path!r}")
            h_hex = decode_hex64(parts[1], "proofs/h1/")
            proofs.setdefault(h_hex, {})
        elif depth == 3:
            if parts[0] != b"h1" or entry.mode != "040000" or entry.obj_type != "tree":
                raise VerificationError(
                    f"expected proof directory under proofs/h1/: {entry.path!r}"
                )
            h_hex = decode_hex64(parts[1], "proofs/h1/")
            pid = decode_hex64(parts[2], f"proofs/h1/{h_hex}/")
            proofs.setdefault(h_hex, {})[pid] = entry.oid
            blob_oids[(h_hex, pid)] = {}
        elif depth == 4:
            if (
                parts[0] != b"h1"
                or entry.mode != "100644"
                or entry.obj_type != "blob"
                or parts[3] not in _PROOF_FILENAMES_BYTES
            ):
                raise VerificationError(
                    f"invalid entry in proof directory ({entry.mode} {entry.obj_type}): "
                    f"{entry.path!r}"
                )
            h_hex = decode_hex64(parts[1], "proofs/h1/")
            pid = decode_hex64(parts[2], f"proofs/h1/{h_hex}/")
            blob_oids.setdefault((h_hex, pid), {})[parts[3]] = entry.oid
        else:
            raise VerificationError(f"unexpected nested entry under proofs/: {entry.path!r}")

    if not seen_h1:
        raise VerificationError("expected single directory b'h1' under proofs/")
    for h_hex, pid_map in proofs.items():
        if not pid_map:
            raise VerificationError(f"proofs/h1/{h_hex}/ must contain at least one proof")
        for pid in pid_map:
            if set(blob_oids.get((h_hex, pid), {})) != _PROOF_FILENAMES_BYTES:
                raise VerificationError(
                    f"proof directory proofs/h1/{h_hex}/{pid}/ must contain exact 4 proof files"
                )
    return proofs, blob_oids


def load_proofs_subtree(repo: Repo, proofs_tree_oid: str) -> dict[str, dict[str, str]]:
    """Parse a `proofs/` tree (`proofs/h1/<H>/<proof-id>`) into `{H: {proof_id: tree_oid}}`."""
    proofs, _ = _scan_proofs_subtree(repo, proofs_tree_oid)
    return proofs


_K = TypeVar("_K")


def _read_proof_materials_batch(
    repo: Repo,
    blob_oids: dict[_K, dict[bytes, str]],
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
            digest_h1=raw_blobs[blob_oids[key][b"digest.h1"]],
            author_pub=raw_blobs[blob_oids[key][b"author.pub"]],
            work_sig=raw_blobs[blob_oids[key][b"work.sig"]],
            signed_ots=raw_blobs[blob_oids[key][b"signed.ots"]],
        )
        for key in keys
    }


def read_proofs_subtree_batch(
    repo: Repo,
    proofs_tree_oid: str,
    *,
    only_keys: AbstractSet[tuple[str, str]] | None = None,
) -> tuple[dict[tuple[str, str], str], dict[tuple[str, str], ProofMaterials]]:
    """Read proof trees + 4-file materials under `proofs/` in 2 Git subprocesses total."""
    proofs, blob_oids = _scan_proofs_subtree(repo, proofs_tree_oid)
    if only_keys is not None:
        missing = sorted(key for key in only_keys if key not in blob_oids)
        if missing:
            h_hex, pid = missing[0]
            raise VerificationError(
                f"requested proof missing from proofs/ subtree: proofs/h1/{h_hex}/{pid}/"
            )
        selected_keys = [
            (h_hex, pid)
            for h_hex, pid_map in proofs.items()
            for pid in pid_map
            if (h_hex, pid) in only_keys
        ]
    else:
        selected_keys = [
            (h_hex, pid)
            for h_hex, pid_map in proofs.items()
            for pid in pid_map
        ]

    materials = _read_proof_materials_batch(repo, blob_oids, selected_keys)
    tree_oids = {(h_hex, pid): proofs[h_hex][pid] for h_hex, pid in selected_keys}
    return tree_oids, materials


def build_proofs_subtree(repo: Repo, proofs_by_hash: dict[str, dict[str, str]]) -> str:
    """Build a `proofs/` tree (`h1/<H>/<proof-id>`) from `{H: {proof_id: tree_oid}}`."""
    h_entries: list[TreeEntry] = []
    for h_hex in sorted(proofs_by_hash):
        pid_map = proofs_by_hash[h_hex]
        if not pid_map:
            raise VerificationError(f"cannot build proofs tree: no proofs for {h_hex}")
        pid_entries = [
            TreeEntry("040000", "tree", pid_map[pid], pid.encode("ascii"))
            for pid in sorted(pid_map)
        ]
        h_entries.append(
            TreeEntry("040000", "tree", repo.mktree(pid_entries), h_hex.encode("ascii"))
        )
    h1_tree = repo.mktree(h_entries)
    return repo.mktree([TreeEntry("040000", "tree", h1_tree, b"h1")])


def load_records_map(repo: Repo, treeish: str) -> RecordsMap:
    """Parse and structurally validate top-level `proofs/h1/*/*` and `snapshots/h1/*` trees."""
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

    proofs = load_proofs_subtree(repo, by_name[b"proofs"].oid)
    snaps_h1_oid = _expect_single_dir(
        repo.ls_tree(by_name[b"snapshots"].oid), b"h1", "snapshots/"
    )

    snapshots: dict[str, str] = {}
    for entry in repo.ls_tree(snaps_h1_oid):
        if entry.mode != "040000" or entry.obj_type != "tree":
            raise VerificationError(f"expected snapshot tree under snapshots/h1/: {entry.path!r}")
        snapshots[decode_hex64(entry.path, "snapshots/h1/")] = entry.oid

    if set(snapshots) != set(proofs):
        raise VerificationError("mismatch between proofs/h1/ and snapshots/h1/ digest sets")
    return RecordsMap(snapshots=snapshots, proofs=proofs)


def write_proof_tree(repo: Repo, materials: ProofMaterials) -> str:
    """Store the 4 canonical proof blobs and return their `100644` leaf tree OID."""
    _validate_proof_sizes(materials)
    blobs = {
        b"author.pub": materials.author_pub,
        b"digest.h1": materials.digest_h1,
        b"signed.ots": materials.signed_ots,
        b"work.sig": materials.work_sig,
    }
    entries = [
        TreeEntry("100644", "blob", repo.hash_object_write(data), name)
        for name, data in blobs.items()
    ]
    return repo.mktree(entries)


def collect_records_fingerprints(repo: Repo, treeish: str) -> tuple[str, ...]:
    """Collect deduplicated author public key fingerprints present in a records tree (batched)."""
    proofs_oid = repo.resolve_ref(f"{treeish}:proofs")
    if proofs_oid is None:
        return ()
    pub_oids = [
        entry.oid
        for entry in repo.ls_tree_recursive(proofs_oid)
        if entry.mode == "100644"
        and entry.obj_type == "blob"
        and entry.path.endswith(b"/author.pub")
    ]
    if not pub_oids:
        return ()
    cap = PROOF_MAX_SIZES["author.pub"]
    blobs = repo.read_blobs_batch(pub_oids, max_sizes={oid: cap for oid in pub_oids})
    fps: list[str] = []
    for oid in pub_oids:
        fp = public_key_fingerprint(blobs[oid])
        if fp not in fps:
            fps.append(fp)
    return tuple(fps)


def select_earliest_proof(
    repo: Repo,
    h_tree_oid: str,
    h_hex: str,
    *,
    trusted_fps: frozenset[str],
    ots_backend: OtsBackend,
    strict_ots: bool,
) -> tuple[str, ProofMaterials, int]:
    """Scan and verify all proofs under `proofs/h1/<H>/` in 2 Git calls and return the earliest."""
    blob_oids: dict[str, dict[bytes, str]] = {}
    for entry in repo.ls_tree_recursive_with_trees(h_tree_oid):
        parts = entry.path.split(b"/")
        depth = len(parts)
        if depth == 1:
            if entry.mode != "040000" or entry.obj_type != "tree":
                raise VerificationError(
                    f"expected proof directory under proofs/h1/{h_hex}/: {entry.path!r}"
                )
            pid = decode_hex64(parts[0], f"proofs/h1/{h_hex}/")
            blob_oids[pid] = {}
        elif depth == 2:
            if (
                entry.mode != "100644"
                or entry.obj_type != "blob"
                or parts[1] not in _PROOF_FILENAMES_BYTES
            ):
                raise VerificationError(
                    f"invalid entry in proof directory ({entry.mode} {entry.obj_type}): "
                    f"{entry.path!r}"
                )
            pid = decode_hex64(parts[0], f"proofs/h1/{h_hex}/")
            blob_oids.setdefault(pid, {})[parts[1]] = entry.oid
        else:
            raise VerificationError(
                f"unexpected nested entry under proofs/h1/{h_hex}/: {entry.path!r}"
            )

    if not blob_oids:
        raise VerificationError(f"proofs/h1/{h_hex}/ must contain at least one proof")
    for pid, fmap in blob_oids.items():
        if set(fmap) != _PROOF_FILENAMES_BYTES:
            raise VerificationError(
                f"proof directory proofs/h1/{h_hex}/{pid}/ must contain exact 4 proof files"
            )

    sorted_pids = sorted(blob_oids)
    materials_by_pid = _read_proof_materials_batch(repo, blob_oids, sorted_pids)
    candidates: list[tuple[int, str, ProofMaterials]] = []
    for pid in sorted_pids:
        materials = materials_by_pid[pid]
        _, _, block_height = verify_proof_materials(
            materials,
            trusted_fps=trusted_fps,
            ots_backend=ots_backend,
            strict_ots=strict_ots,
            expected_h=h_hex,
            expected_pid=pid,
        )
        candidates.append((block_height, pid, materials))

    candidates.sort(key=lambda item: (item[0], item[1]))
    height, chosen_pid, chosen_materials = candidates[0]
    return chosen_pid, chosen_materials, height


def _merge_rmaps(base: RecordsMap, extra: RecordsMap) -> tuple[RecordsMap, bool]:
    """G-Set merge two validated RecordsMaps, raising VerificationError on any conflict."""
    snapshots = dict(base.snapshots)
    proofs = {h: dict(pm) for h, pm in base.proofs.items()}
    changed = False

    for h_hex, snap_oid in extra.snapshots.items():
        if h_hex in snapshots:
            if snapshots[h_hex] != snap_oid:
                raise VerificationError(f"conflicting normalized snapshot tree for h1/{h_hex}")
        else:
            snapshots[h_hex] = snap_oid
            changed = True

    for h_hex, pm in extra.proofs.items():
        target_pm = proofs.setdefault(h_hex, {})
        for pid, ptree_oid in pm.items():
            if pid in target_pm:
                if target_pm[pid] != ptree_oid:
                    raise VerificationError(f"conflicting proof bytes for h1/{h_hex}/{pid}")
            else:
                target_pm[pid] = ptree_oid
                changed = True

    return RecordsMap(snapshots=snapshots, proofs=proofs), changed


def _build_records_tree(repo: Repo, rmap: RecordsMap) -> str:
    if not rmap.snapshots and not rmap.proofs:
        return repo.empty_tree_oid()
    if set(rmap.snapshots) != set(rmap.proofs):
        raise VerificationError("cannot build records tree with mismatched snapshot/proof keys")

    proofs_tree = build_proofs_subtree(repo, rmap.proofs)
    snap_h_entries = [
        TreeEntry("040000", "tree", rmap.snapshots[h_hex], h_hex.encode("ascii"))
        for h_hex in sorted(rmap.snapshots)
    ]
    snaps_tree = repo.mktree(
        [TreeEntry("040000", "tree", repo.mktree(snap_h_entries), b"h1")]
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
) -> None:
    """Validate that a snapshot tree contains only canonical `100644` blobs and non-empty `040000` subtrees matching `expected_hex`."""
    empty_oid = repo.empty_tree_oid()
    for entry in repo.ls_tree_recursive_with_trees(snap_tree_oid):
        if entry.obj_type == "tree":
            if entry.mode != "040000":
                raise VerificationError(
                    f"unsupported tree mode in snapshot ({entry.mode}): {entry.path!r}"
                )
            if entry.oid == empty_oid:
                raise VerificationError(
                    f"empty subtree not allowed in normalized snapshot: {entry.path!r}"
                )
    raw_digest = hash_tree(
        repo,
        snap_tree_oid,
        allowed_modes=_CANONICAL_MODES,
    )
    actual_hex = digest_hex(raw_digest)
    if actual_hex != expected_hex:
        raise VerificationError(
            f"snapshot digest mismatch: directory key {expected_hex}, actual {actual_hex}"
        )


def validate_records_history(
    repo: Repo,
    records_commit: str,
    *,
    since_commit: str | None = None,
) -> None:
    """Verify every reachable commit edge in `records_commit` preserves prior proofs and snapshots."""
    tip = repo.resolve_commit(records_commit)
    if tip is None:
        raise VerificationError(f"cannot resolve records commit: {records_commit}")
    rev_args = [tip, f"^{since_commit}"] if since_commit is not None else [tip]
    edges = repo.rev_list_parents(rev_args)
    if not edges:
        return

    cache: dict[str, RecordsMap] = {}

    def _get_map(oid: str) -> RecordsMap:
        if oid not in cache:
            cache[oid] = load_records_map(repo, oid)
        return cache[oid]

    for child_oid, parent_oids in edges:
        child_map = _get_map(child_oid)
        for parent_oid in parent_oids:
            parent_map = _get_map(parent_oid)
            merged, _ = _merge_rmaps(parent_map, child_map)
            if merged != child_map:
                raise VerificationError(
                    f"records commit {child_oid[:12]} dropped proofs/snapshots from parent "
                    f"{parent_oid[:12]} (G-Set violation)"
                )


def validate_records_tree(
    repo: Repo,
    tree_oid: str,
    *,
    trusted_fps: frozenset[str],
    ots_backend: OtsBackend | None = None,
    ots_bin: str = "ots",
    strict_ots: bool = True,
) -> RecordsMap:
    """Enforce all Fossils admission rules on a records tree and return its `RecordsMap`."""
    backend: OtsBackend = ots_backend if ots_backend is not None else CliOtsBackend(ots_bin)
    rmap = load_records_map(repo, tree_oid)

    for h_hex, snap_oid in sorted(rmap.snapshots.items()):
        validate_normalized_snapshot(repo, snap_oid, h_hex)

    if rmap.proofs:
        proofs_tree = repo.resolve_ref(f"{tree_oid}:proofs")
        if proofs_tree is None:
            raise VerificationError("missing proofs/ subtree in records tree")
        _, materials_by_key = read_proofs_subtree_batch(repo, proofs_tree)
        expected_keys = {
            (h_hex, pid)
            for h_hex, pid_map in rmap.proofs.items()
            for pid in pid_map
        }
        if set(materials_by_key) != expected_keys:
            raise VerificationError("proofs/ subtree key set mismatch during records validation")
        for h_hex, pid in sorted(expected_keys):
            verify_proof_materials(
                materials_by_key[(h_hex, pid)],
                trusted_fps=trusted_fps,
                ots_backend=backend,
                strict_ots=strict_ots,
                expected_h=h_hex,
                expected_pid=pid,
            )
    return rmap


def ensure_records_root(repo: Repo) -> str:
    """Return current `refs/fossils/records` OID, initializing an empty root commit if absent."""
    existing = repo.resolve_ref(RECORDS_REF)
    if existing is not None:
        return existing

    root_commit = repo.commit_tree(repo.empty_tree_oid(), [], "fossils: initialize records")
    try:
        repo.update_refs_atomic([(RECORDS_REF, root_commit, None)])
        return root_commit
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
    h_hex: str,
    proof_id: str,
) -> None:
    """Atomically append a verified proof + normalized snapshot into `refs/fossils/records`."""
    snap_tree_oid = normalize_snapshot_tree(repo, commit_oid)
    validate_normalized_snapshot(repo, snap_tree_oid, h_hex)
    extra = RecordsMap(
        snapshots={h_hex: snap_tree_oid},
        proofs={h_hex: {proof_id: write_proof_tree(repo, materials)}},
    )

    old_oid = ensure_records_root(repo)
    merged, changed = _merge_rmaps(load_records_map(repo, old_oid), extra)
    if not changed:
        return

    new_commit = repo.commit_tree(
        _build_records_tree(repo, merged),
        [old_oid],
        f"fossils: admit proof h1/{h_hex}/{proof_id[:12]}",
    )
    repo.update_refs_atomic([(RECORDS_REF, new_commit, old_oid)])


def merge_records_commits(
    repo: Repo,
    local_oid: str,
    remote_oid: str,
    *,
    trusted_fps: frozenset[str],
    ots_backend: OtsBackend | None = None,
    ots_bin: str = "ots",
    local_map: RecordsMap | None = None,
    remote_map: RecordsMap | None = None,
) -> str:
    """Validate and G-Set merge two `records` commits, enforcing monotonicity and 2-parent merge."""
    local_commit = repo.resolve_commit(local_oid)
    remote_commit = repo.resolve_commit(remote_oid)
    if local_commit is None or remote_commit is None:
        raise VerificationError("cannot resolve records commits for merge")

    if local_commit == remote_commit:
        return local_commit

    l_map = local_map if local_map is not None else load_records_map(repo, local_commit)
    r_map = remote_map if remote_map is not None else load_records_map(repo, remote_commit)
    merged, _ = _merge_rmaps(l_map, r_map)

    if repo.is_ancestor(remote_commit, local_commit):
        if merged != l_map:
            raise VerificationError(
                "local records commit is missing proofs from ancestor remote records "
                "(G-Set violation)"
            )
        return local_commit

    # Fail fast before expensive OTS verification if a fast-forward remote dropped old proofs.
    remote_is_ff = repo.is_ancestor(local_commit, remote_commit)
    if remote_is_ff and merged != r_map:
        raise VerificationError(
            "remote records commit dropped existing proofs (G-Set violation)"
        )

    new_snapshots = [
        (h_hex, snap_oid)
        for h_hex, snap_oid in sorted(r_map.snapshots.items())
        if h_hex not in l_map.snapshots
    ]
    new_proofs = [
        (h_hex, pid)
        for h_hex, pid_map in sorted(r_map.proofs.items())
        for pid in sorted(pid_map)
        if pid not in l_map.proofs.get(h_hex, {})
    ]

    if new_snapshots or new_proofs:
        backend: OtsBackend = ots_backend if ots_backend is not None else CliOtsBackend(ots_bin)
        for h_hex, snap_oid in new_snapshots:
            validate_normalized_snapshot(repo, snap_oid, h_hex)
        if new_proofs:
            proofs_tree = repo.resolve_ref(f"{remote_commit}:proofs")
            if proofs_tree is None:
                raise VerificationError("missing proofs/ subtree in remote records commit")
            _, materials_by_key = read_proofs_subtree_batch(
                repo,
                proofs_tree,
                only_keys=frozenset(new_proofs),
            )
            for h_hex, pid in new_proofs:
                verify_proof_materials(
                    materials_by_key[(h_hex, pid)],
                    trusted_fps=trusted_fps,
                    ots_backend=backend,
                    strict_ots=True,
                    expected_h=h_hex,
                    expected_pid=pid,
                )

    if remote_is_ff:
        return remote_commit

    merged_tree = _build_records_tree(repo, merged)
    return repo.commit_tree(merged_tree, [local_commit, remote_commit], "fossils: merge records")


def sync_pulled_records(
    repo: Repo,
    config: Config,
    remote_records: str,
    *,
    ots_backend: OtsBackend | None = None,
) -> tuple[str, tuple[str, ...], str | None]:
    """Verify and merge pulled `remote_records` into local `refs/fossils/records`."""
    local_records = repo.resolve_ref(RECORDS_REF)
    if local_records is not None and local_records == remote_records:
        return "synced", (), None

    try:
        remote_rmap = load_records_map(repo, remote_records)
        local_rmap = load_records_map(repo, local_records) if local_records is not None else None
        since = (
            local_records
            if (local_records is not None and repo.is_ancestor(local_records, remote_records))
            else None
        )
        validate_records_history(repo, remote_records, since_commit=since)
    except FossilsError as exc:
        return "deferred", (), str(exc)

    if local_records is None and not remote_rmap.proofs:
        repo.update_refs_atomic([(RECORDS_REF, remote_records, None)])
        return "initialized", (), None

    has_new_proofs = any(
        pid not in (local_rmap.proofs.get(h, {}) if local_rmap is not None else {})
        for h, pid_map in remote_rmap.proofs.items()
        for pid in pid_map
    )

    trusted_fps: frozenset[str] = frozenset()
    if has_new_proofs:
        try:
            trusted_fps = trusted_fingerprint_set(repo, config)
        except FossilsError as exc:
            return "deferred", (), str(exc)
        if not trusted_fps:
            try:
                return "untrusted_pending", collect_records_fingerprints(repo, remote_records), None
            except FossilsError as exc:
                return "deferred", (), str(exc)

    try:
        if local_records is None:
            validate_records_tree(
                repo,
                remote_records,
                trusted_fps=trusted_fps,
                ots_backend=ots_backend,
                ots_bin=config.ots_bin,
            )
            repo.update_refs_atomic([(RECORDS_REF, remote_records, None)])
            return "initialized", (), None

        merged_oid = merge_records_commits(
            repo,
            local_records,
            remote_records,
            trusted_fps=trusted_fps,
            ots_backend=ots_backend,
            ots_bin=config.ots_bin,
            local_map=local_rmap,
            remote_map=remote_rmap,
        )
        if merged_oid == local_records:
            return "ahead", (), None
        repo.update_refs_atomic([(RECORDS_REF, merged_oid, local_records)])
        return ("fast_forwarded" if merged_oid == remote_records else "merged"), (), None
    except ConflictError:
        raise
    except FossilsError as exc:
        return "deferred", (), str(exc)
