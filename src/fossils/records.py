"""Formal records store (`refs/fossils/records`), proof validation, and G-Set merge."""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from dataclasses import dataclass

from fossils.dirhash import digest_hex, hash_tree
from fossils.git import (
    ConfigError,
    ConflictError,
    Repo,
    TreeEntry,
    UntrustedKeyError,
    VerificationError,
    commit_tree,
    empty_tree_oid,
    hash_object_write,
    is_ancestor,
    ls_tree,
    ls_tree_recursive,
    ls_tree_recursive_with_trees,
    mktree,
    read_blobs_batch,
    resolve_commit,
    resolve_ref,
    update_refs_atomic,
)
from fossils.ots import CliOtsBackend, OtsBackend
from fossils.signing import normalize_public_key, public_key_fingerprint, verify_signature

RECORDS_REF = "refs/fossils/records"
PROOF_FILENAMES = ("digest.h1", "author.pub", "work.sig", "signed.ots")
PROOF_MAX_SIZES: dict[str, int] = {
    "digest.h1": 64,
    "author.pub": 1024,
    "work.sig": 65536,
    "signed.ots": 1024 * 1024,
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


@dataclass(frozen=True)
class RecordsMap:
    """Parsed top-level mapping of a `refs/fossils/records` root tree."""

    snapshots: dict[str, str]
    proofs: dict[str, dict[str, str]]


def validate_digest_h1(data: bytes) -> tuple[bytes, str]:
    """Validate 48-byte `digest.h1` wire format and return `(raw_32_bytes, H_hex)`."""
    if not _DIGEST_H1_RE.fullmatch(data):
        raise VerificationError("invalid digest.h1 format")
    b64_part = data[3:-1]
    try:
        raw = base64.b64decode(b64_part, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise VerificationError("invalid digest.h1 base64 encoding") from exc
    if len(raw) != 32 or base64.b64encode(raw) != b64_part:
        raise VerificationError("invalid digest.h1 decoded length or non-canonical base64")
    return raw, raw.hex()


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


def parse_version_selector(repo: Repo, selector: str) -> tuple[str | None, str]:
    """Resolve `h1:<base64>` or a Git commit ref into `(commit_oid, H)`."""
    if not selector:
        raise ConfigError("empty version selector")

    if selector.startswith("h1:"):
        try:
            _, h_hex = validate_digest_h1(selector.encode("ascii") + b"\n")
        except (UnicodeEncodeError, VerificationError) as exc:
            raise ConfigError(f"invalid h1 version selector: {selector!r}") from exc
        return None, h_hex

    commit_oid = resolve_commit(repo, selector)
    if commit_oid is None:
        raise ConfigError(f"cannot resolve Git commit for version selector: {selector!r}")
    return commit_oid, digest_hex(hash_tree(repo, commit_oid))


def _normalize_tree_recursive(repo: Repo, tree_oid: str, empty_oid: str) -> str:
    changed = False
    normalized: list[TreeEntry] = []

    for entry in ls_tree(repo, tree_oid):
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

    return tree_oid if not changed else mktree(repo, normalized)


def normalize_snapshot_tree(repo: Repo, tree_oid: str) -> str:
    """Normalize a commit/tree into a canonical all-`100644` Git tree, reusing unchanged trees."""
    resolved_tree = resolve_ref(repo, f"{tree_oid}^{{tree}}")
    if resolved_tree is None:
        raise VerificationError(f"cannot resolve tree object: {tree_oid!r}")
    try:
        return _normalize_tree_recursive(repo, resolved_tree, empty_tree_oid(repo))
    except RecursionError as exc:
        raise VerificationError("snapshot tree is too deep") from exc


def verify_proof_materials(
    materials: ProofMaterials,
    *,
    trusted_fps: frozenset[str] | None,
    ots_backend: OtsBackend,
    strict_ots: bool,
) -> tuple[str, str, int]:
    """Verify digest, public key format/trust, OpenSSH signature, and OTS attestation."""
    _, h_hex = validate_digest_h1(materials.digest_h1)
    if materials.author_pub != normalize_public_key(materials.author_pub):
        raise VerificationError("author.pub must be strictly normalized without comments")

    if trusted_fps is not None:
        fp = public_key_fingerprint(materials.author_pub)
        if fp not in trusted_fps:
            raise UntrustedKeyError(fp)

    verify_signature(materials.digest_h1, materials.author_pub, materials.work_sig)

    if strict_ots:
        ots_result = ots_backend.verify_strict(materials.signed_bytes, materials.signed_ots)
    else:
        expected_sha256 = hashlib.sha256(materials.signed_bytes).digest()
        ots_result = ots_backend.inspect_structure(
            materials.signed_ots,
            expected_signed_sha256=expected_sha256,
        )

    return h_hex, compute_proof_id(materials), ots_result.block_height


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


def load_hash_proofs(repo: Repo, h_tree_oid: str, h_hex: str) -> dict[str, str]:
    """Parse `proofs/h1/<H>/` strictly, rejecting any non-directory or invalid entry."""
    pid_map: dict[str, str] = {}
    for pid_entry in ls_tree(repo, h_tree_oid):
        if pid_entry.mode != "040000" or pid_entry.obj_type != "tree":
            raise VerificationError(
                f"expected proof directory under proofs/h1/{h_hex}/: {pid_entry.path!r}"
            )
        pid_map[decode_hex64(pid_entry.path, f"proofs/h1/{h_hex}/")] = pid_entry.oid
    if not pid_map:
        raise VerificationError(f"proofs/h1/{h_hex}/ must contain at least one proof")
    return pid_map


def _scan_proofs_subtree(
    repo: Repo,
    proofs_tree_oid: str,
) -> tuple[dict[str, dict[str, str]], dict[tuple[str, str], dict[bytes, str]]]:
    """Parse an entire `proofs/` tree in ONE `git ls-tree -r -t -z` subprocess."""
    entries = ls_tree_recursive_with_trees(repo, proofs_tree_oid)
    seen_h1 = False
    proofs: dict[str, dict[str, str]] = {}
    blob_oids: dict[tuple[str, str], dict[bytes, str]] = {}

    for entry in entries:
        parts = entry.path.split(b"/")
        depth = len(parts)
        if depth == 1:
            if parts[0] != b"h1" or entry.mode != "040000" or entry.obj_type != "tree":
                raise VerificationError(f"expected single directory b'h1' under proofs/: {entry.path!r}")
            seen_h1 = True
        elif depth == 2:
            if parts[0] != b"h1" or entry.mode != "040000" or entry.obj_type != "tree":
                raise VerificationError(f"expected directory under proofs/h1/: {entry.path!r}")
            h_hex = decode_hex64(parts[1], "proofs/h1/")
            proofs.setdefault(h_hex, {})
        elif depth == 3:
            if parts[0] != b"h1" or entry.mode != "040000" or entry.obj_type != "tree":
                raise VerificationError(f"expected proof directory under proofs/h1/: {entry.path!r}")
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
                    f"invalid entry in proof directory ({entry.mode} {entry.obj_type}): {entry.path!r}"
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


def read_proofs_subtree_batch(
    repo: Repo,
    proofs_tree_oid: str,
) -> tuple[dict[tuple[str, str], str], dict[tuple[str, str], ProofMaterials]]:
    """Read all proof trees + 4-file materials under `proofs/` in 2 Git subprocesses total."""
    proofs, blob_oids = _scan_proofs_subtree(repo, proofs_tree_oid)
    max_sizes: dict[str, int] = {}
    all_oids: list[str] = []
    for files_map in blob_oids.values():
        for fname, oid in files_map.items():
            all_oids.append(oid)
            cap = _PROOF_MAX_SIZES_BYTES[fname]
            prev = max_sizes.get(oid)
            max_sizes[oid] = cap if prev is None else min(prev, cap)

    raw_blobs = read_blobs_batch(repo, all_oids, max_sizes=max_sizes)
    tree_oids: dict[tuple[str, str], str] = {}
    materials: dict[tuple[str, str], ProofMaterials] = {}
    for h_hex, pid_map in proofs.items():
        for pid, ptree_oid in pid_map.items():
            fmap = blob_oids[(h_hex, pid)]
            tree_oids[(h_hex, pid)] = ptree_oid
            materials[(h_hex, pid)] = ProofMaterials(
                digest_h1=raw_blobs[fmap[b"digest.h1"]],
                author_pub=raw_blobs[fmap[b"author.pub"]],
                work_sig=raw_blobs[fmap[b"work.sig"]],
                signed_ots=raw_blobs[fmap[b"signed.ots"]],
            )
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
            TreeEntry("040000", "tree", mktree(repo, pid_entries), h_hex.encode("ascii"))
        )
    h1_tree = mktree(repo, h_entries)
    return mktree(repo, [TreeEntry("040000", "tree", h1_tree, b"h1")])


def load_records_map(repo: Repo, treeish: str) -> RecordsMap:
    """Parse and structurally validate top-level `proofs/h1/*/*` and `snapshots/h1/*` trees."""
    root_entries = ls_tree(repo, treeish)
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
    snaps_h1_oid = _expect_single_dir(ls_tree(repo, by_name[b"snapshots"].oid), b"h1", "snapshots/")

    snapshots: dict[str, str] = {}
    for entry in ls_tree(repo, snaps_h1_oid):
        if entry.mode != "040000" or entry.obj_type != "tree":
            raise VerificationError(f"expected snapshot tree under snapshots/h1/: {entry.path!r}")
        snapshots[decode_hex64(entry.path, "snapshots/h1/")] = entry.oid

    if set(snapshots) != set(proofs):
        raise VerificationError("mismatch between proofs/h1/ and snapshots/h1/ digest sets")
    return RecordsMap(snapshots=snapshots, proofs=proofs)


def read_proof_tree(repo: Repo, proof_tree_oid: str) -> ProofMaterials:
    """Read the 4 canonical `100644` proof blobs from a proof directory tree with size caps."""
    by_name: dict[bytes, TreeEntry] = {}
    for entry in ls_tree(repo, proof_tree_oid):
        if entry.mode != "100644" or entry.obj_type != "blob":
            raise VerificationError(
                f"invalid entry in proof directory ({entry.mode} {entry.obj_type}): {entry.path!r}"
            )
        by_name[entry.path] = entry

    if set(by_name) != _PROOF_FILENAMES_BYTES:
        raise VerificationError(
            f"proof directory must contain exact 4 proof files, got {sorted(by_name)!r}"
        )
    max_sizes = {by_name[name].oid: _PROOF_MAX_SIZES_BYTES[name] for name in _PROOF_FILENAMES_BYTES}
    blobs = read_blobs_batch(repo, list(max_sizes), max_sizes=max_sizes)
    return ProofMaterials(
        digest_h1=blobs[by_name[b"digest.h1"].oid],
        author_pub=blobs[by_name[b"author.pub"].oid],
        work_sig=blobs[by_name[b"work.sig"].oid],
        signed_ots=blobs[by_name[b"signed.ots"].oid],
    )


def write_proof_tree(repo: Repo, materials: ProofMaterials) -> str:
    """Store the 4 canonical proof blobs and return their `100644` leaf tree OID."""
    blobs = {
        b"author.pub": materials.author_pub,
        b"digest.h1": materials.digest_h1,
        b"signed.ots": materials.signed_ots,
        b"work.sig": materials.work_sig,
    }
    entries = [
        TreeEntry("100644", "blob", hash_object_write(repo, data), name)
        for name, data in blobs.items()
    ]
    return mktree(repo, entries)


def collect_records_fingerprints(
    repo: Repo,
    treeish: str,
    *,
    only_keys: set[tuple[str, str]] | None = None,
) -> tuple[str, ...]:
    """Collect deduplicated author public key fingerprints present in a records tree (batched)."""
    if only_keys is not None and not only_keys:
        return ()
    proofs_oid = resolve_ref(repo, f"{treeish}:proofs")
    if proofs_oid is None:
        if only_keys:
            raise VerificationError("missing proofs/ tree in records")
        return ()
    pub_oids: list[str] = []
    for entry in ls_tree_recursive(repo, proofs_oid):
        if entry.mode != "100644" or entry.obj_type != "blob":
            continue
        parts = entry.path.split(b"/")
        if len(parts) != 4 or parts[0] != b"h1" or parts[3] != b"author.pub":
            continue
        if only_keys is not None:
            try:
                key = (parts[1].decode("ascii"), parts[2].decode("ascii"))
            except UnicodeDecodeError as exc:
                raise VerificationError(f"non-ASCII proof path under proofs/: {entry.path!r}") from exc
            if key not in only_keys:
                continue
        pub_oids.append(entry.oid)
    if only_keys is not None and len(pub_oids) != len(only_keys):
        raise VerificationError("missing author.pub in one or more proof directories")
    if not pub_oids:
        return ()
    cap = PROOF_MAX_SIZES["author.pub"]
    blobs = read_blobs_batch(repo, pub_oids, max_sizes={oid: cap for oid in pub_oids})
    fps: list[str] = []
    for oid in pub_oids:
        raw_pub = blobs[oid]
        if raw_pub != normalize_public_key(raw_pub):
            raise VerificationError("author.pub must be strictly normalized without comments")
        fp = public_key_fingerprint(raw_pub)
        if fp not in fps:
            fps.append(fp)
    return tuple(fps)


def verify_proof_tree_entry(
    repo: Repo,
    proof_tree_oid: str,
    expected_h: str,
    expected_pid: str,
    *,
    trusted_fps: frozenset[str],
    ots_backend: OtsBackend,
    strict_ots: bool,
) -> tuple[ProofMaterials, int]:
    """Read, verify, and check path-key integrity for a single proof tree entry."""
    materials = read_proof_tree(repo, proof_tree_oid)
    _, verified_h = validate_digest_h1(materials.digest_h1)
    if verified_h != expected_h:
        raise VerificationError(
            f"proof digest {verified_h} does not match directory key {expected_h}"
        )
    computed_pid = compute_proof_id(materials)
    if computed_pid != expected_pid:
        raise VerificationError(
            f"proof-id {computed_pid} does not match directory name {expected_pid}"
        )
    _, _, block_height = verify_proof_materials(
        materials,
        trusted_fps=trusted_fps,
        ots_backend=ots_backend,
        strict_ots=strict_ots,
    )
    return materials, block_height


def select_earliest_proof(
    repo: Repo,
    pid_map: dict[str, str],
    h_hex: str,
    *,
    trusted_fps: frozenset[str],
    ots_backend: OtsBackend,
    strict_ots: bool,
) -> tuple[str, ProofMaterials, int]:
    """Verify trusted proofs for `h_hex` and return `(proof_id, materials, earliest_block_height)`."""
    candidates: list[tuple[int, str, ProofMaterials]] = []
    untrusted_fps: list[str] = []
    for pid in sorted(pid_map):
        try:
            materials, block_height = verify_proof_tree_entry(
                repo,
                pid_map[pid],
                h_hex,
                pid,
                trusted_fps=trusted_fps,
                ots_backend=ots_backend,
                strict_ots=strict_ots,
            )
        except UntrustedKeyError as exc:
            if exc.fingerprint not in untrusted_fps:
                untrusted_fps.append(exc.fingerprint)
            continue
        candidates.append((block_height, pid, materials))

    if not candidates:
        if untrusted_fps:
            fps_str = ", ".join(untrusted_fps)
            raise VerificationError(
                f"no trusted proof found for h1/{h_hex}; "
                f"found untrusted author fingerprint(s): {fps_str}"
            )
        raise VerificationError(f"no formal proof found for h1/{h_hex}")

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
        return empty_tree_oid(repo)
    if set(rmap.snapshots) != set(rmap.proofs):
        raise VerificationError("cannot build records tree with mismatched snapshot/proof keys")

    proofs_tree = build_proofs_subtree(repo, rmap.proofs)
    snap_h_entries = [
        TreeEntry("040000", "tree", rmap.snapshots[h_hex], h_hex.encode("ascii"))
        for h_hex in sorted(rmap.snapshots)
    ]
    snaps_tree = mktree(repo, [TreeEntry("040000", "tree", mktree(repo, snap_h_entries), b"h1")])
    return mktree(
        repo,
        [
            TreeEntry("040000", "tree", proofs_tree, b"proofs"),
            TreeEntry("040000", "tree", snaps_tree, b"snapshots"),
        ],
    )


def validate_normalized_snapshot(
    repo: Repo,
    snap_tree_oid: str,
    expected_hex: str,
) -> None:
    """Validate that a snapshot tree contains only `100644` blobs matching `expected_hex`."""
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

    for h_hex, pid_map in sorted(rmap.proofs.items()):
        for pid, proof_tree_oid in sorted(pid_map.items()):
            verify_proof_tree_entry(
                repo,
                proof_tree_oid,
                h_hex,
                pid,
                trusted_fps=trusted_fps,
                ots_backend=backend,
                strict_ots=strict_ots,
            )
    return rmap


def ensure_records_root(repo: Repo) -> str:
    """Return current `refs/fossils/records` OID, initializing an empty root commit if absent."""
    existing = resolve_ref(repo, RECORDS_REF)
    if existing is not None:
        return existing

    root_commit = commit_tree(repo, empty_tree_oid(repo), [], "fossils: initialize records")
    try:
        update_refs_atomic(repo, [(RECORDS_REF, root_commit, None)])
        return root_commit
    except ConflictError:
        concurrent = resolve_ref(repo, RECORDS_REF)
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
    block_height: int,
) -> tuple[str, str, int]:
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
        return h_hex, proof_id, block_height

    new_commit = commit_tree(
        repo,
        _build_records_tree(repo, merged),
        [old_oid],
        f"fossils: admit proof h1/{h_hex}/{proof_id[:12]}",
    )
    update_refs_atomic(repo, [(RECORDS_REF, new_commit, old_oid)])
    return h_hex, proof_id, block_height


def merge_records_commits(
    repo: Repo,
    local_oid: str,
    remote_oid: str,
    *,
    trusted_fps: frozenset[str],
    ots_backend: OtsBackend | None = None,
    ots_bin: str = "ots",
    strict_ots: bool = True,
    local_map: RecordsMap | None = None,
    remote_map: RecordsMap | None = None,
) -> str:
    """Validate and G-Set merge two `records` commits, enforcing monotonicity and 2-parent merge."""
    local_commit = resolve_commit(repo, local_oid)
    remote_commit = resolve_commit(repo, remote_oid)
    if local_commit is None or remote_commit is None:
        raise VerificationError("cannot resolve records commits for merge")

    if local_commit == remote_commit:
        return local_commit

    l_map = local_map if local_map is not None else load_records_map(repo, local_commit)
    r_map = remote_map if remote_map is not None else load_records_map(repo, remote_commit)
    merged, _ = _merge_rmaps(l_map, r_map)

    if is_ancestor(repo, remote_commit, local_commit):
        if merged != l_map:
            raise VerificationError(
                "local records commit is missing proofs from ancestor remote records "
                "(G-Set violation)"
            )
        return local_commit

    # Fail fast before expensive OTS verification if a fast-forward remote dropped old proofs.
    remote_is_ff = is_ancestor(repo, local_commit, remote_commit)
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
        (h_hex, pid, proof_tree_oid)
        for h_hex, pid_map in sorted(r_map.proofs.items())
        for pid, proof_tree_oid in sorted(pid_map.items())
        if pid not in l_map.proofs.get(h_hex, {})
    ]

    if new_snapshots or new_proofs:
        backend: OtsBackend = ots_backend if ots_backend is not None else CliOtsBackend(ots_bin)
        for h_hex, snap_oid in new_snapshots:
            validate_normalized_snapshot(repo, snap_oid, h_hex)
        for h_hex, pid, proof_tree_oid in new_proofs:
            verify_proof_tree_entry(
                repo,
                proof_tree_oid,
                h_hex,
                pid,
                trusted_fps=trusted_fps,
                ots_backend=backend,
                strict_ots=strict_ots,
            )

    if remote_is_ff:
        return remote_commit

    merged_tree = _build_records_tree(repo, merged)
    return commit_tree(repo, merged_tree, [local_commit, remote_commit], "fossils: merge records")
