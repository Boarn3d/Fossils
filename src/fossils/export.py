"""Offline proof/work export (`fossils export`) and independent verification (`fossils verify`)."""

from __future__ import annotations

import contextlib
import hashlib
import os
import tempfile
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

from fossils.config import Config
from fossils.git import ConfigError, Repo, VerificationError, rmtree_force
from fossils.merkle import (
    DIGEST_FILENAME,
    DIGEST_SCHEME,
    INCLUSION_FILENAME,
    INCLUSION_MAX_BYTES,
    InclusionProof,
    build_inclusion_proof,
    build_merkle_tree,
    digest_hex,
    encode_inclusion_json,
    format_merkle_v1,
    hash_regular_file,
    merkle_from_directory,
    open_regular_file,
    parse_inclusion_json,
    scan_directory_files,
    select_snapshot_indices,
    verify_inclusion_proof,
)
from fossils.ots import OtsBackend, build_ots_backend
from fossils.records import (
    RECORDS_REF,
    ProofMaterials,
    parse_version_selector,
    read_bounded_regular_file,
    read_proof_dir,
    select_earliest_proof,
    validate_normalized_snapshot,
    verify_proof_materials,
)
from fossils.signing import public_key_fingerprint, trusted_fingerprint_set
from fossils.templates import VERIFY_MD


@dataclass(frozen=True)
class ExportResult:
    """Summary returned by `export_proof()` and `export_proof_from_dir()`."""

    dest: Path
    digest_hex: str
    proof_id: str
    block_height: int
    file_count: int
    total_files: int
    selective: bool = False


@dataclass(frozen=True)
class VerifyResult:
    """Summary returned by `verify_proof_dir()`."""

    digest_hex: str
    proof_id: str
    author_fingerprint: str
    block_height: int
    work_verified: bool
    work_mode: str | None = None
    verified_files: int = 0
    total_files: int = 0
    matched_path: str | None = None
    block_time: int | None = None
    verified_by: str | None = None


def _current_umask() -> int:
    mask = os.umask(0o077)
    os.umask(mask)
    return mask


def _write_file(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


class _ExportStage:
    """Scoped atomic staging directory for evidence export with automatic rollback on exit."""

    def __init__(self, dest: Path, dest_resolved: Path, stage_dir: Path) -> None:
        self.dest = dest
        self.dest_resolved = dest_resolved
        self.stage_dir = stage_dir
        self.work_dir = stage_dir / "work"
        self.work_dir.mkdir()
        self._committed = False

    @classmethod
    @contextlib.contextmanager
    def open(cls, dest: Path) -> Iterator[_ExportStage]:
        dest_resolved = dest.resolve()
        if dest.exists() or dest.is_symlink():
            if dest.is_symlink() or not dest.is_dir() or any(dest.iterdir()):
                raise ConfigError(
                    f"export destination must not exist or must be an empty directory: {dest}"
                )
        dest_resolved.parent.mkdir(parents=True, exist_ok=True)
        stage_dir = Path(tempfile.mkdtemp(prefix=".fossils-export-", dir=dest_resolved.parent))
        if os.name == "posix":
            stage_dir.chmod(0o755 & ~_current_umask())
        stage = cls(dest, dest_resolved, stage_dir)
        try:
            yield stage
        finally:
            if not stage._committed:
                rmtree_force(stage.stage_dir, ignore_errors=True)

    def commit(self, materials: ProofMaterials, inclusion_bytes: bytes | None) -> None:
        """Write `proof/` and `VERIFY.md`, then atomically replace `dest`."""
        if self._committed:
            raise RuntimeError("export stage already committed")
        proof_dir = self.stage_dir / "proof"
        proof_dir.mkdir()
        _write_file(proof_dir / DIGEST_FILENAME, materials.digest_merkle_v1)
        _write_file(proof_dir / "author.pub", materials.author_pub)
        _write_file(proof_dir / "work.sig", materials.work_sig)
        _write_file(proof_dir / "signed.ots", materials.signed_ots)
        if inclusion_bytes is not None:
            _write_file(proof_dir / INCLUSION_FILENAME, inclusion_bytes)
        _write_file(self.stage_dir / "VERIFY.md", VERIFY_MD.encode("utf-8"))

        try:
            self.stage_dir.replace(self.dest_resolved)
        except PermissionError as exc:
            # Windows refuses replacing an existing (even empty) directory via MoveFileExW.
            # `rmdir()` still fails closed if another writer populated `dest` concurrently.
            if self.dest_resolved.is_dir() and not self.dest_resolved.is_symlink():
                removed_dest = False
                try:
                    self.dest_resolved.rmdir()
                    removed_dest = True
                    self.stage_dir.replace(self.dest_resolved)
                except OSError as retry_exc:
                    if removed_dest and not self.dest_resolved.exists():
                        with contextlib.suppress(OSError):
                            self.dest_resolved.mkdir(exist_ok=True)
                    raise ConfigError(
                        f"export destination became non-empty or unavailable: {self.dest} ({retry_exc})"
                    ) from retry_exc
            else:
                raise ConfigError(
                    f"export destination became non-empty or unavailable: {self.dest} ({exc})"
                ) from exc
        except OSError as exc:
            raise ConfigError(
                f"export destination became non-empty or unavailable: {self.dest} ({exc})"
            ) from exc
        self._committed = True


def export_proof(
    repo: Repo,
    config: Config,
    *,
    version: str,
    dest: Path,
    only: Sequence[str] = (),
    signer: str | None = None,
    ots_backend: OtsBackend | None = None,
) -> ExportResult:
    """Offline-verify a formal record and atomically export `work/`, `proof/`, and `VERIFY.md`."""
    signer_fp: str | None = None
    if signer is not None:
        signer_fp = signer.strip()
        if not signer_fp:
            raise ConfigError("--signer must be a non-empty fingerprint (e.g. SHA256:...)")
    backend: OtsBackend = ots_backend if ots_backend is not None else build_ots_backend(config)
    trusted_fps = trusted_fingerprint_set(repo, config, require_non_empty=True)

    records_oid = repo.resolve_ref(RECORDS_REF)
    if records_oid is None:
        raise VerificationError("no formal records found in refs/fossils/records")

    m_hex = parse_version_selector(repo, version)
    snap_oid = repo.resolve_ref(f"{records_oid}:snapshots/{DIGEST_SCHEME}/{m_hex}")
    m_proof_oid = repo.resolve_ref(f"{records_oid}:proofs/{DIGEST_SCHEME}/{m_hex}")
    if snap_oid is None or m_proof_oid is None:
        raise VerificationError(f"no formal proof found for {DIGEST_SCHEME}/{m_hex}")

    tree = validate_normalized_snapshot(repo, snap_oid, m_hex)
    snap_entries = repo.ls_tree_recursive(snap_oid)
    selected_pid, selected_materials, selected_height = select_earliest_proof(
        repo,
        m_proof_oid,
        m_hex,
        trusted_fps=trusted_fps,
        ots_backend=backend,
        strict_ots=False,
        signer_fp=signer_fp,
    )

    inclusion_bytes: bytes | None = None
    total_files = len(snap_entries)
    if only:
        indices = select_snapshot_indices([leaf.path for leaf in tree.leaves], only)
        inclusion_bytes = encode_inclusion_json(build_inclusion_proof(tree, indices))
        selected_paths = {tree.leaves[idx].path for idx in indices}
        export_entries = [entry for entry in snap_entries if entry.path in selected_paths]
    else:
        export_entries = snap_entries

    with _ExportStage.open(dest) as stage:
        repo.extract_blobs_batch(
            [(entry.oid, stage.work_dir / entry.path.decode("utf-8")) for entry in export_entries],
        )
        stage.commit(selected_materials, inclusion_bytes)

    return ExportResult(
        dest=dest,
        digest_hex=m_hex,
        proof_id=selected_pid,
        block_height=selected_height,
        file_count=len(export_entries),
        total_files=total_files,
        selective=bool(only),
    )


def _copy_and_verify_file(
    src_path: Path,
    dst_path: Path,
    rel_bytes: bytes,
    expected_sha256: bytes,
) -> None:
    digest = hashlib.sha256()
    with open_regular_file(src_path, rel_bytes) as src_handle:
        dst_path.parent.mkdir(parents=True, exist_ok=True)
        with dst_path.open("wb") as dst_handle:
            while chunk := src_handle.read(65536):
                digest.update(chunk)
                dst_handle.write(chunk)
    if digest.digest() != expected_sha256:
        raise VerificationError(
            f"source file changed during export: {rel_bytes.decode('utf-8', errors='replace')!r}"
        )


def export_proof_from_dir(
    *,
    work_dir: Path,
    proof_dir: Path,
    dest: Path,
    only: Sequence[str] = (),
    ots_backend: OtsBackend | None = None,
) -> ExportResult:
    """Export full or selective evidence directly from an unencrypted directory + proof folder."""
    materials = read_proof_dir(proof_dir)
    backend: OtsBackend = ots_backend if ots_backend is not None else build_ots_backend()
    m_hex, proof_id, ots_res = verify_proof_materials(
        materials,
        trusted_fps=None,
        ots_backend=backend,
        strict_ots=False,
    )
    block_height = ots_res.block_height

    scanned = scan_directory_files(work_dir)
    tree = build_merkle_tree(
        [(rel_bytes, hash_regular_file(src_path, rel_bytes)) for rel_bytes, src_path in scanned]
    )
    if format_merkle_v1(tree.root) != materials.digest_merkle_v1:
        raise VerificationError(
            f"work directory digest mismatch: expected {DIGEST_SCHEME}/{m_hex}, "
            f"got {DIGEST_SCHEME}/{digest_hex(tree.root)}"
        )

    total_files = len(tree.leaves)
    inclusion_bytes: bytes | None = None
    if only:
        indices = select_snapshot_indices([leaf.path for leaf in tree.leaves], only)
        inclusion_bytes = encode_inclusion_json(build_inclusion_proof(tree, indices))
        export_items = [(scanned[idx][0], scanned[idx][1], tree.leaves[idx].file_sha256) for idx in indices]
    else:
        export_items = [
            (rel_bytes, src_path, leaf.file_sha256)
            for (rel_bytes, src_path), leaf in zip(scanned, tree.leaves, strict=True)
        ]

    with _ExportStage.open(dest) as stage:
        for rel_bytes, src_path, expected_sha in export_items:
            _copy_and_verify_file(
                src_path,
                stage.work_dir / rel_bytes.decode("utf-8"),
                rel_bytes,
                expected_sha,
            )
        stage.commit(materials, inclusion_bytes)

    return ExportResult(
        dest=dest,
        digest_hex=m_hex,
        proof_id=proof_id,
        block_height=block_height,
        file_count=len(export_items),
        total_files=total_files,
        selective=bool(only),
    )


def _read_optional_inclusion(proof_dir: Path, expected_digest: bytes) -> InclusionProof | None:
    inc_path = proof_dir / INCLUSION_FILENAME
    if not inc_path.exists() and not inc_path.is_symlink():
        return None
    raw = read_bounded_regular_file(inc_path, INCLUSION_MAX_BYTES)
    return parse_inclusion_json(raw, expected_digest=expected_digest)


def verify_proof_dir(
    proof_dir: Path,
    *,
    work_dir: Path | None = None,
    trusted_fps: frozenset[str] | None = None,
    ots_backend: OtsBackend | None = None,
) -> VerifyResult:
    """Strictly verify a proof directory and optionally verify full or selectively disclosed work."""
    materials = read_proof_dir(proof_dir)
    backend: OtsBackend = ots_backend if ots_backend is not None else build_ots_backend()
    m_hex, proof_id, ots_res = verify_proof_materials(
        materials,
        trusted_fps=trusted_fps,
        ots_backend=backend,
        strict_ots=True,
    )
    block_height = ots_res.block_height
    inclusion = _read_optional_inclusion(proof_dir, materials.digest_merkle_v1)

    if work_dir is None:
        return VerifyResult(
            digest_hex=m_hex,
            proof_id=proof_id,
            author_fingerprint=public_key_fingerprint(materials.author_pub),
            block_height=block_height,
            work_verified=False,
            block_time=ots_res.block_time,
            verified_by=ots_res.verified_by,
        )

    if inclusion is None:
        tree = merkle_from_directory(work_dir)
        if format_merkle_v1(tree.root) != materials.digest_merkle_v1:
            raise VerificationError(
                f"work directory digest mismatch: expected {DIGEST_SCHEME}/{m_hex}, "
                f"got {DIGEST_SCHEME}/{digest_hex(tree.root)}"
            )
        return VerifyResult(
            digest_hex=m_hex,
            proof_id=proof_id,
            author_fingerprint=public_key_fingerprint(materials.author_pub),
            block_height=block_height,
            work_verified=True,
            work_mode="full",
            verified_files=len(tree.leaves),
            total_files=len(tree.leaves),
            block_time=ots_res.block_time,
            verified_by=ots_res.verified_by,
        )

    expected_root = bytes.fromhex(m_hex)
    if work_dir.is_symlink():
        raise VerificationError(f"symlink not allowed: {work_dir}")

    if work_dir.is_dir():
        disk_files = scan_directory_files(work_dir)
        disk_map = dict(disk_files)
        expected_paths = {entry.path for entry in inclusion.files}
        missing = sorted(expected_paths - set(disk_map))
        if missing:
            names = ", ".join(p.decode("utf-8", errors="replace") for p in missing)
            raise VerificationError(f"missing disclosed file(s) in work directory: {names}")
        extra = sorted(set(disk_map) - expected_paths)
        if extra:
            names = ", ".join(p.decode("utf-8", errors="replace") for p in extra)
            raise VerificationError(f"unexpected unverified file(s) in work directory: {names}")

        for entry in inclusion.files:
            file_sha = hash_regular_file(disk_map[entry.path], entry.path)
            verify_inclusion_proof(
                entry.path,
                file_sha,
                index=entry.index,
                tree_size=inclusion.tree_size,
                audit_path=entry.audit_path,
                expected_root=expected_root,
            )
        return VerifyResult(
            digest_hex=m_hex,
            proof_id=proof_id,
            author_fingerprint=public_key_fingerprint(materials.author_pub),
            block_height=block_height,
            work_verified=True,
            work_mode="selective",
            verified_files=len(inclusion.files),
            total_files=inclusion.tree_size,
            block_time=ots_res.block_time,
            verified_by=ots_res.verified_by,
        )

    if work_dir.is_file():
        if len(inclusion.files) != 1:
            raise VerificationError(
                f"inclusion proof covers {len(inclusion.files)} files; "
                "pass a directory containing all disclosed files"
            )
        entry = inclusion.files[0]
        file_sha = hash_regular_file(work_dir, entry.path)
        verify_inclusion_proof(
            entry.path,
            file_sha,
            index=entry.index,
            tree_size=inclusion.tree_size,
            audit_path=entry.audit_path,
            expected_root=expected_root,
        )
        return VerifyResult(
            digest_hex=m_hex,
            proof_id=proof_id,
            author_fingerprint=public_key_fingerprint(materials.author_pub),
            block_height=block_height,
            work_verified=True,
            work_mode="selective",
            verified_files=1,
            total_files=inclusion.tree_size,
            matched_path=entry.path.decode("utf-8"),
            block_time=ots_res.block_time,
            verified_by=ots_res.verified_by,
        )

    raise VerificationError(f"expected directory or regular file: {work_dir}")
