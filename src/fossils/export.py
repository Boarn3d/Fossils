"""Offline proof/work export (`fossils export`) and independent verification (`fossils verify`)."""

from __future__ import annotations

import os
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path

from fossils.config import Config
from fossils.dirhash import digest_hex, format_h1, hash_directory
from fossils.git import ConfigError, Repo, VerificationError
from fossils.ots import CliOtsBackend, OtsBackend
from fossils.records import (
    RECORDS_REF,
    load_hash_proofs,
    parse_version_selector,
    read_proof_dir,
    select_earliest_proof,
    validate_normalized_snapshot,
    verify_proof_materials,
)
from fossils.signing import public_key_fingerprint, trusted_fingerprint_set
from fossils.templates import VERIFY_MD


@dataclass(frozen=True)
class ExportResult:
    """Summary returned by `export_proof()`."""

    dest: Path
    digest_hex: str
    proof_id: str
    block_height: int
    file_count: int


@dataclass(frozen=True)
class VerifyResult:
    """Summary returned by `verify_proof_dir()`."""

    digest_hex: str
    proof_id: str
    author_fingerprint: str
    block_height: int
    work_verified: bool


def _current_umask() -> int:
    mask = os.umask(0o077)
    os.umask(mask)
    return mask


def _write_file(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def export_proof(
    repo: Repo,
    config: Config,
    *,
    version: str,
    dest: Path,
    ots_backend: OtsBackend | None = None,
) -> ExportResult:
    """Offline-verify a formal record and atomically export `work/`, `proof/`, and `VERIFY.md`."""
    backend: OtsBackend = ots_backend if ots_backend is not None else CliOtsBackend(config.ots_bin)
    trusted_fps = trusted_fingerprint_set(repo, config, require_non_empty=True)

    records_oid = repo.resolve_ref(RECORDS_REF)
    if records_oid is None:
        raise VerificationError("no formal records found in refs/fossils/records")

    h_hex = parse_version_selector(repo, version)
    snap_oid = repo.resolve_ref(f"{records_oid}:snapshots/h1/{h_hex}")
    h_proof_oid = repo.resolve_ref(f"{records_oid}:proofs/h1/{h_hex}")
    if snap_oid is None or h_proof_oid is None:
        raise VerificationError(f"no formal proof found for h1/{h_hex}")

    validate_normalized_snapshot(repo, snap_oid, h_hex)
    snap_entries = repo.ls_tree_recursive(snap_oid)
    pid_map = load_hash_proofs(repo, h_proof_oid, h_hex)
    selected_pid, selected_materials, selected_height = select_earliest_proof(
        repo,
        pid_map,
        h_hex,
        trusted_fps=trusted_fps,
        ots_backend=backend,
        strict_ots=False,
    )

    dest_resolved = dest.resolve()
    if dest.exists() or dest.is_symlink():
        if dest.is_symlink() or not dest.is_dir() or any(dest.iterdir()):
            raise ConfigError(
                f"export destination must not exist or must be an empty directory: {dest}"
            )

    dest_resolved.parent.mkdir(parents=True, exist_ok=True)
    stage_dir = Path(tempfile.mkdtemp(prefix=".fossils-export-", dir=dest_resolved.parent))
    try:
        stage_dir.chmod(0o755 & ~_current_umask())
        work_dir = stage_dir / "work"
        work_dir.mkdir()
        repo.extract_blobs_batch(
            [(entry.oid, work_dir / entry.path.decode("utf-8")) for entry in snap_entries],
        )

        proof_dir = stage_dir / "proof"
        proof_dir.mkdir()
        _write_file(proof_dir / "digest.h1", selected_materials.digest_h1)
        _write_file(proof_dir / "author.pub", selected_materials.author_pub)
        _write_file(proof_dir / "work.sig", selected_materials.work_sig)
        _write_file(proof_dir / "signed.ots", selected_materials.signed_ots)
        _write_file(stage_dir / "VERIFY.md", VERIFY_MD.encode("utf-8"))

        try:
            stage_dir.replace(dest_resolved)
        except OSError as exc:
            raise ConfigError(
                f"export destination became non-empty or unavailable: {dest} ({exc})"
            ) from exc
    except BaseException:
        shutil.rmtree(stage_dir, ignore_errors=True)
        raise

    return ExportResult(
        dest=dest,
        digest_hex=h_hex,
        proof_id=selected_pid,
        block_height=selected_height,
        file_count=len(snap_entries),
    )


def verify_proof_dir(
    proof_dir: Path,
    *,
    work_dir: Path | None = None,
    trusted_fps: frozenset[str] | None = None,
    ots_backend: OtsBackend | None = None,
) -> VerifyResult:
    """Strictly verify a proof directory and optionally compare a work directory's dirhash."""
    materials = read_proof_dir(proof_dir)
    backend: OtsBackend = ots_backend if ots_backend is not None else CliOtsBackend()
    h_hex, proof_id, block_height = verify_proof_materials(
        materials,
        trusted_fps=trusted_fps,
        ots_backend=backend,
        strict_ots=True,
    )

    work_verified = False
    if work_dir is not None:
        actual_raw = hash_directory(work_dir)
        if format_h1(actual_raw) != materials.digest_h1:
            raise VerificationError(
                f"work directory digest mismatch: expected h1/{h_hex}, "
                f"got h1/{digest_hex(actual_raw)}"
            )
        work_verified = True

    return VerifyResult(
        digest_hex=h_hex,
        proof_id=proof_id,
        author_fingerprint=public_key_fingerprint(materials.author_pub),
        block_height=block_height,
        work_verified=work_verified,
    )
