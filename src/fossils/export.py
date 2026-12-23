"""Offline proof/work export (`fossils export`) and independent verification (`fossils verify`)."""

from __future__ import annotations

import os
import shutil
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path

from fossils.dirhash import digest_hex, format_h1, hash_directory
from fossils.git import (
    Config,
    ConfigError,
    Repo,
    VerificationError,
    extract_blobs_batch,
    ls_tree_recursive,
    resolve_ref,
)
from fossils.ots import CliOtsBackend, OtsBackend
from fossils.records import (
    PROOF_FILENAMES,
    PROOF_MAX_SIZES,
    RECORDS_REF,
    ProofMaterials,
    load_hash_proofs,
    parse_version_selector,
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
    trusted_fps = trusted_fingerprint_set(repo, config)
    if not trusted_fps:
        raise ConfigError(
            "no trusted fingerprints configured (set fossils.signingKey or "
            "fossils.trustedFingerprint)"
        )

    records_oid = resolve_ref(repo, RECORDS_REF)
    if records_oid is None:
        raise VerificationError("no formal records found in refs/fossils/records")

    _, h_hex = parse_version_selector(repo, version)
    snap_oid = resolve_ref(repo, f"{records_oid}:snapshots/h1/{h_hex}")
    h_proof_oid = resolve_ref(repo, f"{records_oid}:proofs/h1/{h_hex}")
    if snap_oid is None or h_proof_oid is None:
        raise VerificationError(f"no formal proof found for h1/{h_hex}")

    validate_normalized_snapshot(repo, snap_oid, h_hex)
    snap_entries = ls_tree_recursive(repo, snap_oid)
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
        os.chmod(stage_dir, 0o755 & ~_current_umask())
        work_dir = stage_dir / "work"
        work_dir.mkdir()
        extract_blobs_batch(
            repo,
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
            os.replace(stage_dir, dest_resolved)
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


def verify_proof_dir(
    proof_dir: Path,
    *,
    work_dir: Path | None = None,
    trusted_fps: frozenset[str] | None = None,
    ots_backend: OtsBackend | None = None,
) -> VerifyResult:
    """Strictly verify a proof directory and optionally compare a work directory's dirhash."""
    if proof_dir.is_symlink() or not proof_dir.is_dir():
        raise VerificationError(f"proof directory does not exist: {proof_dir}")

    raw_files = {
        fname: _read_bounded_regular_file(proof_dir / fname, PROOF_MAX_SIZES[fname])
        for fname in PROOF_FILENAMES
    }
    materials = ProofMaterials(
        digest_h1=raw_files["digest.h1"],
        author_pub=raw_files["author.pub"],
        work_sig=raw_files["work.sig"],
        signed_ots=raw_files["signed.ots"],
    )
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
