"""`fossils stamp`: local pending timestamp lifecycle and formal proof admission."""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
import secrets
import shutil
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from fossils.dirhash import digest_hex, format_h1, hash_tree
from fossils.git import (
    Config,
    ConfigError,
    ConflictError,
    FossilsError,
    Repo,
    VerificationError,
    resolve_commit,
    resolve_ref,
    update_refs_atomic,
)
from fossils.ots import CliOtsBackend, OtsBackend, PendingOtsError
from fossils.records import (
    PROOF_FILENAMES,
    RECORDS_REF,
    ProofMaterials,
    commit_admitted_proof,
    verify_proof_materials,
)
from fossils.signing import (
    derive_public_key,
    resolve_signing_key_path,
    sign_digest,
    trusted_fingerprint_set,
    verify_signature,
)

PENDING_REF_PREFIX = "refs/fossils/pending/"


@dataclass(frozen=True)
class StampReport:
    """Summary returned by `stamp()`."""

    admitted: tuple[tuple[str, str, int], ...] = ()
    pending_remaining: tuple[str, ...] = ()
    upgrade_errors: tuple[tuple[str, str], ...] = ()
    created_request_id: str | None = None
    reused_proof_hash: str | None = None
    reused_pending_id: str | None = None
    target_digest_hex: str | None = None


def _pending_root(repo: Repo) -> Path:
    return repo.common_dir / "fossils" / "pending"


@contextlib.contextmanager
def _stamp_lock(repo: Repo) -> Iterator[None]:
    """Serialize concurrent `stamp` / `stamp --update` runs within the same repository."""
    lock_path = repo.common_dir / "fossils" / "stamp.lock"
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+", encoding="utf-8") as handle:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def _iter_pending_dirs(repo: Repo) -> list[Path]:
    root = _pending_root(repo)
    if not root.is_dir():
        return []
    return sorted(
        child for child in root.iterdir() if child.is_dir() and not child.name.startswith(".")
    )


def list_pending_ids(repo: Repo) -> tuple[str, ...]:
    """Return sorted local pending request IDs (excluding temporary dot-prefixed directories)."""
    return tuple(child.name for child in _iter_pending_dirs(repo))


def _read_pending_dir(req_dir: Path) -> tuple[dict[str, str], ProofMaterials]:
    meta_path = req_dir / "meta.json"
    if not meta_path.is_file():
        raise VerificationError(f"missing meta.json in pending directory: {req_dir.name}")
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VerificationError(f"invalid meta.json in pending directory: {req_dir.name}") from exc

    if not isinstance(meta, dict):
        raise VerificationError(
            f"invalid meta.json in pending directory {req_dir.name}: expected JSON object"
        )
    cleaned_meta: dict[str, str] = {}
    for key in ("request_id", "commit_oid", "digest_hex"):
        if key in meta:
            val = meta[key]
            if not isinstance(val, str):
                raise VerificationError(
                    f"invalid meta.json field {key!r} in pending directory: {req_dir.name}"
                )
            cleaned_meta[key] = val

    raw: dict[str, bytes] = {}
    for fname in PROOF_FILENAMES:
        fpath = req_dir / fname
        if not fpath.is_file():
            raise VerificationError(f"missing {fname} in pending directory: {req_dir.name}")
        raw[fname] = fpath.read_bytes()

    return cleaned_meta, ProofMaterials(
        digest_h1=raw["digest.h1"],
        author_pub=raw["author.pub"],
        work_sig=raw["work.sig"],
        signed_ots=raw["signed.ots"],
    )


def _cleanup_pending_tombstones(repo: Repo) -> None:
    """Remove leftover dot-prefixed temporary/tombstone directories under pending root."""
    root = _pending_root(repo)
    if not root.is_dir():
        return
    for child in root.iterdir():
        if child.name.startswith(".") and child.is_dir() and not child.is_symlink():
            shutil.rmtree(child, ignore_errors=True)


def _write_bytes_atomic(path: Path, data: bytes) -> None:
    """Atomically replace `path` with `data` via a sibling temp file, fsync, and rename."""
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            prefix=f".{path.name}.tmp-",
            dir=path.parent,
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                tmp_path.unlink()


def _remove_pending_dir(req_dir: Path) -> None:
    """Atomically hide `req_dir` under a dot-prefixed tombstone, then delete the tree."""
    tombstone = req_dir.parent / f".removing-{req_dir.name}-{secrets.token_hex(6)}"
    try:
        os.rename(req_dir, tombstone)
    except FileNotFoundError:
        return
    try:
        shutil.rmtree(tombstone)
    except FileNotFoundError:
        return


def _advance_pending_item(
    repo: Repo,
    req_dir: Path,
    *,
    trusted_fps: frozenset[str],
    backend: OtsBackend,
) -> tuple[tuple[str, str, int] | None, str, str | None]:
    """Try advancing one pending directory; return `(admitted, digest_hex, error_msg)`."""
    request_id = req_dir.name
    try:
        meta, materials = _read_pending_dir(req_dir)
    except (VerificationError, FossilsError, OSError) as exc:
        return None, "", str(exc)

    pending_hex = meta.get("digest_hex", "")
    pending_ref = f"{PENDING_REF_PREFIX}{request_id}"
    resolved_commit = resolve_commit(repo, pending_ref) or resolve_commit(
        repo, meta.get("commit_oid", "")
    )
    if resolved_commit is None:
        return None, pending_hex, "anchored commit missing"

    try:
        upgraded_ots, changed = backend.upgrade(materials.signed_ots)
        candidate = ProofMaterials(
            digest_h1=materials.digest_h1,
            author_pub=materials.author_pub,
            work_sig=materials.work_sig,
            signed_ots=upgraded_ots,
        )
        # Offline structure precheck: validate before persisting and fail fast on pending receipts.
        pending_exc: PendingOtsError | None = None
        try:
            backend.inspect_structure(
                candidate.signed_ots,
                expected_signed_sha256=hashlib.sha256(candidate.signed_bytes).digest(),
            )
        except PendingOtsError as exc:
            pending_exc = exc

        if changed:
            _write_bytes_atomic(req_dir / "signed.ots", upgraded_ots)

        if pending_exc is not None:
            raise pending_exc

        h_hex, proof_id, block_height = verify_proof_materials(
            candidate,
            trusted_fps=trusted_fps,
            ots_backend=backend,
            strict_ots=True,
        )
        admitted_entry = commit_admitted_proof(
            repo,
            commit_oid=resolved_commit,
            materials=candidate,
            h_hex=h_hex,
            proof_id=proof_id,
            block_height=block_height,
        )
    except PendingOtsError:
        return None, pending_hex, None
    except ConflictError:
        raise
    except (VerificationError, FossilsError, OSError) as exc:
        return None, pending_hex, str(exc)

    _remove_pending_dir(req_dir)
    if not req_dir.exists():
        ref_oid = resolve_ref(repo, pending_ref)
        if ref_oid is not None:
            with contextlib.suppress(FossilsError):
                update_refs_atomic(repo, [(pending_ref, None, ref_oid)])
    return admitted_entry, pending_hex, None


def stamp(
    repo: Repo,
    config: Config,
    *,
    target: str | None = None,
    update_only: bool = False,
    ots_backend: OtsBackend | None = None,
) -> StampReport:
    """Advance existing pending requests and optionally create a new timestamp request."""
    with _stamp_lock(repo):
        return _stamp_locked(
            repo,
            config,
            target=target,
            update_only=update_only,
            ots_backend=ots_backend,
        )


def _stamp_locked(
    repo: Repo,
    config: Config,
    *,
    target: str | None,
    update_only: bool,
    ots_backend: OtsBackend | None,
) -> StampReport:
    backend: OtsBackend = ots_backend if ots_backend is not None else CliOtsBackend(config.ots_bin)

    _cleanup_pending_tombstones(repo)

    admitted: list[tuple[str, str, int]] = []
    pending_remaining: list[str] = []
    upgrade_errors: list[tuple[str, str]] = []
    pending_hashes: dict[str, str] = {}

    pending_dirs = _iter_pending_dirs(repo)
    if pending_dirs:
        trusted_fps = trusted_fingerprint_set(repo, config)
        if not trusted_fps:
            raise ConfigError(
                "no trusted fingerprints configured (set fossils.signingKey or "
                "fossils.trustedFingerprint)"
            )
        for req_dir in pending_dirs:
            entry, pending_hex, err_msg = _advance_pending_item(
                repo, req_dir, trusted_fps=trusted_fps, backend=backend
            )
            if entry is not None:
                admitted.append(entry)
                continue
            pending_remaining.append(req_dir.name)
            if pending_hex:
                pending_hashes[pending_hex] = req_dir.name
            if err_msg is not None:
                upgrade_errors.append((req_dir.name, err_msg))

    if update_only:
        return StampReport(
            admitted=tuple(admitted),
            pending_remaining=tuple(pending_remaining),
            upgrade_errors=tuple(upgrade_errors),
        )

    rev = target if target is not None else "HEAD"
    commit_oid = resolve_commit(repo, rev)
    if commit_oid is None:
        raise ConfigError(f"cannot resolve commit: {rev!r}")

    raw_digest = hash_tree(repo, commit_oid)
    digest_h1 = format_h1(raw_digest)
    h_hex = digest_hex(raw_digest)

    records_oid = resolve_ref(repo, RECORDS_REF)
    if records_oid is not None and resolve_ref(repo, f"{records_oid}:proofs/h1/{h_hex}") is not None:
        return StampReport(
            admitted=tuple(admitted),
            pending_remaining=tuple(pending_remaining),
            upgrade_errors=tuple(upgrade_errors),
            reused_proof_hash=h_hex,
            target_digest_hex=h_hex,
        )

    if h_hex in pending_hashes:
        return StampReport(
            admitted=tuple(admitted),
            pending_remaining=tuple(pending_remaining),
            upgrade_errors=tuple(upgrade_errors),
            reused_pending_id=pending_hashes[h_hex],
            target_digest_hex=h_hex,
        )

    if config.signing_key is None:
        raise ConfigError("fossils.signingKey is not configured")
    signing_key_path = resolve_signing_key_path(repo, config.signing_key)
    author_pub = derive_public_key(signing_key_path)

    request_id = f"{h_hex[:16]}-{secrets.token_hex(6)}"
    pending_ref = f"{PENDING_REF_PREFIX}{request_id}"
    update_refs_atomic(repo, [(pending_ref, commit_oid, None)])

    stage_dir: Path | None = None
    try:
        work_sig = sign_digest(digest_h1, signing_key_path)
        verify_signature(digest_h1, author_pub, work_sig)
        signed_ots = backend.stamp(digest_h1 + work_sig)

        pending_root = _pending_root(repo)
        pending_root.mkdir(parents=True, exist_ok=True)
        stage_dir = Path(tempfile.mkdtemp(prefix=".tmp-", dir=pending_root))
        meta_obj = {"request_id": request_id, "commit_oid": commit_oid, "digest_hex": h_hex}
        (stage_dir / "meta.json").write_text(
            json.dumps(meta_obj, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        (stage_dir / "digest.h1").write_bytes(digest_h1)
        (stage_dir / "author.pub").write_bytes(author_pub)
        (stage_dir / "work.sig").write_bytes(work_sig)
        (stage_dir / "signed.ots").write_bytes(signed_ots)

        os.replace(stage_dir, pending_root / request_id)
        stage_dir = None
    except BaseException:
        if stage_dir is not None and stage_dir.exists():
            shutil.rmtree(stage_dir, ignore_errors=True)
        ref_oid = resolve_ref(repo, pending_ref)
        if ref_oid is not None:
            with contextlib.suppress(FossilsError):
                update_refs_atomic(repo, [(pending_ref, None, ref_oid)])
        raise

    pending_remaining.append(request_id)
    return StampReport(
        admitted=tuple(admitted),
        pending_remaining=tuple(pending_remaining),
        upgrade_errors=tuple(upgrade_errors),
        created_request_id=request_id,
        target_digest_hex=h_hex,
    )
