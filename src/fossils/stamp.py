"""`fossils stamp`: local pending timestamp lifecycle and formal proof admission."""

from __future__ import annotations

import contextlib
import hashlib
import json
import secrets
import tempfile
from dataclasses import dataclass
from pathlib import Path

from fossils.config import Config
from fossils.merkle import (
    DIGEST_FILENAME,
    DIGEST_SCHEME,
    digest_hex,
    format_merkle_v1,
    merkle_from_tree,
)
from fossils.git import (
    ConfigError,
    ConflictError,
    FossilsError,
    Repo,
    VerificationError,
    WorkRepo,
    rmtree_force,
)
from fossils.ots import (
    OtsBackend,
    PendingOtsError,
    build_ots_backend,
    parse_ots_proof,
)
from fossils.records import (
    PROOF_MAX_SIZES,
    RECORDS_REF,
    ProofMaterials,
    collect_tree_fingerprints,
    commit_admitted_proof,
    read_bounded_regular_file,
    read_proof_dir,
    validate_digest_merkle_v1,
    verify_proof_materials,
)
from fossils.signing import (
    derive_public_key,
    normalize_public_key,
    public_key_fingerprint,
    resolve_signing_key_path,
    sign_digest,
    trusted_fingerprint_set,
    verify_signature,
)

PENDING_REF_PREFIX = "refs/fossils/pending/"
PENDING_EXIT_CODE = 5
_PENDING_META_MAX_BYTES = 16 * 1024


@dataclass(frozen=True)
class UpgradeError:
    """One failed pending receipt upgrade attempt."""

    request_id: str
    message: str
    exit_code: int


@dataclass(frozen=True)
class StampReport:
    """Summary returned by `stamp()`."""

    admitted: tuple[tuple[str, str, int], ...] = ()
    pending_remaining: tuple[str, ...] = ()
    upgrade_errors: tuple[UpgradeError, ...] = ()
    created_request_id: str | None = None
    reused_proof_hash: str | None = None
    reused_pending_id: str | None = None
    target_digest_hex: str | None = None
    target_commit_oid: str | None = None

    def strict_update_exit_code(self) -> int:
        """Return the strict CLI exit code for a `stamp --update` run."""
        if any(err.exit_code == VerificationError.exit_code for err in self.upgrade_errors):
            return VerificationError.exit_code
        if any(err.exit_code == ConfigError.exit_code for err in self.upgrade_errors):
            return ConfigError.exit_code
        if self.upgrade_errors:
            return FossilsError.exit_code
        if self.pending_remaining:
            return PENDING_EXIT_CODE
        return 0


@dataclass(frozen=True)
class PendingSummary:
    """Read-only summary of one local pending entry for status and offline search."""

    request_id: str
    digest_hex: str | None
    commit_oid: str | None
    unreadable: bool = False
    signer_fingerprint: str | None = None


def _pending_root(repo: Repo) -> Path:
    return repo.common_dir / "fossils" / "pending"


def format_pending_source(repo: Repo, request_id: str) -> str:
    """Format a display path for a local pending directory (worktree-safe)."""
    path = _pending_root(repo) / request_id
    try:
        return path.relative_to(repo.toplevel).as_posix()
    except ValueError:
        return str(path)


def _read_pending_signer_fingerprint(req_dir: Path) -> str | None:
    pub_path = req_dir / "author.pub"
    if not pub_path.is_file() or pub_path.is_symlink():
        return None
    with contextlib.suppress(FossilsError, OSError):
        return public_key_fingerprint(
            read_bounded_regular_file(pub_path, PROOF_MAX_SIZES["author.pub"])
        )
    return None


def _iter_pending_dirs(repo: Repo) -> list[Path]:
    root = _pending_root(repo)
    if root.is_symlink():
        raise VerificationError(f"pending directory must not be a symlink: {root}")
    if not root.is_dir():
        return []
    return sorted(
        child
        for child in root.iterdir()
        if not child.name.startswith(".") and (child.is_symlink() or child.is_dir())
    )


def list_pending_ids(repo: Repo) -> tuple[str, ...]:
    """Return sorted local pending request IDs (excluding temporary dot-prefixed directories)."""
    return tuple(child.name for child in _iter_pending_dirs(repo))


def list_pending_entries(repo: Repo) -> tuple[PendingSummary, ...]:
    """Return read-only summaries for local pending directories without failing on bad items."""
    try:
        pending_dirs = _iter_pending_dirs(repo)
    except VerificationError:
        return ()
    if not pending_dirs:
        return ()
    pending_refs = repo.list_commit_refs(PENDING_REF_PREFIX)
    entries: list[PendingSummary] = []
    for req_dir in pending_dirs:
        req_id = req_dir.name
        ref_commit = pending_refs.get(f"{PENDING_REF_PREFIX}{req_id}")
        try:
            if req_dir.is_symlink():
                raise VerificationError(f"pending directory must not be a symlink: {req_id}")
            raw_meta = read_bounded_regular_file(
                req_dir / "meta.json", _PENDING_META_MAX_BYTES
            ).decode("utf-8")
            meta = json.loads(raw_meta)
            if not isinstance(meta, dict):
                raise ValueError("not a JSON object")
            raw_digest = meta.get("digest_hex")
            raw_commit = meta.get("commit_oid")
            entries.append(
                PendingSummary(
                    request_id=req_id,
                    digest_hex=raw_digest if isinstance(raw_digest, str) and raw_digest else None,
                    commit_oid=ref_commit
                    or (raw_commit if isinstance(raw_commit, str) and raw_commit else None),
                    unreadable=False,
                    signer_fingerprint=_read_pending_signer_fingerprint(req_dir),
                )
            )
        except (FossilsError, OSError, UnicodeDecodeError, ValueError):
            entries.append(
                PendingSummary(
                    request_id=req_id,
                    digest_hex=None,
                    commit_oid=ref_commit,
                    unreadable=True,
                )
            )
    return tuple(entries)


def audit_pending_items(repo: Repo) -> tuple[int, tuple[tuple[str, str], ...]]:
    """Read-only integrity check of local `.git/fossils/pending/` items."""
    pending_dirs = _iter_pending_dirs(repo)
    if not pending_dirs:
        return 0, ()
    pending_refs = repo.list_commit_refs(PENDING_REF_PREFIX)
    healthy = 0
    errors: list[tuple[str, str]] = []
    for req_dir in pending_dirs:
        req_id = req_dir.name
        try:
            meta, materials = _read_pending_dir(req_dir)
            m_hex = validate_digest_merkle_v1(materials.digest_merkle_v1)
            meta_hex = meta.get("digest_hex")
            if meta_hex is not None and meta_hex != m_hex:
                raise VerificationError(
                    f"meta.json digest_hex {meta_hex} does not match {DIGEST_FILENAME} {m_hex}"
                )
            if materials.author_pub != normalize_public_key(materials.author_pub):
                raise VerificationError("author.pub must be strictly normalized without comments")
            verify_signature(materials.digest_merkle_v1, materials.author_pub, materials.work_sig)
            ots_tree = parse_ots_proof(
                materials.signed_ots,
                expected_signed_sha256=hashlib.sha256(materials.signed_bytes).digest(),
            )
            if not ots_tree.iter_pending_nodes() and not ots_tree.bitcoin_attestations():
                raise VerificationError("OTS proof contains no pending or Bitcoin attestations")
            pending_ref = f"{PENDING_REF_PREFIX}{req_id}"
            if (
                pending_ref not in pending_refs
                and repo.resolve_commit(meta.get("commit_oid", "")) is None
            ):
                raise VerificationError("anchored commit missing")
            healthy += 1
        except (FossilsError, OSError) as exc:
            errors.append((req_id, str(exc)))
    return healthy, tuple(errors)


def _read_pending_dir(req_dir: Path) -> tuple[dict[str, str], ProofMaterials]:
    if req_dir.is_symlink():
        raise VerificationError(f"pending directory must not be a symlink: {req_dir.name}")
    if not req_dir.is_dir():
        raise VerificationError(f"pending directory does not exist: {req_dir.name}")
    meta_path = req_dir / "meta.json"
    raw_meta = read_bounded_regular_file(meta_path, _PENDING_META_MAX_BYTES)
    try:
        meta = json.loads(raw_meta.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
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

    return cleaned_meta, read_proof_dir(req_dir)


def _advance_pending_item(
    repo: Repo,
    req_dir: Path,
    *,
    trusted_fps: frozenset[str],
    backend: OtsBackend,
) -> tuple[tuple[str, str, int] | None, str, str, UpgradeError | None]:
    """Try advancing one pending directory; return `(admitted, digest_hex, signer_fp, error)`."""
    request_id = req_dir.name
    try:
        meta, materials = _read_pending_dir(req_dir)
    except (FossilsError, OSError) as exc:
        code = exc.exit_code if isinstance(exc, FossilsError) else FossilsError.exit_code
        return None, "", "", UpgradeError(request_id, str(exc), code)

    pending_hex = meta.get("digest_hex", "")
    pending_fp = ""
    with contextlib.suppress(VerificationError):
        pending_fp = public_key_fingerprint(materials.author_pub)
    pending_ref = f"{PENDING_REF_PREFIX}{request_id}"
    resolved_commit = repo.resolve_commit(pending_ref) or repo.resolve_commit(
        meta.get("commit_oid", "")
    )
    if resolved_commit is None:
        return (
            None,
            pending_hex,
            pending_fp,
            UpgradeError(request_id, "anchored commit missing", VerificationError.exit_code),
        )

    try:
        upgraded_ots = backend.upgrade(materials.signed_ots)
        candidate = ProofMaterials(
            digest_merkle_v1=materials.digest_merkle_v1,
            author_pub=materials.author_pub,
            work_sig=materials.work_sig,
            signed_ots=upgraded_ots,
        )
        # Offline structure precheck: pending receipts fail fast without contacting bitcoind.
        backend.inspect_structure(
            candidate.signed_ots,
            expected_signed_sha256=hashlib.sha256(candidate.signed_bytes).digest(),
        )
        m_hex, proof_id, ots_res = verify_proof_materials(
            candidate,
            trusted_fps=trusted_fps,
            ots_backend=backend,
            strict_ots=True,
        )
        block_height = ots_res.block_height
        commit_admitted_proof(
            repo,
            commit_oid=resolved_commit,
            materials=candidate,
            m_hex=m_hex,
            proof_id=proof_id,
        )
    except PendingOtsError:
        return None, pending_hex, pending_fp, None
    except ConflictError:
        raise
    except (FossilsError, OSError) as exc:
        code = exc.exit_code if isinstance(exc, FossilsError) else FossilsError.exit_code
        return None, pending_hex, pending_fp, UpgradeError(request_id, str(exc), code)

    with contextlib.suppress(FossilsError):
        repo.update_refs_atomic([(pending_ref, None, "")])
    rmtree_force(req_dir, ignore_errors=True)
    return (m_hex, proof_id, block_height), pending_hex, pending_fp, None


def stamp(
    repo: WorkRepo,
    config: Config,
    *,
    target: str | None = None,
    update_only: bool = False,
    ots_backend: OtsBackend | None = None,
) -> StampReport:
    """Advance existing pending requests and optionally create a new timestamp request."""
    with repo.lock("stamp.lock"):
        backend: OtsBackend = ots_backend if ots_backend is not None else build_ots_backend(config)

        admitted: list[tuple[str, str, int]] = []
        pending_remaining: list[str] = []
        upgrade_errors: list[UpgradeError] = []
        pending_keys: dict[tuple[str, str], str] = {}

        pending_dirs = _iter_pending_dirs(repo)
        if pending_dirs:
            trusted_fps = trusted_fingerprint_set(repo, config, require_non_empty=True)
            for req_dir in pending_dirs:
                entry, pending_hex, pending_fp, err = _advance_pending_item(
                    repo, req_dir, trusted_fps=trusted_fps, backend=backend
                )
                if entry is not None:
                    admitted.append(entry)
                    continue
                pending_remaining.append(req_dir.name)
                if pending_hex and pending_fp:
                    pending_keys[(pending_hex, pending_fp)] = req_dir.name
                if err is not None:
                    upgrade_errors.append(err)

        if update_only:
            return StampReport(
                admitted=tuple(admitted),
                pending_remaining=tuple(pending_remaining),
                upgrade_errors=tuple(upgrade_errors),
            )

        rev = target if target is not None else "HEAD"
        commit_oid = repo.resolve_commit(rev)
        if commit_oid is None:
            raise ConfigError(f"cannot resolve commit: {rev!r}")

        raw_digest = merkle_from_tree(repo, commit_oid).root
        digest_bytes = format_merkle_v1(raw_digest)
        m_hex = digest_hex(raw_digest)

        if config.signing_key is None:
            raise ConfigError(
                "[keys].signing_key is not configured (edit .git/fossils/config.toml)"
            )
        signing_key_path = resolve_signing_key_path(repo, config.signing_key)
        author_pub = derive_public_key(signing_key_path)
        current_fp = public_key_fingerprint(author_pub)

        records_oid = repo.resolve_ref(RECORDS_REF)
        if (
            records_oid is not None
            and (m_proofs_oid := repo.resolve_ref(f"{records_oid}:proofs/{DIGEST_SCHEME}/{m_hex}"))
            is not None
            and current_fp in collect_tree_fingerprints(repo, m_proofs_oid)
        ):
            return StampReport(
                admitted=tuple(admitted),
                pending_remaining=tuple(pending_remaining),
                upgrade_errors=tuple(upgrade_errors),
                reused_proof_hash=m_hex,
                target_digest_hex=m_hex,
                target_commit_oid=commit_oid,
            )

        if (m_hex, current_fp) in pending_keys:
            return StampReport(
                admitted=tuple(admitted),
                pending_remaining=tuple(pending_remaining),
                upgrade_errors=tuple(upgrade_errors),
                reused_pending_id=pending_keys[(m_hex, current_fp)],
                target_digest_hex=m_hex,
                target_commit_oid=commit_oid,
            )

        request_id = f"{m_hex[:16]}-{secrets.token_hex(6)}"
        pending_ref = f"{PENDING_REF_PREFIX}{request_id}"
        repo.update_refs_atomic([(pending_ref, commit_oid, None)])

        stage_dir: Path | None = None
        try:
            work_sig = sign_digest(digest_bytes, signing_key_path)
            verify_signature(digest_bytes, author_pub, work_sig)
            signed_ots = backend.stamp(digest_bytes + work_sig)

            pending_root = _pending_root(repo)
            if pending_root.is_symlink():
                raise VerificationError(f"pending directory must not be a symlink: {pending_root}")
            pending_root.mkdir(parents=True, exist_ok=True)
            stage_dir = Path(tempfile.mkdtemp(prefix=".tmp-", dir=pending_root))
            meta_obj = {"request_id": request_id, "commit_oid": commit_oid, "digest_hex": m_hex}
            (stage_dir / "meta.json").write_text(
                json.dumps(meta_obj, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            (stage_dir / DIGEST_FILENAME).write_bytes(digest_bytes)
            (stage_dir / "author.pub").write_bytes(author_pub)
            (stage_dir / "work.sig").write_bytes(work_sig)
            (stage_dir / "signed.ots").write_bytes(signed_ots)

            stage_dir.replace(pending_root / request_id)
            stage_dir = None
        except BaseException:
            if stage_dir is not None and stage_dir.exists():
                rmtree_force(stage_dir, ignore_errors=True)
            with contextlib.suppress(FossilsError):
                repo.update_refs_atomic([(pending_ref, None, "")])
            raise

        pending_remaining.append(request_id)
        return StampReport(
            admitted=tuple(admitted),
            pending_remaining=tuple(pending_remaining),
            upgrade_errors=tuple(upgrade_errors),
            created_request_id=request_id,
            target_digest_hex=m_hex,
            target_commit_oid=commit_oid,
        )
