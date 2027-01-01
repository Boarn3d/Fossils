"""`fossils stamp`: local pending timestamp lifecycle and formal proof admission."""

from __future__ import annotations

import contextlib
import hashlib
import json
import re
import secrets
from collections.abc import Mapping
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
    CommitSummary,
    ConfigError,
    ConflictError,
    FossilsError,
    Repo,
    VerificationError,
    WorkRepo,
    rmtree_force,
    temp_dir,
)
from fossils.ots import (
    OtsBackend,
    PendingOtsError,
    build_ots_backend,
    parse_ots_proof,
)
from fossils.progress import report_progress
from fossils.records import (
    PROOF_MAX_SIZES,
    RECORDS_REF,
    ProofMaterials,
    collect_tree_fingerprints,
    commit_admitted_proof,
    compute_proof_id,
    read_bounded_regular_file,
    read_proof_dir,
    validate_digest_merkle_v1,
)
from fossils.signing import (
    AuthorPublicKey,
    derive_public_key,
    public_key_fingerprint,
    sign_digest,
    trusted_fingerprint_set,
    verify_signature,
)

PENDING_REF_PREFIX = "refs/fossils/pending/"
PENDING_EXIT_CODE = 5
_PENDING_META_MAX_BYTES = 4096
_HEX_PREFIX_RE = re.compile(r"\A[0-9a-fA-F]{8,64}\Z")


@dataclass(frozen=True)
class AdmittedProof:
    """One pending receipt freshly verified and admitted to `refs/fossils/records`."""

    digest_hex: str
    proof_id: str
    block_height: int
    commit_oid: str


@dataclass(frozen=True)
class UpgradeError:
    """One failed pending receipt upgrade attempt."""

    request_id: str
    message: str
    exit_code: int


@dataclass(frozen=True)
class StampResult:
    """Summary returned by `stamp()`."""

    status: str  # created | already_pending | already_stamped
    digest_hex: str
    commit_oid: str
    signer_fingerprint: str
    request_id: str | None = None
    pending_remaining: tuple[PendingSummary, ...] = ()


@dataclass(frozen=True)
class PendingUpdate:
    """One local pending request remaining after an `update_pending()` pass."""

    summary: PendingSummary
    upgrade_error: UpgradeError | None = None


@dataclass(frozen=True)
class UpdatePendingResult:
    """Summary returned by `update_pending()`."""

    admitted: tuple[AdmittedProof, ...] = ()
    remaining: tuple[PendingUpdate, ...] = ()

    @property
    def pending_remaining(self) -> tuple[PendingSummary, ...]:
        return tuple(item.summary for item in self.remaining)

    @property
    def upgrade_errors(self) -> tuple[UpgradeError, ...]:
        return tuple(
            item.upgrade_error
            for item in self.remaining
            if item.upgrade_error is not None
        )

    def strict_exit_code(self) -> int:
        """Return the strict CLI exit code for a `stamp --update --strict` run."""
        errors = self.upgrade_errors
        if any(err.exit_code == VerificationError.exit_code for err in errors):
            return VerificationError.exit_code
        if any(err.exit_code == ConfigError.exit_code for err in errors):
            return ConfigError.exit_code
        if errors:
            return FossilsError.exit_code
        if self.remaining:
            return PENDING_EXIT_CODE
        return 0


@dataclass(frozen=True)
class PendingSummary:
    """Unverified metadata for one local pending request."""

    request_id: str
    digest_hex: str | None
    commit_oid: str | None
    unreadable: bool = False
    signer_fingerprint: str | None = None


@dataclass(frozen=True)
class PendingRequestItem:
    summary: PendingSummary
    commit: CommitSummary | None
    upgrade_error: UpgradeError | None = None

    @property
    def request_id(self) -> str:
        return self.summary.request_id

    @property
    def unreadable(self) -> bool:
        return self.summary.unreadable

    @property
    def short_id(self) -> str:
        digest = self.summary.digest_hex
        return digest[:8] if digest else self.request_id

    @property
    def commit_missing(self) -> bool:
        return self.commit is None and self.summary.commit_oid is not None

    @property
    def short_commit_oid(self) -> str | None:
        oid = self.summary.commit_oid
        return oid[:8] if oid is not None else None


@dataclass(frozen=True)
class AdmittedProofItem:
    proof: AdmittedProof
    commit: CommitSummary | None

    @property
    def short_digest(self) -> str:
        return self.proof.digest_hex[:8]

    @property
    def short_proof_id(self) -> str:
        return self.proof.proof_id[:8]

    @property
    def short_commit_oid(self) -> str:
        return self.proof.commit_oid[:8]


def collect_pending_requests(
    repo: Repo,
    summaries: tuple[PendingSummary, ...],
) -> tuple[PendingRequestItem, ...]:
    """Align pending summaries with their local commit metadata in one batched Git call."""
    oids = [summary.commit_oid for summary in summaries if summary.commit_oid is not None]
    commits = repo.commit_summaries(oids)
    return tuple(
        PendingRequestItem(
            summary=summary,
            commit=commits.get(summary.commit_oid) if summary.commit_oid is not None else None,
        )
        for summary in summaries
    )


@dataclass(frozen=True)
class StampReport:
    """A stamp result aligned with the commits of its remaining requests."""

    result: StampResult
    pending_requests: tuple[PendingRequestItem, ...]

    @property
    def short_commit_oid(self) -> str:
        return self.result.commit_oid[:8]

    @classmethod
    def collect(cls, repo: Repo, result: StampResult) -> StampReport:
        return cls(result, collect_pending_requests(repo, result.pending_remaining))


@dataclass(frozen=True)
class UpdatePendingReport:
    """An update snapshot with per-request errors, commit summaries and the CLI exit policy."""

    result: UpdatePendingResult
    pending_requests: tuple[PendingRequestItem, ...]
    admitted_proofs: tuple[AdmittedProofItem, ...]
    strict: bool

    @property
    def exit_code(self) -> int:
        return self.result.strict_exit_code() if self.strict else 0

    @classmethod
    def collect(cls, repo: Repo, result: UpdatePendingResult, *, strict: bool) -> UpdatePendingReport:
        oids = [proof.commit_oid for proof in result.admitted]
        oids.extend(
            item.summary.commit_oid
            for item in result.remaining
            if item.summary.commit_oid is not None
        )
        commits = repo.commit_summaries(oids)
        return cls(
            result=result,
            pending_requests=tuple(
                PendingRequestItem(
                    summary=item.summary,
                    commit=commits.get(item.summary.commit_oid)
                    if item.summary.commit_oid is not None
                    else None,
                    upgrade_error=item.upgrade_error,
                )
                for item in result.remaining
            ),
            admitted_proofs=tuple(
                AdmittedProofItem(proof, commits.get(proof.commit_oid)) for proof in result.admitted
            ),
            strict=strict,
        )


@dataclass(frozen=True)
class _PendingMeta:
    """Validated `meta.json` fields for one local pending directory."""

    req_dir: Path
    request_id: str | None = None
    commit_oid: str | None = None
    digest_hex: str | None = None

    def to_summary(
        self,
        pending_refs: Mapping[str, str],
        *,
        signer_fingerprint: str | None = None,
    ) -> PendingSummary:
        req_id = self.req_dir.name
        ref_commit = pending_refs.get(f"{PENDING_REF_PREFIX}{req_id}")
        return PendingSummary(
            request_id=req_id,
            digest_hex=self.digest_hex or None,
            commit_oid=ref_commit or self.commit_oid or None,
            signer_fingerprint=signer_fingerprint,
        )


@dataclass(frozen=True)
class PendingReceipt:
    """Validated local pending timestamp receipt loaded from `.git/fossils/pending/<id>/`."""

    request_id: str
    req_dir: Path
    pending_ref: str
    commit_oid: str
    digest_hex: str
    signer_fingerprint: str
    materials: ProofMaterials

    @classmethod
    def load(
        cls,
        repo: Repo,
        meta: _PendingMeta,
        *,
        pending_refs: Mapping[str, str] | None = None,
        trusted_fps: frozenset[str] | None = None,
    ) -> PendingReceipt:
        req_dir = meta.req_dir
        request_id = req_dir.name
        if meta.request_id is not None and meta.request_id != request_id:
            raise VerificationError(
                f"meta.json request_id {meta.request_id!r} does not match "
                f"pending directory {request_id!r}"
            )
        materials = read_proof_dir(req_dir)
        m_hex = validate_digest_merkle_v1(materials.digest_merkle_v1)
        if meta.digest_hex is not None and meta.digest_hex != m_hex:
            raise VerificationError(
                f"meta.json digest_hex {meta.digest_hex} does not match {DIGEST_FILENAME} {m_hex}"
            )
        author_key = AuthorPublicKey.parse_strict(materials.author_pub)
        if trusted_fps is not None and author_key.fingerprint not in trusted_fps:
            raise VerificationError(
                f"untrusted author public key fingerprint: {author_key.fingerprint}"
            )
        author_key.verify_signature(materials.digest_merkle_v1, materials.work_sig)
        ots_tree = parse_ots_proof(
            materials.signed_ots,
            expected_signed_sha256=hashlib.sha256(materials.signed_bytes).digest(),
        )
        if not ots_tree.iter_pending_nodes() and not ots_tree.bitcoin_attestations():
            raise VerificationError("OTS proof contains no pending or Bitcoin attestations")

        pending_ref = f"{PENDING_REF_PREFIX}{request_id}"
        commit_oid = (
            pending_refs.get(pending_ref)
            if pending_refs is not None
            else repo.resolve_commit(pending_ref)
        )
        if commit_oid is None:
            commit_oid = repo.resolve_commit(meta.commit_oid or "")
        if commit_oid is None:
            raise VerificationError("anchored commit missing")

        return cls(
            request_id=request_id,
            req_dir=req_dir,
            pending_ref=pending_ref,
            commit_oid=commit_oid,
            digest_hex=m_hex,
            signer_fingerprint=author_key.fingerprint,
            materials=materials,
        )

    def verify_upgraded_ots(
        self,
        upgraded_ots: bytes,
        *,
        ots_backend: OtsBackend,
    ) -> tuple[ProofMaterials, str, int]:
        """Verify newly upgraded OTS bytes against this already-verified receipt."""
        candidate = ProofMaterials(
            digest_merkle_v1=self.materials.digest_merkle_v1,
            author_pub=self.materials.author_pub,
            work_sig=self.materials.work_sig,
            signed_ots=upgraded_ots,
        )
        # Offline structure precheck: pending receipts fail fast without contacting bitcoind.
        ots_backend.inspect_structure(
            candidate.signed_ots,
            expected_signed_sha256=hashlib.sha256(candidate.signed_bytes).digest(),
        )
        ots_res = ots_backend.verify_strict(candidate.signed_bytes, candidate.signed_ots)
        return candidate, compute_proof_id(candidate), ots_res.block_height


def _pending_root(repo: Repo) -> Path:
    return repo.common_dir / "fossils" / "pending"


def _checked_pending_root(repo: Repo) -> Path | None:
    """Return `.git/fossils/pending` if present, None if absent, or raise on symlink/non-dir."""
    root = _pending_root(repo)
    if root.is_symlink():
        raise VerificationError(f"pending directory must not be a symlink: {root}")
    if not root.exists():
        return None
    if not root.is_dir():
        raise VerificationError(f"pending path is not a directory: {root}")
    return root


def _iter_pending_paths(repo: Repo) -> list[Path]:
    """Return sorted non-dot directory/symlink entries under `.git/fossils/pending/`."""
    root = _checked_pending_root(repo)
    if root is None:
        return []
    return sorted(
        child
        for child in root.iterdir()
        if not child.name.startswith(".") and (child.is_symlink() or child.is_dir())
    )


def format_pending_source(repo: Repo, request_id: str) -> str:
    """Format a display path for a local pending directory (worktree-safe)."""
    path = _pending_root(repo) / request_id
    try:
        return path.relative_to(repo.toplevel).as_posix()
    except ValueError:
        return str(path)


def _read_pending_meta(req_dir: Path) -> _PendingMeta:
    """Read and validate `meta.json` from a non-symlink regular pending directory."""
    if req_dir.is_symlink() or not req_dir.is_dir():
        raise VerificationError(f"pending entry is not a regular directory: {req_dir.name}")
    meta_path = req_dir / "meta.json"
    if not meta_path.is_symlink() and not meta_path.exists():
        raise VerificationError(f"missing meta.json in pending directory: {req_dir.name}")
    raw_bytes = read_bounded_regular_file(meta_path, _PENDING_META_MAX_BYTES)
    try:
        meta = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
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
    return _PendingMeta(
        req_dir=req_dir,
        request_id=cleaned_meta.get("request_id"),
        commit_oid=cleaned_meta.get("commit_oid"),
        digest_hex=cleaned_meta.get("digest_hex"),
    )


def _read_pending_signer_fingerprint(req_dir: Path) -> str | None:
    pub_path = req_dir / "author.pub"
    if not pub_path.is_file() or pub_path.is_symlink():
        return None
    with contextlib.suppress(FossilsError, OSError):
        return public_key_fingerprint(
            read_bounded_regular_file(pub_path, PROOF_MAX_SIZES["author.pub"])
        )
    return None


def list_pending_ids(repo: Repo) -> tuple[str, ...]:
    """Return sorted local pending request IDs (excluding temporary dot-prefixed and non-dir entries)."""
    try:
        pending_paths = _iter_pending_paths(repo)
    except VerificationError:
        return ()
    return tuple(child.name for child in pending_paths if not child.is_symlink() and child.is_dir())


def _read_pending_summary(req_dir: Path, pending_refs: Mapping[str, str]) -> PendingSummary:
    req_id = req_dir.name
    ref_commit = pending_refs.get(f"{PENDING_REF_PREFIX}{req_id}")
    try:
        meta = _read_pending_meta(req_dir)
        return meta.to_summary(
            pending_refs,
            signer_fingerprint=_read_pending_signer_fingerprint(req_dir),
        )
    except (FossilsError, OSError):
        return PendingSummary(req_id, None, ref_commit, unreadable=True)


def list_pending_entries(repo: Repo) -> tuple[PendingSummary, ...]:
    """Return read-only summaries for local pending directories without failing on bad items."""
    try:
        pending_paths = _iter_pending_paths(repo)
    except VerificationError:
        return ()
    if not pending_paths:
        return ()
    pending_refs = repo.list_commit_refs(PENDING_REF_PREFIX)
    return tuple(_read_pending_summary(path, pending_refs) for path in pending_paths)


def audit_pending_items(repo: Repo) -> tuple[int, tuple[tuple[str, str], ...]]:
    """Read-only integrity check of local `.git/fossils/pending/` items."""
    pending_paths = _iter_pending_paths(repo)
    if not pending_paths:
        return 0, ()
    pending_refs = repo.list_commit_refs(PENDING_REF_PREFIX)
    healthy = 0
    errors: list[tuple[str, str]] = []
    for req_dir in pending_paths:
        req_id = req_dir.name
        try:
            PendingReceipt.load(repo, _read_pending_meta(req_dir), pending_refs=pending_refs)
            healthy += 1
        except (FossilsError, OSError) as exc:
            errors.append((req_id, str(exc)))
    return healthy, tuple(errors)


def _upgrade_pending_request(
    repo: Repo,
    req_dir: Path,
    *,
    pending_refs: Mapping[str, str],
    trusted_fps: frozenset[str],
    backend: OtsBackend,
) -> AdmittedProof | PendingUpdate:
    """Return an admitted proof, or a remaining `PendingUpdate` (waiting or failed)."""
    request_id = req_dir.name
    ref_commit = pending_refs.get(f"{PENDING_REF_PREFIX}{request_id}")
    meta: _PendingMeta | None = None
    receipt: PendingReceipt | None = None
    try:
        meta = _read_pending_meta(req_dir)
        receipt = PendingReceipt.load(
            repo,
            meta,
            pending_refs=pending_refs,
            trusted_fps=trusted_fps,
        )
        upgraded_ots = backend.upgrade(receipt.materials.signed_ots)
        candidate, proof_id, block_height = receipt.verify_upgraded_ots(
            upgraded_ots,
            ots_backend=backend,
        )
        commit_admitted_proof(
            repo,
            commit_oid=receipt.commit_oid,
            materials=candidate,
            m_hex=receipt.digest_hex,
            proof_id=proof_id,
        )
    except PendingOtsError:
        assert meta is not None and receipt is not None
        return PendingUpdate(
            meta.to_summary(pending_refs, signer_fingerprint=receipt.signer_fingerprint)
        )
    except ConflictError:
        raise
    except (FossilsError, OSError) as exc:
        code = exc.exit_code if isinstance(exc, FossilsError) else FossilsError.exit_code
        if meta is None:
            summary = PendingSummary(request_id, None, ref_commit, unreadable=True)
        else:
            signer_fp = (
                receipt.signer_fingerprint
                if receipt is not None
                else _read_pending_signer_fingerprint(req_dir)
            )
            summary = meta.to_summary(pending_refs, signer_fingerprint=signer_fp)
        return PendingUpdate(summary, UpgradeError(request_id, str(exc), code))

    with contextlib.suppress(FossilsError):
        repo.update_refs_atomic([(receipt.pending_ref, None, "")])
    rmtree_force(req_dir, ignore_errors=True)
    return AdmittedProof(
        digest_hex=receipt.digest_hex,
        proof_id=proof_id,
        block_height=block_height,
        commit_oid=receipt.commit_oid,
    )


def update_pending(
    repo: WorkRepo,
    config: Config,
    *,
    ots_backend: OtsBackend | None = None,
) -> UpdatePendingResult:
    """Upgrade and admit existing local pending timestamp requests."""
    with repo.lock("stamp.lock"):
        pending_paths = _iter_pending_paths(repo)
        if not pending_paths:
            return UpdatePendingResult()

        backend: OtsBackend = (
            ots_backend if ots_backend is not None else build_ots_backend(config)
        )
        trusted_fps = trusted_fingerprint_set(repo, config, require_non_empty=True)
        pending_refs = repo.list_commit_refs(PENDING_REF_PREFIX)
        admitted: list[AdmittedProof] = []
        remaining: list[PendingUpdate] = []
        total = len(pending_paths)

        try:
            for idx, req_dir in enumerate(pending_paths, 1):
                report_progress(f"updating pending {idx}/{total}...")
                outcome = _upgrade_pending_request(
                    repo,
                    req_dir,
                    pending_refs=pending_refs,
                    trusted_fps=trusted_fps,
                    backend=backend,
                )
                if isinstance(outcome, AdmittedProof):
                    admitted.append(outcome)
                else:
                    remaining.append(outcome)
        finally:
            report_progress("")

        return UpdatePendingResult(admitted=tuple(admitted), remaining=tuple(remaining))


def stamp(
    repo: WorkRepo,
    config: Config,
    *,
    target: str | None = None,
    ots_backend: OtsBackend | None = None,
) -> StampResult:
    """Create a new timestamp request for `target` (default `HEAD`) without upgrading old pending items."""
    with repo.lock("stamp.lock"):
        pending_paths = _iter_pending_paths(repo)

        rev = target if target is not None else "HEAD"
        commit_oid = repo.resolve_commit(rev)
        if commit_oid is None:
            raise ConfigError(f"cannot resolve commit or tag: {rev!r}")

        if target is not None and not target.startswith("refs/") and target != "HEAD":
            tag_oid = repo.resolve_tag_commit(target)
            hex_oid = repo.resolve_commit_prefix(target) if _HEX_PREFIX_RE.fullmatch(target) else None
            if tag_oid is not None or hex_oid is not None:
                branch_oid = repo.resolve_commit(f"refs/heads/{target}")
                if tag_oid is not None and branch_oid is not None and branch_oid != tag_oid:
                    raise ConfigError(
                        f"ambiguous target {target!r}: matches both tag 'refs/tags/{target}' "
                        f"({tag_oid[:8]}) and branch 'refs/heads/{target}' ({branch_oid[:8]})"
                    )
                ref_oid = tag_oid or branch_oid
                if hex_oid is not None and ref_oid is not None and hex_oid != ref_oid:
                    kind, ref = ("tag", "refs/tags") if tag_oid else ("branch", "refs/heads")
                    raise ConfigError(
                        f"ambiguous target {target!r}: matches both {kind} '{ref}/{target}' "
                        f"({ref_oid[:8]}) and commit {hex_oid[:8]} "
                        f"(use '{ref}/{target}' or a longer commit hash)"
                    )

        raw_digest = merkle_from_tree(repo, commit_oid).root
        digest_bytes = format_merkle_v1(raw_digest)
        m_hex = digest_hex(raw_digest)

        if config.signing_key is None:
            raise ConfigError(
                "[keys].signing_key is not configured (edit .git/fossils/config.toml)"
            )
        signing_key_path = repo.resolve_path(config.signing_key)
        author_pub = derive_public_key(signing_key_path)
        current_fp = public_key_fingerprint(author_pub)

        pending_refs = repo.list_commit_refs(PENDING_REF_PREFIX) if pending_paths else {}
        existing_pending = tuple(_read_pending_summary(path, pending_refs) for path in pending_paths)

        records_oid = repo.resolve_ref(RECORDS_REF)
        if (
            records_oid is not None
            and (m_proofs_oid := repo.resolve_ref(f"{records_oid}:proofs/{DIGEST_SCHEME}/{m_hex}"))
            is not None
            and current_fp in collect_tree_fingerprints(repo, m_proofs_oid)
        ):
            return StampResult(
                status="already_stamped",
                digest_hex=m_hex,
                commit_oid=commit_oid,
                signer_fingerprint=current_fp,
                pending_remaining=existing_pending,
            )

        # Summaries only narrow the candidates; reuse requires a verified receipt.
        for req_dir, entry in zip(pending_paths, existing_pending, strict=True):
            if entry.unreadable or entry.digest_hex not in (None, m_hex):
                continue
            try:
                receipt = PendingReceipt.load(
                    repo,
                    _read_pending_meta(req_dir),
                    pending_refs=pending_refs,
                )
            except (FossilsError, OSError):
                continue
            if receipt.digest_hex == m_hex and receipt.signer_fingerprint == current_fp:
                return StampResult(
                    status="already_pending",
                    digest_hex=m_hex,
                    commit_oid=commit_oid,
                    signer_fingerprint=current_fp,
                    request_id=receipt.request_id,
                    pending_remaining=existing_pending,
                )

        backend = ots_backend if ots_backend is not None else build_ots_backend(config)

        request_id = f"{m_hex[:16]}-{secrets.token_hex(6)}"
        pending_ref = f"{PENDING_REF_PREFIX}{request_id}"
        repo.update_refs_atomic([(pending_ref, commit_oid, None)])

        try:
            work_sig = sign_digest(digest_bytes, signing_key_path)
            verify_signature(digest_bytes, author_pub, work_sig)
            try:
                report_progress("submitting timestamp...")
                signed_ots = backend.stamp(digest_bytes + work_sig)
            finally:
                report_progress("")

            pending_root = _checked_pending_root(repo)
            if pending_root is None:
                pending_root = _pending_root(repo)
                pending_root.mkdir(parents=True, exist_ok=True)
            with temp_dir(prefix=".tmp-", dir=pending_root) as stage_dir:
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
        except BaseException:
            with contextlib.suppress(FossilsError):
                repo.update_refs_atomic([(pending_ref, None, commit_oid)])
            raise

        created = PendingSummary(request_id, m_hex, commit_oid, signer_fingerprint=current_fp)
        return StampResult(
            status="created",
            digest_hex=m_hex,
            commit_oid=commit_oid,
            signer_fingerprint=current_fp,
            request_id=request_id,
            pending_remaining=(*existing_pending, created),
        )
