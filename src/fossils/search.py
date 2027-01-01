"""Offline, read-only bidirectional lookup between Git commits and Fossils proofs."""

from __future__ import annotations

import contextlib
import csv
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO

from fossils.git import CommitSummary, ConfigError, FossilsError, Repo, VerificationError
from fossils.merkle import DIGEST_FILENAME, DIGEST_SCHEME, format_merkle_v1
from fossils.ots import parse_ots_proof
from fossils.records import (
    PROOF_FILENAMES,
    PROOF_MAX_SIZES,
    RECORDS_REF,
    ProofMaterials,
    align_digests_to_commits,
    compute_proof_id,
    format_aligned_commit,
    list_record_digests,
    parse_version_selector,
    read_bounded_regular_file,
    read_digest_proofs,
    validate_digest_merkle_v1,
)
from fossils.signing import public_key_fingerprint
from fossils.stamp import PendingSummary, format_pending_source, list_pending_entries

_CSV_COLUMNS = (
    "digest_hex",
    "digest_merkle_v1",
    "commit_oid",
    "commit_short",
    "tags",
    "commit_date",
    "commit_subject",
    "proof_status",
    "proof_id",
    "signer_fingerprint",
    "block_height",
    "proof_source",
)
_OFFLINE_DISCLAIMER = (
    "Note: offline read-only lookup (not cryptographically verified; "
    "run `fossils verify` or `fossils fsck`)."
)


@dataclass(frozen=True)
class ProofInfo:
    """Unverified offline metadata extracted from one proof record or directory."""

    status: str  # confirmed | pending | external
    proof_id: str | None = None
    signer_fingerprint: str | None = None
    block_height: int | None = None
    source: str = ""


@dataclass(frozen=True)
class SearchEntry:
    """One `merkle-v1` digest aligned with matching repository commits and proofs."""

    digest_hex: str
    commits: tuple[CommitSummary, ...] = ()
    proofs: tuple[ProofInfo, ...] = ()

    @property
    def digest_merkle_v1(self) -> str:
        return format_merkle_v1(bytes.fromhex(self.digest_hex)).decode("ascii").strip()

    @property
    def short_digest(self) -> str:
        return self.digest_hex[:8]


@dataclass(frozen=True)
class SearchReport:
    """Aggregated offline lookup result for `fossils search`."""

    query: str
    batch: bool
    entries: tuple[SearchEntry, ...]


def _extract_block_height(ots_bytes: bytes) -> int | None:
    try:
        atts = parse_ots_proof(ots_bytes).bitcoin_attestations()
    except VerificationError:
        return None
    return min(height for height, _ in atts) if atts else None


def _proof_info_from_materials(
    materials: ProofMaterials,
    *,
    status: str,
    source: str,
    proof_id: str | None = None,
) -> ProofInfo:
    pid = proof_id if proof_id is not None else compute_proof_id(materials)
    fp: str | None = None
    with contextlib.suppress(FossilsError):
        fp = public_key_fingerprint(materials.author_pub)
    return ProofInfo(
        status=status,
        proof_id=pid,
        signer_fingerprint=fp,
        block_height=_extract_block_height(materials.signed_ots),
        source=source,
    )


def _read_external_proof_dir(proof_dir: Path, *, source_label: str) -> tuple[str, ProofInfo]:
    digest_bytes = read_bounded_regular_file(
        proof_dir / DIGEST_FILENAME, PROOF_MAX_SIZES[DIGEST_FILENAME]
    )
    m_hex = validate_digest_merkle_v1(digest_bytes)

    raw_optional: dict[str, bytes] = {}
    for fname in PROOF_FILENAMES[1:]:
        candidate = proof_dir / fname
        if candidate.is_file() and not candidate.is_symlink():
            with contextlib.suppress(FossilsError, OSError):
                raw_optional[fname] = read_bounded_regular_file(candidate, PROOF_MAX_SIZES[fname])

    if len(raw_optional) == 3:
        mat = ProofMaterials(
            digest_merkle_v1=digest_bytes,
            author_pub=raw_optional["author.pub"],
            work_sig=raw_optional["work.sig"],
            signed_ots=raw_optional["signed.ots"],
        )
        return m_hex, _proof_info_from_materials(mat, status="external", source=source_label)

    fp: str | None = None
    if "author.pub" in raw_optional:
        with contextlib.suppress(FossilsError):
            fp = public_key_fingerprint(raw_optional["author.pub"])
    block = _extract_block_height(raw_optional["signed.ots"]) if "signed.ots" in raw_optional else None
    return m_hex, ProofInfo(
        status="external",
        proof_id=None,
        signer_fingerprint=fp,
        block_height=block,
        source=source_label,
    )


def _discover_external_proofs(path: Path) -> tuple[bool, dict[str, list[ProofInfo]]]:
    """Load one proof or a `proofs/merkle-v1/...` directory tree offline without following symlinks."""
    if path.is_symlink():
        raise ConfigError(f"refusing to follow symlink path: {path}")
    if not path.exists():
        raise ConfigError(f"proof path does not exist: {path}")

    if path.is_file():
        digest_bytes = read_bounded_regular_file(path, PROOF_MAX_SIZES[DIGEST_FILENAME])
        m_hex = validate_digest_merkle_v1(digest_bytes)
        if path.name == DIGEST_FILENAME:
            _, info = _read_external_proof_dir(path.parent, source_label=str(path))
            return False, {m_hex: [info]}
        return False, {m_hex: [ProofInfo(status="external", source=str(path))]}

    if not path.is_dir():
        raise ConfigError(f"unsupported proof path: {path}")

    # Direct proof directory or exported evidence directory (`<dir>/proof/digest.merkle-v1`).
    if (path / DIGEST_FILENAME).is_file() and not (path / DIGEST_FILENAME).is_symlink():
        m_hex, info = _read_external_proof_dir(path, source_label=str(path))
        return False, {m_hex: [info]}
    nested_proof = path / "proof"
    if (
        not nested_proof.is_symlink()
        and nested_proof.is_dir()
        and (nested_proof / DIGEST_FILENAME).is_file()
        and not (nested_proof / DIGEST_FILENAME).is_symlink()
    ):
        m_hex, info = _read_external_proof_dir(nested_proof, source_label=str(nested_proof))
        return False, {m_hex: [info]}

    # Public proofs branch checkout or `proofs/` subtree: `<root>[/proofs]/merkle-v1/<M>/<pid>/`.
    scheme_dir: Path | None = None
    proofs_dir = path / "proofs"
    candidates = (
        (proofs_dir / DIGEST_SCHEME, path / DIGEST_SCHEME)
        if not proofs_dir.is_symlink()
        else (path / DIGEST_SCHEME,)
    )
    for candidate in candidates:
        if not candidate.is_symlink() and candidate.is_dir():
            scheme_dir = candidate
            break

    grouped: dict[str, list[ProofInfo]] = {}
    if scheme_dir is not None:
        for m_dir in sorted(scheme_dir.iterdir()):
            if m_dir.is_symlink() or not m_dir.is_dir():
                continue
            for pid_dir in sorted(m_dir.iterdir()):
                if pid_dir.is_symlink() or not pid_dir.is_dir():
                    continue
                digest_file = pid_dir / DIGEST_FILENAME
                if not digest_file.is_file() or digest_file.is_symlink():
                    continue
                rel = str(pid_dir.relative_to(path))
                m_hex, info = _read_external_proof_dir(pid_dir, source_label=rel)
                grouped.setdefault(m_hex, []).append(info)
        if grouped:
            return True, grouped

    raise ConfigError(
        f"no {DIGEST_FILENAME} or {DIGEST_SCHEME}/ proof directories found under: {path}"
    )


def _load_local_proofs_for_digest(
    repo: Repo,
    m_hex: str,
    pending_entries: Sequence[PendingSummary],
) -> list[ProofInfo]:
    """Collect unverified offline proof metadata for one digest from records and local pending."""
    proofs: list[ProofInfo] = [
        _proof_info_from_materials(
            mat,
            status="confirmed",
            source=RECORDS_REF,
            proof_id=pid,
        )
        for pid, mat in sorted(read_digest_proofs(repo, m_hex).items())
    ]

    for entry in pending_entries:
        if entry.digest_hex != m_hex:
            continue
        proofs.append(
            ProofInfo(
                status="pending",
                proof_id=entry.request_id,
                signer_fingerprint=entry.signer_fingerprint,
                block_height=None,
                source=format_pending_source(repo, entry.request_id),
            )
        )

    return proofs


def _build_entries(
    repo: Repo,
    target_digests: Sequence[str],
    proofs_by_digest: dict[str, list[ProofInfo]],
) -> tuple[SearchEntry, ...]:
    aligned = align_digests_to_commits(repo, set(target_digests))
    return tuple(
        SearchEntry(
            digest_hex=entry.digest_hex,
            commits=entry.commits,
            proofs=tuple(proofs_by_digest.get(entry.digest_hex, ())),
        )
        for entry in aligned
    )


def search_repo(
    repo: Repo,
    target: str,
    *,
    proofs_dir: Path | None = None,
) -> SearchReport:
    """Offline, read-only bidirectional lookup between commits and proofs."""
    if not target:
        raise ConfigError("empty search target")

    target_path = Path(target)
    if not target.startswith("refs/tags/") and (target_path.exists() or target_path.is_symlink()):
        if repo.resolve_tag_commit(target) is not None:
            raise ConfigError(
                f"ambiguous search target {target!r}: matches both filesystem path and Git tag "
                f"'refs/tags/{target}' (use './{target}' for the path or 'refs/tags/{target}' for the tag)"
            )
        if proofs_dir is not None:
            raise ConfigError("--proofs cannot be combined with a filesystem path target")
        is_batch, ext_proofs = _discover_external_proofs(target_path)
        entries = _build_entries(repo, sorted(ext_proofs), ext_proofs)
        return SearchReport(query=target, batch=is_batch, entries=entries)

    ext_pool: dict[str, list[ProofInfo]] | None = None
    pending_entries: tuple[PendingSummary, ...] = ()
    if proofs_dir is not None:
        _, ext_pool = _discover_external_proofs(proofs_dir)
    else:
        pending_entries = list_pending_entries(repo)

    digest_candidates = (
        ext_pool
        if ext_pool is not None
        else list_record_digests(repo)
        | {entry.digest_hex for entry in pending_entries if entry.digest_hex}
    )
    m_hex = parse_version_selector(repo, target, digest_candidates=digest_candidates)

    proofs_by_digest = (
        {m_hex: ext_pool.get(m_hex, [])}
        if ext_pool is not None
        else {m_hex: _load_local_proofs_for_digest(repo, m_hex, pending_entries)}
    )
    entries = _build_entries(repo, [m_hex], proofs_by_digest)
    return SearchReport(query=target, batch=False, entries=entries)


def _summarize_proofs_badge(proofs: Sequence[ProofInfo]) -> str:
    if not proofs:
        return "(no proofs)"
    count_label = "1 proof" if len(proofs) == 1 else f"{len(proofs)} proofs"
    blocks = [p.block_height for p in proofs if p.block_height is not None]
    if blocks:
        return f"({count_label}, block {min(blocks)})"
    if any(p.status == "pending" for p in proofs):
        return f"({count_label}, pending)"
    return f"({count_label})"


def _escape_terminal_text(text: str) -> str:
    return "".join(
        f"\\x{ord(ch):02x}" if ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F else ch
        for ch in text
    )


def format_search_report(report: SearchReport) -> str:
    """Format a SearchReport into clear human-readable terminal output."""
    if not report.batch and len(report.entries) == 1:
        entry = report.entries[0]
        lines = [
            f"Digest:  {entry.digest_hex}",
            f"         {entry.digest_merkle_v1}",
        ]
        if entry.commits:
            lines.append(f"Commits: {len(entry.commits)}")
            for commit in entry.commits:
                date_part = commit.date_iso[:10] if commit.date_iso else ""
                head = f"[{commit.short_oid}]"
                if commit.tags:
                    head += f" ({', '.join(commit.tags)})"
                if date_part:
                    head += f"  {date_part}"
                lines.append(f"  - {head}  {commit.subject}" if commit.subject else f"  - {head}")
        else:
            lines.append("Commits: 0 (no matching commit in repository)")

        if entry.proofs:
            lines.append(f"Proofs:  {len(entry.proofs)}")
            for proof in entry.proofs:
                parts = [proof.status]
                if proof.proof_id:
                    # Pending IDs come directly from directory names.
                    label = proof.proof_id[:12] if len(proof.proof_id) == 64 else proof.proof_id
                    parts.append(_escape_terminal_text(label))
                if proof.signer_fingerprint:
                    parts.append(f"signer={proof.signer_fingerprint}")
                if proof.block_height is not None:
                    parts.append(f"block={proof.block_height}")
                if proof.source:
                    parts.append(f"({_escape_terminal_text(proof.source)})")
                lines.append("  - " + "  ".join(parts))
        else:
            lines.append("Proofs:  0 (no matching proof found)")

        lines.append(_OFFLINE_DISCLAIMER)
        return "\n".join(lines)

    matched_count = sum(1 for entry in report.entries if entry.commits)
    lines = [f"Matched {matched_count}/{len(report.entries)} digests to repository commits:"]
    for entry in report.entries:
        badge = _summarize_proofs_badge(entry.proofs)
        if entry.commits:
            primary = format_aligned_commit(entry.short_digest, entry.commits[0])
            extra = f"  (+{len(entry.commits) - 1} more commits)" if len(entry.commits) > 1 else ""
            lines.append(f"  - {primary}{extra}  {badge}")
        else:
            lines.append(f"  - {entry.short_digest}  (no matching commit)  {badge}")
    lines.append(_OFFLINE_DISCLAIMER)
    return "\n".join(lines)


def write_search_csv(report: SearchReport, out: TextIO) -> None:
    """Stream a SearchReport as UTF-8 LF CSV rows into `out`."""
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(_CSV_COLUMNS)
    for entry in report.entries:
        digest_merkle_v1 = entry.digest_merkle_v1
        commits: Sequence[CommitSummary | None] = entry.commits or (None,)
        proofs: Sequence[ProofInfo | None] = entry.proofs or (None,)
        for commit in commits:
            for proof in proofs:
                writer.writerow(
                    [
                        entry.digest_hex,
                        digest_merkle_v1,
                        commit.oid if commit is not None else "",
                        commit.short_oid if commit is not None else "",
                        ";".join(commit.tags) if commit is not None else "",
                        commit.date_iso if commit is not None else "",
                        commit.subject if commit is not None else "",
                        proof.status if proof is not None else "",
                        (proof.proof_id or "") if proof is not None else "",
                        (proof.signer_fingerprint or "") if proof is not None else "",
                        str(proof.block_height)
                        if proof is not None and proof.block_height is not None
                        else "",
                        proof.source if proof is not None else "",
                    ]
                )
