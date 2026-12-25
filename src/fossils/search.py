"""Offline, read-only bidirectional lookup between Git commits and Fossils proofs."""

from __future__ import annotations

import contextlib
import csv
import io
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from fossils.git import CommitSummary, ConfigError, FossilsError, Repo, VerificationError
from fossils.merkle import DIGEST_FILENAME, DIGEST_SCHEME, digest_hex, format_merkle_v1, merkle_from_tree
from fossils.ots.wire import parse_ots_proof
from fossils.records import (
    PROOF_FILENAMES,
    PROOF_MAX_SIZES,
    RECORDS_REF,
    ProofMaterials,
    align_digests_to_commits,
    compute_proof_id,
    read_bounded_regular_file,
    read_proofs_subtree_batch,
    validate_digest_merkle_v1,
)
from fossils.signing import public_key_fingerprint
from fossils.stamp import list_pending_entries
from fossils.status import format_aligned_commit

_PINNED_HEX_RE = re.compile(r"\A[0-9a-fA-F]{8,64}\Z")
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
    "bitcoin_block",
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
    bitcoin_block: int | None = None
    source: str = ""


@dataclass(frozen=True)
class SearchEntry:
    """One `merkle-v1` digest aligned with matching repository commits and proofs."""

    digest_hex: str
    digest_merkle_v1: str
    commits: tuple[CommitSummary, ...] = ()
    proofs: tuple[ProofInfo, ...] = ()


@dataclass(frozen=True)
class SearchReport:
    """Aggregated offline lookup result for `fossils search`."""

    query: str
    batch: bool
    entries: tuple[SearchEntry, ...]


def _digest_wire_str(m_hex: str) -> str:
    return format_merkle_v1(bytes.fromhex(m_hex)).decode("ascii").strip()


def _extract_bitcoin_block(ots_bytes: bytes) -> int | None:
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
        bitcoin_block=_extract_bitcoin_block(materials.signed_ots),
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
    block = _extract_bitcoin_block(raw_optional["signed.ots"]) if "signed.ots" in raw_optional else None
    return m_hex, ProofInfo(
        status="external",
        proof_id=None,
        signer_fingerprint=fp,
        bitcoin_block=block,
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
    for candidate in (path / "proofs" / DIGEST_SCHEME, path / DIGEST_SCHEME):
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


def _load_local_proofs(
    repo: Repo,
    *,
    only_digests: set[str] | None = None,
) -> dict[str, list[ProofInfo]]:
    """Collect unverified offline proof metadata from `refs/fossils/records` and local pending."""
    grouped: dict[str, list[ProofInfo]] = {}

    records_oid = repo.resolve_ref(RECORDS_REF)
    if records_oid is not None:
        proofs_tree = repo.resolve_ref(f"{records_oid}:proofs")
        if proofs_tree is not None:
            scheme_oid = repo.resolve_ref(f"{proofs_tree}:{DIGEST_SCHEME}")
            if scheme_oid is not None:
                if only_digests is not None:
                    keys: set[tuple[str, str]] = set()
                    for m_hex in only_digests:
                        m_oid = repo.resolve_ref(f"{scheme_oid}:{m_hex}")
                        if m_oid is None:
                            continue
                        for pid_entry in repo.ls_tree(m_oid):
                            if pid_entry.obj_type == "tree":
                                keys.add((m_hex, pid_entry.path.decode("ascii", errors="replace")))
                    materials_map = (
                        read_proofs_subtree_batch(repo, proofs_tree, only_keys=keys)[1]
                        if keys
                        else {}
                    )
                else:
                    materials_map = read_proofs_subtree_batch(repo, proofs_tree)[1]
                for (m_hex, pid), mat in sorted(materials_map.items()):
                    grouped.setdefault(m_hex, []).append(
                        _proof_info_from_materials(
                            mat,
                            status="confirmed",
                            source=RECORDS_REF,
                            proof_id=pid,
                        )
                    )

    pending_root = repo.common_dir / "fossils" / "pending"
    for entry in list_pending_entries(repo):
        if entry.digest_hex is None:
            continue
        if only_digests is not None and entry.digest_hex not in only_digests:
            continue
        req_dir = pending_root / entry.request_id
        fp: str | None = None
        pub_path = req_dir / "author.pub"
        if pub_path.is_file() and not pub_path.is_symlink():
            with contextlib.suppress(FossilsError, OSError):
                fp = public_key_fingerprint(
                    read_bounded_regular_file(pub_path, PROOF_MAX_SIZES["author.pub"])
                )
        grouped.setdefault(entry.digest_hex, []).append(
            ProofInfo(
                status="pending",
                proof_id=entry.request_id,
                signer_fingerprint=fp,
                bitcoin_block=None,
                source=f".git/fossils/pending/{entry.request_id}",
            )
        )

    return grouped


def _list_local_digest_keys(repo: Repo) -> set[str]:
    keys: set[str] = set()
    records_oid = repo.resolve_ref(RECORDS_REF)
    if records_oid is not None:
        scheme_oid = repo.resolve_ref(f"{records_oid}:proofs/{DIGEST_SCHEME}")
        if scheme_oid is not None:
            for entry in repo.ls_tree(scheme_oid):
                if entry.obj_type == "tree":
                    keys.add(entry.path.decode("ascii", errors="replace"))
    for pending in list_pending_entries(repo):
        if pending.digest_hex is not None:
            keys.add(pending.digest_hex)
    return keys


def _match_hex_prefix(candidates: set[str], hex_prefix: str) -> str | None:
    low = hex_prefix.lower()
    hits = sorted(key for key in candidates if key.startswith(low))
    if len(hits) > 1:
        raise ConfigError(f"ambiguous merkle-v1 digest prefix: {hex_prefix!r}")
    return hits[0] if hits else None


def _build_entries(
    repo: Repo,
    target_digests: Sequence[str],
    proofs_by_digest: dict[str, list[ProofInfo]],
) -> tuple[SearchEntry, ...]:
    snapshot_tree_oids: dict[str, str] = {}
    records_oid = repo.resolve_ref(RECORDS_REF)
    if records_oid is not None:
        snaps_oid = repo.resolve_ref(f"{records_oid}:snapshots/{DIGEST_SCHEME}")
        if snaps_oid is not None:
            for entry in repo.ls_tree(snaps_oid):
                if entry.obj_type == "tree":
                    snapshot_tree_oids[entry.path.decode("ascii", errors="replace")] = entry.oid

    work_commits = repo.list_work_commits()
    commit_rank = {commit.oid: idx for idx, commit in enumerate(work_commits)}
    aligned = align_digests_to_commits(
        repo,
        set(target_digests),
        snapshot_tree_oids=snapshot_tree_oids,
        commits=work_commits,
    )

    unmatched_rank = len(work_commits)
    ranked: list[tuple[int, str, SearchEntry]] = []
    for m_hex in dict.fromkeys(target_digests):
        commits = aligned.get(m_hex, ())
        rank = commit_rank[commits[0].oid] if commits else unmatched_rank
        proofs = tuple(proofs_by_digest.get(m_hex, ()))
        ranked.append(
            (
                rank,
                m_hex,
                SearchEntry(
                    digest_hex=m_hex,
                    digest_merkle_v1=_digest_wire_str(m_hex),
                    commits=commits,
                    proofs=proofs,
                ),
            )
        )
    ranked.sort(key=lambda row: (row[0], row[1]))
    return tuple(entry for _, _, entry in ranked)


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
    if target_path.exists() or target_path.is_symlink():
        if proofs_dir is not None:
            raise ConfigError("--proofs cannot be combined with a filesystem path target")
        is_batch, ext_proofs = _discover_external_proofs(target_path)
        entries = _build_entries(repo, sorted(ext_proofs), ext_proofs)
        return SearchReport(query=target, batch=is_batch, entries=entries)

    ext_pool: dict[str, list[ProofInfo]] | None = None
    if proofs_dir is not None:
        _, ext_pool = _discover_external_proofs(proofs_dir)

    tag_commit = repo.resolve_tag_commit(target)
    if tag_commit is not None:
        m_hex = digest_hex(merkle_from_tree(repo, tag_commit).root)
    else:
        if not _PINNED_HEX_RE.fullmatch(target):
            raise ConfigError(
                f"invalid search target {target!r}: pass an existing proof path, a Git tag, "
                "or an 8+ character commit/digest hex prefix "
                "(moving refs like HEAD/main and merkle-v1:... are not accepted)"
            )
        commit_oid = repo.resolve_commit_prefix(target)
        commit_m = (
            digest_hex(merkle_from_tree(repo, commit_oid).root) if commit_oid is not None else None
        )
        known_digests = set(ext_pool) if ext_pool is not None else _list_local_digest_keys(repo)
        digest_m = _match_hex_prefix(known_digests, target)

        if commit_m is not None and digest_m is not None and commit_m != digest_m:
            assert commit_oid is not None
            raise ConfigError(
                f"ambiguous search target {target!r}: matches both commit {commit_oid[:8]} "
                f"and proof digest {digest_m[:8]}"
            )
        resolved = commit_m or digest_m
        if resolved is None:
            raise ConfigError(
                f"no matching Git commit or proof digest found for {target!r}"
            )
        m_hex = resolved

    proofs_by_digest = (
        {m_hex: ext_pool.get(m_hex, [])}
        if ext_pool is not None
        else _load_local_proofs(repo, only_digests={m_hex})
    )
    entries = _build_entries(repo, [m_hex], proofs_by_digest)
    return SearchReport(query=target, batch=False, entries=entries)


def _summarize_proofs_badge(proofs: Sequence[ProofInfo]) -> str:
    if not proofs:
        return "(no proofs)"
    count_label = "1 proof" if len(proofs) == 1 else f"{len(proofs)} proofs"
    blocks = [p.bitcoin_block for p in proofs if p.bitcoin_block is not None]
    if blocks:
        return f"({count_label}, block {min(blocks)})"
    if any(p.status == "pending" for p in proofs):
        return f"({count_label}, pending)"
    return f"({count_label})"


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
                head = f"[{commit.oid[:8]}]"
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
                    parts.append(proof.proof_id[:12] if len(proof.proof_id) == 64 else proof.proof_id)
                if proof.signer_fingerprint:
                    parts.append(f"signer={proof.signer_fingerprint}")
                if proof.bitcoin_block is not None:
                    parts.append(f"block={proof.bitcoin_block}")
                if proof.source:
                    parts.append(f"({proof.source})")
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
            primary = format_aligned_commit(entry.digest_hex[:8], entry.commits[0])
            extra = f"  (+{len(entry.commits) - 1} more commits)" if len(entry.commits) > 1 else ""
            lines.append(f"  - {primary}{extra}  {badge}")
        else:
            lines.append(f"  - {entry.digest_hex[:8]}  (no matching commit)  {badge}")
    lines.append(_OFFLINE_DISCLAIMER)
    return "\n".join(lines)


def format_search_csv(report: SearchReport) -> str:
    """Serialize a SearchReport to UTF-8 CSV (one row per digest/commit/proof match)."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(_CSV_COLUMNS)
    for entry in report.entries:
        commits: Sequence[CommitSummary | None] = entry.commits or (None,)
        proofs: Sequence[ProofInfo | None] = entry.proofs or (None,)
        for commit in commits:
            for proof in proofs:
                writer.writerow(
                    [
                        entry.digest_hex,
                        entry.digest_merkle_v1,
                        commit.oid if commit is not None else "",
                        commit.oid[:8] if commit is not None else "",
                        ";".join(commit.tags) if commit is not None else "",
                        commit.date_iso if commit is not None else "",
                        commit.subject if commit is not None else "",
                        proof.status if proof is not None else "",
                        (proof.proof_id or "") if proof is not None else "",
                        (proof.signer_fingerprint or "") if proof is not None else "",
                        str(proof.bitcoin_block)
                        if proof is not None and proof.bitcoin_block is not None
                        else "",
                        proof.source if proof is not None else "",
                    ]
                )
    return buf.getvalue()
