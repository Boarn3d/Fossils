"""Read-only consistency check and disaster-recovery drill (`fossils fsck`)."""

from __future__ import annotations

from dataclasses import dataclass

from fossils.config import Config
from fossils.merkle import reject_git_lfs_pointers
from fossils.git import Repo, VerificationError, WorkRepo
from fossils.ots import OtsBackend, build_ots_backend, describe_ots_verification
from fossils.progress import progress_prefix
from fossils.publish import PublicAuditResult, audit_public_branch
from fossils.records import RECORDS_REF, RecordsCommit
from fossils.signing import trusted_fingerprint_set
from fossils.stamp import audit_pending_items
from fossils.sync import RemoteReplaySummary, open_replayed_remote


@dataclass(frozen=True)
class LocalFsckResult:
    """Read-only local repository, formal records, and pending-receipt check summary."""

    object_format: str
    records_present: bool
    snapshot_count: int
    proof_count: int
    pending_healthy: int
    work_commit_date: str | None = None


@dataclass(frozen=True)
class RemoteFsckResult:
    """Zero-trust isolated encrypted-remote recovery drill summary."""

    replay: RemoteReplaySummary
    snapshot_count: int
    proof_count: int
    work_relation: str
    records_relation: str


@dataclass(frozen=True)
class FsckReport:
    """Aggregated read-only `fossils fsck` report."""

    offline_ots: bool
    local: LocalFsckResult | None = None
    remote: RemoteFsckResult | None = None
    publish: PublicAuditResult | None = None
    skipped: tuple[str, ...] = ()
    ots_source: str = ""


def _compare_local_tip(repo: WorkRepo, local_ref: str, remote_oid: str) -> str:
    local_oid = repo.resolve_commit(local_ref)
    if local_oid is None:
        return "local_missing"
    if local_oid == remote_oid:
        return "synced"
    if repo.resolve_commit(remote_oid) is None:
        return "remote_unfetched"
    if repo.is_ancestor(local_oid, remote_oid):
        return "remote_ahead"
    if repo.is_ancestor(remote_oid, local_oid):
        return "local_ahead"
    return "diverged"


def _audit_records(
    records_repo: Repo,
    trust_repo: WorkRepo,
    config: Config,
    records_oid: str,
    *,
    strict_ots: bool,
    ots_backend: OtsBackend,
) -> tuple[int, int]:
    records = RecordsCommit.load(records_repo, records_oid)
    records.validate_history()
    if not records.proofs:
        return 0, 0
    trusted_fps = trusted_fingerprint_set(trust_repo, config, require_non_empty=True)
    records.validate_proofs(
        trusted_fps=trusted_fps,
        ots_backend=ots_backend,
        strict_ots=strict_ots,
    )
    return len(records.snapshots), sum(len(pm) for pm in records.proofs.values())


def _check_local(
    repo: WorkRepo,
    config: Config,
    *,
    strict_ots: bool,
    ots_backend: OtsBackend,
) -> LocalFsckResult:
    if repo.is_shallow():
        raise VerificationError(
            "local repository is a shallow clone; run `git fetch --unshallow` "
            "so history and backups are complete"
        )
    repo.fsck_full()

    work_commit_date: str | None = None
    if config.work_branch is not None:
        work_ref = f"refs/heads/{config.work_branch}"
        if repo.resolve_commit(work_ref) is not None:
            reject_git_lfs_pointers(repo, [work_ref])
            work_commit_date = repo.commit_committer_iso(work_ref)

    raw_records = repo.resolve_ref(RECORDS_REF)
    records_oid = repo.resolve_commit(RECORDS_REF) if raw_records is not None else None
    if raw_records is not None and records_oid is None:
        raise VerificationError(f"{RECORDS_REF} does not resolve to a valid commit: {raw_records}")
    records_present = records_oid is not None
    snapshot_count = 0
    proof_count = 0
    if records_oid is not None:
        snapshot_count, proof_count = _audit_records(
            repo,
            repo,
            config,
            records_oid,
            strict_ots=strict_ots,
            ots_backend=ots_backend,
        )

    pending_healthy, pending_errors = audit_pending_items(repo)
    if pending_errors:
        details = "; ".join(f"{req_id}: {err}" for req_id, err in pending_errors)
        raise VerificationError(f"corrupted local pending request(s): {details}")

    return LocalFsckResult(
        object_format=repo.object_format(),
        records_present=records_present,
        snapshot_count=snapshot_count,
        proof_count=proof_count,
        pending_healthy=pending_healthy,
        work_commit_date=work_commit_date,
    )


def _check_remote(
    repo: WorkRepo,
    config: Config,
    *,
    strict_ots: bool,
    ots_backend: OtsBackend,
) -> RemoteFsckResult:
    with open_replayed_remote(repo, config) as (restored_repo, replay):
        snapshot_count, proof_count = _audit_records(
            restored_repo,
            repo,
            config,
            replay.records_oid,
            strict_ots=strict_ots,
            ots_backend=ots_backend,
        )

        assert config.work_branch is not None
        work_rel = _compare_local_tip(repo, f"refs/heads/{config.work_branch}", replay.work_oid)
        rec_rel = _compare_local_tip(repo, RECORDS_REF, replay.records_oid)
        return RemoteFsckResult(
            replay=replay,
            snapshot_count=snapshot_count,
            proof_count=proof_count,
            work_relation=work_rel,
            records_relation=rec_rel,
        )


def run_fsck(
    repo: WorkRepo,
    config: Config,
    *,
    check_local: bool = False,
    check_remote: bool = False,
    check_publish: bool = False,
    offline: bool = False,
    ots_backend: OtsBackend | None = None,
) -> FsckReport:
    """Run read-only integrity checks and disaster-recovery drills across requested scopes."""
    explicit = check_local or check_remote or check_publish
    skipped: list[str] = []

    if explicit:
        do_local = check_local
        do_remote = check_remote
        do_publish = check_publish
    else:
        do_local = True
        do_remote = bool(config.sync_remote or config.sync_remote_branch)
        do_publish = bool(config.publish_remote or config.publish_branch)
        if not do_remote:
            skipped.append("remote")
        if not do_publish:
            skipped.append("publish")

    strict_ots = not offline
    backend = ots_backend if ots_backend is not None else build_ots_backend(config)
    if do_local:
        with progress_prefix("fsck local"):
            local_res = _check_local(repo, config, strict_ots=strict_ots, ots_backend=backend)
    else:
        local_res = None
    if do_remote:
        with progress_prefix("fsck remote"):
            remote_res = _check_remote(repo, config, strict_ots=strict_ots, ots_backend=backend)
    else:
        remote_res = None
    if do_publish:
        with progress_prefix("fsck publish"):
            publish_res = audit_public_branch(
                repo,
                config,
                strict_ots=strict_ots,
                ots_backend=backend,
            )
    else:
        publish_res = None
    return FsckReport(
        offline_ots=offline,
        local=local_res,
        remote=remote_res,
        publish=publish_res,
        skipped=tuple(skipped),
        ots_source=describe_ots_verification(config),
    )


def format_fsck(report: FsckReport) -> str:
    """Format a `FsckReport` into a concise, explicit terminal summary."""
    ots_line = (
        "offline structure only (Bitcoin verification skipped)"
        if report.offline_ots
        else f"strict ({report.ots_source or 'Bitcoin verifier'})"
    )
    lines = [f"fsck ok (ots: {ots_line})"]

    if report.local is not None:
        loc = report.local
        rec_desc = (
            f"{loc.snapshot_count} snapshot(s), {loc.proof_count} proof(s)"
            if loc.records_present
            else "none"
        )
        work_date_note = (
            f", latest_work={loc.work_commit_date}" if loc.work_commit_date is not None else ""
        )
        lines.append(
            f"  local:            ok (format={loc.object_format}, records={rec_desc}, "
            f"pending={loc.pending_healthy} ok{work_date_note})"
        )

    if report.remote is not None:
        rem = report.remote
        rp = rem.replay
        lines.append(
            f"  encrypted remote: ok ({rp.remote_url} [{rp.remote_branch}] @ {rp.outer_commit[:12]}, "
            f"base.age + {rp.delta_count} delta(s), inner={rp.inner_object_format}, "
            f"records={rem.snapshot_count} snapshot(s) / {rem.proof_count} proof(s), "
            f"latest_work={rp.work_commit_date}, "
            f"work={rem.work_relation}, records_sync={rem.records_relation}; "
            "decrypted with local identities only)"
        )
    elif "remote" in report.skipped:
        lines.append("  encrypted remote: skipped (not configured)")

    if report.publish is not None:
        pub = report.publish
        lines.append(
            f"  publish:          ok ({pub.remote_url} [{pub.branch}] @ {pub.commit_oid[:12]}, "
            f"{pub.snapshot_count} snapshot(s) / {pub.proof_count} proof(s), zero-leakage layout)"
        )
    elif "publish" in report.skipped:
        lines.append("  publish:          skipped (not configured)")

    return "\n".join(lines)
