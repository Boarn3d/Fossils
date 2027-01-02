"""Pure CLI stdout/stderr rendering for human-readable text and `--json` (schema v1)."""

from __future__ import annotations

import datetime
import json
from dataclasses import dataclass
from functools import singledispatch
from pathlib import Path, PurePath

from fossils import __version__
from fossils.config import format_config
from fossils.export import ExportResult, VerifyResult
from fossils.fsck import FsckReport, LocalFsckResult, RemoteFsckResult, format_fsck
from fossils.git import CommitSummary, ConfigError, ConflictError, VerificationError
from fossils.publish import PublicAuditResult, PublishResult
from fossils.records import format_aligned_commit
from fossils.search import ProofInfo, SearchEntry, SearchReport, format_search_report
from fossils.stamp import (
    PENDING_EXIT_CODE,
    AdmittedProof,
    PendingRequestItem,
    PendingSummary,
    StampReport,
    StampResult,
    UpdatePendingReport,
    UpdatePendingResult,
    UpgradeError,
)
from fossils.status import StatusReport, SyncState, ToolStatus, format_status
from fossils.sync import PullResult, PushResult

SCHEMA_VERSION = 1

_ERROR_TYPES: dict[int, str] = {
    ConfigError.exit_code: "config_error",
    VerificationError.exit_code: "verification_error",
    ConflictError.exit_code: "conflict_error",
    PENDING_EXIT_CODE: "pending",
    130: "interrupted",
}


@dataclass(frozen=True)
class ConfigReport:
    """CLI report for `fossils config` (`show` / `path` / `init`)."""

    action: str
    path: Path
    redacted_config: dict[str, dict[str, object]] | None = None

    @property
    def exists(self) -> bool | None:
        """Only `config show` reports the result of a config lookup."""
        if self.action == "show":
            return self.redacted_config is not None
        return None


@dataclass(frozen=True)
class PushReport:
    """CLI report for `fossils epush`."""

    result: PushResult
    work_branch: str = ""
    current_branch: str | None = None
    pending_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class PublishReport:
    """Keep the redacted remote label separate from the resolved push URL in PublishResult."""

    result: PublishResult
    redacted_remote: str


# -- Human-readable text renderers --


@singledispatch
def render_text(report: object) -> str:
    """Format a command result for the terminal."""
    raise TypeError(f"unsupported text render type: {type(report).__name__}")


render_text.register(StatusReport, format_status)
render_text.register(FsckReport, format_fsck)
render_text.register(SearchReport, format_search_report)


@render_text.register
def _render_config_report(report: ConfigReport) -> str:
    if report.action == "path":
        return str(report.path)
    if report.action == "init":
        return (
            f"created {report.path}\n"
            "edit it to choose your keys and remotes, then run `fossils status` to check your setup."
        )
    if report.redacted_config is None:
        return (
            f"config not initialized: {report.path}\n"
            "run `fossils init` (or `fossils config init` for a blank template)."
        )
    return format_config(report.path, report.redacted_config)


def _format_pending_requests(requests: tuple[PendingRequestItem, ...]) -> list[str]:
    if not requests:
        return []
    has_upgrade_errors = any(request.upgrade_error is not None for request in requests)
    suffix = "" if has_upgrade_errors else " (waiting for Bitcoin)"
    lines = [f"pending: {len(requests)}{suffix}"]
    for request in requests:
        short_id = request.short_id
        if request.commit is not None:
            head = format_aligned_commit(short_id, request.commit)
        elif request.commit_missing:
            head = f"{short_id}  [{request.short_commit_oid}] (commit missing)"
        else:
            head = short_id
        if request.upgrade_error is not None:
            lines.append(f"  - {head}  (upgrade deferred: {request.upgrade_error.message})")
        elif has_upgrade_errors:
            lines.append(f"  - {head}  (waiting for Bitcoin)")
        else:
            lines.append(f"  - {head}")
    return lines


@render_text.register
def _render_stamp_report(report: StampReport) -> str:
    result = report.result
    detail = f"commit {report.short_commit_oid}, merkle-v1/{result.digest_hex}"
    lines: list[str] = []

    if result.status == "created":
        lines.append(f"pending created: {result.request_id} ({detail})")
    elif result.status == "already_stamped":
        lines.append(f"already stamped: merkle-v1/{result.digest_hex} (commit {report.short_commit_oid})")
    elif result.status == "already_pending":
        lines.append(f"already pending: {result.request_id} ({detail})")
    lines.append(f"signer: {result.signer_fingerprint}")
    lines.extend(_format_pending_requests(report.pending_requests))
    if result.status in ("created", "already_pending"):
        lines.append(
            "note: local pending receipt waiting for Bitcoin confirmation (not uploaded by epush)."
        )
        lines.append("next: keep this repo and run `fossils stamp --update` on this device later.")
    return "\n".join(lines)


def format_strict_update_error(result: UpdatePendingResult) -> str:
    """Summarize a non-zero strict update for the JSON error alongside its data."""
    if result.upgrade_errors:
        return "; ".join(f"{e.request_id}: {e.message}" for e in result.upgrade_errors)
    return f"{len(result.pending_remaining)} pending request(s) still waiting for Bitcoin confirmation"


@render_text.register
def _render_update_report(report: UpdatePendingReport) -> str:
    lines: list[str] = []

    if report.admitted_proofs:
        lines.append(f"admitted: {len(report.admitted_proofs)}")
        for item in report.admitted_proofs:
            head = (
                format_aligned_commit(item.short_digest, item.commit)
                if item.commit is not None
                else f"{item.short_digest}  [{item.short_commit_oid}]"
            )
            lines.append(
                f"  - {head}  (block {item.proof.block_height}, proof {item.short_proof_id})"
            )

    lines.extend(_format_pending_requests(report.pending_requests))
    return "\n".join(lines) if lines else "no pending requests to update"


@render_text.register
def _render_push_report(report: PushReport) -> str:
    result = report.result
    lines: list[str] = []
    work_desc = (
        f"{report.work_branch} @ {result.work_oid[:12]}"
        if report.work_branch
        else result.work_oid[:12]
    )
    if result.nothing_to_push:
        lines.append(f"up to date: nothing to push ({work_desc})")
    else:
        outer_short = result.outer_commit[:12] if result.outer_commit else ""
        lines.append(
            f"epush ({result.mode}) succeeded: {result.package_name} "
            f"({work_desc}, outer {outer_short})"
        )
    if result.records_untouched:
        action = (
            "remote proofs were left untouched"
            if result.nothing_to_push
            else "pushed work only (remote proofs untouched)"
        )
        lines.append(f"notice: remote proofs are not yet verified locally; {action}.")
    if report.pending_ids:
        lines.append(
            f"notice: {len(report.pending_ids)} local pending request(s) NOT uploaded "
            f"({', '.join(report.pending_ids)}); run `fossils stamp --update` to complete them."
        )
    if report.work_branch and report.current_branch != report.work_branch:
        lines.append("")
        if report.current_branch is not None:
            lines.append(
                f"warning: HEAD is on branch {report.current_branch!r}, not configured "
                f"[sync].work_branch {report.work_branch!r}; commits on "
                f"{report.current_branch!r} were NOT backed up."
            )
        else:
            lines.append(
                f"warning: HEAD is detached, not on configured "
                f"[sync].work_branch {report.work_branch!r}; commits on detached HEAD "
                "were NOT backed up."
            )
    return "\n".join(lines)


@render_text.register
def _render_pull_result(result: PullResult) -> str:
    dl_note = "skipped (remote unchanged)" if result.skipped_download else "updated"
    lines = [
        f"epull {result.outer_commit[:12]}: download={dl_note}",
        f"  records: {result.records_status}",
        f"  work:    {result.work_status}",
    ]
    if result.untrusted_fingerprints:
        lines.append(
            "notice: remote records contain proofs signed by unconfigured key(s); "
            "formal records remain in refs/fossils/remote/records:"
        )
        lines.extend(f"  - {fp}" for fp in result.untrusted_fingerprints)
        lines.append(
            "verify out-of-band, then add the fingerprint to [keys].trusted_fingerprints "
            "in .git/fossils/config.toml and re-run `fossils epull`."
        )
    if result.deferred_reason is not None:
        lines.append(
            f"notice: remote records verification deferred ({result.deferred_reason}); "
            "formal records remain in refs/fossils/remote/records."
        )
    if result.work_status in ("diverged", "dirty_skipped", "branch_not_checked_out"):
        lines.append(
            "notice: working branch was not modified automatically; "
            "inspect or merge `refs/fossils/remote/work`."
        )
    if result.recipients_mismatch:
        lines.append(
            "warning: local age encryption recipients do not match the remote base.age "
            "recipient set; incremental `epush` will be rejected until you align "
            "[keys].age_recipients across devices or re-encrypt with `fossils epush --full`."
        )
    return "\n".join(lines)


@render_text.register
def _render_publish_report(report: PublishReport) -> str:
    result = report.result
    target = report.redacted_remote
    if result.nothing_to_publish:
        return f"up to date: {target} ({result.branch} @ {result.commit_oid[:12]})"
    lines = [f"published to {target} ({result.branch} @ {result.commit_oid[:12]}):"]
    lines.extend(f"  - {path}" for path in result.published_paths)
    if not result.published_paths:
        lines.append("  (templates updated)")
    return "\n".join(lines)


@render_text.register
def _render_export_result(result: ExportResult) -> str:
    scope = (
        f"selective {result.file_count} of {result.total_files} files"
        if result.selective
        else f"{result.file_count} files"
    )
    return (
        f"exported merkle-v1/{result.digest_hex} (proof {result.proof_id}, "
        f"block {result.block_height}, {scope}) -> {result.dest}\n\n"
        "note: if you copy or archive this export, test verifying a restored copy "
        "to confirm your backup preserves paths and bytes."
    )


@render_text.register
def _render_verify_result(result: VerifyResult) -> str:
    if not result.work_verified:
        work_line = "not checked"
    elif result.work_mode == "selective":
        if result.matched_path is not None:
            work_line = (
                f"verified (selective disclosure, 1 of {result.total_files} files: "
                f"{result.matched_path})"
            )
        else:
            work_line = (
                f"verified (selective disclosure, {result.verified_files} of "
                f"{result.total_files} files)"
            )
    else:
        work_line = f"verified (full snapshot, {result.verified_files} files)"

    btc_meta: list[str] = []
    if result.block_time is not None:
        iso_time = datetime.datetime.fromtimestamp(
            result.block_time, tz=datetime.timezone.utc
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
        btc_meta.append(f"header time {iso_time}")
    if result.verified_by is not None:
        btc_meta.append(f"verified via {result.verified_by}")
    btc_line = (
        f"block {result.block_height} ({', '.join(btc_meta)})"
        if btc_meta
        else f"block {result.block_height}"
    )
    return "\n".join(
        [
            f"digest:      merkle-v1/{result.digest_hex}",
            f"proof-id:    {result.proof_id}",
            f"author key:  {result.author_fingerprint}",
            f"bitcoin:     {btc_line}",
            f"work:        {work_line}",
        ]
    )


# -- Structured JSON serializers (schema v1, fail-closed `json.dumps(default=...)`) --


def _pick(obj: object, *names: str) -> dict[str, object]:
    return {name: getattr(obj, name) for name in names}


@singledispatch
def _json_default(obj: object) -> object:
    raise TypeError(f"unsupported JSON value type: {type(obj).__name__}")


def _json_fields(cls: type, *names: str) -> None:
    _json_default.register(cls, lambda obj: _pick(obj, *names))


_json_default.register(PurePath, str)

_json_fields(CommitSummary, "oid", "tree_oid", "date_iso", "tags", "subject")
_json_fields(SyncState, "state", "ahead", "behind")
_json_fields(ToolStatus, "name", "available", "version", "error")
_json_fields(AdmittedProof, "digest_hex", "proof_id", "block_height", "commit_oid")
_json_fields(PendingSummary, "request_id", "digest_hex", "commit_oid", "unreadable")
_json_fields(UpgradeError, "request_id", "message", "exit_code")
_json_fields(ProofInfo, "status", "proof_id", "signer_fingerprint", "block_height", "source")
_json_fields(SearchEntry, "digest_hex", "commits", "proofs")
_json_fields(SearchReport, "query", "entries")
_json_fields(PublicAuditResult, "remote_url", "branch", "commit_oid", "snapshot_count", "proof_count")
_json_fields(FsckReport, "offline_ots", "ots_source", "skipped", "local", "remote", "publish")
_json_fields(
    PublishResult,
    "remote_url", "branch", "commit_oid", "published_paths", "nothing_to_publish",
)
_json_fields(
    LocalFsckResult,
    "object_format", "records_present", "snapshot_count", "proof_count",
    "pending_healthy", "work_commit_date",
)
_json_fields(
    PullResult,
    "outer_commit", "skipped_download", "records_status", "work_status",
    "untrusted_fingerprints", "deferred_reason", "recipients_mismatch",
)
_json_fields(
    ExportResult,
    "dest", "digest_hex", "proof_id", "block_height", "file_count", "total_files", "selective",
)
_json_fields(
    VerifyResult,
    "digest_hex", "proof_id", "author_fingerprint", "block_height", "block_time", "verified_by",
    "work_verified", "work_mode", "verified_files", "total_files", "matched_path",
)


@_json_default.register
def _json_remote_fsck(remote: RemoteFsckResult) -> dict[str, object]:
    return {
        **_pick(
            remote.replay,
            "remote_url",
            "remote_branch",
            "outer_commit",
            "delta_count",
            "inner_object_format",
            "work_oid",
            "records_oid",
            "work_commit_date",
        ),
        **_pick(
            remote,
            "snapshot_count",
            "proof_count",
            "work_relation",
            "records_relation",
        ),
    }


@_json_default.register
def _json_status_report(report: StatusReport) -> dict[str, object]:
    return {
        **_pick(
            report,
            "in_repo",
            "repo_root",
            "config_path",
            "config_exists",
            "work_branch",
            "tools",
            "signing_key_exists",
            "signing_key_fingerprint",
            "effective_trusted_fingerprints",
            "proof_count",
        ),
        "confirmed": [
            _pick(item, "digest_hex", "proof_count", "commit") for item in report.confirmed_items
        ],
        "pending": [
            {
                **_pick(item.summary, "request_id", "digest_hex", "commit_oid"),
                "commit": item.commit,
                "unreadable": item.unreadable,
            }
            for item in report.pending_items
        ],
        **_pick(report, "work_sync", "records_sync"),
    }


@_json_default.register
def _json_config_report(report: ConfigReport) -> dict[str, object]:
    data = _pick(report, "action", "path")
    if (exists := report.exists) is not None:
        data["exists"] = exists
        data["config"] = report.redacted_config
    return data


@_json_default.register
def _json_unwrap_report(report: StampReport | UpdatePendingReport | PublishReport) -> object:
    return report.result


@_json_default.register
def _json_stamp_result(result: StampResult) -> dict[str, object]:
    return {
        "action": "stamp",
        **_pick(
            result,
            "status",
            "request_id",
            "digest_hex",
            "commit_oid",
            "signer_fingerprint",
            "pending_remaining",
        ),
    }


@_json_default.register
def _json_update_result(result: UpdatePendingResult) -> dict[str, object]:
    return {
        "action": "update",
        **_pick(result, "admitted", "pending_remaining", "upgrade_errors"),
    }


@_json_default.register
def _json_push_report(report: PushReport) -> dict[str, object]:
    return {
        **_pick(
            report.result,
            "mode",
            "nothing_to_push",
            "outer_commit",
            "package_name",
            "work_oid",
            "records_oid",
            "records_untouched",
        ),
        "work_branch": report.work_branch,
        "current_branch": report.current_branch,
        "pending_ids": list(report.pending_ids),
    }


def render_json(
    *,
    command: str,
    exit_code: int = 0,
    data: object | None = None,
    error_message: str | None = None,
) -> str:
    """Render a schema-v1 envelope, including results even on strict update failures."""
    payload: dict[str, object] = {
        "schema_version": SCHEMA_VERSION,
        "fossils_version": __version__,
        "ok": exit_code == 0,
        "command": command,
        "exit_code": exit_code,
    }
    if data is not None:
        payload["data"] = data
    if error_message is not None:
        payload["error"] = {
            "type": _ERROR_TYPES.get(exit_code, "error"),
            "message": error_message,
        }
    return json.dumps(payload, indent=2, default=_json_default, allow_nan=False)


def render_result(report: object, *, command: str, as_json: bool) -> tuple[str, int]:
    """Render a completed command and return its process exit code alongside the output."""
    exit_code = 0
    error_message = None
    if isinstance(report, UpdatePendingReport):
        exit_code = report.exit_code
        if as_json and exit_code:
            error_message = format_strict_update_error(report.result)
    if as_json:
        text = render_json(
            command=command, data=report, exit_code=exit_code, error_message=error_message,
        )
    else:
        text = render_text(report)
    return text, exit_code


def render_error(*, command: str, exit_code: int, message: str, as_json: bool) -> str:
    """Render a CLI error into either schema-v1 JSON or `error: ...` text."""
    if as_json:
        return render_json(command=command, exit_code=exit_code, error_message=message)
    return f"error: {message}"
