"""Pure CLI stdout/stderr rendering for human-readable text and `--json` (schema v1)."""

from __future__ import annotations

import datetime
import json
from collections.abc import Mapping
from dataclasses import dataclass
from functools import singledispatch
from pathlib import Path, PurePath

from fossils import __version__
from fossils.config import Config, format_config
from fossils.export import ExportResult, VerifyResult
from fossils.fsck import FsckReport, LocalFsckResult, RemoteFsckResult, format_fsck
from fossils.git import CommitSummary, ConfigError, ConflictError, VerificationError
from fossils.publish import PublicAuditResult, PublishResult
from fossils.records import format_aligned_commit
from fossils.search import ProofInfo, SearchEntry, SearchReport, format_search_report
from fossils.stamp import (
    PENDING_EXIT_CODE,
    AdmittedProof,
    PendingSummary,
    StampResult,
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
class ExitOutcome:
    """Wrap any renderable outcome with a non-zero exit code and error message."""

    outcome: object
    exit_code: int
    error_message: str


@dataclass(frozen=True)
class ConfigOutcome:
    """CLI outcome for `fossils config` (`show` / `path` / `init`)."""

    action: str
    path: Path
    exists: bool | None = None
    config: Config | None = None


@dataclass(frozen=True)
class StampOutcome:
    """CLI outcome for `fossils stamp` pairing `StampResult` with metadata."""

    result: StampResult
    pending_by_id: Mapping[str, PendingSummary]
    commits: Mapping[str, CommitSummary] | None = None
    signer_fp: str | None = None


@dataclass(frozen=True)
class UpdatePendingOutcome:
    """CLI outcome for `fossils stamp --update` pairing `UpdatePendingResult` with metadata."""

    result: UpdatePendingResult
    pending_by_id: Mapping[str, PendingSummary]
    commits: Mapping[str, CommitSummary] | None = None


@dataclass(frozen=True)
class PushOutcome:
    """CLI outcome for `fossils epush`."""

    result: PushResult
    work_branch: str = ""
    current_branch: str | None = None
    pending_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class PublishOutcome:
    """CLI outcome for `fossils publish`."""

    result: PublishResult
    display_target: str


# -- Human-readable text renderers --


@singledispatch
def _render_text(outcome: object) -> str:
    raise TypeError(f"unsupported text render type: {type(outcome).__name__}")


@_render_text.register
def _(report: StatusReport) -> str:
    return format_status(report)


@_render_text.register
def _(outcome: ConfigOutcome) -> str:
    if outcome.action == "path":
        return str(outcome.path)
    if outcome.action == "init":
        return (
            f"created {outcome.path}\n"
            "edit it to choose your keys and remotes, then run `fossils status` to check your setup."
        )
    if not outcome.exists or outcome.config is None:
        return (
            f"config not initialized: {outcome.path}\n"
            "run `fossils init` (or `fossils config init` for a blank template)."
        )
    return format_config(outcome.path, outcome.config)


def _format_pending_lines(
    pending_remaining: tuple[str, ...],
    pending_by_id: Mapping[str, PendingSummary],
    commits: Mapping[str, CommitSummary] | None,
    errors_by_id: Mapping[str, UpgradeError] | None = None,
) -> list[str]:
    if not pending_remaining:
        return []
    commit_map = commits or {}
    err_map = errors_by_id or {}
    has_errors = any(req_id in err_map for req_id in pending_remaining)
    lines = [
        f"pending: {len(pending_remaining)}"
        if has_errors
        else f"pending: {len(pending_remaining)} (waiting for Bitcoin)"
    ]
    for req_id in pending_remaining:
        entry = pending_by_id.get(req_id)
        commit = (
            commit_map.get(entry.commit_oid)
            if entry is not None and entry.commit_oid is not None
            else None
        )
        short_id = entry.digest_hex[:8] if entry is not None and entry.digest_hex else req_id
        if commit is not None:
            head = format_aligned_commit(short_id, commit)
        elif entry is not None and entry.commit_oid is not None:
            head = f"{short_id}  [{entry.commit_oid[:8]}] (commit missing)"
        else:
            head = short_id
        err = err_map.get(req_id)
        if err is not None:
            lines.append(f"  - {head}  (upgrade deferred: {err.message})")
        elif has_errors:
            lines.append(f"  - {head}  (waiting for Bitcoin)")
        else:
            lines.append(f"  - {head}")
    return lines


@_render_text.register
def _(outcome: StampOutcome) -> str:
    result = outcome.result
    commit_short = result.commit_oid[:8]
    detail = f"commit {commit_short}, merkle-v1/{result.digest_hex}"
    lines: list[str] = []

    if result.status == "created":
        lines.append(f"pending created: {result.request_id} ({detail})")
    elif result.status == "already_stamped":
        lines.append(f"already stamped: merkle-v1/{result.digest_hex} (commit {commit_short})")
    elif result.status == "already_pending":
        lines.append(f"already pending: {result.request_id} ({detail})")
    if outcome.signer_fp is not None:
        lines.append(f"signer: {outcome.signer_fp}")

    lines.extend(
        _format_pending_lines(result.pending_remaining, outcome.pending_by_id, outcome.commits)
    )
    if result.status in ("created", "already_pending"):
        lines.append(
            "note: local pending receipt waiting for Bitcoin confirmation (not uploaded by epush)."
        )
        lines.append("next: keep this repo and run `fossils stamp --update` on this device later.")
    return "\n".join(lines)


@_render_text.register
def _(outcome: UpdatePendingOutcome) -> str:
    result = outcome.result
    commit_map = outcome.commits or {}
    errors_by_id = {err.request_id: err for err in result.upgrade_errors}
    lines: list[str] = []

    if result.admitted:
        lines.append(f"admitted: {len(result.admitted)}")
        for item in result.admitted:
            commit = commit_map.get(item.commit_oid)
            head = (
                format_aligned_commit(item.digest_hex[:8], commit)
                if commit is not None
                else f"{item.digest_hex[:8]}  [{item.commit_oid[:8]}]"
            )
            lines.append(
                f"  - {head}  (block {item.block_height}, proof {item.proof_id[:8]})"
            )

    lines.extend(
        _format_pending_lines(
            result.pending_remaining, outcome.pending_by_id, outcome.commits, errors_by_id
        )
    )
    for err in result.upgrade_errors:
        if err.request_id not in result.pending_remaining:
            lines.append(f"warning: pending {err.request_id} upgrade deferred ({err.message})")
    return "\n".join(lines) if lines else "no pending requests to update"


@_render_text.register
def _(outcome: PushOutcome) -> str:
    result = outcome.result
    lines: list[str] = []
    work_desc = (
        f"{outcome.work_branch} @ {result.work_oid[:12]}"
        if outcome.work_branch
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
    if outcome.pending_ids:
        lines.append(
            f"notice: {len(outcome.pending_ids)} local pending request(s) NOT uploaded "
            f"({', '.join(outcome.pending_ids)}); run `fossils stamp --update` to complete them."
        )
    if outcome.work_branch and outcome.current_branch != outcome.work_branch:
        lines.append("")
        if outcome.current_branch is not None:
            lines.append(
                f"warning: HEAD is on branch {outcome.current_branch!r}, not configured "
                f"[sync].work_branch {outcome.work_branch!r}; commits on "
                f"{outcome.current_branch!r} were NOT backed up."
            )
        else:
            lines.append(
                f"warning: HEAD is detached, not on configured "
                f"[sync].work_branch {outcome.work_branch!r}; commits on detached HEAD "
                "were NOT backed up."
            )
    return "\n".join(lines)


@_render_text.register
def _(result: PullResult) -> str:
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


@_render_text.register
def _(outcome: PublishOutcome) -> str:
    result = outcome.result
    target = outcome.display_target
    if result.nothing_to_publish:
        return f"up to date: {target} ({result.branch} @ {result.commit_oid[:12]})"
    lines = [f"published to {target} ({result.branch} @ {result.commit_oid[:12]}):"]
    lines.extend(f"  - {path}" for path in result.published_paths)
    if not result.published_paths:
        lines.append("  (templates updated)")
    return "\n".join(lines)


@_render_text.register
def _(result: ExportResult) -> str:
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


@_render_text.register
def _(result: VerifyResult) -> str:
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


@_render_text.register
def _(report: FsckReport) -> str:
    return format_fsck(report)


@_render_text.register
def _(report: SearchReport) -> str:
    return format_search_report(report)


# -- Structured JSON serializers (schema v1, fail-closed `json.dumps(default=...)`) --


def _pick(obj: object, *names: str) -> dict[str, object]:
    return {name: getattr(obj, name) for name in names}


@singledispatch
def _json_default(obj: object) -> object:
    raise TypeError(f"unsupported JSON value type: {type(obj).__name__}")


@_json_default.register
def _(path: PurePath) -> str:
    return str(path)


@_json_default.register
def _(commit: CommitSummary) -> dict[str, object]:
    return _pick(commit, "oid", "tree_oid", "date_iso", "tags", "subject")


@_json_default.register
def _(sync: SyncState) -> dict[str, object]:
    return _pick(sync, "state", "ahead", "behind")


@_json_default.register
def _(tool: ToolStatus) -> dict[str, object]:
    return _pick(tool, "name", "available", "version", "error")


@_json_default.register
def _(item: AdmittedProof) -> dict[str, object]:
    return _pick(item, "digest_hex", "proof_id", "block_height", "commit_oid")


@_json_default.register
def _(err: UpgradeError) -> dict[str, object]:
    return _pick(err, "request_id", "message", "exit_code")


@_json_default.register
def _(local: LocalFsckResult) -> dict[str, object]:
    return _pick(
        local,
        "object_format",
        "records_present",
        "snapshot_count",
        "proof_count",
        "pending_healthy",
        "work_commit_date",
    )


@_json_default.register
def _(remote: RemoteFsckResult) -> dict[str, object]:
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
def _(audit: PublicAuditResult) -> dict[str, object]:
    return _pick(audit, "remote_url", "branch", "commit_oid", "snapshot_count", "proof_count")


@_json_default.register
def _(proof: ProofInfo) -> dict[str, object]:
    return _pick(proof, "status", "proof_id", "signer_fingerprint", "block_height", "source")


@_json_default.register
def _(entry: SearchEntry) -> dict[str, object]:
    return _pick(entry, "digest_hex", "commits", "proofs")


@_json_default.register
def _(report: StatusReport) -> dict[str, object]:
    return {
        **_pick(
            report,
            "in_repo",
            "repo_root",
            "config_path",
            "config_exists",
        ),
        "work_branch": report.config.work_branch if report.config is not None else None,
        **_pick(
            report,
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
                "request_id": item.request_id,
                "digest_hex": item.digest_hex,
                "commit_oid": item.commit.oid if item.commit is not None else item.commit_oid_hint,
                "commit": item.commit,
                "unreadable": item.unreadable,
            }
            for item in report.pending_items
        ],
        **_pick(report, "work_sync", "records_sync"),
    }


@_json_default.register
def _(outcome: ConfigOutcome) -> dict[str, object]:
    data = _pick(outcome, "action", "path")
    if outcome.action == "show":
        data["exists"] = bool(outcome.exists)
        data["config"] = outcome.config.redacted_dict() if outcome.config is not None else None
    return data


def _serialize_pending_remaining(
    pending_remaining: tuple[str, ...],
    pending_by_id: Mapping[str, PendingSummary],
) -> list[dict[str, object]]:
    return [
        {
            "request_id": req_id,
            "digest_hex": entry.digest_hex if entry is not None else None,
            "commit_oid": entry.commit_oid if entry is not None else None,
            "unreadable": entry.unreadable if entry is not None else False,
        }
        for req_id in pending_remaining
        for entry in (pending_by_id.get(req_id),)
    ]


@_json_default.register
def _(outcome: StampOutcome) -> dict[str, object]:
    result = outcome.result
    return {
        "action": "stamp",
        **_pick(result, "status", "request_id", "digest_hex", "commit_oid"),
        "pending_remaining": _serialize_pending_remaining(
            result.pending_remaining, outcome.pending_by_id
        ),
    }


@_json_default.register
def _(outcome: UpdatePendingOutcome) -> dict[str, object]:
    result = outcome.result
    return {
        "action": "update",
        "admitted": result.admitted,
        "pending_remaining": _serialize_pending_remaining(
            result.pending_remaining, outcome.pending_by_id
        ),
        "upgrade_errors": result.upgrade_errors,
    }


@_json_default.register
def _(outcome: PushOutcome) -> dict[str, object]:
    return {
        **_pick(
            outcome.result,
            "mode",
            "nothing_to_push",
            "outer_commit",
            "package_name",
            "work_oid",
            "records_oid",
            "records_untouched",
        ),
        "work_branch": outcome.work_branch,
        "current_branch": outcome.current_branch,
        "pending_ids": list(outcome.pending_ids),
    }


@_json_default.register
def _(result: PullResult) -> dict[str, object]:
    return _pick(
        result,
        "outer_commit",
        "skipped_download",
        "records_status",
        "work_status",
        "untrusted_fingerprints",
        "deferred_reason",
        "recipients_mismatch",
    )


@_json_default.register
def _(outcome: PublishOutcome) -> dict[str, object]:
    return _pick(
        outcome.result,
        "remote_url",
        "branch",
        "commit_oid",
        "published_paths",
        "nothing_to_publish",
    )


@_json_default.register
def _(result: ExportResult) -> dict[str, object]:
    return _pick(
        result,
        "dest",
        "digest_hex",
        "proof_id",
        "block_height",
        "file_count",
        "total_files",
        "selective",
    )


@_json_default.register
def _(result: VerifyResult) -> dict[str, object]:
    return _pick(
        result,
        "digest_hex",
        "proof_id",
        "author_fingerprint",
        "block_height",
        "block_time",
        "verified_by",
        "work_verified",
        "work_mode",
        "verified_files",
        "total_files",
        "matched_path",
    )


@_json_default.register
def _(report: FsckReport) -> dict[str, object]:
    return _pick(report, "offline_ots", "ots_source", "skipped", "local", "remote", "publish")


@_json_default.register
def _(report: SearchReport) -> dict[str, object]:
    return _pick(report, "query", "entries")


# -- Public rendering entry points --


def _format_json_envelope(
    *,
    command: str,
    exit_code: int,
    data: object | None = None,
    error_message: str | None = None,
) -> str:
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


def render_result(outcome: object, *, command: str, as_json: bool) -> tuple[str, int]:
    """Render a command outcome into terminal text or schema-v1 JSON, returning `(text, exit_code)`."""
    if isinstance(outcome, ExitOutcome):
        inner, exit_code, error_message = outcome.outcome, outcome.exit_code, outcome.error_message
    else:
        inner, exit_code, error_message = outcome, 0, None
    if as_json:
        return (
            _format_json_envelope(
                command=command,
                exit_code=exit_code,
                data=inner,
                error_message=error_message,
            ),
            exit_code,
        )
    return _render_text(inner), exit_code


def render_error(*, command: str, exit_code: int, message: str, as_json: bool) -> str:
    """Render a CLI error into either schema-v1 JSON or `error: ...` text."""
    if as_json:
        return _format_json_envelope(
            command=command,
            exit_code=exit_code,
            error_message=message,
        )
    return f"error: {message}"
