"""Read-only, offline status inspection for tools, trust, records, pending, and sync."""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from fossils import __version__
from fossils.config import Config
from fossils.git import CommitSummary, ConfigError, FossilsError, Repo, redact_url
from fossils.merkle import DIGEST_SCHEME
from fossils.ots import describe_ots_verification
from fossils.records import RECORDS_REF, align_digests_to_commits
from fossils.signing import derive_public_key, public_key_fingerprint, resolve_signing_key_path
from fossils.stamp import list_pending_entries
from fossils.sync import REMOTE_RECORDS_REF, REMOTE_WORK_REF

_TOOL_TIMEOUT_SECONDS = 5
_STATUS_CONFIRMED_LIMIT = 5
_SUBJECT_MAX_CHARS = 60


@dataclass(frozen=True)
class ToolStatus:
    """Availability and version summary for an external CLI dependency."""

    name: str
    available: bool
    version: str | None = None
    error: str | None = None


@dataclass(frozen=True)
class SyncState:
    """Comparison between a local ref and its remote tracking ref."""

    state: str  # not_synced | synced | ahead | behind | diverged | remote_only
    ahead: int = 0
    behind: int = 0


@dataclass(frozen=True)
class AlignedProofItem:
    """Display summary for one confirmed snapshot or pending request aligned to Git."""

    short_id: str
    commit: CommitSummary | None = None
    commit_oid_hint: str | None = None
    proof_count: int = 1
    unreadable: bool = False


@dataclass(frozen=True)
class StatusReport:
    """Aggregated read-only status snapshot."""

    in_repo: bool
    tools: tuple[ToolStatus, ...]
    repo_root: Path | None = None
    config_path: Path | None = None
    config_exists: bool = False
    config: Config | None = None
    signing_key_exists: bool = False
    signing_key_fingerprint: str | None = None
    effective_trusted_fingerprints: tuple[str, ...] = ()
    proof_count: int = 0
    confirmed_items: tuple[AlignedProofItem, ...] = ()
    pending_items: tuple[AlignedProofItem, ...] = ()
    work_sync: SyncState | None = None
    records_sync: SyncState | None = None


def _first_line(*streams: bytes) -> str | None:
    for stream in streams:
        for line in stream.decode("utf-8", errors="replace").splitlines():
            if stripped := line.strip():
                return stripped
    return None


def _truncate_subject(subject: str, limit: int = _SUBJECT_MAX_CHARS) -> str:
    if len(subject) <= limit:
        return subject
    return subject[: limit - 3].rstrip() + "..."


def format_aligned_commit(
    short_id: str,
    commit: CommitSummary,
    *,
    subject_limit: int = _SUBJECT_MAX_CHARS,
) -> str:
    """Format a Style-C aligned line: `<8hex>  [<8commit>] (tag)  <subject>`."""
    head = f"{short_id}  [{commit.oid[:8]}]"
    if commit.tags:
        head += f" ({', '.join(commit.tags)})"
    subj = _truncate_subject(commit.subject, subject_limit) if commit.subject else ""
    return f"{head}  {subj}" if subj else head


def _probe_tool(name: str, binary: str, version_args: tuple[str, ...]) -> ToolStatus:
    resolved = shutil.which(binary)
    if resolved is None:
        return ToolStatus(name=name, available=False, error="not found")
    # OpenSSH reports its version through `ssh -V` rather than `ssh-keygen -V`.
    probe_bin = resolved
    if name == "ssh-keygen":
        sibling_ssh = Path(resolved).with_name("ssh")
        probe_bin = str(sibling_ssh) if sibling_ssh.is_file() else (shutil.which("ssh") or resolved)
    try:
        proc = subprocess.run(
            [probe_bin, *version_args],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=_TOOL_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return ToolStatus(name=name, available=False, error="timeout")
    except OSError as exc:
        return ToolStatus(name=name, available=False, error=str(exc))

    line = _first_line(proc.stdout, proc.stderr)
    if proc.returncode != 0:
        if name == "ssh-keygen":
            return ToolStatus(name=name, available=True, version="installed")
        return ToolStatus(name=name, available=False, error=line or f"exit {proc.returncode}")
    return ToolStatus(name=name, available=True, version=line or "ok")


def _probe_tools(config: Config | None = None) -> tuple[ToolStatus, ...]:
    age_bin = config.age_bin if config is not None else "age"
    ots_status = (
        _probe_tool("ots", config.ots_bin, ("--version",))
        if config is not None and config.ots_backend == "cli"
        else ToolStatus(
            name="ots",
            available=True,
            version=f"built-in native ({describe_ots_verification(config)})",
        )
    )
    return (
        _probe_tool("git", "git", ("--version",)),
        _probe_tool("ssh-keygen", "ssh-keygen", ("-V",)),
        _probe_tool("age", age_bin, ("--version",)),
        ots_status,
    )


def _collect_confirmed_items(repo: Repo) -> tuple[int, tuple[AlignedProofItem, ...]]:
    """Count formal proofs and align confirmed snapshots to local commits (newest first)."""
    records_oid = repo.resolve_ref(RECORDS_REF)
    if records_oid is None:
        return 0, ()
    proofs_oid = repo.resolve_ref(f"{records_oid}:proofs")
    if proofs_oid is None:
        return 0, ()

    scheme_b = DIGEST_SCHEME.encode("ascii")
    pids_by_m: dict[str, set[str]] = {}
    for entry in repo.ls_tree_recursive(proofs_oid):
        parts = entry.path.split(b"/")
        if len(parts) >= 4 and parts[0] == scheme_b:
            m_hex = parts[1].decode("ascii", errors="replace")
            pid = parts[2].decode("ascii", errors="replace")
            pids_by_m.setdefault(m_hex, set()).add(pid)
    if not pids_by_m:
        return 0, ()

    total_proofs = sum(len(pids) for pids in pids_by_m.values())
    snapshot_tree_oids: dict[str, str] = {}
    snaps_oid = repo.resolve_ref(f"{records_oid}:snapshots/{DIGEST_SCHEME}")
    if snaps_oid is not None:
        for entry in repo.ls_tree(snaps_oid):
            if entry.obj_type == "tree":
                snapshot_tree_oids[entry.path.decode("ascii", errors="replace")] = entry.oid

    work_commits = repo.list_work_commits()
    commit_rank = {commit.oid: idx for idx, commit in enumerate(work_commits)}
    aligned = align_digests_to_commits(
        repo,
        set(pids_by_m),
        snapshot_tree_oids=snapshot_tree_oids,
        commits=work_commits,
    )

    ranked: list[tuple[int, str, AlignedProofItem]] = []
    unmatched_rank = len(work_commits)
    for m_hex, pids in pids_by_m.items():
        commits = aligned.get(m_hex, ())
        primary = commits[0] if commits else None
        rank = commit_rank[primary.oid] if primary is not None else unmatched_rank
        ranked.append(
            (
                rank,
                m_hex,
                AlignedProofItem(
                    short_id=m_hex[:8],
                    commit=primary,
                    proof_count=len(pids),
                ),
            )
        )
    ranked.sort(key=lambda row: (row[0], row[1]))
    return total_proofs, tuple(item for _, _, item in ranked)


def _collect_pending_items(repo: Repo) -> tuple[AlignedProofItem, ...]:
    """Read local pending directories and batch-resolve their anchored commits."""
    entries = list_pending_entries(repo)
    if not entries:
        return ()
    summaries = repo.commit_summaries(
        [entry.commit_oid for entry in entries if entry.commit_oid is not None]
    )
    items: list[AlignedProofItem] = []
    for entry in entries:
        commit = summaries.get(entry.commit_oid) if entry.commit_oid is not None else None
        if entry.unreadable and commit is None and entry.commit_oid is None:
            items.append(AlignedProofItem(short_id=entry.request_id, unreadable=True))
            continue
        short_id = (entry.digest_hex or entry.request_id)[:8]
        items.append(
            AlignedProofItem(
                short_id=short_id,
                commit=commit,
                commit_oid_hint=entry.commit_oid,
                unreadable=entry.unreadable,
            )
        )
    return tuple(items)


def _compute_sync_state(repo: Repo, local_ref: str, remote_ref: str) -> SyncState:
    local_oid = repo.resolve_ref(local_ref)
    remote_oid = repo.resolve_ref(remote_ref)
    if remote_oid is None:
        return SyncState(state="not_synced")
    if local_oid is None:
        return SyncState(state="remote_only")
    if local_oid == remote_oid:
        return SyncState(state="synced")

    ahead, behind = repo.ahead_behind(local_oid, remote_oid)
    if ahead == 0 and behind == 0:
        state = "synced"
    elif ahead > 0 and behind == 0:
        state = "ahead"
    elif ahead == 0 and behind > 0:
        state = "behind"
    else:
        state = "diverged"
    return SyncState(state=state, ahead=ahead, behind=behind)


def collect_status(cwd: Path | None = None) -> StatusReport:
    """Collect a read-only, offline status report for the current directory."""
    try:
        repo = Repo.open(cwd=cwd)
    except ConfigError:
        return StatusReport(in_repo=False, tools=_probe_tools())

    cfg_path = Config.path_for(repo)
    config = Config.from_repo(repo)
    tools = _probe_tools(config)
    ssh_ok = any(t.name == "ssh-keygen" and t.available for t in tools)

    signing_key_exists = False
    signing_key_fp: str | None = None
    if config.signing_key is not None:
        key_path = resolve_signing_key_path(repo, config.signing_key)
        signing_key_exists = key_path.is_file()
        if signing_key_exists and ssh_ok:
            try:
                signing_key_fp = public_key_fingerprint(derive_public_key(key_path))
            except FossilsError:
                signing_key_fp = None

    effective_trusted = list(
        dict.fromkeys(
            ([signing_key_fp] if signing_key_fp is not None else [])
            + list(config.trusted_fingerprints)
        )
    )
    work_sync = (
        _compute_sync_state(repo, f"refs/heads/{config.work_branch}", REMOTE_WORK_REF)
        if config.work_branch is not None
        else None
    )
    proof_count, confirmed_items = _collect_confirmed_items(repo)
    return StatusReport(
        in_repo=True,
        tools=tools,
        repo_root=repo.toplevel,
        config_path=cfg_path,
        config_exists=cfg_path.is_file(),
        config=config,
        signing_key_exists=signing_key_exists,
        signing_key_fingerprint=signing_key_fp,
        effective_trusted_fingerprints=tuple(effective_trusted),
        proof_count=proof_count,
        confirmed_items=confirmed_items,
        pending_items=_collect_pending_items(repo),
        work_sync=work_sync,
        records_sync=_compute_sync_state(repo, RECORDS_REF, REMOTE_RECORDS_REF),
    )


def _format_sync(sync: SyncState) -> str:
    match sync.state:
        case "not_synced":
            return "not yet synced"
        case "remote_only":
            return "remote only (local ref missing)"
        case "synced":
            return "synced"
        case "ahead":
            return f"ahead {sync.ahead}"
        case "behind":
            return f"behind {sync.behind}"
        case "diverged":
            return f"diverged (+{sync.ahead}/-{sync.behind})"
        case _:
            return sync.state


def _format_aligned_item(item: AlignedProofItem, *, is_pending: bool) -> str:
    suffix = f"  ({item.proof_count} proofs)" if item.proof_count > 1 else ""
    if item.commit is not None:
        return f"    - {format_aligned_commit(item.short_id, item.commit)}{suffix}"
    if item.unreadable:
        return f"    - {item.short_id}  (unreadable metadata)"
    if is_pending and item.commit_oid_hint is not None:
        return f"    - {item.short_id}  [{item.commit_oid_hint[:8]}] (commit missing)"
    if is_pending:
        return f"    - {item.short_id}  (commit unknown)"
    return f"    - {item.short_id}  (snapshot only; no matching commit){suffix}"


def format_status(report: StatusReport) -> str:
    """Format a StatusReport into clean human-readable terminal output."""
    cfg = report.config
    age_needed = bool(
        cfg is not None
        and (cfg.remote or cfg.remote_branch or cfg.age_identities or cfg.age_recipients)
    )
    lines = [f"Fossils {__version__}", "", "Tools:"]
    for tool in report.tools:
        if tool.available:
            lines.append(f"  {tool.name:<11} ok ({tool.version or 'ok'})")
        elif tool.name == "age" and not age_needed:
            lines.append(f"  {tool.name:<11} not installed (optional; only needed for epush/epull)")
        else:
            lines.append(f"  {tool.name:<11} missing ({tool.error or 'unavailable'})")

    lines.append("")
    if not report.in_repo or cfg is None:
        lines.append("Repository: not inside a Git repository")
        return "\n".join(lines)

    cfg_label = (
        str(report.config_path)
        if report.config_exists
        else f"{report.config_path} (not initialized; run `fossils config init`)"
    )
    lines.extend(
        [
            f"Repository: {report.repo_root}",
            f"  config:      {cfg_label}",
            f"  work branch: {cfg.work_branch or '(not configured)'}",
            "",
            "Identity & Trust:",
        ]
    )
    if cfg.signing_key is None:
        lines.append("  signing key: (not configured)")
    elif not report.signing_key_exists:
        lines.append(f"  signing key: {cfg.signing_key} (missing)")
    elif report.signing_key_fingerprint is not None:
        lines.append(f"  signing key: {cfg.signing_key} ({report.signing_key_fingerprint})")
    else:
        lines.append(f"  signing key: {cfg.signing_key} (exists, fingerprint unavailable)")

    total_trusted = len(report.effective_trusted_fingerprints)
    if cfg.trusted_fingerprints:
        lines.append(f"  trusted:     {total_trusted} key(s)")
        lines.extend(f"    - {fp}" for fp in report.effective_trusted_fingerprints)
    elif total_trusted == 1:
        lines.append("  trusted:     1 key (signing key)")
    else:
        lines.append("  trusted:     (none)")

    lines.extend(["", "Proofs (local):", f"  confirmed:   {report.proof_count}"])
    for item in report.confirmed_items[:_STATUS_CONFIRMED_LIMIT]:
        lines.append(_format_aligned_item(item, is_pending=False))
    hidden_confirmed = len(report.confirmed_items) - _STATUS_CONFIRMED_LIMIT
    if hidden_confirmed > 0:
        lines.append(f"    ... and {hidden_confirmed} more (use `fossils search` to inspect)")

    pending_header = (
        f"  pending:     {len(report.pending_items)} "
        "(waiting for Bitcoin; run `fossils stamp --update`)"
        if report.pending_items
        else "  pending:     0"
    )
    lines.append(pending_header)
    for item in report.pending_items:
        lines.append(_format_aligned_item(item, is_pending=True))
    lines.extend(["", "Channels:"])

    has_sync_config = bool(cfg.remote or cfg.remote_branch)
    has_sync_refs = (
        report.work_sync is not None and report.work_sync.state != "not_synced"
    ) or (report.records_sync is not None and report.records_sync.state != "not_synced")
    if not has_sync_config and not has_sync_refs:
        lines.append("  encrypted sync (epush/epull): not configured")
    else:
        if cfg.remote and cfg.remote_branch:
            sync_target = f"{redact_url(cfg.remote)} -> branch `{cfg.remote_branch}`"
        elif cfg.remote:
            sync_target = f"{redact_url(cfg.remote)} (remote_branch not set)"
        elif cfg.remote_branch:
            sync_target = f"(remote not set) -> branch `{cfg.remote_branch}`"
        else:
            sync_target = "(tracked locally; [sync].remote not configured)"
        lines.append(f"  encrypted sync (epush/epull): {sync_target}")
        if report.work_sync is not None and cfg.work_branch is not None:
            lines.append(f"    work ({cfg.work_branch}):   {_format_sync(report.work_sync)}")
        else:
            lines.append("    work:        (work_branch not configured)")
        assert report.records_sync is not None
        lines.append(f"    proofs:      {_format_sync(report.records_sync)}")

    if cfg.publish_remote and cfg.publish_branch:
        pub_target = f"{redact_url(cfg.publish_remote)} -> branch `{cfg.publish_branch}`"
    elif cfg.publish_remote:
        pub_target = f"{redact_url(cfg.publish_remote)} (branch not set)"
    elif cfg.publish_branch:
        pub_target = f"(remote not set) -> branch `{cfg.publish_branch}`"
    else:
        pub_target = "not configured"
    lines.append(f"  public publish (publish):     {pub_target}")
    return "\n".join(lines)
