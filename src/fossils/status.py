"""Read-only, offline status inspection for tools, trust, records, pending, and sync."""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from fossils import __version__
from fossils.config import Config
from fossils.git import ConfigError, FossilsError, Repo, redact_url
from fossils.ots import describe_ots_verification
from fossils.records import RECORDS_REF
from fossils.signing import derive_public_key, public_key_fingerprint, resolve_signing_key_path
from fossils.stamp import list_pending_ids
from fossils.sync import REMOTE_RECORDS_REF, REMOTE_WORK_REF

_TOOL_TIMEOUT_SECONDS = 5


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
    pending_ids: tuple[str, ...] = ()
    work_sync: SyncState | None = None
    records_sync: SyncState | None = None


def _first_line(*streams: bytes) -> str | None:
    for stream in streams:
        for line in stream.decode("utf-8", errors="replace").splitlines():
            if stripped := line.strip():
                return stripped
    return None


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


def _count_formal_proofs(repo: Repo) -> int:
    records_oid = repo.resolve_ref(RECORDS_REF)
    if records_oid is None:
        return 0
    proofs_oid = repo.resolve_ref(f"{records_oid}:proofs")
    if proofs_oid is None:
        return 0
    proof_dirs = {
        (parts[1], parts[2])
        for entry in repo.ls_tree_recursive(proofs_oid)
        if len(parts := entry.path.split(b"/")) >= 4 and parts[0] == b"merkle-v1"
    }
    return len(proof_dirs)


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
        proof_count=_count_formal_proofs(repo),
        pending_ids=list_pending_ids(repo),
        work_sync=work_sync,
        records_sync=_compute_sync_state(repo, RECORDS_REF, REMOTE_RECORDS_REF),
    )


def _format_sync(sync: SyncState) -> str:
    match sync.state:
        case "not_synced":
            return "not synced"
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


def format_status(report: StatusReport) -> str:
    """Format a StatusReport into clean human-readable terminal output."""
    lines = [f"Fossils {__version__}", "", "Tools:"]
    for tool in report.tools:
        detail = (tool.version or "ok") if tool.available else (tool.error or "unavailable")
        label = "ok" if tool.available else "missing"
        lines.append(f"  {tool.name:<11} {label} ({detail})")

    lines.append("")
    if not report.in_repo or report.config is None:
        lines.append("Repository: not inside a Git repository")
        return "\n".join(lines)

    cfg = report.config
    cfg_label = (
        str(report.config_path)
        if report.config_exists
        else f"{report.config_path} (not initialized; run `fossils config init`)"
    )
    lines.extend(
        [
            f"Repository: {report.repo_root}",
            f"  config:     {cfg_label}",
            f"  workBranch: {cfg.work_branch or '(not configured)'}",
            f"  remote:     {redact_url(cfg.remote) if cfg.remote else '(not configured)'}",
            f"  publish:    {redact_url(cfg.publish_remote) if cfg.publish_remote else '(not configured)'}",
            "",
            "Trust:",
        ]
    )
    if cfg.signing_key is None:
        lines.append("  signing_key: (not configured)")
    elif not report.signing_key_exists:
        lines.append(f"  signing_key: {cfg.signing_key} (missing)")
    elif report.signing_key_fingerprint is not None:
        lines.append(f"  signing_key: {cfg.signing_key} ({report.signing_key_fingerprint})")
    else:
        lines.append(f"  signing_key: {cfg.signing_key} (exists, fingerprint unavailable)")

    if cfg.trusted_fingerprints:
        lines.append("  trusted_fingerprints:")
        lines.extend(f"    - {fp}" for fp in cfg.trusted_fingerprints)
    else:
        lines.append("  trusted_fingerprints: (none)")
    lines.append(f"  total trusted fingerprints: {len(report.effective_trusted_fingerprints)}")

    work_sync_line = (
        f"  work ({cfg.work_branch} vs remote/work):       {_format_sync(report.work_sync)}"
        if report.work_sync is not None and cfg.work_branch is not None
        else "  work:                                (work_branch not configured)"
    )
    lines.extend(
        [
            "",
            "Records:",
            f"  formal proofs: {report.proof_count}",
            f"  pending:       {len(report.pending_ids)}",
            *(f"    - {req_id}" for req_id in report.pending_ids),
            "",
            "Sync:",
            work_sync_line,
            f"  records (records vs remote/records): {_format_sync(report.records_sync)}",  # type: ignore[arg-type]
        ]
    )
    return "\n".join(lines)
