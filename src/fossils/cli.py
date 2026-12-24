"""Command-line entry point for Fossils."""

from __future__ import annotations

import argparse
import contextlib
import sys
from pathlib import Path

from fossils import __version__
from fossils.export import export_proof, verify_proof_dir
from fossils.git import ConfigError, FossilsError, find_repo, load_config
from fossils.ots import CliOtsBackend
from fossils.publish import publish_proofs
from fossils.signing import trusted_fingerprint_set
from fossils.stamp import StampReport, list_pending_ids, stamp
from fossils.status import collect_status, format_status
from fossils.sync import epull, epush


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fossils",
        description="Git-based work timestamping, encrypted sync, and proof publishing.",
    )
    parser.add_argument("--version", action="version", version=f"fossils {__version__}")
    subparsers = parser.add_subparsers(dest="command")

    subparsers.add_parser(
        "status",
        help="Show tool availability, trust configuration, records, pending items, and sync state.",
    )

    stamp_p = subparsers.add_parser(
        "stamp",
        help="Advance pending OTS requests and optionally create a new timestamp request.",
    )
    stamp_p.add_argument("commit", nargs="?", default=None, help="Git commit to stamp (default HEAD)")
    stamp_p.add_argument(
        "--update",
        action="store_true",
        help="Only upgrade and admit existing pending requests without creating a new one.",
    )

    epush_p = subparsers.add_parser(
        "epush",
        help="Encrypt work and formal records bundles and push to the encrypted remote.",
    )
    mode_group = epush_p.add_mutually_exclusive_group()
    mode_group.add_argument("--full", action="store_true", help="Rebuild full encrypted baseline.")
    mode_group.add_argument("--delta", action="store_true", help="Require incremental delta push.")
    epush_p.add_argument(
        "--force",
        action="store_true",
        help="With --full, allow replacing rewritten/diverged work history (force-with-lease).",
    )

    epull_p = subparsers.add_parser(
        "epull",
        help="Fetch, decrypt, verify, and merge work and formal records from encrypted remote.",
    )
    epull_p.add_argument(
        "remote",
        nargs="?",
        default=None,
        help="Optional remote name or URL (defaults to fossils.remote).",
    )
    epull_p.add_argument(
        "--allow-untrusted",
        action="store_true",
        help=(
            "Allow checking out work when no fossils.signingKey or fossils.trustedFingerprint "
            "is configured locally."
        ),
    )

    pub_p = subparsers.add_parser(
        "publish",
        help="Strictly verify and publish formal proofs to an independent public branch.",
    )
    pub_p.add_argument(
        "version",
        nargs="?",
        default=None,
        help="Git commit ref or h1:<base64> (mutually exclusive with --all)",
    )
    pub_p.add_argument("--all", dest="publish_all", action="store_true", help="Publish all proofs")
    pub_p.add_argument("--remote", default=None, help="Target Git remote name or URL")
    pub_p.add_argument("--branch", default=None, help="Target public branch (default proofs)")

    export_p = subparsers.add_parser(
        "export",
        help="Offline-verify and export work/, proof/, and VERIFY.md for a version.",
    )
    export_p.add_argument("version", help="Git commit ref or h1:<base64>")
    export_p.add_argument("dir", help="Destination directory (must not exist or be empty)")

    verify_p = subparsers.add_parser(
        "verify",
        help="Verify a proof directory and optionally check a work directory against it.",
    )
    verify_p.add_argument("proof_dir", help="Directory containing the 4 proof files")
    verify_p.add_argument("work_dir", nargs="?", default=None, help="Optional work directory")
    verify_p.add_argument("--work", dest="work_opt", default=None, help="Optional work directory")

    return parser


def _format_stamp_report(report: StampReport) -> str:
    lines: list[str] = []
    for h_hex, proof_id, height in report.admitted:
        lines.append(f"admitted: h1/{h_hex} proof={proof_id} (Bitcoin block {height})")
    if report.created_request_id is not None:
        lines.append(f"pending created: {report.created_request_id} (h1/{report.target_digest_hex})")
    elif report.reused_proof_hash is not None:
        lines.append(f"already stamped: h1/{report.reused_proof_hash}")
    elif report.reused_pending_id is not None:
        lines.append(f"already pending: {report.reused_pending_id} (h1/{report.target_digest_hex})")
    for req_id, err in report.upgrade_errors:
        lines.append(f"warning: pending {req_id} upgrade deferred ({err})")
    if report.pending_remaining:
        lines.append(
            f"pending remaining ({len(report.pending_remaining)}): "
            + ", ".join(report.pending_remaining)
        )
    return "\n".join(lines) if lines else "no pending requests to update"


def _cmd_stamp(args: argparse.Namespace) -> int:
    if args.update and args.commit is not None:
        raise ConfigError("--update cannot be combined with a target commit")
    repo = find_repo()
    report = stamp(repo, load_config(repo), target=args.commit, update_only=args.update)
    print(_format_stamp_report(report))
    return 0


def _cmd_epush(args: argparse.Namespace) -> int:
    repo = find_repo()
    result = epush(repo, load_config(repo), full=args.full, delta=args.delta, force=args.force)

    lines: list[str] = []
    if result.nothing_to_push:
        lines.append("up to date: nothing to push")
    else:
        lines.append(
            f"epush ({result.mode}) succeeded: {result.package_name} "
            f"(outer {result.outer_commit[:12] if result.outer_commit else ''})"
        )

    if result.records_untouched:
        lines.append(
            "notice: remote proofs are not yet verified locally; pushed work only "
            "(remote proofs untouched)."
        )

    pending_ids = list_pending_ids(repo)
    if pending_ids:
        lines.append(
            f"notice: {len(pending_ids)} local pending request(s) NOT uploaded "
            f"({', '.join(pending_ids)}); run `fossils stamp --update` to complete them."
        )

    print("\n".join(lines))
    return 0


def _cmd_epull(args: argparse.Namespace) -> int:
    repo = find_repo()
    result = epull(
        repo,
        load_config(repo),
        remote=args.remote,
        allow_untrusted=args.allow_untrusted,
    )

    dl_note = "skipped (remote unchanged)" if result.skipped_download else "updated"
    lines = [
        f"epull {result.outer_commit[:12]}: download={dl_note}",
        f"  records: {result.records_status}",
        f"  work:    {result.work_status}",
    ]

    if result.untrusted_fingerprints:
        if result.work_status == "untrusted_pending":
            lines.append(
                "notice: remote bundles were signed by unconfigured key(s); "
                "work was kept in refs/fossils/remote/work without checkout:"
            )
        else:
            lines.append(
                "notice: remote records contain proofs signed by unconfigured key(s); "
                "work was recovered, but formal records were left in refs/fossils/remote/records:"
            )
        lines.extend(f"  - {fp}" for fp in result.untrusted_fingerprints)
        lines.append(
            "verify out-of-band, then run "
            "`git config --local --add fossils.trustedFingerprint <fp>` and re-run `fossils epull`."
        )

    if result.deferred_reason is not None:
        lines.append(
            f"notice: remote records verification deferred ({result.deferred_reason}); "
            "work was recovered while records remain in refs/fossils/remote/records."
        )

    if result.work_status in (
        "diverged",
        "dirty_skipped",
        "branch_not_checked_out",
        "untrusted_pending",
    ):
        lines.append(
            "notice: working branch was not modified automatically; "
            "inspect or merge `refs/fossils/remote/work`."
        )

    print("\n".join(lines))
    return 0


def _cmd_publish(args: argparse.Namespace) -> int:
    repo = find_repo()
    result = publish_proofs(
        repo,
        load_config(repo),
        version=args.version,
        publish_all=args.publish_all,
        remote=args.remote,
        branch=args.branch,
    )
    display_target = result.remote_display or result.remote_url
    if result.nothing_to_publish:
        print(f"up to date: {display_target} ({result.branch} @ {result.commit_oid[:12]})")
        return 0
    lines = [f"published to {display_target} ({result.branch} @ {result.commit_oid[:12]}):"]
    lines.extend(f"  - {path}" for path in result.published_paths)
    if not result.published_paths:
        lines.append("  (templates updated)")
    print("\n".join(lines))
    return 0


def _cmd_export(args: argparse.Namespace) -> int:
    repo = find_repo()
    result = export_proof(repo, load_config(repo), version=args.version, dest=Path(args.dir))
    print(
        f"exported h1/{result.digest_hex} (proof {result.proof_id}, "
        f"block {result.block_height}, {result.file_count} files) -> {result.dest}"
    )
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    if args.work_dir is not None and args.work_opt is not None:
        raise ConfigError("specify work directory either positionally or via --work, not both")
    work_raw = args.work_dir if args.work_dir is not None else args.work_opt
    work_path = Path(work_raw) if work_raw is not None else None

    ots_bin = "ots"
    local_trusted: frozenset[str] | None = None
    with contextlib.suppress(ConfigError):
        repo = find_repo()
        cfg = load_config(repo)
        ots_bin = cfg.ots_bin
        with contextlib.suppress(ConfigError):
            if fps := trusted_fingerprint_set(repo, cfg):
                local_trusted = fps

    result = verify_proof_dir(
        Path(args.proof_dir),
        work_dir=work_path,
        trusted_fps=None,
        ots_backend=CliOtsBackend(ots_bin),
    )
    lines = [
        f"digest:      h1/{result.digest_hex}",
        f"proof-id:    {result.proof_id}",
        f"author key:  {result.author_fingerprint}",
        f"bitcoin:     block {result.block_height}",
        f"work:        {'verified' if result.work_verified else 'not checked'}",
    ]
    if local_trusted is not None:
        note = (
            "matches local trusted fingerprints"
            if result.author_fingerprint in local_trusted
            else "NOT in local trusted fingerprints"
        )
        lines.append(f"local trust: {note}")
    print("\n".join(lines))
    return 0


def main(argv: list[str] | None = None) -> int:
    """Run the Fossils CLI and return the process exit code."""
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 1

    if args.command is None:
        parser.print_help(sys.stderr)
        return 2

    try:
        match args.command:
            case "status":
                print(format_status(collect_status()))
                return 0
            case "stamp":
                return _cmd_stamp(args)
            case "epush":
                return _cmd_epush(args)
            case "epull":
                return _cmd_epull(args)
            case "publish":
                return _cmd_publish(args)
            case "export":
                return _cmd_export(args)
            case "verify":
                return _cmd_verify(args)
    except FossilsError as err:
        print(f"error: {err}", file=sys.stderr)
        return err.exit_code
    except OSError as err:
        print(f"error: {err}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("error: interrupted", file=sys.stderr)
        return 130

    return 2
