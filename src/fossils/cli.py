"""Command-line entry point for Fossils."""

from __future__ import annotations

import argparse
import contextlib
import datetime
import io
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Iterator, Mapping
from pathlib import Path

from fossils import __version__
from fossils.config import Config, annotate_config, format_config
from fossils.export import export_proof, export_proof_from_dir, verify_proof_dir
from fossils.fsck import format_fsck, run_fsck
from fossils.git import CommitSummary, ConfigError, FossilsError, Repo, redact_url
from fossils.init import run_init
from fossils.ots import build_ots_backend
from fossils.progress import progress_scope
from fossils.publish import publish_proofs
from fossils.records import format_aligned_commit
from fossils.search import format_search_report, search_repo, write_search_csv
from fossils.signing import (
    derive_public_key,
    public_key_fingerprint,
    trusted_fingerprint_set,
)
from fossils.stamp import (
    PendingSummary,
    StampReport,
    list_pending_entries,
    list_pending_ids,
    stamp,
)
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
        "init",
        help="Interactively initialize .git/fossils/config.toml for this repository.",
    )

    subparsers.add_parser(
        "status",
        help="Show tool availability, trust configuration, records, pending items, and sync state.",
    )

    cfg_p = subparsers.add_parser(
        "config",
        help="Inspect, initialize, or edit .git/fossils/config.toml.",
    )
    cfg_p.add_argument(
        "action",
        nargs="?",
        choices=("init", "edit", "path"),
        default=None,
        help="Optional action: init (create template), edit (open in $EDITOR and validate), path.",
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
    stamp_p.add_argument(
        "--strict",
        action="store_true",
        help="With --update, return non-zero if any pending request fails (1/3) or remains unconfirmed (5).",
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
        help="Optional remote name or URL (defaults to [sync].remote).",
    )
    epull_p.add_argument(
        "--strict",
        action="store_true",
        help="Fail with non-zero exit if records are unverified/deferred or work branch is not updated.",
    )

    pub_p = subparsers.add_parser(
        "publish",
        help="Strictly verify and publish formal proofs to an independent public branch.",
    )
    pub_p.add_argument(
        "version",
        nargs="?",
        default=None,
        help="Git tag or 8+ char commit/digest hex prefix (mutually exclusive with --all)",
    )
    pub_p.add_argument("--all", dest="publish_all", action="store_true", help="Publish all proofs")
    pub_p.add_argument("--remote", default=None, help="Target Git remote name or URL")
    pub_p.add_argument("--branch", default=None, help="Target public branch")

    export_p = subparsers.add_parser(
        "export",
        help="Offline-verify and export full or selective work/, proof/, and VERIFY.md.",
    )
    export_p.add_argument(
        "args",
        nargs="+",
        metavar="ARG",
        help="<version> <dir> (Git tag or 8+ char commit/digest hex) or <dir> (with --work and --proof)",
    )
    export_p.add_argument(
        "--only",
        action="append",
        default=[],
        metavar="PATH",
        help="Selectively disclose a file or directory prefix (repeatable).",
    )
    export_p.add_argument(
        "--work",
        default=None,
        metavar="WORK_DIR",
        help="Standalone full work directory (no Git repo required; requires --proof).",
    )
    export_p.add_argument(
        "--proof",
        default=None,
        metavar="PROOF_DIR",
        help="Standalone proof directory containing the 4 core proof files (requires --work).",
    )
    export_p.add_argument(
        "--signer",
        default=None,
        metavar="FINGERPRINT",
        help="Select proof signed by this Ed25519 fingerprint (SHA256:...; repo export only).",
    )

    verify_p = subparsers.add_parser(
        "verify",
        help="Verify a proof directory and optionally check full or selectively disclosed work.",
    )
    verify_p.add_argument("proof_dir", help="Directory containing the 4 proof files")
    verify_p.add_argument(
        "work_dir",
        nargs="?",
        default=None,
        help="Optional work directory (or single file for 1-file selective proof)",
    )
    verify_p.add_argument(
        "--work",
        dest="work_opt",
        default=None,
        help="Optional work directory (or single file for 1-file selective proof)",
    )
    verify_p.add_argument(
        "--require-signer",
        action="append",
        default=[],
        metavar="FINGERPRINT",
        help="Require the proof signer to match one of the given OpenSSH SHA256:... fingerprints (repeatable).",
    )

    fsck_p = subparsers.add_parser(
        "fsck",
        help="Read-only consistency check of local proofs, encrypted remote drill, and public proofs.",
    )
    fsck_p.add_argument(
        "--local",
        action="store_true",
        help="Check local repository integrity, formal records, and pending receipts.",
    )
    fsck_p.add_argument(
        "--remote",
        action="store_true",
        help="Run a zero-trust isolated decryption and full-replay drill of the encrypted remote.",
    )
    fsck_p.add_argument(
        "--publish",
        action="store_true",
        help="Audit the public proofs branch layout, zero-leakage boundary, and proofs.",
    )
    fsck_p.add_argument(
        "--offline",
        action="store_true",
        help="Skip Bitcoin node OTS verification (run offline OTS structure check instead).",
    )

    search_p = subparsers.add_parser(
        "search",
        help="Offline read-only bidirectional lookup between commits and proofs (does not verify).",
    )
    search_p.add_argument(
        "target",
        help="Proof file/directory, public proofs root, Git tag, or 8+ char commit/digest hex prefix.",
    )
    search_p.add_argument(
        "--proofs",
        default=None,
        metavar="DIR",
        help="Optional external proof(s) directory to inspect instead of local records/pending.",
    )
    search_p.add_argument(
        "--csv",
        default=None,
        metavar="PATH",
        help="Export results as UTF-8 CSV to PATH (or '-' for stdout).",
    )

    return parser


def _format_stamp_report(
    report: StampReport,
    *,
    commits: Mapping[str, CommitSummary] | None = None,
    pending_by_id: Mapping[str, PendingSummary] | None = None,
    signer_fp: str | None = None,
) -> str:
    commit_map = commits or {}
    pending_map = pending_by_id or {}
    errors_by_id = {err.request_id: err for err in report.upgrade_errors}
    lines: list[str] = []

    if report.admitted:
        lines.append(f"admitted: {len(report.admitted)}")
        for item in report.admitted:
            commit = commit_map.get(item.commit_oid)
            head = (
                format_aligned_commit(item.digest_hex[:8], commit)
                if commit is not None
                else f"{item.digest_hex[:8]}  [{item.commit_oid[:8]}]"
            )
            lines.append(
                f"  - {head}  (block {item.block_height}, proof {item.proof_id[:8]})"
            )

    commit_short = report.target_commit_oid[:8] if report.target_commit_oid else None
    if report.created_request_id is not None:
        detail = (
            f"commit {commit_short}, merkle-v1/{report.target_digest_hex}"
            if commit_short
            else f"merkle-v1/{report.target_digest_hex}"
        )
        lines.append(f"pending created: {report.created_request_id} ({detail})")
    elif report.reused_proof_hash is not None:
        suffix = f" (commit {commit_short})" if commit_short else ""
        lines.append(f"already stamped: merkle-v1/{report.reused_proof_hash}{suffix}")
    elif report.reused_pending_id is not None:
        detail = (
            f"commit {commit_short}, merkle-v1/{report.target_digest_hex}"
            if commit_short
            else f"merkle-v1/{report.target_digest_hex}"
        )
        lines.append(f"already pending: {report.reused_pending_id} ({detail})")
    if signer_fp is not None:
        lines.append(f"signer: {signer_fp}")

    if report.pending_remaining:
        has_errors = any(req_id in errors_by_id for req_id in report.pending_remaining)
        header = (
            f"pending: {len(report.pending_remaining)}"
            if has_errors
            else f"pending: {len(report.pending_remaining)} (waiting for Bitcoin)"
        )
        lines.append(header)
        for req_id in report.pending_remaining:
            entry = pending_map.get(req_id)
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
            err = errors_by_id.get(req_id)
            if err is not None:
                lines.append(f"  - {head}  (upgrade deferred: {err.message})")
            elif has_errors:
                lines.append(f"  - {head}  (waiting for Bitcoin)")
            else:
                lines.append(f"  - {head}")
    for err in report.upgrade_errors:
        if err.request_id not in report.pending_remaining:
            lines.append(f"warning: pending {err.request_id} upgrade deferred ({err.message})")

    if report.created_request_id is not None or report.reused_pending_id is not None:
        lines.append(
            "note: local pending receipt waiting for Bitcoin confirmation (not uploaded by epush)."
        )
        lines.append("next: keep this repo and run `fossils stamp --update` on this device later.")
    return "\n".join(lines) if lines else "no pending requests to update"


def _split_editor_command(raw_editor: str) -> list[str]:
    if os.name == "nt":
        tokens = shlex.split(raw_editor, posix=False)
        return [
            tok[1:-1] if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in ('"', "'") else tok
            for tok in tokens
        ]
    return shlex.split(raw_editor)


@contextlib.contextmanager
def _atomic_text_stage(dest: Path, *, prefix: str, suffix: str) -> Iterator[Path]:
    """Create a sibling temp file, yield its path, atomically replace `dest` on exit."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, raw_name = tempfile.mkstemp(prefix=prefix, suffix=suffix, dir=dest.parent)
    os.close(fd)
    tmp_path = Path(raw_name)
    replaced = False
    try:
        yield tmp_path
        os.replace(tmp_path, dest)
        replaced = True
    finally:
        if not replaced:
            tmp_path.unlink(missing_ok=True)


def _cmd_config(args: argparse.Namespace) -> int:
    repo = Repo.open()
    cfg_path = Config.path_for(repo)

    if args.action == "path":
        print(cfg_path)
        return 0

    if args.action == "init":
        if cfg_path.is_symlink():
            raise ConfigError(f"refusing to initialize symlink config: {cfg_path}")
        if cfg_path.is_dir():
            raise ConfigError(f"config path is a directory: {cfg_path}")
        cfg_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            with cfg_path.open("x", encoding="utf-8", newline="\n") as handle:
                handle.write(annotate_config(Config.blank().to_toml()))
        except FileExistsError as exc:
            raise ConfigError(f"config already exists: {cfg_path}") from exc
        print(
            f"created {cfg_path}\n"
            "edit it to choose your keys and remotes, then run `fossils config` to verify."
        )
        return 0

    if args.action == "edit":
        if cfg_path.is_symlink():
            raise ConfigError(f"refusing to edit symlink config: {cfg_path}")
        if cfg_path.is_dir():
            raise ConfigError(f"config path is a directory: {cfg_path}")
        default_editor = "notepad" if os.name == "nt" else "vi"
        raw_editor = os.environ.get("VISUAL") or os.environ.get("EDITOR") or default_editor
        try:
            editor_cmd = _split_editor_command(raw_editor)
        except ValueError as exc:
            raise ConfigError(f"invalid VISUAL/EDITOR command: {exc}") from exc
        if not editor_cmd:
            raise ConfigError("VISUAL/EDITOR is empty")

        if cfg_path.exists():
            try:
                initial_text = cfg_path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as exc:
                raise ConfigError(f"cannot read config {cfg_path}: {exc}") from exc
        else:
            initial_text = annotate_config(Config.blank().to_toml())
        with _atomic_text_stage(cfg_path, prefix=".tmp-config-", suffix=".toml") as tmp_path:
            tmp_path.write_text(initial_text, encoding="utf-8", newline="\n")
            try:
                proc = subprocess.run([*editor_cmd, str(tmp_path)], check=False)
            except FileNotFoundError as exc:
                raise FossilsError(f"editor not found: {editor_cmd[0]}") from exc
            if proc.returncode != 0:
                raise FossilsError(f"editor exited with status {proc.returncode}")
            cfg = Config.from_repo(repo, path=tmp_path)
        print(format_config(cfg_path, cfg))
        return 0

    if not cfg_path.exists():
        print(
            f"config not initialized: {cfg_path}\n"
            "run `fossils init` (or `fossils config init` for a blank template)."
        )
        return 0

    cfg = Config.from_repo(repo)
    print(format_config(cfg_path, cfg))
    return 0


def _cmd_stamp(args: argparse.Namespace) -> int:
    if args.update and args.commit is not None:
        raise ConfigError("--update cannot be combined with a target commit")
    if args.strict and not args.update:
        raise ConfigError("--strict requires --update")
    repo = Repo.open()
    cfg = Config.from_repo(repo)
    report = stamp(repo, cfg, target=args.commit, update_only=args.update)
    signer_fp: str | None = None
    if (
        not args.update
        and cfg.signing_key is not None
        and (
            report.created_request_id is not None
            or report.reused_proof_hash is not None
            or report.reused_pending_id is not None
        )
    ):
        signer_fp = public_key_fingerprint(
            derive_public_key(repo.resolve_path(cfg.signing_key))
        )
    pending_by_id = (
        {entry.request_id: entry for entry in list_pending_entries(repo)}
        if report.pending_remaining
        else {}
    )
    commit_oids = [item.commit_oid for item in report.admitted]
    commit_oids.extend(
        entry.commit_oid
        for req_id in report.pending_remaining
        if (entry := pending_by_id.get(req_id)) is not None and entry.commit_oid is not None
    )
    commits = repo.commit_summaries(commit_oids) if commit_oids else {}
    print(
        _format_stamp_report(
            report,
            commits=commits,
            pending_by_id=pending_by_id,
            signer_fp=signer_fp,
        )
    )
    return report.strict_update_exit_code() if args.strict else 0


def _cmd_epush(args: argparse.Namespace) -> int:
    repo = Repo.open()
    result = epush(repo, Config.from_repo(repo), full=args.full, delta=args.delta, force=args.force)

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
    repo = Repo.open()
    result = epull(repo, Config.from_repo(repo), remote=args.remote, strict=args.strict)

    dl_note = "skipped (remote unchanged)" if result.skipped_download else "updated"
    lines = [
        f"epull {result.outer_commit[:12]}: download={dl_note}",
        f"  records: {result.records_status}",
        f"  work:    {result.work_status}",
    ]

    if result.untrusted_fingerprints:
        lines.append(
            "notice: remote records contain proofs signed by unconfigured key(s); "
            "work was recovered, but formal records were left in refs/fossils/remote/records:"
        )
        lines.extend(f"  - {fp}" for fp in result.untrusted_fingerprints)
        lines.append(
            "verify out-of-band, then add the fingerprint to [keys].trusted_fingerprints "
            "in .git/fossils/config.toml and re-run `fossils epull`."
        )

    if result.deferred_reason is not None:
        lines.append(
            f"notice: remote records verification deferred ({result.deferred_reason}); "
            "work was recovered while records remain in refs/fossils/remote/records."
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

    print("\n".join(lines))
    return 0


def _cmd_publish(args: argparse.Namespace) -> int:
    repo = Repo.open()
    config = Config.from_repo(repo)
    result = publish_proofs(
        repo,
        config,
        version=args.version,
        publish_all=args.publish_all,
        remote=args.remote,
        branch=args.branch,
    )
    target_remote = args.remote if args.remote is not None else config.publish_remote
    display_target = redact_url(target_remote) if target_remote else result.remote_url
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
    if args.work is not None or args.proof is not None:
        if args.work is None or args.proof is None:
            raise ConfigError("--work and --proof must be specified together")
        if args.signer is not None:
            raise ConfigError("--signer cannot be combined with --work/--proof")
        if len(args.args) != 1:
            raise ConfigError(
                "standalone export expects exactly one destination argument: "
                "fossils export --work <work_dir> --proof <proof_dir> <dest> [--only ...]"
            )
        repo = None
        with contextlib.suppress(ConfigError):
            repo = Repo.open()
        cfg = Config.from_repo(repo) if repo is not None else None
        result = export_proof_from_dir(
            work_dir=Path(args.work),
            proof_dir=Path(args.proof),
            dest=Path(args.args[0]),
            only=args.only,
            ots_backend=build_ots_backend(cfg),
        )
    else:
        if len(args.args) != 2:
            raise ConfigError(
                "export expects <version> <dir> "
                "(or use --work <work_dir> --proof <proof_dir> <dest>)"
            )
        version, dest_str = args.args
        repo = Repo.open()
        result = export_proof(
            repo,
            Config.from_repo(repo),
            version=version,
            dest=Path(dest_str),
            only=args.only,
            signer=args.signer,
        )

    scope = (
        f"selective {result.file_count} of {result.total_files} files"
        if result.selective
        else f"{result.file_count} files"
    )
    print(
        f"exported merkle-v1/{result.digest_hex} (proof {result.proof_id}, "
        f"block {result.block_height}, {scope}) -> {result.dest}"
    )
    print(
        "\n"
        "note: if you copy or archive this export, test verifying a restored copy "
        "to confirm your backup preserves paths and bytes."
    )
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    if args.work_dir is not None and args.work_opt is not None:
        raise ConfigError("specify work directory either positionally or via --work, not both")
    work_raw = args.work_dir if args.work_dir is not None else args.work_opt
    work_path = Path(work_raw) if work_raw is not None else None

    local_trusted: frozenset[str] | None = None
    cfg: Config | None = None
    repo = None
    with contextlib.suppress(ConfigError):
        repo = Repo.open()
    if repo is not None:
        cfg = Config.from_repo(repo)
        with contextlib.suppress(ConfigError):
            if fps := trusted_fingerprint_set(repo, cfg):
                local_trusted = fps

    required_fps: frozenset[str] | None = None
    if args.require_signer:
        cleaned = [fp.strip() for fp in args.require_signer]
        if any(not fp for fp in cleaned):
            raise ConfigError("--require-signer fingerprint must be a non-empty string")
        required_fps = frozenset(cleaned)

    result = verify_proof_dir(
        Path(args.proof_dir),
        work_dir=work_path,
        trusted_fps=required_fps,
        ots_backend=build_ots_backend(cfg),
    )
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

    lines = [
        f"digest:      merkle-v1/{result.digest_hex}",
        f"proof-id:    {result.proof_id}",
        f"author key:  {result.author_fingerprint}",
        f"bitcoin:     {btc_line}",
        f"work:        {work_line}",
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


def _cmd_fsck(args: argparse.Namespace) -> int:
    repo = Repo.open()
    report = run_fsck(
        repo,
        Config.from_repo(repo),
        check_local=args.local,
        check_remote=args.remote,
        check_publish=args.publish,
        offline=args.offline,
    )
    print(format_fsck(report))
    return 0


def _cmd_search(args: argparse.Namespace) -> int:
    repo = Repo.open()
    proofs_dir = Path(args.proofs) if args.proofs is not None else None
    report = search_repo(repo, args.target, proofs_dir=proofs_dir)
    if args.csv is not None:
        if args.csv == "-":
            raw_stdout = getattr(sys.stdout, "buffer", None)
            if raw_stdout is not None:
                sys.stdout.flush()
                wrapper = io.TextIOWrapper(raw_stdout, encoding="utf-8", newline="\n")
                try:
                    write_search_csv(report, wrapper)
                    wrapper.flush()
                finally:
                    with contextlib.suppress(Exception):
                        wrapper.detach()
            else:
                write_search_csv(report, sys.stdout)
        else:
            out_path = Path(args.csv)
            if out_path.is_symlink():
                raise ConfigError(f"refusing to overwrite symlink CSV path: {out_path}")
            if out_path.is_dir():
                raise ConfigError(f"CSV output path is a directory: {out_path}")
            with _atomic_text_stage(out_path, prefix=".tmp-search-", suffix=".csv") as tmp_path:
                with tmp_path.open("w", encoding="utf-8", newline="\n") as tmp:
                    write_search_csv(report, tmp)
            print(f"wrote CSV ({len(report.entries)} digest(s)) -> {out_path}")
        return 0
    print(format_search_report(report))
    return 0


def _configure_safe_stdio() -> None:
    """Avoid `UnicodeEncodeError` when stdout/stderr uses a legacy codepage (e.g. GBK/cp1252)."""
    for stream in (sys.stdout, sys.stderr):
        encoding = getattr(stream, "encoding", None)
        reconfigure = getattr(stream, "reconfigure", None)
        if encoding and encoding.lower().replace("_", "-") != "utf-8" and callable(reconfigure):
            with contextlib.suppress(OSError, ValueError):
                reconfigure(errors="replace")


@contextlib.contextmanager
def _terminal_progress() -> Iterator[None]:
    """Render single-line `\\r` progress on interactive `stderr`, clearing cleanly on exit."""
    if not sys.stderr.isatty() or os.environ.get("TERM") == "dumb":
        yield
        return

    width = 0

    def _update(msg: str) -> None:
        nonlocal width
        if not msg:
            if width:
                sys.stderr.write(f"\r{' ' * width}\r")
                sys.stderr.flush()
                width = 0
            return
        cols = shutil.get_terminal_size(fallback=(80, 24)).columns
        text = msg[: max(cols - 1, 1)]
        pad = max(width - len(text), 0)
        sys.stderr.write(f"\r{text}{' ' * pad}")
        sys.stderr.flush()
        width = len(text)

    with progress_scope(_update):
        try:
            yield
        finally:
            _update("")


def main(argv: list[str] | None = None) -> int:
    """Run the Fossils CLI and return the process exit code."""
    _configure_safe_stdio()
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 1

    if args.command is None:
        parser.print_help(sys.stderr)
        return 2

    try:
        with _terminal_progress():
            match args.command:
                case "init":
                    return run_init()
                case "status":
                    print(format_status(collect_status()))
                    return 0
                case "config":
                    return _cmd_config(args)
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
                case "fsck":
                    return _cmd_fsck(args)
                case "search":
                    return _cmd_search(args)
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
