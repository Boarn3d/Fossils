"""Command-line entry point for Fossils."""

from __future__ import annotations

import argparse
import contextlib
import datetime
import io
import os
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

from fossils import __version__
from fossils.config import Config, annotate_blank_config
from fossils.export import export_proof, export_proof_from_dir, verify_proof_dir
from fossils.fsck import format_fsck, run_fsck
from fossils.git import ConfigError, FossilsError, Repo, redact_url
from fossils.ots import build_ots_backend
from fossils.publish import publish_proofs
from fossils.search import format_search_report, search_repo, write_search_csv
from fossils.signing import (
    derive_public_key,
    public_key_fingerprint,
    resolve_signing_key_path,
    trusted_fingerprint_set,
)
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


def _format_stamp_report(report: StampReport, *, signer_fp: str | None = None) -> str:
    lines: list[str] = []
    for m_hex, proof_id, height in report.admitted:
        lines.append(f"admitted: merkle-v1/{m_hex} proof={proof_id} (Bitcoin block {height})")
    if report.created_request_id is not None:
        lines.append(
            f"pending created: {report.created_request_id} (merkle-v1/{report.target_digest_hex})"
        )
    elif report.reused_proof_hash is not None:
        lines.append(f"already stamped: merkle-v1/{report.reused_proof_hash}")
    elif report.reused_pending_id is not None:
        lines.append(
            f"already pending: {report.reused_pending_id} (merkle-v1/{report.target_digest_hex})"
        )
    if signer_fp is not None:
        lines.append(f"signer: {signer_fp}")
    for req_id, err in report.upgrade_errors:
        lines.append(f"warning: pending {req_id} upgrade deferred ({err})")
    if report.pending_remaining:
        lines.append(
            f"pending remaining ({len(report.pending_remaining)}): "
            + ", ".join(report.pending_remaining)
        )
    return "\n".join(lines) if lines else "no pending requests to update"


def _format_config(cfg_path: Path, cfg: Config) -> str:
    def _opt(val: str | None) -> str:
        return val if val is not None else "(not set)"

    def _opt_list(vals: tuple[str, ...]) -> str:
        return ", ".join(vals) if vals else "(none)"

    return "\n".join(
        [
            f"Config: {cfg_path}",
            "[keys]",
            f"  signing_key          = {_opt(cfg.signing_key)}",
            f"  trusted_fingerprints = {_opt_list(cfg.trusted_fingerprints)}",
            f"  age_identities       = {_opt_list(cfg.age_identities)}",
            f"  age_recipients       = {_opt_list(cfg.age_recipients)}",
            "[sync]",
            f"  work_branch          = {_opt(cfg.work_branch)}",
            f"  remote               = {redact_url(cfg.remote) if cfg.remote else '(not set)'}",
            f"  remote_branch        = {_opt(cfg.remote_branch)}",
            f"  chunk_size_mib       = {cfg.chunk_size_mib}",
            "[publish]",
            f"  remote               = {redact_url(cfg.publish_remote) if cfg.publish_remote else '(not set)'}",
            f"  branch               = {_opt(cfg.publish_branch)}",
            "[ots]",
            f"  backend              = {cfg.ots_backend}",
            f"  verify_mode          = {cfg.ots_verify_mode}",
            f"  quorum               = {cfg.ots_quorum}",
            f"  public_sources       = {_opt_list(cfg.ots_public_sources)}",
            f"  calendars            = {_opt_list(cfg.ots_calendars)}",
            f"  bitcoin_rpc_url      = {redact_url(cfg.bitcoin_rpc_url) if cfg.bitcoin_rpc_url else '(not set)'}",
            f"  bitcoin_rpc_cookie   = {_opt(cfg.bitcoin_rpc_cookie)}",
            f"  bitcoin_rpc_user     = {_opt(cfg.bitcoin_rpc_user)}",
            "[tools]",
            f"  ots_bin              = {cfg.ots_bin}",
            f"  age_bin              = {cfg.age_bin}",
        ]
    )


def _split_editor_command(raw_editor: str) -> list[str]:
    if os.name == "nt":
        tokens = shlex.split(raw_editor, posix=False)
        return [
            tok[1:-1] if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in ('"', "'") else tok
            for tok in tokens
        ]
    return shlex.split(raw_editor)


def _cmd_config(args: argparse.Namespace) -> int:
    repo = Repo.open()
    cfg_path = Config.path_for(repo)

    if args.action == "path":
        print(cfg_path)
        return 0

    if args.action == "init":
        if cfg_path.is_symlink():
            raise ConfigError(f"refusing to initialize symlink config: {cfg_path}")
        cfg_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            with cfg_path.open("x", encoding="utf-8", newline="\n") as handle:
                handle.write(annotate_blank_config(Config.blank().to_toml()))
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
            except UnicodeDecodeError as exc:
                raise ConfigError(f"cannot read config {cfg_path}: {exc}") from exc
        else:
            initial_text = annotate_blank_config(Config.blank().to_toml())
        cfg_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                "w",
                encoding="utf-8",
                newline="\n",
                prefix=".tmp-config-",
                suffix=".toml",
                dir=cfg_path.parent,
                delete=False,
            ) as tmp:
                tmp.write(initial_text)
                tmp_path = Path(tmp.name)
            try:
                proc = subprocess.run([*editor_cmd, str(tmp_path)], check=False)
            except FileNotFoundError as exc:
                raise FossilsError(f"editor not found: {editor_cmd[0]}") from exc
            if proc.returncode != 0:
                raise FossilsError(f"editor exited with status {proc.returncode}")
            cfg = Config.from_repo(repo, path=tmp_path)
            os.replace(tmp_path, cfg_path)
            tmp_path = None
        finally:
            if tmp_path is not None:
                tmp_path.unlink(missing_ok=True)
        print(_format_config(cfg_path, cfg))
        return 0

    if not cfg_path.exists():
        print(
            f"config not initialized: {cfg_path}\n"
            "run `fossils config init` to create a template."
        )
        return 0

    cfg = Config.from_repo(repo)
    print(_format_config(cfg_path, cfg))
    return 0


def _cmd_stamp(args: argparse.Namespace) -> int:
    if args.update and args.commit is not None:
        raise ConfigError("--update cannot be combined with a target commit")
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
            derive_public_key(resolve_signing_key_path(repo, cfg.signing_key))
        )
    print(_format_stamp_report(report, signer_fp=signer_fp))
    return 0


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
        btc_meta.append(iso_time)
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
            out_path.parent.mkdir(parents=True, exist_ok=True)
            tmp_path: Path | None = None
            try:
                with tempfile.NamedTemporaryFile(
                    "w",
                    encoding="utf-8",
                    newline="\n",
                    prefix=".tmp-search-",
                    suffix=".csv",
                    dir=out_path.parent,
                    delete=False,
                ) as tmp:
                    tmp_path = Path(tmp.name)
                    write_search_csv(report, tmp)
                os.replace(tmp_path, out_path)
                tmp_path = None
            finally:
                if tmp_path is not None:
                    tmp_path.unlink(missing_ok=True)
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
        match args.command:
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
