"""Command-line entry point for Fossils."""

from __future__ import annotations

import argparse
import contextlib
import io
import os
import shutil
import sys
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import NoReturn

from fossils import __version__
from fossils.config import Config, annotate_config
from fossils.export import export_proof, export_proof_from_dir, verify_proof_dir
from fossils.fsck import run_fsck
from fossils.git import ConfigError, FossilsError, Repo, redact_url
from fossils.init import run_init
from fossils.ots import build_ots_backend
from fossils.progress import progress_scope
from fossils.publish import publish_proofs
from fossils.render import (
    ConfigOutcome,
    ExitOutcome,
    PublishOutcome,
    PushOutcome,
    StampOutcome,
    UpdatePendingOutcome,
    render_error,
    render_result,
)
from fossils.search import search_repo, write_search_csv
from fossils.signing import derive_public_key, public_key_fingerprint
from fossils.stamp import list_pending_entries, list_pending_ids, stamp, update_pending
from fossils.status import collect_status
from fossils.sync import epull, epush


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


# -- Command handlers (execute and return typed outcomes; rendering lives in `render.py`) --


def _cmd_init(_args: argparse.Namespace) -> int:
    return run_init()


def _cmd_status(_args: argparse.Namespace) -> object:
    return collect_status()


def _cmd_config(args: argparse.Namespace) -> ConfigOutcome:
    repo = Repo.open()
    cfg_path = Config.path_for(repo)

    if args.action == "path":
        return ConfigOutcome(action="path", path=cfg_path)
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
        return ConfigOutcome(action="init", path=cfg_path)
    if not cfg_path.exists():
        return ConfigOutcome(action="show", path=cfg_path, exists=False)
    return ConfigOutcome(action="show", path=cfg_path, exists=True, config=Config.from_repo(repo))


def _cmd_stamp(args: argparse.Namespace) -> StampOutcome | UpdatePendingOutcome | ExitOutcome:
    if args.update and args.commit is not None:
        raise ConfigError("--update cannot be combined with a target commit")
    if args.strict and not args.update:
        raise ConfigError("--strict requires --update")
    repo = Repo.open()
    cfg = Config.from_repo(repo)
    if args.update:
        update_res = update_pending(repo, cfg)
        pending_by_id = (
            {entry.request_id: entry for entry in list_pending_entries(repo)}
            if update_res.pending_remaining
            else {}
        )
        commits = {}
        if not args.json_output:
            commit_oids = [item.commit_oid for item in update_res.admitted]
            commit_oids.extend(
                entry.commit_oid
                for req_id in update_res.pending_remaining
                if (entry := pending_by_id.get(req_id)) is not None
                and entry.commit_oid is not None
            )
            commits = repo.commit_summaries(commit_oids) if commit_oids else {}
        outcome = UpdatePendingOutcome(
            result=update_res,
            pending_by_id=pending_by_id,
            commits=commits,
        )
        exit_code = update_res.strict_exit_code() if args.strict else 0
        if exit_code != 0:
            if update_res.upgrade_errors:
                error_message = "; ".join(
                    f"{e.request_id}: {e.message}" for e in update_res.upgrade_errors
                )
            else:
                error_message = (
                    f"{len(update_res.pending_remaining)} pending request(s) "
                    "still waiting for Bitcoin confirmation"
                )
            return ExitOutcome(outcome=outcome, exit_code=exit_code, error_message=error_message)
        return outcome

    stamp_res = stamp(repo, cfg, target=args.commit)
    pending_by_id = (
        {entry.request_id: entry for entry in list_pending_entries(repo)}
        if stamp_res.pending_remaining
        else {}
    )
    commits = {}
    signer_fp: str | None = None
    if not args.json_output:
        if cfg.signing_key is not None:
            signer_fp = public_key_fingerprint(derive_public_key(repo.resolve_path(cfg.signing_key)))
        commit_oids = [
            entry.commit_oid
            for req_id in stamp_res.pending_remaining
            if (entry := pending_by_id.get(req_id)) is not None and entry.commit_oid is not None
        ]
        commits = repo.commit_summaries(commit_oids) if commit_oids else {}
    return StampOutcome(
        result=stamp_res,
        pending_by_id=pending_by_id,
        commits=commits,
        signer_fp=signer_fp,
    )


def _cmd_epush(args: argparse.Namespace) -> PushOutcome:
    repo = Repo.open()
    config = Config.from_repo(repo)
    result = epush(repo, config, full=args.full, delta=args.delta, force=args.force)
    current_ref = repo.current_branch_ref()
    current_branch = (
        current_ref.removeprefix("refs/heads/")
        if current_ref is not None and current_ref.startswith("refs/heads/")
        else current_ref
    )
    return PushOutcome(
        result=result,
        work_branch=config.work_branch or "",
        current_branch=current_branch,
        pending_ids=tuple(list_pending_ids(repo)),
    )


def _cmd_epull(args: argparse.Namespace) -> object:
    repo = Repo.open()
    return epull(repo, Config.from_repo(repo), remote=args.remote, strict=args.strict)


def _cmd_publish(args: argparse.Namespace) -> PublishOutcome:
    repo = Repo.open()
    config = Config.from_repo(repo)
    result = publish_proofs(
        repo,
        config,
        version=args.version,
        publish_all=args.publish_all,
        remote=args.remote,
        branch=args.branch,
        message=args.message,
    )
    target_remote = args.remote if args.remote is not None else config.publish_remote
    display_target = redact_url(target_remote) if target_remote else result.remote_url
    return PublishOutcome(result=result, display_target=display_target)


def _optional_repo_config() -> Config | None:
    """Load `.git/fossils/config.toml` if inside a Git repo; fail closed if config is invalid."""
    if shutil.which("git") is None:
        return None
    try:
        repo = Repo.open()
    except ConfigError:
        return None
    return Config.from_repo(repo)


def _cmd_export(args: argparse.Namespace) -> object:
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
        return export_proof_from_dir(
            work_dir=Path(args.work),
            proof_dir=Path(args.proof),
            dest=Path(args.args[0]),
            only=args.only,
            ots_backend=build_ots_backend(_optional_repo_config()),
        )
    if len(args.args) != 2:
        raise ConfigError(
            "export expects <version> <dir> "
            "(or use --work <work_dir> --proof <proof_dir> <dest>)"
        )
    version, dest_str = args.args
    repo = Repo.open()
    return export_proof(
        repo,
        Config.from_repo(repo),
        version=version,
        dest=Path(dest_str),
        only=args.only,
        signer=args.signer,
    )


def _cmd_verify(args: argparse.Namespace) -> object:
    if args.work_dir is not None and args.work_opt is not None:
        raise ConfigError("specify work directory either positionally or via --work, not both")
    work_raw = args.work_dir if args.work_dir is not None else args.work_opt
    work_path = Path(work_raw) if work_raw is not None else None

    required_fps: frozenset[str] | None = None
    if args.require_signer:
        cleaned = [fp.strip() for fp in args.require_signer]
        if any(not fp for fp in cleaned):
            raise ConfigError("--require-signer fingerprint must be a non-empty string")
        required_fps = frozenset(cleaned)

    return verify_proof_dir(
        Path(args.proof_dir),
        work_dir=work_path,
        trusted_fps=required_fps,
        ots_backend=build_ots_backend(_optional_repo_config()),
    )


def _cmd_fsck(args: argparse.Namespace) -> object:
    repo = Repo.open()
    return run_fsck(
        repo,
        Config.from_repo(repo),
        check_local=args.local,
        check_remote=args.remote,
        check_publish=args.publish,
        offline=args.offline,
    )


def _cmd_search(args: argparse.Namespace) -> object:
    if args.json_output and args.csv is not None:
        raise ConfigError("--json cannot be combined with --csv")
    repo = Repo.open()
    proofs_dir = Path(args.proofs) if args.proofs is not None else None
    report = search_repo(repo, args.target, proofs_dir=proofs_dir)
    if args.csv is None:
        return report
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


# -- CLI argument parser (each subcommand binds its handler & `--json` support in one place) --


_JSON_COMMANDS: frozenset[str] = frozenset(
    {
        "status",
        "config",
        "stamp",
        "epush",
        "epull",
        "publish",
        "export",
        "verify",
        "fsck",
        "search",
    }
)


class _UsageError(Exception):
    """Internal signal for argparse usage errors when `--json` output was requested."""


class _CliParser(argparse.ArgumentParser):
    """ArgumentParser that converts usage errors into `_UsageError` when `--json` is active."""

    def __init__(self, *args: object, raise_on_error: bool = False, **kwargs: object) -> None:
        super().__init__(*args, **kwargs)  # type: ignore[arg-type]
        self._raise_on_error = raise_on_error

    def error(self, message: str) -> NoReturn:
        if self._raise_on_error:
            raise _UsageError(message)
        super().error(message)


def _json_error_command(raw_argv: list[str]) -> str | None:
    """Return the JSON-capable command name if `--json` was passed before `--`."""
    before_dd = raw_argv[: raw_argv.index("--")] if "--" in raw_argv else raw_argv
    if "--json" not in before_dd:
        return None
    for token in before_dd:
        if not token.startswith("-"):
            return token if token in _JSON_COMMANDS else None
    return None


def _build_parser(*, raise_on_error: bool = False) -> argparse.ArgumentParser:
    parser = _CliParser(
        prog="fossils",
        description="Git-based work timestamping, encrypted sync, and proof publishing.",
        raise_on_error=raise_on_error,
    )
    parser.add_argument("--version", action="version", version=f"fossils {__version__}")

    json_parent = argparse.ArgumentParser(add_help=False)
    json_parent.add_argument(
        "--json",
        dest="json_output",
        action="store_true",
        help="Emit structured JSON output.",
    )

    subparsers = parser.add_subparsers(dest="command")

    def add_cmd(
        name: str,
        handler: object,
        help_text: str,
        *,
        supports_json: bool = True,
    ) -> argparse.ArgumentParser:
        sub = subparsers.add_parser(
            name,
            help=help_text,
            parents=[json_parent] if supports_json else [],
            raise_on_error=raise_on_error,
        )
        sub.set_defaults(handler=handler)
        return sub

    add_cmd(
        "init",
        _cmd_init,
        "Interactively initialize .git/fossils/config.toml for this repository.",
        supports_json=False,
    )

    add_cmd(
        "status",
        _cmd_status,
        "Show tool availability, trust configuration, records, pending items, and sync state.",
    )

    cfg_p = add_cmd("config", _cmd_config, "Inspect, initialize, or locate .git/fossils/config.toml.")
    cfg_p.add_argument(
        "action",
        nargs="?",
        choices=("init", "path"),
        default=None,
        help="Optional action: init (create template), path (print config file path).",
    )

    stamp_p = add_cmd(
        "stamp",
        _cmd_stamp,
        "Create a new timestamp request, or upgrade pending OTS requests with --update.",
    )
    stamp_p.add_argument("commit", nargs="?", default=None, help="Git commit to stamp (default HEAD)")
    stamp_p.add_argument(
        "--update",
        action="store_true",
        help="Upgrade and admit existing pending requests without creating a new one.",
    )
    stamp_p.add_argument(
        "--strict",
        action="store_true",
        help="With --update, return non-zero if any pending request fails (1/3) or remains unconfirmed (5).",
    )

    epush_p = add_cmd(
        "epush",
        _cmd_epush,
        "Encrypt work and formal records bundles and push to the encrypted remote.",
    )
    mode_group = epush_p.add_mutually_exclusive_group()
    mode_group.add_argument("--full", action="store_true", help="Rebuild full encrypted baseline.")
    mode_group.add_argument("--delta", action="store_true", help="Require incremental delta push.")
    epush_p.add_argument(
        "--force",
        action="store_true",
        help="With --full, allow replacing rewritten/diverged work history (force-with-lease).",
    )

    epull_p = add_cmd(
        "epull",
        _cmd_epull,
        "Fetch, decrypt, verify, and merge work and formal records from encrypted remote.",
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

    pub_p = add_cmd(
        "publish",
        _cmd_publish,
        "Strictly verify and publish formal proofs to an independent public branch.",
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
    pub_p.add_argument(
        "-m",
        "--message",
        default=None,
        help="Optional commit message on the public proofs branch (defaults to 'fossils: publish proofs').",
    )

    export_p = add_cmd(
        "export",
        _cmd_export,
        "Offline-verify and export full or selective work/, proof/, and VERIFY.md.",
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

    verify_p = add_cmd(
        "verify",
        _cmd_verify,
        "Verify a proof directory and optionally check full or selectively disclosed work.",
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

    fsck_p = add_cmd(
        "fsck",
        _cmd_fsck,
        "Read-only consistency check of local proofs, encrypted remote drill, and public proofs.",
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

    search_p = add_cmd(
        "search",
        _cmd_search,
        "Offline read-only bidirectional lookup between commits and proofs (does not verify).",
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
    raw_argv = sys.argv[1:] if argv is None else list(argv)
    json_err_cmd = _json_error_command(raw_argv)
    parser = _build_parser(raise_on_error=json_err_cmd is not None)
    try:
        args = parser.parse_args(raw_argv)
    except _UsageError as err:
        assert json_err_cmd is not None
        print(
            render_error(
                command=json_err_cmd,
                exit_code=ConfigError.exit_code,
                message=str(err),
                as_json=True,
            ),
            file=sys.stdout,
        )
        return ConfigError.exit_code
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 1

    if args.command is None:
        parser.print_help(sys.stderr)
        return 2

    as_json = bool(getattr(args, "json_output", False))
    progress_ctx = contextlib.nullcontext() if as_json else _terminal_progress()

    def _fail(exit_code: int, message: str) -> int:
        print(
            render_error(command=args.command, exit_code=exit_code, message=message, as_json=as_json),
            file=sys.stdout if as_json else sys.stderr,
        )
        return exit_code

    try:
        with progress_ctx:
            outcome = args.handler(args)
    except FossilsError as err:
        return _fail(err.exit_code, str(err))
    except OSError as err:
        return _fail(1, str(err))
    except KeyboardInterrupt:
        return _fail(130, "interrupted")

    if isinstance(outcome, int):
        return outcome
    text, exit_code = render_result(outcome, command=args.command, as_json=as_json)
    print(text)
    return exit_code
