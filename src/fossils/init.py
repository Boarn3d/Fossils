"""Interactive repository initialization (`fossils init`)."""

from __future__ import annotations

import dataclasses
import os
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path

from fossils.age import derive_age_recipients, generate_age_key
from fossils.config import Config, annotate_config
from fossils.git import ConfigError, FossilsError, Repo, is_local_path, redact_url
from fossils.signing import (
    derive_public_key,
    generate_signing_key,
    public_key_fingerprint,
)

_DEFAULT_SIGNING_KEY = "~/.ssh/fossils_ed25519"
_DEFAULT_AGE_KEY = "~/.config/fossils/age.key"


def _prompt_yes_no(question: str, *, default: bool) -> bool:
    hint = "[Y/n]" if default else "[y/N]"
    while True:
        raw = input(f"{question} {hint}: ").strip().lower()
        if not raw:
            return default
        if raw in ("y", "yes"):
            return True
        if raw in ("n", "no"):
            return False
        print("Please answer y or n.")


def _prompt_value(
    label: str,
    *,
    default: str | None = None,
    default_display: str | None = None,
    allow_empty: bool = False,
) -> str:
    shown = default_display if default_display is not None else default
    prompt = f"{label} [{shown}]: " if shown is not None else f"{label}: "
    while True:
        raw = input(prompt).strip()
        if raw:
            return raw
        if default is not None:
            return default
        if allow_empty:
            return ""
        print("Value cannot be empty.")


def _prompt_key_setup(
    repo: Repo,
    *,
    kind: str,
    gen_label: str,
    default_path: str,
    validate_existing: Callable[[Path], str],
    generate_new: Callable[[Path], str],
    reject_pub: bool = False,
    is_current: bool = False,
) -> tuple[str, str, bool]:
    """Prompt to reuse an existing key, generate a new one, or pick another existing key.

    Returns `(path_str, display_label, reused_default)`.
    """
    default_resolved = repo.resolve_path(default_path)
    gen_default_yes = True
    gen_path_default: str | None = default_path

    if default_resolved.exists() and not default_resolved.is_dir():
        try:
            label = validate_existing(default_resolved)
        except FossilsError as exc:
            print(f"Note: {default_path} exists but is not a valid {kind} ({exc}).")
            gen_path_default = None
        else:
            if is_current:
                print(f"Current {kind}: {default_path} ({label})")
                if _prompt_yes_no(f"Keep this {kind}?", default=True):
                    return default_path, label, True
            else:
                print(f"Found existing {kind}: {default_path} ({label})")
                if _prompt_yes_no(f"Reuse this {kind}?", default=True):
                    return default_path, label, True
            gen_default_yes = False
            gen_path_default = None
    elif default_resolved.is_dir():
        print(f"Note: {default_path} is a directory.")
        gen_path_default = None
    elif default_resolved.is_symlink():
        print(f"Note: {default_path} is a broken symlink.")
        gen_path_default = None
    elif is_current:
        print(f"Note: configured {kind} not found at {default_path}.")
    else:
        print(f"No {kind} found at {default_path}.")

    if _prompt_yes_no(
        f"Generate a new {gen_label} (n to use an existing key)?",
        default=gen_default_yes,
    ):
        while True:
            raw_path = _prompt_value(f"Save new {kind} to", default=gen_path_default)
            resolved = repo.resolve_path(raw_path)
            if reject_pub and resolved.name.endswith(".pub"):
                print("Pass the private key path, not the .pub file.")
                continue
            if resolved.is_dir():
                print(f"{raw_path} is a directory; enter a file path.")
                continue
            if resolved.exists() or resolved.is_symlink():
                print(f"File already exists at {raw_path}; enter a different path.")
                if raw_path == gen_path_default:
                    gen_path_default = None
                continue
            try:
                label = generate_new(resolved)
            except (FossilsError, OSError) as exc:
                print(f"Failed to generate {kind}: {exc}")
                if raw_path == gen_path_default:
                    gen_path_default = None
                continue
            print(f"Generated {kind}: {raw_path} ({label})")
            return raw_path, label, False

    while True:
        raw_path = _prompt_value(f"Existing {kind} path")
        resolved = repo.resolve_path(raw_path)
        if reject_pub and resolved.name.endswith(".pub"):
            print("Pass the private key path, not the .pub file.")
            continue
        if resolved.is_dir():
            print(f"{raw_path} is a directory; enter a file path.")
            continue
        if not (resolved.exists() or resolved.is_symlink()):
            print(f"Key not found at {raw_path}.")
            continue
        try:
            label = validate_existing(resolved)
        except FossilsError as exc:
            print(f"Invalid {kind}: {exc}")
            continue
        print(f"Using {kind}: {raw_path} ({label})")
        return raw_path, label, False


def _prompt_repo_target(
    repo: Repo,
    *,
    label: str,
    remotes: tuple[str, ...],
    default: str | None,
    resolve_url: Callable[[str], str],
    error_prefix: str,
) -> tuple[str, str] | None:
    """Prompt for a Git remote name, URL, or local path (optionally initializing a bare repo)."""
    if remotes:
        print(f"Existing Git remotes: {', '.join(remotes)}")
    prompt_label = f"{label}; leave blank to skip" if default is None else label
    default_display = redact_url(default) if default is not None else None
    while True:
        candidate = _prompt_value(
            prompt_label,
            default=default,
            default_display=default_display,
            allow_empty=default is None,
        )
        if not candidate:
            return None
        try:
            resolved_url = resolve_url(candidate)
        except ConfigError as exc:
            print(f"{error_prefix}: {exc}")
            continue
        if candidate not in remotes and is_local_path(candidate):
            local_path = repo.resolve_path(candidate)
            if local_path.is_file():
                print(f"{candidate} is a file, not a Git repository.")
                continue
            if not local_path.exists():
                if local_path.is_symlink():
                    print(f"{candidate} is a broken symlink.")
                    continue
                if not _prompt_yes_no(
                    f"Local path {candidate!r} does not exist. Initialize a bare Git repo there?",
                    default=False,
                ):
                    continue
                try:
                    Repo.init_bare(local_path)
                except (FossilsError, OSError) as exc:
                    print(f"Failed to initialize bare Git repo at {candidate}: {exc}")
                    continue
                print(f"Initialized bare Git repo: {candidate}")
        return candidate, resolved_url


def _write_config_atomic(cfg_path: Path, text: str) -> None:
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    fd, raw_name = tempfile.mkstemp(prefix=".tmp-config-", suffix=".toml", dir=cfg_path.parent)
    os.close(fd)
    tmp_path = Path(raw_name)
    replaced = False
    try:
        tmp_path.write_text(text, encoding="utf-8", newline="\n")
        os.replace(tmp_path, cfg_path)
        replaced = True
    finally:
        if not replaced:
            tmp_path.unlink(missing_ok=True)


def run_init() -> int:
    """Interactively initialize or incrementally update `.git/fossils/config.toml`."""
    repo = Repo.open()
    cfg_path = Config.path_for(repo)
    if cfg_path.is_symlink():
        raise ConfigError(f"refusing to initialize symlink config: {cfg_path}")
    if cfg_path.is_dir():
        raise ConfigError(f"config path is a directory: {cfg_path}")
    if not sys.stdin.isatty():
        raise ConfigError(
            "fossils init requires an interactive terminal; "
            "run `fossils config init` to create a template"
        )

    existing_cfg = Config()
    try:
        if cfg_path.exists():
            try:
                existing_cfg = Config.from_repo(repo)
            except ConfigError as exc:
                print(f"Warning: existing {cfg_path} is invalid or incomplete ({exc}).")
                if not _prompt_yes_no("Start fresh and overwrite it?", default=False):
                    print("aborted; existing config left unchanged.")
                    return 0
                existing_cfg = Config()
            else:
                print(
                    f"Updating existing config: {cfg_path} "
                    "(press Enter to keep current values).\n"
                )

        print("[1/3] Signing key (required for `fossils stamp`)")
        print("  Signs timestamp proofs with a dedicated Ed25519 key.")
        signing_default = existing_cfg.signing_key or _DEFAULT_SIGNING_KEY
        signing_key, signing_fp, _ = _prompt_key_setup(
            repo,
            kind="signing key",
            gen_label="Ed25519 key with ssh-keygen",
            default_path=signing_default,
            validate_existing=lambda p: public_key_fingerprint(derive_public_key(p)),
            generate_new=lambda p: public_key_fingerprint(generate_signing_key(p)),
            reject_pub=True,
            is_current=existing_cfg.signing_key is not None,
        )

        remotes = repo.list_remotes()
        had_sync = bool(
            existing_cfg.sync_remote
            or existing_cfg.sync_remote_branch
            or existing_cfg.work_branch
            or existing_cfg.age_identities
        )
        age_identities: tuple[str, ...] = ()
        work_branch: str | None = None
        sync_remote: str | None = None
        sync_remote_branch: str | None = None

        print()
        print("[2/3] Encrypted sync (optional: `fossils epush` / `fossils epull`)")
        print("  Encrypts your repo and proofs with `age` into a dedicated Git repository")
        print("  (remote URL, Git remote name, or local bare repo path like ../vault.git).")
        print("  Skip if you don't have a target repo yet; re-run `fossils init` anytime.")
        if _prompt_yes_no("Configure encrypted sync?", default=had_sync):
            sync_target = _prompt_repo_target(
                repo,
                label="Sync target (remote name, URL, or local bare repo path)",
                remotes=remotes,
                default=existing_cfg.sync_remote,
                resolve_url=repo.resolve_sync_remote_url,
                error_prefix="Invalid sync target",
            )
            if sync_target is None:
                print(
                    "Skipped encrypted sync "
                    "(re-run `fossils init` once your target repo is ready)."
                )
            else:
                sync_remote, _sync_url = sync_target
                age_default = (
                    existing_cfg.age_identities[0]
                    if existing_cfg.age_identities
                    else _DEFAULT_AGE_KEY
                )
                age_key, _age_recipient, reused_age = _prompt_key_setup(
                    repo,
                    kind="age key",
                    gen_label="age key with age-keygen",
                    default_path=age_default,
                    validate_existing=lambda p: derive_age_recipients(
                        str(p), age_bin=existing_cfg.age_bin
                    )[0],
                    generate_new=lambda p: generate_age_key(p, age_bin=existing_cfg.age_bin)[0],
                    is_current=bool(existing_cfg.age_identities),
                )
                age_identities = (
                    existing_cfg.age_identities
                    if reused_age and existing_cfg.age_identities
                    else (age_key,)
                )

                head_ref = repo.current_branch_ref()
                detected_work = (
                    head_ref.removeprefix("refs/heads/")
                    if head_ref is not None and head_ref.startswith("refs/heads/")
                    else "main"
                )
                default_work = existing_cfg.work_branch or detected_work
                while True:
                    candidate = _prompt_value("Work branch", default=default_work)
                    try:
                        work_branch = repo.validate_branch_name(candidate, "[sync].work_branch")
                        break
                    except ConfigError as exc:
                        print(f"Invalid branch name: {exc}")

                default_remote_branch = existing_cfg.sync_remote_branch or "main"
                while True:
                    candidate = _prompt_value(
                        "Encrypted remote branch",
                        default=default_remote_branch,
                    )
                    try:
                        sync_remote_branch = repo.validate_branch_name(
                            candidate, "[sync].remote_branch"
                        )
                        break
                    except ConfigError as exc:
                        print(f"Invalid branch name: {exc}")

        had_publish = bool(existing_cfg.publish_remote or existing_cfg.publish_branch)
        publish_remote: str | None = None
        publish_branch: str | None = None

        print()
        print("[3/3] Public proof publishing (optional: `fossils publish`)")
        print("  Publishes verifiable proofs (no source files) to a public Git branch.")
        print("  Skip if you don't need it yet; re-run `fossils init` anytime.")
        if _prompt_yes_no("Configure public proof publishing?", default=had_publish):
            default_pub_remote = existing_cfg.publish_remote or (
                "origin" if "origin" in remotes else None
            )
            pub_target = _prompt_repo_target(
                repo,
                label="Publish target (remote name, URL, or local bare repo path)",
                remotes=remotes,
                default=default_pub_remote,
                resolve_url=lambda candidate: repo.resolve_remote_url(candidate, push=True),
                error_prefix="Invalid publish target",
            )
            if pub_target is None:
                print(
                    "Skipped public proof publishing "
                    "(re-run `fossils init` once your target repo is ready)."
                )
            else:
                publish_remote, pub_url = pub_target
                default_pub_branch = existing_cfg.publish_branch or "proofs"
                sync_cfg = Config(
                    work_branch=work_branch,
                    sync_remote=sync_remote,
                    sync_remote_branch=sync_remote_branch,
                )
                while True:
                    candidate = _prompt_value("Public proofs branch", default=default_pub_branch)
                    try:
                        valid_branch = repo.validate_branch_name(candidate, "[publish].branch")
                    except ConfigError as exc:
                        print(f"Invalid branch name: {exc}")
                        continue
                    try:
                        sync_cfg.validate_publish_target(repo, pub_url, valid_branch)
                        if repo.is_self_url(pub_url) and (
                            repo.current_branch_ref() == f"refs/heads/{valid_branch}"
                        ):
                            raise ConfigError(
                                f"refusing to publish onto local work branch {valid_branch!r}"
                            )
                    except ConfigError as exc:
                        print(exc)
                        continue
                    publish_branch = valid_branch
                    break
    except EOFError:
        print("\nerror: init cancelled", file=sys.stderr)
        return 1

    cfg = dataclasses.replace(
        existing_cfg,
        signing_key=signing_key,
        age_identities=age_identities,
        work_branch=work_branch,
        sync_remote=sync_remote,
        sync_remote_branch=sync_remote_branch,
        sync_ssh_key=existing_cfg.sync_ssh_key if sync_remote is not None else None,
        publish_remote=publish_remote,
        publish_branch=publish_branch,
        publish_ssh_key=existing_cfg.publish_ssh_key if publish_remote is not None else None,
    )
    rendered = annotate_config(cfg.to_toml())
    Config.from_toml(repo, rendered, source=str(cfg_path))
    _write_config_atomic(cfg_path, rendered)

    lines = [
        "",
        f"Saved {cfg_path}",
        f"  signing key:    {signing_key} ({signing_fp})",
    ]
    if sync_remote is not None and sync_remote_branch is not None and work_branch is not None:
        lines.append(
            f"  encrypted sync: {redact_url(sync_remote)} -> branch `{sync_remote_branch}` "
            f"(work: `{work_branch}`)"
        )
    if publish_remote is not None and publish_branch is not None:
        lines.append(
            f"  public publish: {redact_url(publish_remote)} -> branch `{publish_branch}`"
        )
    lines.extend(
        [
            "",
            "Ready to stamp. Run `fossils stamp` to timestamp HEAD.",
            "Run `fossils init` or edit `.git/fossils/config.toml` anytime to adjust settings.",
        ]
    )
    print("\n".join(lines))
    return 0
