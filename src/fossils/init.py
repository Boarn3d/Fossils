"""Interactive repository initialization (`fossils init`)."""

from __future__ import annotations

import dataclasses
import os
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path

from fossils.age import derive_age_recipients, generate_age_key, resolve_age_identity_path
from fossils.config import Config, annotate_config
from fossils.git import ConfigError, FossilsError, Repo, redact_url
from fossils.publish import guard_publish_target
from fossils.signing import (
    derive_public_key,
    generate_signing_key,
    public_key_fingerprint,
    resolve_signing_key_path,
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
) -> str:
    shown = default_display if default_display is not None else default
    prompt = f"{label} [{shown}]: " if shown is not None else f"{label}: "
    while True:
        raw = input(prompt).strip()
        if raw:
            return raw
        if default is not None:
            return default
        print("Value cannot be empty.")


@dataclasses.dataclass(frozen=True)
class _KeySpec:
    kind: str
    path_label: str
    gen_label: str
    resolve_path: Callable[[str], Path]
    validate_existing: Callable[[Path], str]
    generate_new: Callable[[Path], str]
    reject_pub: bool = False


def _prompt_key_setup(
    spec: _KeySpec,
    default_path: str,
    *,
    is_current: bool = False,
) -> tuple[str, str, bool]:
    """Prompt to reuse an existing key, pick another key, or generate a new one.

    Returns `(path_str, display_label, reused_default)`.
    """
    default_resolved = spec.resolve_path(default_path)
    path_default: str | None = default_path
    if default_resolved.exists() and not default_resolved.is_dir():
        try:
            label = spec.validate_existing(default_resolved)
        except FossilsError as exc:
            print(f"Note: {default_path} exists but is not a valid {spec.kind} ({exc}).")
            path_default = None
        else:
            prefix = "Current" if is_current else "Found existing"
            print(f"{prefix} {spec.kind}: {default_path} ({label})")
            if not _prompt_yes_no(f"Use a different or new {spec.kind}?", default=False):
                return default_path, label, True
            path_default = None
    elif default_resolved.is_dir():
        print(f"Note: {default_path} is a directory.")
        path_default = None
    elif is_current:
        print(f"Note: configured {spec.kind} not found at {default_path}.")
    else:
        print(f"No default {spec.kind} found at {default_path}.")

    while True:
        raw_path = _prompt_value(spec.path_label, default=path_default)
        resolved = spec.resolve_path(raw_path)
        if spec.reject_pub and resolved.name.endswith(".pub"):
            print("Pass the private key path, not the .pub file.")
            continue
        if resolved.is_dir():
            print(f"{raw_path} is a directory; enter a file path.")
            continue
        if resolved.exists() or resolved.is_symlink():
            try:
                label = spec.validate_existing(resolved)
            except FossilsError as exc:
                print(f"Invalid {spec.kind}: {exc}")
                continue
            print(f"Using {spec.kind}: {raw_path} ({label})")
            return raw_path, label, False
        if _prompt_yes_no(
            f"Key not found at {raw_path}. Generate a new {spec.gen_label}?",
            default=True,
        ):
            try:
                label = spec.generate_new(resolved)
            except (FossilsError, OSError) as exc:
                print(f"Failed to generate {spec.kind}: {exc}")
                continue
            print(f"Generated {spec.kind}: {raw_path} ({label})")
            return raw_path, label, False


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
                    "(press Enter to keep current values)."
                )

        signing_default = existing_cfg.signing_key or _DEFAULT_SIGNING_KEY
        signing_key, signing_fp, _ = _prompt_key_setup(
            _KeySpec(
                kind="signing key",
                path_label="Signing key path",
                gen_label="Ed25519 key with ssh-keygen",
                resolve_path=lambda raw: resolve_signing_key_path(repo, raw),
                validate_existing=lambda p: public_key_fingerprint(derive_public_key(p)),
                generate_new=lambda p: public_key_fingerprint(generate_signing_key(p)),
                reject_pub=True,
            ),
            signing_default,
            is_current=existing_cfg.signing_key is not None,
        )

        remotes = repo.list_remotes()
        had_sync = bool(
            existing_cfg.remote
            or existing_cfg.remote_branch
            or existing_cfg.work_branch
            or existing_cfg.age_identities
        )
        age_identities: tuple[str, ...] = ()
        work_branch: str | None = None
        sync_remote: str | None = None
        sync_remote_branch: str | None = None

        print()
        if _prompt_yes_no("Configure encrypted sync (epush/epull)?", default=had_sync):
            age_default = (
                existing_cfg.age_identities[0]
                if existing_cfg.age_identities
                else _DEFAULT_AGE_KEY
            )
            age_key, _age_recipient, reused_age = _prompt_key_setup(
                _KeySpec(
                    kind="age key",
                    path_label="Age identity path",
                    gen_label="age key with age-keygen",
                    resolve_path=lambda raw: resolve_age_identity_path(repo, raw),
                    validate_existing=lambda p: derive_age_recipients(
                        str(p), age_bin=existing_cfg.age_bin
                    )[0],
                    generate_new=lambda p: generate_age_key(p, age_bin=existing_cfg.age_bin)[0],
                ),
                age_default,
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

            if remotes:
                print(f"Existing Git remotes: {', '.join(remotes)}")
            while True:
                candidate = _prompt_value(
                    "Encrypted sync remote (name or URL)",
                    default=existing_cfg.remote,
                    default_display=(
                        redact_url(existing_cfg.remote)
                        if existing_cfg.remote is not None
                        else None
                    ),
                )
                try:
                    repo.resolve_sync_remote_url(candidate)
                    sync_remote = candidate
                    break
                except ConfigError as exc:
                    print(f"Invalid sync remote: {exc}")

            default_remote_branch = existing_cfg.remote_branch or "main"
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
        if _prompt_yes_no("Configure public proof publishing (publish)?", default=had_publish):
            if remotes:
                print(f"Existing Git remotes: {', '.join(remotes)}")
            default_pub_remote = existing_cfg.publish_remote or (
                "origin" if "origin" in remotes else None
            )
            while True:
                candidate = _prompt_value(
                    "Public publish remote (name or URL)",
                    default=default_pub_remote,
                    default_display=(
                        redact_url(default_pub_remote)
                        if default_pub_remote is not None
                        else None
                    ),
                )
                try:
                    pub_url = repo.resolve_remote_url(candidate, push=True)
                    publish_remote = candidate
                    break
                except ConfigError as exc:
                    print(f"Invalid publish remote: {exc}")

            default_pub_branch = existing_cfg.publish_branch or "proofs"
            candidate_cfg = dataclasses.replace(
                existing_cfg,
                work_branch=work_branch,
                remote=sync_remote,
                remote_branch=sync_remote_branch,
            )
            while True:
                candidate = _prompt_value("Public proofs branch", default=default_pub_branch)
                try:
                    valid_branch = repo.validate_branch_name(candidate, "[publish].branch")
                except ConfigError as exc:
                    print(f"Invalid branch name: {exc}")
                    continue
                try:
                    guard_publish_target(repo, candidate_cfg, pub_url, valid_branch)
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
        remote=sync_remote,
        remote_branch=sync_remote_branch,
        publish_remote=publish_remote,
        publish_branch=publish_branch,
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
            "Run `fossils init` or `fossils config edit` anytime to adjust settings.",
        ]
    )
    print("\n".join(lines))
    return 0
