"""Fossils repository configuration (`.git/fossils/config.toml`)."""

from __future__ import annotations

import json
import os
import shlex
import subprocess
import tempfile
import tomllib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from fossils.git import ConfigError, FossilsError, Repo, WorkRepo, redact_url
from fossils.ots.verifier import DEFAULT_PUBLIC_QUORUM, DEFAULT_PUBLIC_SOURCES

# Single schema mapping: section -> tuple of (Config attr, TOML key, field kind).
_SCHEMA: dict[str, tuple[tuple[str, str, str], ...]] = {
    "keys": (
        ("signing_key", "signing_key", "str"),
        ("trusted_fingerprints", "trusted_fingerprints", "str_list"),
        ("age_identities", "age_identities", "str_list"),
        ("age_recipients", "age_recipients", "str_list"),
    ),
    "sync": (
        ("work_branch", "work_branch", "branch"),
        ("remote", "remote", "str"),
        ("remote_branch", "remote_branch", "branch"),
        ("chunk_size_mib", "chunk_size_mib", "pos_int"),
    ),
    "publish": (
        ("publish_remote", "remote", "str"),
        ("publish_branch", "branch", "branch"),
    ),
    "ots": (
        ("ots_backend", "backend", "str"),
        ("ots_verify_mode", "verify_mode", "str"),
        ("ots_quorum", "quorum", "pos_int"),
        ("ots_calendars", "calendars", "str_list"),
        ("ots_public_sources", "public_sources", "str_list"),
        ("bitcoin_rpc_url", "bitcoin_rpc_url", "str"),
        ("bitcoin_rpc_cookie", "bitcoin_rpc_cookie", "str"),
        ("bitcoin_rpc_user", "bitcoin_rpc_user", "str"),
    ),
    "tools": (
        ("age_bin", "age_bin", "str"),
        ("ots_bin", "ots_bin", "str"),
    ),
}

_SECTION_KEYS: dict[str, frozenset[str]] = {
    sec: frozenset(key for _, key, _ in fields) for sec, fields in _SCHEMA.items()
}

_REDACTED_ATTRS: frozenset[str] = frozenset({"remote", "publish_remote", "bitcoin_rpc_url"})


def _toml_str(val: str) -> str:
    # JSON escapes U+0000..U+001F, while TOML also requires escaping DEL (U+007F).
    return json.dumps(val, ensure_ascii=False).replace("\x7f", "\\u007f")


def _dump_toml(tables: dict[str, dict[str, object]]) -> str:
    """Serialize a 2-level `{section: {key: value}}` dict to standard TOML."""
    lines: list[str] = []
    for section, items in tables.items():
        if not items:
            continue
        lines.append(f"[{section}]")
        for key, val in items.items():
            if isinstance(val, int) and not isinstance(val, bool):
                lit = str(val)
            elif isinstance(val, str):
                lit = _toml_str(val)
            elif isinstance(val, list):
                lit = "[" + ", ".join(_toml_str(x) for x in val) + "]"
            else:
                raise TypeError(f"unsupported TOML value type: {type(val).__name__}")
            lines.append(f"{key} = {lit}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _validate_field(
    section: str,
    key: str,
    kind: str,
    raw: object,
    validate_branch: Callable[[str, str], str],
) -> object:
    label = f"[{section}].{key}"
    if kind in ("str", "branch"):
        if not isinstance(raw, str) or not raw.strip() or "\x00" in raw:
            raise ConfigError(f"{label} must be a non-empty string without NUL bytes")
        return validate_branch(raw, label) if kind == "branch" else raw
    if kind == "str_list":
        if not isinstance(raw, list) or any(
            not isinstance(item, str) or not item.strip() or "\x00" in item for item in raw
        ):
            raise ConfigError(f"{label} must be a list of non-empty strings without NUL bytes")
        return tuple(raw)
    if kind == "pos_int":
        if isinstance(raw, bool) or not isinstance(raw, int) or raw <= 0:
            raise ConfigError(f"{label} must be a positive integer")
        return raw
    raise ConfigError(f"unsupported config field kind: {kind!r}")


@dataclass(frozen=True)
class Config:
    """Fossils local repository configuration (`.git/fossils/config.toml`)."""

    work_branch: str | None = None
    signing_key: str | None = None
    trusted_fingerprints: tuple[str, ...] = ()
    remote: str | None = None
    remote_branch: str | None = None
    age_recipients: tuple[str, ...] = ()
    age_identities: tuple[str, ...] = ()
    chunk_size_mib: int = 32
    publish_remote: str | None = None
    publish_branch: str | None = None
    ots_backend: str = "native"
    ots_verify_mode: str = "public_quorum"
    ots_quorum: int = DEFAULT_PUBLIC_QUORUM
    ots_calendars: tuple[str, ...] = ()
    ots_public_sources: tuple[str, ...] = ()
    bitcoin_rpc_url: str | None = None
    bitcoin_rpc_cookie: str | None = None
    bitcoin_rpc_user: str | None = None
    ots_bin: str = "ots"
    age_bin: str = "age"

    @staticmethod
    def path_for(repo: Repo) -> Path:
        """Return the repository-local config file path (`.git/fossils/config.toml`)."""
        return repo.common_dir / "fossils" / "config.toml"

    @classmethod
    def blank(cls) -> Config:
        """Return an unconfigured blank Config with empty required placeholders."""
        return cls(signing_key="", work_branch="", remote="", remote_branch="")

    def to_dict(self) -> dict[str, dict[str, object]]:
        """Convert this Config into a nested `{section: {key: value}}` dict for TOML output."""
        tables: dict[str, dict[str, object]] = {}
        for section, fields in _SCHEMA.items():
            items: dict[str, object] = {}
            for attr, key, _kind in fields:
                val = getattr(self, attr)
                if val is None or val == ():
                    continue
                if attr == "ots_bin" and self.ots_backend != "cli" and val == "ots":
                    continue
                items[key] = list(val) if isinstance(val, tuple) else val
            if items:
                tables[section] = items
        return tables

    @classmethod
    def from_dict(
        cls,
        data: dict[str, object],
        *,
        validate_branch: Callable[[str, str], str],
        source: str = "config.toml",
    ) -> Config:
        """Strictly validate a parsed TOML dict and construct a `Config`."""
        unknown_top = sorted(set(data) - set(_SECTION_KEYS))
        if unknown_top:
            raise ConfigError(f"unknown config section or key in {source}: {unknown_top[0]!r}")

        parsed: dict[str, object] = {}
        for section, fields in _SCHEMA.items():
            raw_sec = data.get(section)
            if raw_sec is None:
                continue
            if not isinstance(raw_sec, dict):
                raise ConfigError(f"[{section}] must be a TOML table")
            unknown = sorted(set(raw_sec) - _SECTION_KEYS[section])
            if unknown:
                raise ConfigError(f"unknown config key in [{section}]: {unknown[0]!r}")
            for attr, key, kind in fields:
                if key in raw_sec:
                    parsed[attr] = _validate_field(section, key, kind, raw_sec[key], validate_branch)
        cfg = cls(**parsed)  # type: ignore[arg-type]
        if cfg.ots_backend not in ("native", "cli"):
            raise ConfigError(
                f"[ots].backend must be 'native' or 'cli', got {cfg.ots_backend!r}"
            )
        if cfg.ots_verify_mode not in ("public_quorum", "bitcoin_rpc"):
            raise ConfigError(
                f"[ots].verify_mode must be 'public_quorum' or 'bitcoin_rpc', "
                f"got {cfg.ots_verify_mode!r}"
            )
        if cfg.ots_verify_mode != "bitcoin_rpc" and (
            cfg.bitcoin_rpc_url is not None
            or cfg.bitcoin_rpc_cookie is not None
            or cfg.bitcoin_rpc_user is not None
        ):
            raise ConfigError(
                "[ots].bitcoin_rpc_* settings require [ots].verify_mode = \"bitcoin_rpc\""
            )
        if cfg.ots_backend == "native" and cfg.ots_verify_mode == "public_quorum":
            source_count = len(cfg.ots_public_sources or DEFAULT_PUBLIC_SOURCES)
            if cfg.ots_quorum > source_count:
                raise ConfigError(
                    f"[ots].quorum ({cfg.ots_quorum}) exceeds configured public sources ({source_count})"
                )
        return cfg

    def to_toml(self) -> str:
        """Serialize this Config directly to standard TOML (pure data, no comments)."""
        return _dump_toml(self.to_dict())

    @classmethod
    def from_toml(cls, repo: WorkRepo, text: str, *, source: str = "config.toml") -> Config:
        """Parse and strictly validate TOML text into a `Config` object."""
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            raise ConfigError(f"invalid TOML in {source}: {exc}") from exc
        return cls.from_dict(data, validate_branch=repo.validate_branch_name, source=source)

    @classmethod
    def from_repo(cls, repo: WorkRepo, *, path: Path | None = None) -> Config:
        """Load and strictly validate `.git/fossils/config.toml` (or an explicit `path`)."""
        cfg_path = cls.path_for(repo) if path is None else path
        if path is None and not cfg_path.exists():
            return cls()
        try:
            raw_text = cfg_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise ConfigError(f"cannot read config {cfg_path}: {exc}") from exc
        return cls.from_toml(repo, raw_text, source=str(cfg_path))


# -- Standalone comment decorator for user-edited initial config files --

_HEADER_COMMENT = """\
# Fossils local repository configuration (.git/fossils/config.toml)
# Lives inside .git/ — never committed, stamped, or synced.
#
# Conventions in this file:
#   key = ""        Required setting with no default (fails validation until filled in)
#   key = <value>   Setting with an active default (edit only if you want to override)
#   # key = ...     Optional setting, disabled/unset unless uncommented
"""

_BEFORE_SECTION: dict[str, str] = {
    "[ots]": (
        "[publish]\n"
        "# Optional: default target for `fossils publish` (otherwise pass --remote and --branch).\n"
        '# remote = "<remote-name-or-url>"\n'
        '# branch = "<public-proofs-branch>"\n'
    ),
}

_AFTER_SECTION: dict[str, str] = {
    "[keys]": (
        "# Dedicated OpenSSH Ed25519 private key for signing proofs (stamp / export / publish).\n"
        "# Tip: create a dedicated key (e.g. `ssh-keygen -t ed25519 -f ~/.ssh/fossils_ed25519`)\n"
        "# rather than reusing your default SSH login key. Its fingerprint is auto-trusted."
    ),
    "[sync]": (
        "# Required for `fossils epush` and `fossils epull`.\n"
        "# Comment out or delete the empty lines below if you do not use encrypted sync."
    ),
    "[ots]": (
        "# Built-in pure-Python OTS v1 backend (default: 3-of-4 independent public Bitcoin APIs)."
    ),
    "[tools]": "# Executable names or paths (resolved via PATH by default).",
}

_AFTER_KEY: dict[str, str] = {
    "signing_key": (
        "\n# Optional: extra trusted Ed25519 public key fingerprints (other devices / rotated keys).\n"
        '# trusted_fingerprints = ["SHA256:..."]\n'
        "\n# Dedicated age private key(s) for encrypted sync (epush / epull).\n"
        "# Tip: create a dedicated key (e.g. `age-keygen -o ~/.config/fossils/your-fossils-age.key`).\n"
        "# Their public keys are automatically included when encrypting.\n"
        '# age_identities = ["/path/to/your-fossils-age.key"]\n'
        "\n# Optional: extra age public keys to encrypt to (other devices / backup key / collaborators).\n"
        "# If devices use separate age private keys, every writing device must list the other\n"
        "# devices' public keys here; after adding a recipient, run `fossils epush --full`.\n"
        '# age_recipients = ["age1..."]'
    ),
    "quorum": (
        "\n# Optional: override public Bitcoin API sources (built-ins or HTTPS Esplora API base URLs).\n"
        '# public_sources = ["mempool.space", "blockstream.info", "mempool.emzy.de", "blockcypher.com"]\n'
        "\n# Optional: override OpenTimestamps calendar pools (HTTPS only).\n"
        "# calendars = [\n"
        '#   "https://a.pool.opentimestamps.org",\n'
        '#   "https://b.pool.opentimestamps.org",\n'
        '#   "https://a.pool.eternitywall.com",\n'
        '#   "https://ots.btc.catallaxy.com",\n'
        "# ]\n"
        "\n# Optional: self-hosted Bitcoin Core RPC (set verify_mode = \"bitcoin_rpc\" above).\n"
        '# Defaults to "http://127.0.0.1:8332" and "~/.bitcoin/.cookie".\n'
        "# Plaintext http:// is allowed only for loopback, private LAN, or Tailscale/VPN hosts.\n"
        '# bitcoin_rpc_url = "http://127.0.0.1:8332"\n'
        '# bitcoin_rpc_cookie = "~/.bitcoin/.cookie"\n'
        "# Or use username + FOSSILS_BITCOIN_RPC_PASSWORD env var (never store passwords here):\n"
        '# bitcoin_rpc_user = "fossils"'
    ),
    "age_bin": (
        '# Optional: external `ots` CLI binary (only used when [ots].backend = "cli").\n'
        '# ots_bin = "ots"'
    ),
}


def annotate_blank_config(raw_toml: str) -> str:
    """Attach user-facing comments and optional hints to pure `Config.blank().to_toml()`."""
    out = [_HEADER_COMMENT]
    for line in raw_toml.splitlines():
        if before := _BEFORE_SECTION.get(line):
            out.append(before)
        out.append(line)
        if after_sec := _AFTER_SECTION.get(line):
            out.append(after_sec)
        elif "=" in line:
            key = line.split("=", 1)[0].strip()
            if after_key := _AFTER_KEY.get(key):
                out.append(after_key)
    return "\n".join(out).rstrip() + "\n"


def format_config(cfg_path: Path, cfg: Config) -> str:
    """Format a `Config` for display directly from `_SCHEMA`, redacting URL credentials."""
    key_width = max(len(key) for fields in _SCHEMA.values() for _, key, _ in fields)
    lines = [f"Config: {cfg_path}"]
    for section, fields in _SCHEMA.items():
        lines.append(f"[{section}]")
        for attr, key, _kind in fields:
            val = getattr(cfg, attr)
            if isinstance(val, tuple):
                rendered = ", ".join(val) if val else "(none)"
            elif val is None or (attr in _REDACTED_ATTRS and not val):
                rendered = "(not set)"
            elif isinstance(val, str) and attr in _REDACTED_ATTRS:
                rendered = redact_url(val)
            else:
                rendered = str(val)
            lines.append(f"  {key:<{key_width}} = {rendered}")
    return "\n".join(lines)


def _guard_config_path(cfg_path: Path, action: str) -> None:
    if cfg_path.is_symlink():
        raise ConfigError(f"refusing to {action} symlink config: {cfg_path}")
    if cfg_path.is_dir():
        raise ConfigError(f"config path is a directory: {cfg_path}")


def _split_editor_command(raw_editor: str) -> list[str]:
    if os.name == "nt":
        tokens = shlex.split(raw_editor, posix=False)
        return [
            tok[1:-1] if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in ('"', "'") else tok
            for tok in tokens
        ]
    return shlex.split(raw_editor)


def init_config(repo: Repo) -> Path:
    """Create an annotated blank `.git/fossils/config.toml` template if absent."""
    cfg_path = Config.path_for(repo)
    _guard_config_path(cfg_path, "initialize")
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with cfg_path.open("x", encoding="utf-8", newline="\n") as handle:
            handle.write(annotate_blank_config(Config.blank().to_toml()))
    except FileExistsError as exc:
        raise ConfigError(f"config already exists: {cfg_path}") from exc
    return cfg_path


def edit_config(repo: WorkRepo) -> Config:
    """Open `.git/fossils/config.toml` in `$VISUAL`/`$EDITOR`, validate, and atomically replace."""
    cfg_path = Config.path_for(repo)
    _guard_config_path(cfg_path, "edit")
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
        initial_text = annotate_blank_config(Config.blank().to_toml())

    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    fd, raw_name = tempfile.mkstemp(prefix=".tmp-config-", suffix=".toml", dir=cfg_path.parent)
    os.close(fd)
    tmp_path = Path(raw_name)
    replaced = False
    try:
        tmp_path.write_text(initial_text, encoding="utf-8", newline="\n")
        try:
            proc = subprocess.run([*editor_cmd, str(tmp_path)], check=False)
        except FileNotFoundError as exc:
            raise FossilsError(f"editor not found: {editor_cmd[0]}") from exc
        if proc.returncode != 0:
            raise FossilsError(f"editor exited with status {proc.returncode}")
        cfg = Config.from_repo(repo, path=tmp_path)
        os.replace(tmp_path, cfg_path)
        replaced = True
        return cfg
    finally:
        if not replaced:
            tmp_path.unlink(missing_ok=True)


if __name__ == "__main__":
    print(annotate_blank_config(Config.blank().to_toml()), end="")
