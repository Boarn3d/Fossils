"""Fossils repository configuration (`.git/fossils/config.toml`)."""

from __future__ import annotations

import json
import tomllib
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path

from fossils.git import ConfigError, Repo, WorkRepo, normalize_url_key, redact_url

DEFAULT_PUBLIC_SOURCES: tuple[str, ...] = (
    "mempool.space",
    "blockstream.info",
    "mempool.emzy.de",
    "blockcypher.com",
)
DEFAULT_PUBLIC_QUORUM = 3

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
        ("sync_remote", "remote", "str"),
        ("sync_remote_branch", "remote_branch", "branch"),
        ("sync_ssh_key", "ssh_key", "str"),
        ("chunk_size_mib", "chunk_size_mib", "pos_int"),
    ),
    "publish": (
        ("publish_remote", "remote", "str"),
        ("publish_branch", "branch", "branch"),
        ("publish_ssh_key", "ssh_key", "str"),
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

_SENSITIVE_URL_ATTRS: frozenset[str] = frozenset(
    {"sync_remote", "publish_remote", "bitcoin_rpc_url", "ots_calendars", "ots_public_sources"}
)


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
    sync_remote: str | None = None
    sync_remote_branch: str | None = None
    sync_ssh_key: str | None = None
    age_recipients: tuple[str, ...] = ()
    age_identities: tuple[str, ...] = ()
    chunk_size_mib: int = 32
    publish_remote: str | None = None
    publish_branch: str | None = None
    publish_ssh_key: str | None = None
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
        """Return an unconfigured blank Config with empty signing_key placeholder."""
        return cls(signing_key="")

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

    def validate_publish_target(self, repo: WorkRepo, target_url: str, branch: str) -> None:
        """Reject a publish target colliding with configured sync remote or local work branch."""
        if (
            self.sync_remote is not None
            and self.sync_remote_branch is not None
            and branch == self.sync_remote_branch
        ):
            target_key = normalize_url_key(target_url)
            enc_keys = {
                normalize_url_key(repo.resolve_remote_url(self.sync_remote, push=False)),
                normalize_url_key(repo.resolve_remote_url(self.sync_remote, push=True)),
            }
            if target_key in enc_keys:
                raise ConfigError(
                    f"refusing to publish onto encrypted sync branch {branch!r} of "
                    f"{redact_url(target_url)}"
                )

        if (
            self.work_branch is not None
            and branch == self.work_branch
            and repo.is_self_url(target_url)
        ):
            raise ConfigError(f"refusing to publish onto local work branch {branch!r}")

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
        cfg = cls.from_dict(data, validate_branch=repo.validate_branch_name, source=source)
        if (
            cfg.publish_remote is not None
            and cfg.publish_branch is not None
            and cfg.publish_branch in (cfg.sync_remote_branch, cfg.work_branch)
        ):
            pub_url = repo.resolve_remote_url(cfg.publish_remote, push=True)
            cfg.validate_publish_target(repo, pub_url, cfg.publish_branch)
        return cfg

    @classmethod
    def from_repo(cls, repo: WorkRepo) -> Config:
        """Load and strictly validate `.git/fossils/config.toml`."""
        cfg_path = cls.path_for(repo)
        if not cfg_path.exists():
            return cls()
        try:
            raw_text = cfg_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise ConfigError(f"cannot read config {cfg_path}: {exc}") from exc
        return cls.from_toml(repo, raw_text, source=str(cfg_path))

    def redacted_dict(self) -> dict[str, dict[str, object]]:
        """Return all schema sections and effective values with URL credentials redacted."""
        tables: dict[str, dict[str, object]] = {}
        for section, fields in _SCHEMA.items():
            items: dict[str, object] = {}
            for attr, key, _kind in fields:
                val = getattr(self, attr)
                if isinstance(val, tuple):
                    items[key] = (
                        [redact_url(item) for item in val]
                        if attr in _SENSITIVE_URL_ATTRS
                        else list(val)
                    )
                elif val is not None and attr in _SENSITIVE_URL_ATTRS:
                    items[key] = redact_url(str(val))
                else:
                    items[key] = val
            tables[section] = items
        return tables


def format_config(cfg_path: Path, redacted_config: Mapping[str, Mapping[str, object]]) -> str:
    """Format a redacted config mapping (from `Config.redacted_dict()`) for display."""
    width = max(len(key) for items in redacted_config.values() for key in items)
    lines = [f"Config: {cfg_path}"]
    for section, items in redacted_config.items():
        lines.append(f"[{section}]")
        for key, val in items.items():
            if val is None:
                rendered = "(not set)"
            elif isinstance(val, list):
                rendered = ", ".join(str(item) for item in val) if val else "(none)"
            else:
                rendered = str(val)
            lines.append(f"  {key:<{width}} = {rendered}")
    return "\n".join(lines)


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
        '# branch = "proofs"\n'
        "# Optional: dedicated SSH private key (or Deploy Key) for SSH push/fetch to this remote.\n"
        '# ssh_key = "~/.ssh/id_deploy_publish"\n'
    ),
}

_AFTER_SECTION: dict[str, str] = {
    "[keys]": (
        "# Dedicated OpenSSH Ed25519 private key for signing proofs (stamp / export / publish).\n"
        "# Tip: create a dedicated key (e.g. `ssh-keygen -t ed25519 -f ~/.ssh/fossils_ed25519`)\n"
        "# rather than reusing your default SSH login key. Its fingerprint is auto-trusted."
    ),
    "[sync]": "# Required for `fossils epush` and `fossils epull`.",
    "[publish]": (
        "# Optional: default target for `fossils publish` (otherwise pass --remote and --branch)."
    ),
    "[ots]": (
        "# Built-in pure-Python OTS v1 backend (default: 3-of-4 independent public Bitcoin APIs)."
    ),
    "[tools]": "# Executable names or paths (resolved via PATH by default).",
}

_SYNC_OPTIONAL_HINT = (
    "# Optional: required only for `fossils epush` and `fossils epull`.\n"
    '# work_branch = "main"\n'
    '# remote = "<remote-name-or-url>"\n'
    '# remote_branch = "main"\n'
    "# Optional: dedicated SSH private key (or Deploy Key) for SSH push/fetch to this remote.\n"
    '# ssh_key = "~/.ssh/id_deploy_sync"'
)

_TRUSTED_FP_HINT = (
    "\n# Optional: extra trusted Ed25519 public key fingerprints (other devices / rotated keys).\n"
    '# trusted_fingerprints = ["SHA256:..."]'
)

_AGE_IDENTITIES_HEADER = (
    "\n# Dedicated age private key(s) for encrypted sync (epush / epull).\n"
    "# Tip: create a dedicated key (e.g. `age-keygen -o ~/.config/fossils/age.key`).\n"
    "# Their public keys are automatically included when encrypting."
)

_AGE_IDENTITIES_COMMENTED = '# age_identities = ["~/.config/fossils/age.key"]'

_AGE_RECIPIENTS_HINT = (
    "\n# Optional: extra age public keys to encrypt to (other devices / backup key / collaborators).\n"
    "# If devices use separate age private keys, every writing device must list the other\n"
    "# devices' public keys here; after adding a recipient, run `fossils epush --full`.\n"
    '# age_recipients = ["age1..."]'
)

_AFTER_KEY: dict[str, str] = {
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


def annotate_config(raw_toml: str) -> str:
    """Attach user-facing comments and unset optional hints to `Config.to_toml()`."""
    data = tomllib.loads(raw_toml)
    keys_sec = data.get("keys") if isinstance(data.get("keys"), dict) else {}
    sync_sec = data.get("sync") if isinstance(data.get("sync"), dict) else {}
    tools_sec = data.get("tools") if isinstance(data.get("tools"), dict) else {}
    has_publish = "publish" in data
    has_sync_targets = any(k in sync_sec for k in ("work_branch", "remote", "remote_branch"))

    out = [_HEADER_COMMENT]
    for line in raw_toml.splitlines():
        if line == "[ots]" and not has_publish:
            out.append(_BEFORE_SECTION["[ots]"])
        elif line.startswith("age_identities ="):
            out.append(_AGE_IDENTITIES_HEADER)
        out.append(line)
        if line == "[sync]":
            out.append(_AFTER_SECTION["[sync]"] if has_sync_targets else _SYNC_OPTIONAL_HINT)
        elif after_sec := _AFTER_SECTION.get(line):
            out.append(after_sec)
        elif "=" in line:
            key = line.split("=", 1)[0].strip()
            if key == "signing_key":
                if "trusted_fingerprints" not in keys_sec:
                    out.append(_TRUSTED_FP_HINT)
                if "age_identities" not in keys_sec:
                    out.append(f"{_AGE_IDENTITIES_HEADER}\n{_AGE_IDENTITIES_COMMENTED}")
                    if "age_recipients" not in keys_sec:
                        out.append(_AGE_RECIPIENTS_HINT)
            elif key == "age_identities":
                if "age_recipients" not in keys_sec:
                    out.append(_AGE_RECIPIENTS_HINT)
            elif key == "age_bin":
                if "ots_bin" not in tools_sec:
                    out.append(_AFTER_KEY["age_bin"])
            elif after_key := _AFTER_KEY.get(key):
                out.append(after_key)
    return "\n".join(out).rstrip() + "\n"


if __name__ == "__main__":
    print(annotate_config(Config.blank().to_toml()), end="")
