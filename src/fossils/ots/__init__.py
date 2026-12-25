"""OpenTimestamps Protocol boundaries, native/CLI backends, and Bitcoin header verifiers."""

from __future__ import annotations

import os
from pathlib import Path
from typing import TYPE_CHECKING

from fossils.git import ConfigError
from fossils.ots.backend_cli import CliOtsBackend
from fossils.ots.backend_native import DEFAULT_CALENDARS, NativeOtsBackend
from fossils.ots.verifier import (
    DEFAULT_BITCOIN_RPC_URL,
    DEFAULT_PUBLIC_QUORUM,
    DEFAULT_PUBLIC_SOURCES,
    BitcoinCoreRpcVerifier,
    BitcoinVerifier,
    BlockHeader,
    PublicQuorumVerifier,
    parse_raw_block_header,
)
from fossils.ots.wire import (
    MAX_OTS_BYTES,
    OtsBackend,
    OtsResult,
    PendingOtsError,
    parse_ots_fragment,
    parse_ots_proof,
    serialize_ots_proof,
    validate_ots_receipt_prefix,
)

if TYPE_CHECKING:
    from fossils.config import Config

RPC_PASSWORD_ENV_VAR = "FOSSILS_BITCOIN_RPC_PASSWORD"


def build_ots_backend(config: Config | None = None) -> OtsBackend:
    """Construct the configured `OtsBackend` (defaults to `NativeOtsBackend` + public quorum)."""
    if config is None:
        return NativeOtsBackend()

    if config.ots_backend == "cli":
        return CliOtsBackend(config.ots_bin)
    if config.ots_backend != "native":
        raise ConfigError(
            f"unsupported [ots].backend {config.ots_backend!r}; expected 'native' or 'cli'"
        )

    verifier: BitcoinVerifier
    if config.ots_verify_mode == "bitcoin_rpc":
        if config.bitcoin_rpc_cookie is not None:
            cookie_path: Path | None = Path(config.bitcoin_rpc_cookie).expanduser()
        elif config.bitcoin_rpc_user is None:
            cookie_path = Path.home() / ".bitcoin" / ".cookie"
        else:
            cookie_path = None
        verifier = BitcoinCoreRpcVerifier(
            rpc_url=config.bitcoin_rpc_url or DEFAULT_BITCOIN_RPC_URL,
            cookie_path=cookie_path,
            rpc_user=config.bitcoin_rpc_user,
            rpc_password=os.environ.get(RPC_PASSWORD_ENV_VAR),
        )
    elif config.ots_verify_mode == "public_quorum":
        verifier = PublicQuorumVerifier(
            sources=config.ots_public_sources or DEFAULT_PUBLIC_SOURCES,
            quorum=config.ots_quorum,
        )
    else:
        raise ConfigError(
            f"unsupported [ots].verify_mode {config.ots_verify_mode!r}; "
            "expected 'public_quorum' or 'bitcoin_rpc'"
        )

    return NativeOtsBackend(
        verifier=verifier,
        calendars=config.ots_calendars or DEFAULT_CALENDARS,
    )


def describe_ots_verification(config: Config | None = None) -> str:
    """Return a concise human-readable description of the configured strict OTS verification mode."""
    if config is None:
        return f"native OTS ({DEFAULT_PUBLIC_QUORUM}/{len(DEFAULT_PUBLIC_SOURCES)} public APIs quorum)"
    if config.ots_backend == "cli":
        return f"ots CLI ({config.ots_bin})"
    if config.ots_verify_mode == "bitcoin_rpc":
        return "local Bitcoin Core RPC"
    sources = config.ots_public_sources or DEFAULT_PUBLIC_SOURCES
    return f"public API quorum ({config.ots_quorum}/{len(sources)} sources)"


__all__ = [
    "DEFAULT_BITCOIN_RPC_URL",
    "DEFAULT_CALENDARS",
    "DEFAULT_PUBLIC_QUORUM",
    "DEFAULT_PUBLIC_SOURCES",
    "MAX_OTS_BYTES",
    "RPC_PASSWORD_ENV_VAR",
    "BitcoinCoreRpcVerifier",
    "BitcoinVerifier",
    "BlockHeader",
    "CliOtsBackend",
    "NativeOtsBackend",
    "OtsBackend",
    "OtsResult",
    "PendingOtsError",
    "PublicQuorumVerifier",
    "build_ots_backend",
    "describe_ots_verification",
    "parse_ots_fragment",
    "parse_ots_proof",
    "parse_raw_block_header",
    "serialize_ots_proof",
    "validate_ots_receipt_prefix",
]
