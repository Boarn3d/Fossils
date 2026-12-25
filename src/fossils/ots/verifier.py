"""Pluggable `BitcoinVerifier` Protocol, 80-byte PoW header validation, RPC, and public quorum."""

from __future__ import annotations

import base64
import concurrent.futures
import datetime
import functools
import hashlib
import http.client
import ipaddress
import json
import os
import re
import ssl
import struct
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Protocol

from fossils.git import ConfigError, FossilsError, VerificationError, redact_url

_HTTP_TIMEOUT_SECONDS = 15.0
_MAX_HTTP_BYTES = 65536
_HEX64_RE = re.compile(r"\A[0-9a-fA-F]{64}\Z")
_HEX160_RE = re.compile(r"\A[0-9a-fA-F]{160}\Z")
# Bitcoin mainnet maximum PoW target (compact bits 0x1d00ffff).
_BITCOIN_MAX_TARGET = 0x00000000FFFF0000000000000000000000000000000000000000000000000000
_LOCAL_HTTP_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")  # Tailscale / RFC 6598
_PRIVATE_RPC_HOST_SUFFIXES = (".local", ".lan", ".home.arpa", ".ts.net")

DEFAULT_BITCOIN_RPC_URL = "http://127.0.0.1:8332"
DEFAULT_PUBLIC_SOURCES: tuple[str, ...] = (
    "mempool.space",
    "blockstream.info",
    "mempool.emzy.de",
    "blockcypher.com",
)
DEFAULT_PUBLIC_QUORUM = 3

_BUILTIN_ESPLORA_BASES: dict[str, str] = {
    "mempool.space": "https://mempool.space/api",
    "blockstream.info": "https://blockstream.info/api",
    "mempool.emzy.de": "https://mempool.emzy.de/api",
}

_USER_AGENT = "fossils"
_READ_CHUNK_BYTES = 8192


def _sanitize_remote_text(text: str, *, max_len: int = 256) -> str:
    """Redact URL credentials, escape terminal control characters, and bound error length."""
    cleaned = redact_url(text)
    sanitized = "".join(
        f"\\x{ord(ch):02x}" if (ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F) else ch
        for ch in cleaned
    )
    if len(sanitized) > max_len:
        return sanitized[:max_len] + "..."
    return sanitized


def _is_private_rpc_host(hostname: str) -> bool:
    """Allow plaintext HTTP RPC only on loopback, private/Tailscale IPs, or local/VPN names."""
    host = hostname.lower().rstrip(".")
    if host in _LOCAL_HTTP_HOSTS:
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return "." not in host or any(
            host.endswith(suffix) and len(host) > len(suffix)
            for suffix in _PRIVATE_RPC_HOST_SUFFIXES
        )
    if ip.is_unspecified or ip.is_multicast or ip.is_link_local:
        return False
    if ip.is_loopback or ip.is_private:
        return True
    return isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NET


def _parse_and_validate_url(
    url: str,
    *,
    error_cls: type[FossilsError],
    context: str = "URL",
    allow_query_fragment: bool = True,
    allow_http: Literal["none", "localhost", "private", "any"] = "none",
    credential_error: str | None = None,
    http_error: str | None = None,
) -> urllib.parse.SplitResult:
    """Strictly parse an ASCII HTTP(S) URL and enforce credential, query/fragment, and HTTP policy."""
    if not url or any(ord(ch) <= 0x20 or ord(ch) >= 0x7F or ch == "\\" for ch in url):
        raise error_cls(
            f"invalid character in URL (printable ASCII without whitespace/backslash required): "
            f"{_sanitize_remote_text(url)!r}"
        )
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise error_cls(f"unsupported URL scheme or host: {_sanitize_remote_text(url)!r}")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise error_cls(f"invalid port in URL {_sanitize_remote_text(url)!r}: {exc}") from exc
    if parsed.username is not None or parsed.password is not None:
        raise error_cls(
            credential_error or f"credentials not allowed in {context}: {redact_url(url)!r}"
        )
    if not allow_query_fragment and (parsed.query or parsed.fragment):
        raise error_cls(f"query/fragment not allowed in {context}: {redact_url(url)!r}")
    if parsed.scheme == "http":
        http_allowed = (
            allow_http == "any"
            or (allow_http == "localhost" and parsed.hostname in _LOCAL_HTTP_HOSTS)
            or (allow_http == "private" and _is_private_rpc_host(parsed.hostname))
        )
        if not http_allowed:
            raise error_cls(
                http_error or f"plaintext HTTP not allowed for {_sanitize_remote_text(url)!r}"
            )
    return parsed


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail closed on any HTTP 3xx redirect to prevent whitelist bypass and SSRF."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: object,
        code: int,
        msg: str,
        headers: object,
        newurl: str,
    ) -> None:
        raise FossilsError(f"unexpected HTTP {code} redirect from {redact_url(req.full_url)}")


@functools.lru_cache(maxsize=4)
def _cached_tls_context(cert_file: str | None, cert_dir: str | None) -> ssl.SSLContext:
    """Build and cache a TLS >= 1.2 SSLContext keyed on SSL_CERT_FILE and SSL_CERT_DIR."""
    tls_ctx = ssl.create_default_context()
    tls_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return tls_ctx


def _build_hardened_opener(
    *, allow_http: bool, bypass_proxy: bool, allow_https: bool = True
) -> urllib.request.OpenerDirector:
    """Build a minimal opener (TLS >= 1.2, zero redirects, no file/ftp, optional HTTP/HTTPS)."""
    if bypass_proxy:
        proxies: dict[str, str] = {}
    else:
        allowed_proxy_keys = (
            *(("http",) if allow_http else ()),
            *(("https",) if allow_https else ()),
            "no",
        )
        proxies = {k: v for k, v in urllib.request.getproxies().items() if k in allowed_proxy_keys}

    opener = urllib.request.OpenerDirector()
    opener.add_handler(urllib.request.ProxyHandler(proxies))
    opener.add_handler(urllib.request.UnknownHandler())
    if allow_http:
        opener.add_handler(urllib.request.HTTPHandler())
    if allow_https:
        tls_ctx = _cached_tls_context(
            os.environ.get("SSL_CERT_FILE"),
            os.environ.get("SSL_CERT_DIR"),
        )
        opener.add_handler(urllib.request.HTTPSHandler(context=tls_ctx))
    opener.add_handler(urllib.request.HTTPErrorProcessor())
    opener.add_handler(_NoRedirectHandler())
    opener.add_handler(urllib.request.HTTPDefaultErrorHandler())
    return opener


def _http_request(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = _HTTP_TIMEOUT_SECONDS,
    max_bytes: int = _MAX_HTTP_BYTES,
    allow_404: bool = False,
    allow_http: bool = False,
    bypass_proxy: bool = False,
    error_context: str | None = None,
) -> bytes | None:
    """Execute a hardened, redirect-free, size- and total-time-bounded HTTP(S) request."""
    parsed = _parse_and_validate_url(
        url,
        error_cls=FossilsError,
        allow_query_fragment=True,
        allow_http="any" if allow_http else "none",
    )

    req_headers = {"User-Agent": _USER_AGENT}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=body, headers=req_headers, method=method)
    opener = _build_hardened_opener(
        allow_http=allow_http,
        bypass_proxy=bypass_proxy,
        allow_https=(parsed.scheme == "https"),
    )
    label = error_context or redact_url(url)
    deadline = time.monotonic() + timeout

    try:
        with opener.open(req, timeout=timeout) as resp:
            if allow_404 and resp.status == 404:
                return None
            if resp.status != 200:
                raise FossilsError(f"HTTP {resp.status} from {label}")
            buf = bytearray()
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise FossilsError(f"request timed out reading response from {label}")
                need = (max_bytes + 1) - len(buf)
                chunk = resp.read(min(_READ_CHUNK_BYTES, need))
                if not chunk:
                    break
                buf.extend(chunk)
                if len(buf) > max_bytes:
                    raise VerificationError(f"response from {label} exceeded {max_bytes} bytes")
                if time.monotonic() > deadline:
                    raise FossilsError(f"request timed out reading response from {label}")
    except FossilsError:
        raise
    except urllib.error.HTTPError as exc:
        if allow_404 and exc.code == 404:
            return None
        raise FossilsError(f"HTTP {exc.code} from {label}") from exc
    except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as exc:
        raise FossilsError(f"request failed for {label}: {_sanitize_remote_text(str(exc))}") from exc
    return bytes(buf)


@dataclass(frozen=True)
class BlockHeader:
    """Validated Bitcoin block header fields required to verify an OTS attestation."""

    height: int
    block_hash: str  # 64-char lowercase big-endian hex
    merkle_root: bytes  # 32-byte little-endian raw merkle root (matches OTS leaf directly)
    block_time: int  # Unix timestamp (seconds)
    source: str  # Human-readable verification provenance


class BitcoinVerifier(Protocol):
    """Pluggable boundary for fetching and verifying authoritative Bitcoin block headers."""

    def get_block_header(self, height: int) -> BlockHeader: ...


def _compact_bits_to_target(bits: int) -> int:
    exponent = bits >> 24
    mantissa = bits & 0x007FFFFF
    if mantissa == 0 or (bits & 0x00800000) or exponent > 32:
        raise VerificationError(f"invalid Bitcoin compact PoW target bits: 0x{bits:08x}")
    target = mantissa << (8 * (exponent - 3)) if exponent >= 3 else mantissa >> (8 * (3 - exponent))
    if target <= 0 or target > _BITCOIN_MAX_TARGET:
        raise VerificationError(f"Bitcoin PoW target out of mainnet bounds: 0x{bits:08x}")
    return target


def parse_raw_block_header(
    height: int,
    raw_header: bytes,
    *,
    expected_block_hash: str | None = None,
    source: str,
) -> BlockHeader:
    """Validate an 80-byte raw Bitcoin block header (hash consistency + PoW target)."""
    if height <= 0:
        raise VerificationError(f"invalid Bitcoin block height: {height}")
    if len(raw_header) != 80:
        raise VerificationError(f"expected 80-byte Bitcoin block header, got {len(raw_header)}")

    block_hash_le = hashlib.sha256(hashlib.sha256(raw_header).digest()).digest()
    block_hash = block_hash_le[::-1].hex()
    if expected_block_hash is not None and block_hash != expected_block_hash.lower():
        raise VerificationError(
            f"Bitcoin block header hash mismatch from {source}: "
            f"expected {expected_block_hash.lower()}, computed {block_hash}"
        )

    merkle_root = raw_header[36:68]
    block_time = int.from_bytes(raw_header[68:72], "little")
    bits = int.from_bytes(raw_header[72:76], "little")
    target = _compact_bits_to_target(bits)
    if int.from_bytes(block_hash_le, "little") > target:
        raise VerificationError(
            f"Bitcoin block {height} header from {source} failed proof-of-work check"
        )

    return BlockHeader(
        height=height,
        block_hash=block_hash,
        merkle_root=merkle_root,
        block_time=block_time,
        source=source,
    )


def _http_get_bytes(
    url: str,
    *,
    timeout: float = _HTTP_TIMEOUT_SECONDS,
    allow_http: bool = False,
) -> bytes:
    data = _http_request(
        url, method="GET", timeout=timeout, max_bytes=_MAX_HTTP_BYTES, allow_http=allow_http
    )
    assert data is not None
    return data


def _fetch_esplora_header(
    label: str,
    base_url: str,
    height: int,
    timeout: float,
    *,
    allow_http: bool = False,
) -> BlockHeader:
    base = base_url.rstrip("/")
    hash_text = _http_get_bytes(
        f"{base}/block-height/{height}", timeout=timeout, allow_http=allow_http
    ).decode("ascii", errors="strict").strip()
    if _HEX64_RE.fullmatch(hash_text) is None:
        raise VerificationError(
            f"invalid block hash returned by {label}: {_sanitize_remote_text(hash_text)!r}"
        )

    header_hex = _http_get_bytes(
        f"{base}/block/{hash_text}/header", timeout=timeout, allow_http=allow_http
    ).decode("ascii", errors="strict").strip()
    if _HEX160_RE.fullmatch(header_hex) is None:
        raise VerificationError(f"invalid 80-byte block header hex returned by {label}")
    return parse_raw_block_header(
        height,
        bytes.fromhex(header_hex),
        expected_block_hash=hash_text,
        source=label,
    )


def _fetch_blockcypher_header(height: int, timeout: float) -> BlockHeader:
    label = "blockcypher.com"
    url = f"https://api.blockcypher.com/v1/btc/main/blocks/{height}?txstart=1&limit=1"
    raw = _http_get_bytes(url, timeout=timeout)
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise VerificationError(f"invalid JSON from {label}: {exc}") from exc
    if not isinstance(payload, dict):
        raise VerificationError(f"unexpected JSON payload from {label}")

    block_hash = payload.get("hash")
    prev_block = payload.get("prev_block")
    mrkl_root = payload.get("mrkl_root")
    version = payload.get("ver")
    bits = payload.get("bits")
    nonce = payload.get("nonce")
    time_raw = payload.get("time")
    if (
        not isinstance(block_hash, str)
        or not isinstance(prev_block, str)
        or not isinstance(mrkl_root, str)
        or _HEX64_RE.fullmatch(block_hash) is None
        or _HEX64_RE.fullmatch(prev_block) is None
        or _HEX64_RE.fullmatch(mrkl_root) is None
        or isinstance(version, bool)
        or not isinstance(version, int)
        or isinstance(bits, bool)
        or not isinstance(bits, int)
        or isinstance(nonce, bool)
        or not isinstance(nonce, int)
        or not isinstance(time_raw, str)
    ):
        raise VerificationError(f"missing or malformed block header fields from {label}")

    try:
        parsed_dt = datetime.datetime.fromisoformat(time_raw.replace("Z", "+00:00"))
        block_time = int(parsed_dt.timestamp())
        raw_header = (
            struct.pack("<I", version)
            + bytes.fromhex(prev_block)[::-1]
            + bytes.fromhex(mrkl_root)[::-1]
            + struct.pack("<III", block_time, bits, nonce)
        )
    except (ValueError, struct.error) as exc:
        raise VerificationError(f"failed to assemble 80-byte header from {label}: {exc}") from exc

    return parse_raw_block_header(
        height,
        raw_header,
        expected_block_hash=block_hash,
        source=label,
    )


def _validate_public_source_entry(entry: str) -> tuple[str, Callable[[int, float], BlockHeader]]:
    if entry in _BUILTIN_ESPLORA_BASES:
        base_url = _BUILTIN_ESPLORA_BASES[entry]
        return entry, lambda h, t, lbl=entry, url=base_url: _fetch_esplora_header(lbl, url, h, t)
    if entry == "blockcypher.com":
        return entry, _fetch_blockcypher_header

    parsed = _parse_and_validate_url(
        entry,
        error_cls=ConfigError,
        context="[ots].public_sources URL",
        allow_query_fragment=False,
        allow_http="localhost",
        http_error=(
            f"unsupported [ots].public_sources entry {_sanitize_remote_text(entry)!r}; use a built-in "
            f"source ({', '.join(DEFAULT_PUBLIC_SOURCES)}) or an HTTPS Esplora API base URL"
        ),
    )
    label = redact_url(entry).rstrip("/")
    allow_http = parsed.scheme == "http"
    return label, lambda h, t, lbl=label, url=entry, allow=allow_http: _fetch_esplora_header(
        lbl, url, h, t, allow_http=allow
    )


class PublicQuorumVerifier:
    """Verify Bitcoin block headers via concurrent independent public APIs with strict quorum."""

    def __init__(
        self,
        sources: Sequence[str] = DEFAULT_PUBLIC_SOURCES,
        *,
        quorum: int = DEFAULT_PUBLIC_QUORUM,
        timeout: float = _HTTP_TIMEOUT_SECONDS,
    ) -> None:
        if not sources:
            raise ConfigError("[ots].public_sources must contain at least one verification source")
        if quorum <= 0:
            raise ConfigError("[ots].quorum must be a positive integer")
        resolved: list[tuple[str, Callable[[int, float], BlockHeader]]] = []
        seen_labels: set[str] = set()
        for entry in sources:
            label, fetcher = _validate_public_source_entry(entry)
            if label in seen_labels:
                raise ConfigError(f"duplicate [ots].public_sources entry: {label!r}")
            seen_labels.add(label)
            resolved.append((label, fetcher))
        if quorum > len(resolved):
            raise ConfigError(
                f"[ots].quorum ({quorum}) cannot exceed configured public_sources ({len(resolved)})"
            )
        self._sources = tuple(resolved)
        self._quorum = quorum
        self._timeout = timeout
        self._cache: dict[int, BlockHeader] = {}
        self._lock = threading.Lock()

    def get_block_header(self, height: int) -> BlockHeader:
        if height <= 0:
            raise VerificationError(f"invalid Bitcoin block height: {height}")
        with self._lock:
            cached = self._cache.get(height)
            if cached is not None:
                return cached

        headers: list[BlockHeader] = []
        errors: list[str] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(self._sources)) as pool:
            future_to_label = {
                pool.submit(fetcher, height, self._timeout): label
                for label, fetcher in self._sources
            }
            for future in concurrent.futures.as_completed(future_to_label):
                label = future_to_label[future]
                try:
                    headers.append(future.result())
                except (FossilsError, UnicodeDecodeError, ValueError) as exc:
                    errors.append(f"{label}: {exc}")

        # Fail closed immediately on any disagreement between responding sources.
        if headers:
            canonical = (headers[0].block_hash, headers[0].merkle_root, headers[0].block_time)
            for other in headers[1:]:
                if (other.block_hash, other.merkle_root, other.block_time) != canonical:
                    raise VerificationError(
                        f"Bitcoin block {height} header disagreement across public APIs: "
                        f"{headers[0].source} ({headers[0].block_hash[:12]}) != "
                        f"{other.source} ({other.block_hash[:12]})"
                    )

        if len(headers) < self._quorum:
            detail = "; ".join(errors) if errors else "no responses"
            raise FossilsError(
                f"Bitcoin block {height} quorum not met ({len(headers)}/{self._quorum} required "
                f"across {len(self._sources)} public APIs): {detail}"
            )

        agreed_labels = ", ".join(sorted(h.source for h in headers))
        result = BlockHeader(
            height=height,
            block_hash=headers[0].block_hash,
            merkle_root=headers[0].merkle_root,
            block_time=headers[0].block_time,
            source=f"{len(headers)}/{len(self._sources)} public APIs ({agreed_labels})",
        )
        with self._lock:
            self._cache[height] = result
        return result


class BitcoinCoreRpcVerifier:
    """Verify Bitcoin block headers directly against a trusted local Bitcoin Core JSON-RPC node."""

    def __init__(
        self,
        rpc_url: str = DEFAULT_BITCOIN_RPC_URL,
        *,
        cookie_path: Path | None = None,
        rpc_user: str | None = None,
        rpc_password: str | None = None,
        timeout: float = _HTTP_TIMEOUT_SECONDS,
    ) -> None:
        parsed = _parse_and_validate_url(
            rpc_url,
            error_cls=ConfigError,
            context="[ots].bitcoin_rpc_url",
            allow_query_fragment=False,
            allow_http="private",
            credential_error=(
                "do not embed credentials in [ots].bitcoin_rpc_url; "
                "use [ots].bitcoin_rpc_cookie or FOSSILS_BITCOIN_RPC_PASSWORD"
            ),
            http_error=(
                f"plaintext HTTP [ots].bitcoin_rpc_url is only allowed for loopback, private/LAN, "
                f"or Tailscale/VPN hosts (got {redact_url(rpc_url)!r}); use HTTPS, an SSH tunnel, "
                f"or a private WireGuard/Tailscale address"
            ),
        )
        self._url = rpc_url
        self._allow_http = parsed.scheme == "http"
        self._cookie_path = cookie_path
        self._rpc_user = rpc_user
        self._rpc_password = rpc_password
        self._timeout = timeout
        self._cache: dict[int, BlockHeader] = {}
        self._lock = threading.Lock()

    def _auth_header(self) -> str:
        if self._rpc_user is not None:
            if not self._rpc_password:
                raise ConfigError(
                    "[ots].bitcoin_rpc_user is set, but FOSSILS_BITCOIN_RPC_PASSWORD is empty"
                )
            token = f"{self._rpc_user}:{self._rpc_password}".encode("utf-8")
        elif self._cookie_path is not None:
            try:
                cookie = self._cookie_path.read_text(encoding="utf-8").strip()
            except OSError as exc:
                raise FossilsError(
                    f"cannot read Bitcoin Core RPC cookie {self._cookie_path}: {exc}"
                ) from exc
            except UnicodeDecodeError as exc:
                raise ConfigError(
                    f"Bitcoin Core RPC cookie {self._cookie_path} is not valid UTF-8: {exc}"
                ) from exc
            if ":" not in cookie:
                raise ConfigError(f"invalid Bitcoin Core RPC cookie format: {self._cookie_path}")
            token = cookie.encode("utf-8")
        else:
            raise ConfigError(
                "Bitcoin Core RPC requires [ots].bitcoin_rpc_cookie or "
                "[ots].bitcoin_rpc_user with FOSSILS_BITCOIN_RPC_PASSWORD"
            )
        return "Basic " + base64.b64encode(token).decode("ascii")

    def _rpc_call(self, method: str, params: list[object]) -> object:
        body = json.dumps({"jsonrpc": "1.0", "id": "fossils", "method": method, "params": params}).encode(
            "utf-8"
        )
        # Always bypass system HTTP_PROXY for private Bitcoin Core RPC (localhost, SSH tunnel,
        # LAN, or Tailscale/WireGuard) so Basic Auth credentials are never sent to a proxy.
        raw = _http_request(
            self._url,
            method="POST",
            headers={
                "Content-Type": "text/plain",
                "Authorization": self._auth_header(),
            },
            body=body,
            timeout=self._timeout,
            max_bytes=_MAX_HTTP_BYTES,
            allow_http=self._allow_http,
            bypass_proxy=True,
            error_context=f"Bitcoin Core RPC {method} at {redact_url(self._url)}",
        )
        assert raw is not None
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise VerificationError(f"invalid JSON from Bitcoin Core RPC {method}: {exc}") from exc
        if not isinstance(payload, dict):
            raise VerificationError(f"unexpected JSON response from Bitcoin Core RPC {method}")
        if payload.get("error") is not None:
            raise FossilsError(
                f"Bitcoin Core RPC {method} error: {_sanitize_remote_text(str(payload['error']))}"
            )
        return payload.get("result")

    def get_block_header(self, height: int) -> BlockHeader:
        if height <= 0:
            raise VerificationError(f"invalid Bitcoin block height: {height}")
        with self._lock:
            cached = self._cache.get(height)
            if cached is not None:
                return cached

        block_hash = self._rpc_call("getblockhash", [height])
        if not isinstance(block_hash, str) or _HEX64_RE.fullmatch(block_hash) is None:
            raise VerificationError(f"invalid getblockhash result from Bitcoin Core RPC: {block_hash!r}")
        header_hex = self._rpc_call("getblockheader", [block_hash, False])
        if not isinstance(header_hex, str) or _HEX160_RE.fullmatch(header_hex) is None:
            raise VerificationError("invalid 80-byte getblockheader hex from Bitcoin Core RPC")

        result = parse_raw_block_header(
            height,
            bytes.fromhex(header_hex),
            expected_block_hash=block_hash,
            source="local Bitcoin Core RPC",
        )
        with self._lock:
            self._cache[height] = result
        return result
