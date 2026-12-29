"""Hardened, minimal stdlib HTTP(S) transport shared by OTS calendars and Bitcoin verifiers."""

from __future__ import annotations

import functools
import http.client
import ipaddress
import os
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Literal

from fossils.git import FossilsError, VerificationError, redact_url

HTTP_TIMEOUT_SECONDS = 15.0
MAX_HTTP_BYTES = 65536
_USER_AGENT = "fossils"
_READ_CHUNK_BYTES = 8192
_LOCAL_HTTP_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")  # Tailscale / RFC 6598
_PRIVATE_RPC_HOST_SUFFIXES = (".local", ".lan", ".home.arpa", ".ts.net")


class HttpStatusError(FossilsError):
    """Non-200 HTTP status returned by a remote endpoint."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


def sanitize_remote_text(text: str, *, max_len: int = 256) -> str:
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


def parse_and_validate_url(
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
            f"{sanitize_remote_text(url)!r}"
        )
    try:
        parsed = urllib.parse.urlsplit(url)
        _ = parsed.port
    except ValueError as exc:
        raise error_cls(f"invalid URL {sanitize_remote_text(url)!r}: {exc}") from exc
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise error_cls(f"unsupported URL scheme or host: {sanitize_remote_text(url)!r}")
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
                http_error or f"plaintext HTTP not allowed for {sanitize_remote_text(url)!r}"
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


def http_request(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = HTTP_TIMEOUT_SECONDS,
    max_bytes: int = MAX_HTTP_BYTES,
    allow_http: Literal["none", "localhost", "private", "any"] = "none",
    bypass_proxy: bool = False,
    error_context: str | None = None,
) -> bytes:
    """Execute a hardened, redirect-free, size- and total-time-bounded HTTP(S) request."""
    parsed = parse_and_validate_url(
        url,
        error_cls=FossilsError,
        allow_query_fragment=True,
        allow_http=allow_http,
    )

    req_headers = {"User-Agent": _USER_AGENT}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=body, headers=req_headers, method=method)
    opener = _build_hardened_opener(
        allow_http=(parsed.scheme == "http"),
        bypass_proxy=bypass_proxy,
        allow_https=(parsed.scheme == "https"),
    )
    label = error_context or redact_url(url)
    deadline = time.monotonic() + timeout

    try:
        with opener.open(req, timeout=timeout) as resp:
            if resp.status != 200:
                raise HttpStatusError(resp.status, f"HTTP {resp.status} from {label}")
            expected_len: int | None = None
            raw_cl = resp.headers.get("Content-Length")
            if raw_cl is not None and not resp.headers.get("Transfer-Encoding"):
                try:
                    expected_len = int(raw_cl.strip())
                except ValueError as exc:
                    raise VerificationError(
                        f"invalid Content-Length header from {label}: {sanitize_remote_text(raw_cl)!r}"
                    ) from exc
                if expected_len < 0:
                    raise VerificationError(f"negative Content-Length header from {label}")
                if expected_len > max_bytes:
                    raise VerificationError(f"response from {label} exceeded {max_bytes} bytes")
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
            if expected_len is not None and len(buf) != expected_len:
                raise FossilsError(
                    f"truncated HTTP response from {label}: "
                    f"expected {expected_len} bytes, got {len(buf)}"
                )
    except FossilsError:
        raise
    except urllib.error.HTTPError as exc:
        raise HttpStatusError(exc.code, f"HTTP {exc.code} from {label}") from exc
    except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as exc:
        raise FossilsError(f"request failed for {label}: {sanitize_remote_text(str(exc))}") from exc
    return bytes(buf)
