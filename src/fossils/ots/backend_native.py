"""Native pure-Python OpenTimestamps v1 backend (`NativeOtsBackend`)."""

from __future__ import annotations

import concurrent.futures
import copy
import hashlib
import secrets
import urllib.parse
from collections.abc import Sequence

from fossils.git import ConfigError, FossilsError, VerificationError, redact_url
from fossils.ots._http import http_request, parse_and_validate_url
from fossils.ots.verifier import (
    BitcoinVerifier,
    BlockHeader,
    PublicQuorumVerifier,
)
from fossils.ots.wire import (
    MAX_OTS_BYTES,
    OP_APPEND,
    OP_SHA256,
    OtsOp,
    OtsResult,
    PendingAttestation,
    PendingOtsError,
    Timestamp,
    parse_ots_fragment,
    parse_ots_proof,
    serialize_ots_proof,
)

DEFAULT_CALENDARS: tuple[str, ...] = (
    "https://a.pool.opentimestamps.org",
    "https://b.pool.opentimestamps.org",
    "https://a.pool.eternitywall.com",
    "https://ots.btc.catallaxy.com",
)
# Official OpenTimestamps upstream calendar domain suffixes returned by DEFAULT_CALENDARS pools.
_DEFAULT_CALENDAR_SUFFIXES: tuple[str, ...] = (
    ".calendar.opentimestamps.org",
    ".calendar.eternitywall.com",
    ".calendar.catallaxy.com",
)
_CALENDAR_TIMEOUT_SECONDS = 20.0
_OTS_ACCEPT = "application/vnd.opentimestamps.v1"
_MAX_UPGRADE_WORKERS = 8
_MAX_PENDING_ATTESTATIONS = 64


def _validate_calendar_url(
    url: str,
    *,
    allow_localhost_http: bool,
    error_cls: type[FossilsError],
) -> str:
    parse_and_validate_url(
        url,
        error_cls=error_cls,
        context="OTS calendar URL",
        allow_query_fragment=False,
        allow_http="localhost" if allow_localhost_http else "none",
        http_error=f"OTS calendar URL must use HTTPS: {redact_url(url.rstrip('/'))!r}",
    )
    return url.rstrip("/")


def _calendar_request(
    calendar_url: str,
    path: str,
    *,
    method: str,
    timeout: float,
    body: bytes | None = None,
    allow_404: bool = False,
    allow_http: bool = False,
) -> bytes | None:
    """Perform a hardened, bounded HTTP request against an OTS calendar server."""
    headers = {"Accept": _OTS_ACCEPT}
    if body is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    data = http_request(
        f"{calendar_url}{path}",
        method=method,
        headers=headers,
        body=body,
        timeout=timeout,
        max_bytes=MAX_OTS_BYTES,
        allow_404=allow_404,
        allow_http=allow_http,
        bypass_proxy=False,
        error_context=f"calendar {redact_url(calendar_url)}",
    )
    if data is None:
        return None
    if not data:
        raise VerificationError(f"empty response from calendar {redact_url(calendar_url)}")
    return data


class NativeOtsBackend:
    """Built-in pure-Python OpenTimestamps v1 backend using stdlib HTTP and `BitcoinVerifier`."""

    def __init__(
        self,
        *,
        verifier: BitcoinVerifier | None = None,
        calendars: Sequence[str] = DEFAULT_CALENDARS,
        min_calendars: int | None = None,
        timeout: float = _CALENDAR_TIMEOUT_SECONDS,
        allow_localhost_http: bool = False,
    ) -> None:
        if not calendars:
            raise ConfigError("[ots].calendars must contain at least one calendar URL")
        validated = tuple(
            dict.fromkeys(
                _validate_calendar_url(
                    c, allow_localhost_http=allow_localhost_http, error_cls=ConfigError
                )
                for c in calendars
            )
        )
        required = min(2, len(validated)) if min_calendars is None else min_calendars
        if required <= 0 or required > len(validated):
            raise ConfigError(
                f"invalid min_calendars {required} for {len(validated)} configured calendar(s)"
            )
        self._verifier: BitcoinVerifier = verifier if verifier is not None else PublicQuorumVerifier()
        self._calendars = validated
        self._calendar_set = frozenset(validated)
        self._allow_official_suffixes = any(c in DEFAULT_CALENDARS for c in validated)
        self._min_calendars = required
        self._timeout = timeout
        self._allow_localhost_http = allow_localhost_http

    def _validate_whitelisted_pending_uri(self, uri: str) -> str:
        """Validate a pending attestation URI and enforce configured calendar whitelist."""
        cal_url = _validate_calendar_url(
            uri,
            allow_localhost_http=self._allow_localhost_http,
            error_cls=VerificationError,
        )
        if cal_url in self._calendar_set:
            return cal_url
        if self._allow_official_suffixes:
            parsed = urllib.parse.urlsplit(cal_url)
            host = (parsed.hostname or "").lower()
            if (
                parsed.scheme == "https"
                and parsed.port is None
                and parsed.path == ""
                and any(host.endswith(suffix) and len(host) > len(suffix) for suffix in _DEFAULT_CALENDAR_SUFFIXES)
            ):
                return cal_url
        raise VerificationError(
            f"OTS pending calendar URI {redact_url(cal_url)!r} is not in the configured calendar whitelist"
        )

    def _validate_pending_uris(self, ts: Timestamp) -> None:
        """Validate every pending attestation URI in a parsed timestamp tree."""
        for _, pending in ts.iter_pending_nodes():
            self._validate_whitelisted_pending_uri(pending.uri)

    @staticmethod
    def _validate_candidate_proof(candidate_root: Timestamp, *, label: str) -> None:
        """Enforce pending attestation count and cumulative serialization limits on a candidate tree."""
        if len(candidate_root.iter_pending_nodes()) > _MAX_PENDING_ATTESTATIONS:
            raise VerificationError(
                f"{label} exceeds maximum pending attestations ({_MAX_PENDING_ATTESTATIONS})"
            )
        serialize_ots_proof(candidate_root)

    @staticmethod
    def _serialize_and_verify_proof(root: Timestamp, *, expected_signed_sha256: bytes) -> bytes:
        """Serialize a proof tree and verify it round-trips cleanly."""
        serialized = serialize_ots_proof(root)
        parse_ots_proof(serialized, expected_signed_sha256=expected_signed_sha256)
        return serialized

    def _verify_bitcoin_attestations(
        self,
        btc_atts: Sequence[tuple[int, bytes]],
    ) -> dict[int, BlockHeader]:
        """Verify every `(height, expected_merkle_root)` pair against the configured verifier."""
        headers_by_height: dict[int, BlockHeader] = {}
        for height, expected_merkle_root in btc_atts:
            header = headers_by_height.get(height)
            if header is None:
                header = self._verifier.get_block_header(height)
                headers_by_height[height] = header
            if header.merkle_root != expected_merkle_root:
                raise VerificationError(
                    f"OTS merkle root mismatch for Bitcoin block {height}: "
                    f"proof computed {expected_merkle_root[::-1].hex()}, "
                    f"block header has {header.merkle_root[::-1].hex()} ({header.source})"
                )
        return headers_by_height

    def inspect_structure(
        self,
        ots_bytes: bytes,
        *,
        expected_signed_sha256: bytes | None = None,
    ) -> OtsResult:
        """Offline-parse `.ots` v1 binary tree and return earliest Bitcoin attestation height."""
        root = parse_ots_proof(ots_bytes, expected_signed_sha256=expected_signed_sha256)
        btc_atts = root.bitcoin_attestations()
        if not btc_atts:
            raise PendingOtsError("OTS proof contains no complete Bitcoin block attestation")
        return OtsResult(block_height=min(height for height, _ in btc_atts))

    def stamp(self, signed_bytes: bytes) -> bytes:
        file_digest = hashlib.sha256(signed_bytes).digest()
        nonce = secrets.token_bytes(16)
        op_append = OtsOp(OP_APPEND, nonce)
        op_sha256 = OtsOp(OP_SHA256)
        salted = op_append.apply(file_digest)
        commitment = op_sha256.apply(salted)

        commit_ts = Timestamp(msg=commitment)
        succeeded = 0
        errors: list[str] = []
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=min(len(self._calendars), _MAX_UPGRADE_WORKERS)
        ) as pool:
            futures = {
                pool.submit(
                    _calendar_request,
                    cal,
                    "/digest",
                    method="POST",
                    timeout=self._timeout,
                    body=commitment,
                    allow_http=self._allow_localhost_http,
                ): cal
                for cal in self._calendars
            }
            for future in concurrent.futures.as_completed(futures):
                cal = futures[future]
                try:
                    fragment_bytes = future.result()
                    assert fragment_bytes is not None
                    fragment_ts = parse_ots_fragment(fragment_bytes, commitment)
                    if fragment_ts.bitcoin_attestations():
                        raise VerificationError(
                            "OTS calendar /digest response unexpectedly contained a Bitcoin attestation"
                        )
                    if not fragment_ts.iter_pending_nodes():
                        raise VerificationError(
                            "OTS calendar /digest response contained no pending attestation"
                        )
                    self._validate_pending_uris(fragment_ts)
                    candidate_commit = copy.deepcopy(commit_ts)
                    candidate_commit.merge(fragment_ts)
                    candidate_root = Timestamp(
                        msg=file_digest,
                        ops={op_append: Timestamp(msg=salted, ops={op_sha256: candidate_commit})},
                    )
                    self._validate_candidate_proof(candidate_root, label="OTS calendar fragment")
                    commit_ts = candidate_commit
                    succeeded += 1
                except FossilsError as exc:
                    errors.append(f"{redact_url(cal)}: {exc}")

        if succeeded < self._min_calendars:
            detail = "; ".join(errors) if errors else "no responses"
            raise FossilsError(
                f"OTS stamp failed: only {succeeded}/{self._min_calendars} required calendar(s) "
                f"succeeded: {detail}"
            )

        salted_ts = Timestamp(msg=salted, ops={op_sha256: commit_ts})
        root = Timestamp(msg=file_digest, ops={op_append: salted_ts})
        return self._serialize_and_verify_proof(root, expected_signed_sha256=file_digest)

    def upgrade(self, ots_bytes: bytes) -> bytes:
        root = parse_ots_proof(ots_bytes)
        pending_paths: list[tuple[tuple[OtsOp, ...], bytes, PendingAttestation]] = []
        stack: list[tuple[Timestamp, tuple[OtsOp, ...]]] = [(root, ())]
        while stack:
            ts, path = stack.pop()
            for att in ts.attestations:
                if isinstance(att, PendingAttestation):
                    pending_paths.append((path, ts.msg, att))
            for op, child in ts.ops.items():
                stack.append((child, (*path, op)))

        if not pending_paths:
            return ots_bytes
        if len(pending_paths) > _MAX_PENDING_ATTESTATIONS:
            raise VerificationError(
                f"OTS proof has too many pending attestations "
                f"({len(pending_paths)} > {_MAX_PENDING_ATTESTATIONS})"
            )

        grouped_tasks: dict[tuple[str, str], tuple[bytes, list[tuple[OtsOp, ...]]]] = {}
        whitelist_errors: list[str] = []
        for path, msg, pending in pending_paths:
            try:
                cal_url = self._validate_whitelisted_pending_uri(pending.uri)
            except VerificationError as exc:
                whitelist_errors.append(str(exc))
                continue
            _, paths = grouped_tasks.setdefault((cal_url, msg.hex()), (msg, []))
            if path not in paths:
                paths.append(path)

        if not grouped_tasks:
            raise VerificationError("; ".join(whitelist_errors))

        changed = False
        reachable = 0
        errors: list[str] = list(whitelist_errors)
        verifier_errors: list[str] = []
        responses: list[tuple[str, bytes, list[tuple[OtsOp, ...]], bytes]] = []
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=min(len(grouped_tasks), _MAX_UPGRADE_WORKERS)
        ) as pool:
            futures = {
                pool.submit(
                    _calendar_request,
                    cal_url,
                    f"/timestamp/{commit_hex}",
                    method="GET",
                    timeout=self._timeout,
                    allow_404=True,
                    allow_http=self._allow_localhost_http,
                ): (commit_msg, node_paths, cal_url)
                for (cal_url, commit_hex), (commit_msg, node_paths) in grouped_tasks.items()
            }
            for future in concurrent.futures.as_completed(futures):
                commit_msg, node_paths, cal_url = futures[future]
                try:
                    fragment_bytes = future.result()
                except FossilsError as exc:
                    errors.append(f"{redact_url(cal_url)}: {exc}")
                    continue
                if fragment_bytes is None:
                    reachable += 1
                    continue
                responses.append((cal_url, commit_msg, node_paths, fragment_bytes))

        for cal_url, commit_msg, node_paths, fragment_bytes in responses:
            try:
                fragment_ts = parse_ots_fragment(fragment_bytes, commit_msg)
                self._validate_pending_uris(fragment_ts)
                btc_atts = fragment_ts.bitcoin_attestations()
            except FossilsError as exc:
                errors.append(f"{redact_url(cal_url)}: {exc}")
                continue

            if btc_atts:
                try:
                    self._verify_bitcoin_attestations(btc_atts)
                except VerificationError as exc:
                    errors.append(f"{redact_url(cal_url)}: {exc}")
                    continue
                except FossilsError as exc:
                    verifier_errors.append(f"{redact_url(cal_url)}: {exc}")
                    continue

            try:
                candidate_root = copy.deepcopy(root)
                candidate_changed = False
                for idx, path in enumerate(node_paths):
                    target = candidate_root
                    for op in path:
                        target = target.ops[op]
                    frag = (
                        fragment_ts
                        if idx == 0
                        else parse_ots_fragment(fragment_bytes, target.msg)
                    )
                    if target.merge(frag):
                        candidate_changed = True
                if candidate_changed:
                    self._validate_candidate_proof(candidate_root, label="OTS upgrade fragment")
                    root = candidate_root
                    changed = True
                reachable += 1
            except FossilsError as exc:
                errors.append(f"{redact_url(cal_url)}: {exc}")

        if reachable == 0 and (errors or verifier_errors):
            if verifier_errors and not errors:
                raise FossilsError(
                    f"OTS upgrade could not verify Bitcoin attestations: {'; '.join(verifier_errors)}"
                )
            all_errors = errors + verifier_errors
            raise FossilsError(f"OTS upgrade failed across all calendars: {'; '.join(all_errors)}")
        if not changed:
            return ots_bytes
        return self._serialize_and_verify_proof(root, expected_signed_sha256=root.msg)

    def verify_strict(self, signed_bytes: bytes, ots_bytes: bytes) -> OtsResult:
        expected_sha = hashlib.sha256(signed_bytes).digest()
        root = parse_ots_proof(ots_bytes, expected_signed_sha256=expected_sha)
        btc_atts = root.bitcoin_attestations()
        if not btc_atts:
            raise PendingOtsError("OTS proof is still pending Bitcoin confirmation")

        # Verify EVERY Bitcoin attestation branch so a proof can never smuggle a fake earlier height.
        headers_by_height = self._verify_bitcoin_attestations(btc_atts)

        earliest_height = min(headers_by_height)
        earliest = headers_by_height[earliest_height]
        return OtsResult(
            block_height=earliest_height,
            block_time=earliest.block_time,
            verified_by=earliest.source,
        )
