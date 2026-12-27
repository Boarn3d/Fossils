"""Unit tests for native pure-Python OTS v1 wire codec, Bitcoin verifiers, and NativeOtsBackend."""

from __future__ import annotations

import base64
import hashlib
import http.server
import json
import os
import socket
import ssl
import struct
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from fossils.config import Config
from fossils.git import ConfigError, FossilsError, VerificationError
from fossils.ots import (
    BitcoinCoreRpcVerifier,
    BlockHeader,
    CliOtsBackend,
    NativeOtsBackend,
    PendingOtsError,
    PublicQuorumVerifier,
    build_ots_backend,
    parse_ots_fragment,
    parse_ots_proof,
    parse_raw_block_header,
    serialize_ots_proof,
)
from fossils.ots.backend_native import _MAX_PENDING_ATTESTATIONS, _MAX_UPGRADE_WORKERS
from fossils.ots._http import (
    HttpStatusError,
    _build_hardened_opener,
    http_request as _http_request,
    sanitize_remote_text as _sanitize_remote_text,
)
from fossils.ots.wire import (
    _MAX_OTS_DEPTH,
    _MAX_OTS_NODES,
    OP_APPEND,
    OP_HEXLIFY,
    OP_PREPEND,
    OP_REVERSE,
    OP_RIPEMD160,
    OP_SHA1,
    OP_SHA256,
    OTS_V1_SHA256_PREFIX,
    PENDING_ATTESTATION_TAG,
    BitcoinAttestation,
    OtsOp,
    PendingAttestation,
    Timestamp,
    UnknownAttestation,
    _encode_varbytes,
    _ripemd160,
)

# Real Bitcoin mainnet Block #1 (2009-01-09 02:54:25 UTC) — immutable real PoW vector.
_BLOCK1_HEIGHT = 1
_BLOCK1_HASH = "00000000839a8e6886ab5951d76f411475428afc90947ee320161bbf18eb6048"
_BLOCK1_PREV = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
_BLOCK1_MERKLE_BE = "0e3e2357e806b6cdb1f70b54c3a3a17b6714ee1f0e68bebb44a74b1efd512098"
_BLOCK1_MERKLE_LE = bytes.fromhex(_BLOCK1_MERKLE_BE)[::-1]
_BLOCK1_TIME = 1231469665
_BLOCK1_BITS = 0x1D00FFFF
_BLOCK1_NONCE = 2573394689
_BLOCK1_HEADER_RAW = (
    struct.pack("<I", 1)
    + bytes.fromhex(_BLOCK1_PREV)[::-1]
    + _BLOCK1_MERKLE_LE
    + struct.pack("<III", _BLOCK1_TIME, _BLOCK1_BITS, _BLOCK1_NONCE)
)


class _StubVerifier:
    def __init__(self, headers: dict[int, BlockHeader]) -> None:
        self._headers = headers
        self.calls: list[int] = []

    def get_block_header(self, height: int) -> BlockHeader:
        self.calls.append(height)
        if height not in self._headers:
            raise FossilsError(f"missing stub header for height {height}")
        return self._headers[height]


def test_ripemd160_official_vectors_and_all_ots_opcodes() -> None:
    for data, expected in (
        (b"", "9c1185a5c5e9fc54612808977ee8f548b2258d31"),
        (b"abc", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"),
        (b"message digest", "5d0689ef49d2fae572b881b123a85ffa21595f36"),
    ):
        assert _ripemd160(data).hex() == expected

    # Build a multi-op OTS v1 proof exercising every supported opcode and verify round-trip.
    signed = b"signed-payload-for-wire-test"
    root_msg = hashlib.sha256(signed).digest()
    ops = [
        OtsOp(OP_APPEND, b"\x01\x02"),
        OtsOp(OP_PREPEND, b"\xaa\xbb"),
        OtsOp(OP_REVERSE),
        OtsOp(OP_HEXLIFY),
        OtsOp(OP_SHA1),
        OtsOp(OP_RIPEMD160),
        OtsOp(OP_SHA256),
    ]
    cur = root_msg
    msgs = [cur]
    for op in ops:
        cur = op.apply(cur)
        msgs.append(cur)

    node = Timestamp(msg=msgs[-1], attestations=[BitcoinAttestation(height=800000)])
    for op, msg in zip(reversed(ops), reversed(msgs[:-1]), strict=True):
        node = Timestamp(msg=msg, ops={op: node})

    raw = serialize_ots_proof(node)
    parsed = parse_ots_proof(raw, expected_signed_sha256=root_msg)
    assert parsed.bitcoin_attestations() == [(800000, msgs[-1])]
    assert serialize_ots_proof(parsed) == raw

    # Malformed / truncated / unsupported opcode / trailing bytes fail closed.
    with pytest.raises(VerificationError, match="trailing bytes"):
        parse_ots_proof(raw + b"\x00")
    with pytest.raises(VerificationError, match="truncated"):
        parse_ots_proof(raw[:-2])
    with pytest.raises(VerificationError, match="unsupported OTS opcode"):
        parse_ots_proof(raw[:65] + b"\x67" + raw[66:])

    # Duplicate op at the same node and non-standard pending URI characters must fail closed.
    dup_node_bytes = (
        OTS_V1_SHA256_PREFIX
        + root_msg
        + b"\xff"
        + bytes([OP_SHA256])
        + BitcoinAttestation(1).serialize()
        + bytes([OP_SHA256])
        + BitcoinAttestation(2).serialize()
    )
    with pytest.raises(VerificationError, match="duplicate OTS operation"):
        parse_ots_proof(dup_node_bytes)

    bad_uri_payload = _encode_varbytes(_encode_varbytes(b"https://example.com/?x=1"))
    bad_uri_bytes = OTS_V1_SHA256_PREFIX + root_msg + b"\x00" + PENDING_ATTESTATION_TAG + bad_uri_payload
    with pytest.raises(VerificationError, match="invalid character in OTS calendar URI"):
        parse_ots_proof(bad_uri_bytes)


def test_parse_ots_rejects_excessive_attestations() -> None:
    root_digest = hashlib.sha256(b"attestation-cap").digest()
    count = 16000
    distinct_frag = b"".join(
        [b"\xff\x00" + i.to_bytes(8, "big") + b"\x00" for i in range(count - 1)]
        + [b"\x00" + (count - 1).to_bytes(8, "big") + b"\x00"]
    )
    distinct_proof = OTS_V1_SHA256_PREFIX + root_digest + distinct_frag

    start = time.monotonic()
    with pytest.raises(VerificationError, match="exceeds maximum node count"):
        parse_ots_proof(distinct_proof)
    with pytest.raises(VerificationError, match="exceeds maximum node count"):
        parse_ots_fragment(distinct_frag, root_digest)
    assert time.monotonic() - start < 0.5

    # Repeated identical attestations must also count toward the cap before deduplication.
    dup_entry = b"\x00" + (b"\x11" * 8) + b"\x00"
    dup_frag = (b"\xff" + dup_entry) * _MAX_OTS_NODES + dup_entry
    with pytest.raises(VerificationError, match="exceeds maximum node count"):
        parse_ots_proof(OTS_V1_SHA256_PREFIX + root_digest + dup_frag)
    with pytest.raises(VerificationError, match="exceeds maximum node count"):
        parse_ots_fragment(dup_frag, root_digest)


def test_timestamp_merge_deduplicates_in_order_and_bounds_attestations() -> None:
    msg = hashlib.sha256(b"merge-cap").digest()
    a1 = BitcoinAttestation(height=1)
    a2 = BitcoinAttestation(height=2)
    a3 = UnknownAttestation(tag=b"\x01" * 8, payload=b"x")

    base = Timestamp(msg=msg, attestations=[a1, a2])
    assert base.merge(Timestamp(msg=msg, attestations=[a2, a3, a1, a3])) is True
    assert base.attestations == [a1, a2, a3]
    assert base.merge(Timestamp(msg=msg, attestations=[a1, a3])) is False

    full = Timestamp(
        msg=msg,
        attestations=[UnknownAttestation(tag=i.to_bytes(8, "big"), payload=b"") for i in range(_MAX_OTS_NODES)],
    )
    extra = Timestamp(
        msg=msg,
        attestations=[UnknownAttestation(tag=_MAX_OTS_NODES.to_bytes(8, "big"), payload=b"")],
    )
    with pytest.raises(VerificationError, match="exceeds maximum attestation count"):
        full.merge(extra)
    assert len(full.attestations) == _MAX_OTS_NODES


def test_parse_raw_block_header_real_bitcoin_block1_and_pow_tamper() -> None:
    header = parse_raw_block_header(
        _BLOCK1_HEIGHT,
        _BLOCK1_HEADER_RAW,
        expected_block_hash=_BLOCK1_HASH,
        source="unit-test",
    )
    assert header.height == 1
    assert header.block_hash == _BLOCK1_HASH
    assert header.merkle_root == _BLOCK1_MERKLE_LE
    assert header.block_time == _BLOCK1_TIME

    # Tampering 1 byte breaks both expected_block_hash and PoW check.
    bad_nonce = _BLOCK1_HEADER_RAW[:-1] + bytes([_BLOCK1_HEADER_RAW[-1] ^ 0x01])
    with pytest.raises(VerificationError, match="hash mismatch"):
        parse_raw_block_header(1, bad_nonce, expected_block_hash=_BLOCK1_HASH, source="unit-test")
    with pytest.raises(VerificationError, match="proof-of-work"):
        parse_raw_block_header(1, bad_nonce, source="unit-test")


def test_public_quorum_verifier_consensus_degradation_disagreement_and_cache(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    header_hex = _BLOCK1_HEADER_RAW.hex().encode("ascii")
    blockcypher_json = json.dumps(
        {
            "hash": _BLOCK1_HASH,
            "ver": 1,
            "prev_block": _BLOCK1_PREV,
            "mrkl_root": _BLOCK1_MERKLE_BE,
            "time": "2009-01-09T02:54:25Z",
            "bits": _BLOCK1_BITS,
            "nonce": _BLOCK1_NONCE,
        }
    ).encode("utf-8")

    call_counts = {"total": 0}
    mode = {"scenario": "all_ok"}

    def _fake_http_get(
        url: str, *, timeout: float = 15.0, allow_http: str = "none"
    ) -> bytes:
        del timeout, allow_http
        call_counts["total"] += 1
        scen = mode["scenario"]
        if scen == "one_down" and "blockcypher.com" in url:
            raise FossilsError("simulated timeout")
        if scen == "two_down" and ("blockcypher.com" in url or "mempool.emzy.de" in url):
            raise FossilsError("simulated timeout")
        if scen == "disagree" and "blockstream.info" in url:
            if url.endswith("/header"):
                # Return a different valid PoW block (genesis header) to trigger disagreement!
                genesis_raw = (
                    struct.pack("<I", 1)
                    + (b"\x00" * 32)
                    + bytes.fromhex(
                        "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"
                    )[::-1]
                    + struct.pack("<III", 1231006505, 0x1D00FFFF, 2083236893)
                )
                return genesis_raw.hex().encode("ascii")
            return b"000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"

        if "blockcypher.com" in url:
            return blockcypher_json
        if url.endswith("/block-height/1"):
            return _BLOCK1_HASH.encode("ascii")
        if url.endswith(f"/block/{_BLOCK1_HASH}/header"):
            return header_hex
        raise AssertionError(f"unexpected URL: {url}")

    monkeypatch.setattr("fossils.ots.verifier.http_request", _fake_http_get)

    # 1. 4/4 healthy + cached on second call.
    v_all = PublicQuorumVerifier()
    hdr = v_all.get_block_header(1)
    assert hdr.merkle_root == _BLOCK1_MERKLE_LE
    assert hdr.source.startswith("4/4 public APIs")
    first_calls = call_counts["total"]
    assert v_all.get_block_header(1) == hdr
    assert call_counts["total"] == first_calls

    # 2. 1 of 4 down -> still satisfies 3/4 quorum!
    mode["scenario"] = "one_down"
    v_one_down = PublicQuorumVerifier()
    hdr_3 = v_one_down.get_block_header(1)
    assert hdr_3.source.startswith("3/4 public APIs")

    # 3. 2 of 4 down -> quorum (3) not met -> fails closed!
    mode["scenario"] = "two_down"
    with pytest.raises(FossilsError, match="quorum not met"):
        PublicQuorumVerifier().get_block_header(1)

    # 4. Any disagreement across responding sources -> immediate VerificationError!
    mode["scenario"] = "disagree"
    with pytest.raises(VerificationError, match="disagreement"):
        PublicQuorumVerifier().get_block_header(1)

    # 5. Non-localhost plaintext HTTP or credential-bearing custom sources rejected; HTTPS accepted.
    with pytest.raises(ConfigError, match="unsupported"):
        PublicQuorumVerifier(sources=["http://evil.example/api"], quorum=1)
    with pytest.raises(ConfigError, match="credentials not allowed"):
        PublicQuorumVerifier(sources=["https://user:pass@custom.esplora.example/api"], quorum=1)
    custom = PublicQuorumVerifier(sources=["https://custom.esplora.example/api"], quorum=1)
    mode["scenario"] = "all_ok"
    assert custom.get_block_header(1).block_hash == _BLOCK1_HASH


def test_bitcoin_core_rpc_verifier_cookie_env_and_validation(tmp_path: Path) -> None:
    cookie_file = tmp_path / ".cookie"
    cookie_file.write_text("__cookie__:secret123\n", encoding="utf-8")
    expected_auth = "Basic " + base64.b64encode(b"__cookie__:secret123").decode("ascii")
    seen_auth: list[str] = []

    class _RpcHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            seen_auth.append(self.headers.get("Authorization", ""))
            length = int(self.headers.get("Content-Length", "0"))
            req = json.loads(self.rfile.read(length).decode("utf-8"))
            if req["method"] == "getblockhash":
                resp = {"result": _BLOCK1_HASH, "error": None, "id": "fossils"}
            elif req["method"] == "getblockheader":
                resp = {"result": _BLOCK1_HEADER_RAW.hex(), "error": None, "id": "fossils"}
            else:
                resp = {"result": None, "error": "unknown method", "id": "fossils"}
            body = json.dumps(resp).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RpcHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        verifier = BitcoinCoreRpcVerifier(
            rpc_url=f"http://127.0.0.1:{port}",
            cookie_path=cookie_file,
        )
        hdr = verifier.get_block_header(1)
        assert hdr.block_hash == _BLOCK1_HASH
        assert hdr.merkle_root == _BLOCK1_MERKLE_LE
        assert hdr.source == "local Bitcoin Core RPC"
        assert seen_auth == [expected_auth, expected_auth]
    finally:
        server.shutdown()
        server.server_close()

    with pytest.raises(ConfigError, match="do not embed credentials"):
        BitcoinCoreRpcVerifier(rpc_url="http://user:pass@127.0.0.1:8332", cookie_path=cookie_file)


def test_bitcoin_core_rpc_verifier_rejects_non_utf8_cookie(tmp_path: Path) -> None:
    cookie_file = tmp_path / ".cookie"
    cookie_file.write_bytes(b"__cookie__:supersecret\xff\xfe\n")
    verifier = BitcoinCoreRpcVerifier(
        rpc_url="http://127.0.0.1:8332",
        cookie_path=cookie_file,
    )
    with pytest.raises(ConfigError, match="UTF-8") as exc_info:
        verifier._auth_header()
    msg = str(exc_info.value)
    assert str(cookie_file) in msg
    assert "supersecret" not in msg
    assert "__cookie__" not in msg


def test_native_ots_backend_end_to_end_stamp_upgrade_verify_and_security_guards() -> None:
    """Full stamp -> pending -> upgrade -> strict verify cycle against local HTTP calendars."""
    state: dict[str, object] = {"confirmed": False, "fail_500": False, "commits": {}}

    class _CalendarHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            assert self.path == "/digest"
            length = int(self.headers.get("Content-Length", "0"))
            commitment = self.rfile.read(length)
            assert len(commitment) == 32
            cal_url = f"http://127.0.0.1:{self.server.server_address[1]}"
            # Calendar appends a tag then returns PendingAttestation(cal_url).
            op = OtsOp(OP_APPEND, b"cal-salt")
            leaf_msg = op.apply(commitment)
            state["commits"][leaf_msg.hex()] = leaf_msg  # type: ignore[index]
            frag = Timestamp(
                msg=commitment,
                ops={op: Timestamp(msg=leaf_msg, attestations=[PendingAttestation(cal_url)])},
            ).serialize()
            self.send_response(200)
            self.send_header("Content-Length", str(len(frag)))
            self.end_headers()
            self.wfile.write(frag)

        def do_GET(self) -> None:
            assert self.path.startswith("/timestamp/")
            if state["fail_500"]:
                self.send_response(500)
                self.end_headers()
                return
            commit_hex = self.path.split("/timestamp/", 1)[1]
            if not state["confirmed"] or commit_hex not in state["commits"]:  # type: ignore[operator]
                self.send_response(404)
                self.end_headers()
                return
            leaf_msg: bytes = state["commits"][commit_hex]  # type: ignore[index]
            # Produce an upgrade path whose leaf message equals our stub block's merkle_root.
            op_final = OtsOp(OP_SHA256)
            expected_root = op_final.apply(leaf_msg)
            state["expected_root"] = expected_root
            frag = Timestamp(
                msg=leaf_msg,
                ops={op_final: Timestamp(msg=expected_root, attestations=[BitcoinAttestation(1)])},
            ).serialize()
            self.send_response(200)
            self.send_header("Content-Length", str(len(frag)))
            self.end_headers()
            self.wfile.write(frag)

        def log_message(self, format: str, *args: object) -> None:
            pass

    srv1 = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _CalendarHandler)
    srv2 = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _CalendarHandler)
    t1 = threading.Thread(target=srv1.serve_forever, daemon=True)
    t2 = threading.Thread(target=srv2.serve_forever, daemon=True)
    t1.start()
    t2.start()
    try:
        cals = [
            f"http://127.0.0.1:{srv1.server_address[1]}",
            f"http://127.0.0.1:{srv2.server_address[1]}",
        ]
        signed_bytes = b"digest.merkle-v1||work.sig"
        stub_headers: dict[int, BlockHeader] = {}
        verifier = _StubVerifier(stub_headers)
        backend = NativeOtsBackend(
            verifier=verifier,
            calendars=cals,
            allow_localhost_http=True,
        )

        # 1. Stamp produces valid pending .ots receipt; HTTP 404 is pending, HTTP 500 is a calendar error.
        pending_ots = backend.stamp(signed_bytes)
        with pytest.raises(PendingOtsError):
            backend.inspect_structure(pending_ots)
        assert backend.upgrade(pending_ots) == pending_ots
        with pytest.raises(HttpStatusError) as exc_404:
            _http_request(f"{cals[0]}/timestamp/00", timeout=5.0, allow_http="localhost")
        assert exc_404.value.status == 404

        state["fail_500"] = True
        with pytest.raises(HttpStatusError) as exc_500:
            _http_request(f"{cals[0]}/timestamp/00", timeout=5.0, allow_http="localhost")
        assert exc_500.value.status == 500
        with pytest.raises(FossilsError, match="HTTP 500"):
            backend.upgrade(pending_ots)
        state["fail_500"] = False

        # 2. Confirm on calendars -> upgrade attaches BitcoinAttestation(1) -> verify_strict succeeds.
        leaf_msg = next(iter(state["commits"].values()))  # type: ignore[union-attr]
        stub_headers[1] = BlockHeader(
            height=1,
            block_hash=_BLOCK1_HASH,
            merkle_root=OtsOp(OP_SHA256).apply(leaf_msg),
            block_time=_BLOCK1_TIME,
            source="stub verifier",
        )
        state["confirmed"] = True
        upgraded_ots = backend.upgrade(pending_ots)
        assert upgraded_ots != pending_ots
        assert backend.inspect_structure(upgraded_ots).block_height == 1

        res = backend.verify_strict(signed_bytes, upgraded_ots)
        assert res.block_height == 1
        assert res.block_time == _BLOCK1_TIME
        assert res.verified_by == "stub verifier"

        # 3. Smuggling a bogus earlier/other Bitcoin attestation fails strict verification!
        parsed = parse_ots_proof(upgraded_ots)
        parsed.attestations.append(BitcoinAttestation(height=2))
        stub_headers[2] = BlockHeader(
            height=2,
            block_hash="0" * 64,
            merkle_root=b"\x99" * 32,
            block_time=_BLOCK1_TIME + 600,
            source="stub verifier",
        )
        with pytest.raises(VerificationError, match="merkle root mismatch"):
            backend.verify_strict(signed_bytes, serialize_ots_proof(parsed))

        # 4. SSRF guard: production NativeOtsBackend (allow_localhost_http=False) rejects http:// pending URI.
        strict_backend = NativeOtsBackend(verifier=verifier)
        with pytest.raises(VerificationError, match="must use HTTPS"):
            strict_backend.upgrade(pending_ots)
    finally:
        srv1.shutdown()
        srv2.shutdown()
        srv1.server_close()
        srv2.server_close()


def test_build_ots_backend_selects_native_cli_and_rpc(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert isinstance(build_ots_backend(), NativeOtsBackend)
    assert isinstance(build_ots_backend(Config(ots_backend="cli")), CliOtsBackend)

    cookie = tmp_path / ".cookie"
    cookie.write_text("u:p\n", encoding="utf-8")
    rpc_cfg = Config(
        ots_backend="native",
        ots_verify_mode="bitcoin_rpc",
        bitcoin_rpc_url="http://127.0.0.1:8332",
        bitcoin_rpc_cookie=str(cookie),
    )
    rpc_backend = build_ots_backend(rpc_cfg)
    assert isinstance(rpc_backend, NativeOtsBackend)
    assert isinstance(rpc_backend._verifier, BitcoinCoreRpcVerifier)

    monkeypatch.setenv("FOSSILS_BITCOIN_RPC_PASSWORD", "envpass")
    env_cfg = Config(
        ots_backend="native",
        ots_verify_mode="bitcoin_rpc",
        bitcoin_rpc_user="alice",
    )
    env_backend = build_ots_backend(env_cfg)
    assert isinstance(env_backend, NativeOtsBackend)
    assert isinstance(env_backend._verifier, BitcoinCoreRpcVerifier)

    # Default bitcoin_rpc mode with neither cookie nor user configured uses ~/.bitcoin/.cookie.
    default_rpc_backend = build_ots_backend(Config(ots_verify_mode="bitcoin_rpc"))
    assert isinstance(default_rpc_backend, NativeOtsBackend)
    assert isinstance(default_rpc_backend._verifier, BitcoinCoreRpcVerifier)
    assert default_rpc_backend._verifier._cookie_path == Path.home() / ".bitcoin" / ".cookie"


def test_truncated_chunked_http_response_becomes_clean_fossils_error() -> None:
    """A truncated chunked HTTP response (`IncompleteRead`) must raise FossilsError, not crash."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    sock.listen(4)
    port = sock.getsockname()[1]

    def _serve_once() -> None:
        conn, _ = sock.accept()
        with conn:
            conn.recv(4096)
            conn.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n20\r\nabc")

    thread = threading.Thread(target=_serve_once, daemon=True)
    thread.start()
    try:
        verifier = PublicQuorumVerifier(sources=[f"http://127.0.0.1:{port}"], quorum=1, timeout=5.0)
        with pytest.raises(FossilsError, match="quorum not met"):
            verifier.get_block_header(1)
    finally:
        thread.join(timeout=5)
        sock.close()


def test_upgrade_enforces_calendar_whitelist_and_survives_single_corrupt_calendar(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`upgrade` blocks non-whitelisted HTTPS URIs without network I/O and tolerates 1 corrupt calendar."""
    signed = b"whitelist-and-fault-isolation"
    root_msg = hashlib.sha256(signed).digest()

    # 1. Non-whitelisted HTTPS URI must fail with VerificationError and zero HTTP calls.
    called: list[str] = []
    monkeypatch.setattr(
        "fossils.ots.backend_native._calendar_request",
        lambda url, *_a, **_k: called.append(url),
    )
    evil_ots = serialize_ots_proof(
        Timestamp(msg=root_msg, attestations=[PendingAttestation("https://attacker.example")])
    )
    stub_headers: dict[int, BlockHeader] = {}
    default_backend = NativeOtsBackend(verifier=_StubVerifier(stub_headers))
    with pytest.raises(VerificationError, match="not in the configured calendar whitelist"):
        default_backend.upgrade(evil_ots)
    assert called == []

    # Official pool config allows upstream *.calendar.opentimestamps.org; private config rejects it.
    assert (
        default_backend._validate_whitelisted_pending_uri(
            "https://alice.btc.calendar.opentimestamps.org"
        )
        == "https://alice.btc.calendar.opentimestamps.org"
    )
    private_backend = NativeOtsBackend(calendars=["https://cal.internal.example"])
    with pytest.raises(VerificationError, match="not in the configured calendar whitelist"):
        private_backend._validate_whitelisted_pending_uri(
            "https://alice.btc.calendar.opentimestamps.org"
        )

    # 2. One calendar returning garbage HTTP 200 bytes must not block upgrade from a healthy calendar.
    op_a = OtsOp(OP_APPEND, b"a")
    op_b = OtsOp(OP_APPEND, b"b")
    msg_a = op_a.apply(root_msg)
    msg_b = op_b.apply(root_msg)
    multi_pending = serialize_ots_proof(
        Timestamp(
            msg=root_msg,
            ops={
                op_a: Timestamp(
                    msg=msg_a,
                    attestations=[PendingAttestation("https://alice.btc.calendar.opentimestamps.org")],
                ),
                op_b: Timestamp(
                    msg=msg_b,
                    attestations=[PendingAttestation("https://bob.btc.calendar.opentimestamps.org")],
                ),
            },
        )
    )
    op_final = OtsOp(OP_SHA256)
    expected_root = op_final.apply(msg_b)
    stub_headers[1] = BlockHeader(
        height=1,
        block_hash=_BLOCK1_HASH,
        merkle_root=expected_root,
        block_time=_BLOCK1_TIME,
        source="stub verifier",
    )
    good_frag = Timestamp(
        msg=msg_b,
        ops={op_final: Timestamp(msg=expected_root, attestations=[BitcoinAttestation(1)])},
    ).serialize()

    def _mock_cal_req(cal_url: str, *_a: object, **_k: object) -> bytes | None:
        if "alice" in cal_url:
            return b"\x67garbage-invalid-ots-fragment"
        return good_frag

    monkeypatch.setattr("fossils.ots.backend_native._calendar_request", _mock_cal_req)
    upgraded = default_backend.upgrade(multi_pending)
    assert default_backend.inspect_structure(upgraded).block_height == 1


def test_stamp_and_upgrade_reject_poisoned_fragments_and_report_verifier_outage(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Rogue calendar fragments are isolated before merge; Bitcoin verifier outages report honestly."""
    signed = b"calendar-poison-and-verifier-outage"
    cals = [
        "https://evil.cal.example",
        "https://honest1.cal.example",
        "https://honest2.cal.example",
    ]
    honest_commits: dict[str, bytes] = {}
    evil_mode = {"kind": "forged_btc"}

    def _mock_stamp_req(
        cal_url: str,
        path: str,
        *,
        method: str,
        body: bytes | None = None,
        **_kwargs: object,
    ) -> bytes | None:
        assert method == "POST" and path == "/digest" and body is not None
        if cal_url == cals[0]:
            if evil_mode["kind"] == "forged_btc":
                return BitcoinAttestation(height=1).serialize()
            if evil_mode["kind"] == "mixed_pending_and_btc":
                return Timestamp(
                    msg=body,
                    attestations=[PendingAttestation(cal_url), BitcoinAttestation(height=1)],
                ).serialize()
            return UnknownAttestation(tag=b"\x11" * 8, payload=b"\x00").serialize()
        op = OtsOp(OP_APPEND, cal_url.encode("ascii"))
        leaf = op.apply(body)
        honest_commits[leaf.hex()] = leaf
        return Timestamp(
            msg=body,
            ops={op: Timestamp(msg=leaf, attestations=[PendingAttestation(cal_url)])},
        ).serialize()

    monkeypatch.setattr("fossils.ots.backend_native._calendar_request", _mock_stamp_req)
    stub_headers: dict[int, BlockHeader] = {}
    backend = NativeOtsBackend(verifier=_StubVerifier(stub_headers), calendars=cals, min_calendars=2)

    # 1. stamp() rejects forged Bitcoin, mixed Bitcoin+Pending, and non-pending fragments without poisoning.
    for kind in ("forged_btc", "mixed_pending_and_btc", "no_pending"):
        evil_mode["kind"] = kind
        honest_commits.clear()
        pending_ots = backend.stamp(signed)
        parsed = parse_ots_proof(pending_ots, expected_signed_sha256=hashlib.sha256(signed).digest())
        assert parsed.bitcoin_attestations() == []
        assert {p.uri for _, p in parsed.iter_pending_nodes()} == {cals[1], cals[2]}

    # 2. upgrade() isolates forged Bitcoin, future nonexistent height, and unwhitelisted pending fragments.
    root_msg = hashlib.sha256(signed).digest()
    op_evil = OtsOp(OP_APPEND, b"evil")
    op_honest = OtsOp(OP_APPEND, b"honest")
    msg_evil = op_evil.apply(root_msg)
    msg_honest = op_honest.apply(root_msg)
    two_cal_pending = serialize_ots_proof(
        Timestamp(
            msg=root_msg,
            ops={
                op_evil: Timestamp(msg=msg_evil, attestations=[PendingAttestation(cals[0])]),
                op_honest: Timestamp(msg=msg_honest, attestations=[PendingAttestation(cals[1])]),
            },
        )
    )
    op_final = OtsOp(OP_SHA256)
    honest_root = op_final.apply(msg_honest)
    stub_headers[1] = BlockHeader(
        height=1,
        block_hash=_BLOCK1_HASH,
        merkle_root=honest_root,
        block_time=_BLOCK1_TIME,
        source="stub verifier",
    )
    forged_frag = Timestamp(
        msg=msg_evil,
        ops={op_final: Timestamp(msg=op_final.apply(msg_evil), attestations=[BitcoinAttestation(1)])},
    ).serialize()
    future_height_frag = Timestamp(
        msg=msg_evil,
        ops={op_final: Timestamp(msg=op_final.apply(msg_evil), attestations=[BitcoinAttestation(999999999)])},
    ).serialize()
    unwhitelisted_frag = Timestamp(
        msg=msg_evil,
        attestations=[PendingAttestation("https://attacker.example")],
    ).serialize()
    honest_frag = Timestamp(
        msg=msg_honest,
        ops={op_final: Timestamp(msg=honest_root, attestations=[BitcoinAttestation(1)])},
    ).serialize()

    scenario = {"evil": forged_frag, "honest": honest_frag}
    monkeypatch.setattr(
        "fossils.ots.backend_native._calendar_request",
        lambda cal_url, *_a, **_k: scenario["evil"] if cal_url == cals[0] else scenario["honest"],
    )

    for bad_frag in (forged_frag, future_height_frag, unwhitelisted_frag):
        scenario["evil"] = bad_frag
        upgraded = backend.upgrade(two_cal_pending)
        assert backend.verify_strict(signed, upgraded).block_height == 1
        assert parse_ots_proof(upgraded).bitcoin_attestations() == [(1, honest_root)]
        assert "https://attacker.example" not in {
            p.uri for _, p in parse_ots_proof(upgraded).iter_pending_nodes()
        }

    # 3. When all calendars return forged fragments, fail as calendar failure.
    scenario["evil"] = forged_frag
    scenario["honest"] = Timestamp(msg=msg_honest, attestations=[BitcoinAttestation(1)]).serialize()
    with pytest.raises(FossilsError, match="OTS upgrade failed across all calendars"):
        backend.upgrade(two_cal_pending)

    # 4. When calendars succeed but the Bitcoin verifier is unreachable, report verifier failure honestly.
    class _DownVerifier:
        def get_block_header(self, height: int) -> BlockHeader:
            raise FossilsError(f"Bitcoin RPC unreachable for block {height}")

    down_backend = NativeOtsBackend(verifier=_DownVerifier(), calendars=cals)
    scenario["evil"] = Timestamp(
        msg=msg_evil,
        ops={op_final: Timestamp(msg=op_final.apply(msg_evil), attestations=[BitcoinAttestation(1)])},
    ).serialize()
    scenario["honest"] = honest_frag
    with pytest.raises(FossilsError, match="could not verify Bitcoin attestations"):
        down_backend.upgrade(two_cal_pending)


def test_stamp_and_upgrade_reject_excessive_pending_attestations(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fragments and .ots proofs exceeding _MAX_PENDING_ATTESTATIONS fail closed."""
    cal_bad = "https://bad.calendar.example"
    cal_good = "https://good.calendar.example"

    def _build_fanout_tree(msg: bytes, count: int, cal_url: str) -> Timestamp:
        ops = {}
        for idx in range(count):
            op = OtsOp(OP_APPEND, struct.pack(">H", idx))
            ops[op] = Timestamp(msg=op.apply(msg), attestations=[PendingAttestation(cal_url)])
        return Timestamp(msg=msg, ops=ops)

    def _mock_stamp_req(cal_url: str, path: str, *, body: bytes | None = None, **_k: object) -> bytes:
        assert path == "/digest" and body is not None
        if cal_url == cal_bad:
            return _build_fanout_tree(body, _MAX_PENDING_ATTESTATIONS + 1, cal_bad).serialize()
        op = OtsOp(OP_APPEND, b"ok")
        return Timestamp(
            msg=body,
            ops={op: Timestamp(msg=op.apply(body), attestations=[PendingAttestation(cal_good)])},
        ).serialize()

    monkeypatch.setattr("fossils.ots.backend_native._calendar_request", _mock_stamp_req)

    # 1. Single calendar returning oversized fan-out fails closed.
    bad_only = NativeOtsBackend(calendars=[cal_bad], min_calendars=1)
    with pytest.raises(FossilsError, match="maximum pending attestations"):
        bad_only.stamp(b"fanout-payload")

    # 2. One oversized calendar is isolated so a healthy calendar still meets min_calendars=1.
    mixed = NativeOtsBackend(calendars=[cal_bad, cal_good], min_calendars=1)
    receipt = mixed.stamp(b"fanout-payload")
    assert [att.uri for _, att in parse_ots_proof(receipt).iter_pending_nodes()] == [cal_good]

    # 3. upgrade() rejects oversized .ots proofs with VerificationError and zero HTTP requests.
    called: list[str] = []
    monkeypatch.setattr(
        "fossils.ots.backend_native._calendar_request",
        lambda url, *_a, **_k: called.append(url),
    )
    oversized_ots = serialize_ots_proof(
        _build_fanout_tree(
            hashlib.sha256(b"fanout-upgrade").digest(), _MAX_PENDING_ATTESTATIONS + 1, cal_good
        )
    )
    with pytest.raises(VerificationError, match="too many pending attestations"):
        NativeOtsBackend(calendars=[cal_good], min_calendars=1).upgrade(oversized_ots)
    assert called == []


def test_stamp_and_upgrade_enforce_cumulative_tree_limits_per_calendar(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cumulative depth, node, and pending caps are enforced non-destructively per calendar."""
    cal_evil = "https://evil.cal.example"
    cal_good = "https://good.cal.example"
    signed = b"cumulative-ots-tree-limits"
    root_msg = hashlib.sha256(signed).digest()

    # Depth-255 fragment passes parse_ots_fragment alone, but exceeds _MAX_OTS_DEPTH (256) when merged.
    deep_frag = bytes([OP_SHA256]) * (_MAX_OTS_DEPTH - 1) + PendingAttestation(cal_evil).serialize()
    # Node-heavy fragment (4095 nodes: 1 root + 4093 UnknownAttestations + 1 PendingAttestation) passes
    # parse_ots_fragment alone, but exceeds _MAX_OTS_NODES (4096) once wrapped under OP_APPEND+OP_SHA256.
    heavy_atts = [
        UnknownAttestation(tag=i.to_bytes(8, "big"), payload=b"") for i in range(_MAX_OTS_NODES - 3)
    ] + [PendingAttestation(cal_evil)]
    heavy_frag = Timestamp(msg=root_msg, attestations=heavy_atts).serialize()

    # 1. stamp() isolates depth-255 and node-heavy fragments so an honest calendar still succeeds.
    evil_payload = {"frag": deep_frag}

    def _mock_stamp_req(cal_url: str, path: str, *, body: bytes | None = None, **_k: object) -> bytes:
        assert path == "/digest" and body is not None
        if cal_url == cal_evil:
            return evil_payload["frag"]
        op = OtsOp(OP_APPEND, b"ok")
        return Timestamp(
            msg=body,
            ops={op: Timestamp(msg=op.apply(body), attestations=[PendingAttestation(cal_good)])},
        ).serialize()

    monkeypatch.setattr("fossils.ots.backend_native._calendar_request", _mock_stamp_req)
    mixed_stamp = NativeOtsBackend(calendars=[cal_evil, cal_good], min_calendars=1)
    for bad_frag in (deep_frag, heavy_frag):
        evil_payload["frag"] = bad_frag
        ots_bytes = mixed_stamp.stamp(signed)
        parsed = parse_ots_proof(ots_bytes, expected_signed_sha256=root_msg)
        assert [att.uri for _, att in parsed.iter_pending_nodes()] == [cal_good]

    # When all calendars return oversized fragments, stamp() fails with min_calendars unmet.
    evil_payload["frag"] = deep_frag
    with pytest.raises(FossilsError, match="exceeds maximum depth"):
        NativeOtsBackend(calendars=[cal_evil], min_calendars=1).stamp(signed)

    # 2. upgrade() isolates depth-255 and >64-pending fragments without corrupting root.
    # Place pending leaves at depth 2 (matching real stamp() receipts: OP_APPEND -> OP_SHA256).
    op_salt = OtsOp(OP_APPEND, b"salt")
    salted_msg = op_salt.apply(root_msg)
    op_evil = OtsOp(OP_APPEND, b"evil")
    op_good = OtsOp(OP_APPEND, b"good")
    msg_evil = op_evil.apply(salted_msg)
    msg_good = op_good.apply(salted_msg)
    two_cal_pending = serialize_ots_proof(
        Timestamp(
            msg=root_msg,
            ops={
                op_salt: Timestamp(
                    msg=salted_msg,
                    ops={
                        op_evil: Timestamp(msg=msg_evil, attestations=[PendingAttestation(cal_evil)]),
                        op_good: Timestamp(msg=msg_good, attestations=[PendingAttestation(cal_good)]),
                    },
                )
            },
        )
    )
    op_final = OtsOp(OP_SHA256)
    good_merkle = op_final.apply(msg_good)
    stub_headers = {
        1: BlockHeader(
            height=1,
            block_hash=_BLOCK1_HASH,
            merkle_root=good_merkle,
            block_time=_BLOCK1_TIME,
            source="stub verifier",
        )
    }
    good_upgrade_frag = Timestamp(
        msg=msg_good,
        ops={op_final: Timestamp(msg=good_merkle, attestations=[BitcoinAttestation(1)])},
    ).serialize()
    pending_fanout_ops = {}
    for idx in range(_MAX_PENDING_ATTESTATIONS + 1):
        op = OtsOp(OP_APPEND, struct.pack(">H", idx))
        pending_fanout_ops[op] = Timestamp(
            msg=op.apply(msg_evil), attestations=[PendingAttestation(cal_evil)]
        )
    pending_overflow_frag = Timestamp(msg=msg_evil, ops=pending_fanout_ops).serialize()

    upgrade_scenario = {"evil": deep_frag, "good": good_upgrade_frag}
    monkeypatch.setattr(
        "fossils.ots.backend_native._calendar_request",
        lambda cal_url, *_a, **_k: upgrade_scenario["evil"]
        if cal_url == cal_evil
        else upgrade_scenario["good"],
    )
    upgrade_backend = NativeOtsBackend(
        verifier=_StubVerifier(stub_headers),
        calendars=[cal_evil, cal_good],
        min_calendars=1,
    )
    for bad_frag in (deep_frag, pending_overflow_frag):
        upgrade_scenario["evil"] = bad_frag
        upgraded = upgrade_backend.upgrade(two_cal_pending)
        res = upgrade_backend.inspect_structure(upgraded, expected_signed_sha256=root_msg)
        assert res.block_height == 1
        parsed = parse_ots_proof(upgraded, expected_signed_sha256=root_msg)
        assert len(parsed.iter_pending_nodes()) == 2
        assert parsed.bitcoin_attestations() == [(1, good_merkle)]

    # When all calendars return oversized fragments, upgrade() fails across all calendars.
    upgrade_scenario["evil"] = deep_frag
    upgrade_scenario["good"] = pending_overflow_frag
    with pytest.raises(FossilsError, match="OTS upgrade failed across all calendars"):
        upgrade_backend.upgrade(two_cal_pending)


def test_upgrade_deduplicates_pending_requests_and_bounds_concurrency(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """upgrade() deduplicates identical (cal_url, commit_hex) lookups and caps concurrent workers."""
    cal_url = "https://cal.example"
    root_msg = hashlib.sha256(b"dedup-and-concurrency").digest()
    unique_count = _MAX_UPGRADE_WORKERS * 2

    op_final = OtsOp(OP_SHA256)
    ops: dict[OtsOp, Timestamp] = {}
    commit_info: dict[str, tuple[bytes, int]] = {}
    stub_headers: dict[int, BlockHeader] = {}
    for idx in range(unique_count):
        op = OtsOp(OP_APPEND, struct.pack(">H", idx))
        leaf_msg = op.apply(root_msg)
        height = idx + 1
        commit_info[leaf_msg.hex()] = (leaf_msg, height)
        stub_headers[height] = BlockHeader(
            height=height,
            block_hash=f"{height:064x}",
            merkle_root=op_final.apply(leaf_msg),
            block_time=_BLOCK1_TIME + idx * 600,
            source="stub verifier",
        )
        ops[op] = Timestamp(msg=leaf_msg, attestations=[PendingAttestation(cal_url)])

    # Add a distinct branch reaching the exact same commitment as idx=0 with a trailing slash URI.
    op_a = OtsOp(OP_APPEND, b"\x00")
    mid_msg = op_a.apply(root_msg)
    dup_leaf_msg = op_a.apply(mid_msg)
    assert dup_leaf_msg == ops[OtsOp(OP_APPEND, struct.pack(">H", 0))].msg
    ops[op_a] = Timestamp(
        msg=mid_msg,
        ops={op_a: Timestamp(msg=dup_leaf_msg, attestations=[PendingAttestation(f"{cal_url}/")])},
    )
    ots_bytes = serialize_ots_proof(Timestamp(msg=root_msg, ops=ops))

    lock = threading.Lock()
    barrier = threading.Barrier(_MAX_UPGRADE_WORKERS, timeout=5.0)
    in_flight = 0
    peak_in_flight = 0
    seen_paths: list[str] = []

    def _mock_upgrade_req(url: str, path: str, **_k: object) -> bytes:
        nonlocal in_flight, peak_in_flight
        assert url == cal_url and path.startswith("/timestamp/")
        commit_hex = path.split("/timestamp/", 1)[1]
        with lock:
            seen_paths.append(path)
            in_flight += 1
            peak_in_flight = max(peak_in_flight, in_flight)
        try:
            barrier.wait()
        finally:
            with lock:
                in_flight -= 1
        leaf_msg, height = commit_info[commit_hex]
        return Timestamp(
            msg=leaf_msg,
            ops={op_final: Timestamp(msg=op_final.apply(leaf_msg), attestations=[BitcoinAttestation(height)])},
        ).serialize()

    monkeypatch.setattr("fossils.ots.backend_native._calendar_request", _mock_upgrade_req)
    backend = NativeOtsBackend(
        verifier=_StubVerifier(stub_headers),
        calendars=[cal_url],
        min_calendars=1,
    )
    upgraded = backend.upgrade(ots_bytes)

    assert len(seen_paths) == unique_count
    assert peak_in_flight == _MAX_UPGRADE_WORKERS
    assert len(parse_ots_proof(upgraded).bitcoin_attestations()) == unique_count + 1
    assert backend.verify_strict(b"dedup-and-concurrency", upgraded).block_height == 1


def test_http_hardening_blocks_redirects_non_http_schemes_crlf_slowloris_and_rpc_proxy_leak(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify HTTP hardening: zero redirects, no file://, no CRLF, total read deadline, RPC bypasses HTTP_PROXY."""
    # 1. Non-HTTP scheme (`file://`) and URL CRLF/whitespace injection fail closed.
    secret_file = tmp_path / "secret.txt"
    secret_file.write_text("top-secret", encoding="utf-8")
    with pytest.raises(FossilsError, match="unsupported URL scheme"):
        _http_request(secret_file.as_uri())

    for bad_url in (
        "https://example.com/api\r\nX-Injected: 1",
        "https://example.com/api bad",
        "http://127.0.0.1:8332\n",
        "https://example.com\\evil",
        "https://ex\u00e1mple.com/api",
    ):
        with pytest.raises(ConfigError, match="invalid character in URL"):
            BitcoinCoreRpcVerifier(rpc_url=bad_url)
    with pytest.raises(ConfigError, match="invalid character in URL"):
        PublicQuorumVerifier(sources=["https://example.com/api\r\n"], quorum=1)
    with pytest.raises(ConfigError, match="invalid character in URL"):
        NativeOtsBackend(calendars=["https://cal.example/foo bar"])

    # Empty host / invalid port / malformed IPv6 fail cleanly as FossilsError/ConfigError/VerificationError.
    with pytest.raises(ConfigError, match="unsupported URL scheme or host"):
        BitcoinCoreRpcVerifier(rpc_url="https://:443")
    with pytest.raises(ConfigError, match="invalid URL"):
        BitcoinCoreRpcVerifier(rpc_url="http://127.0.0.1:99999")
    with pytest.raises(ConfigError, match="invalid URL"):
        PublicQuorumVerifier(sources=["https://example.com:abc"], quorum=1)
    with pytest.raises(FossilsError, match="invalid URL"):
        _http_request("https://[::1")
    with pytest.raises(ConfigError, match="invalid URL"):
        NativeOtsBackend(calendars=["https://[::1"])
    with pytest.raises(ConfigError, match="invalid URL"):
        PublicQuorumVerifier(sources=["https://[::1"], quorum=1)
    with pytest.raises(ConfigError, match="invalid URL") as bad_ipv6_exc:
        BitcoinCoreRpcVerifier(rpc_url="https://alice:s3cr3t@[::1")
    assert "s3cr3t" not in str(bad_ipv6_exc.value)
    bad_port_ots = serialize_ots_proof(
        Timestamp(
            msg=hashlib.sha256(b"bad-port").digest(),
            attestations=[PendingAttestation("https://alice.btc.calendar.opentimestamps.org:99999")],
        )
    )
    with pytest.raises(VerificationError, match="invalid URL"):
        NativeOtsBackend().upgrade(bad_port_ots)

    # HTTPS-only default rejects plaintext HTTP, and localhost/private policies reject wider hosts.
    with pytest.raises(FossilsError, match="plaintext HTTP not allowed"):
        _http_request("http://127.0.0.1:80/block-height/1")
    with pytest.raises(FossilsError, match="plaintext HTTP not allowed"):
        _http_request("http://192.168.1.50:80/block-height/1", allow_http="localhost")
    with pytest.raises(FossilsError, match="plaintext HTTP not allowed"):
        _http_request("http://example.com/block-height/1", allow_http="localhost")
    with pytest.raises(FossilsError, match="plaintext HTTP not allowed"):
        _http_request("http://example.com/rpc", allow_http="private")
    with pytest.raises(FossilsError, match="plaintext HTTP not allowed"):
        _http_request("http://8.8.8.8:8332", allow_http="private")
    https_only_opener = _build_hardened_opener(allow_http=False, bypass_proxy=False)
    assert not any(isinstance(h, urllib.request.HTTPHandler) for h in https_only_opener.handlers)
    with pytest.raises(urllib.error.URLError, match="unknown url type"):
        https_only_opener.open("http://127.0.0.1:80/block-height/1")

    # Plaintext HTTP opener with allow_https=False omits HTTPSHandler and rejects https:// URLs.
    http_only_opener = _build_hardened_opener(allow_http=True, bypass_proxy=True, allow_https=False)
    assert not any(isinstance(h, urllib.request.HTTPSHandler) for h in http_only_opener.handlers)
    with pytest.raises(urllib.error.URLError, match="unknown url type"):
        http_only_opener.open("https://example.com/api")

    # Error sanitizer redacts proxy credentials, escapes ANSI/OSC control codes, and caps length.
    sanitized = _sanitize_remote_text("proxy http://alice:s3cr3t@10.0.0.1:8080 failed \x1b]52;c;pwnd\x07")
    assert "s3cr3t" not in sanitized
    assert "http://***@10.0.0.1:8080" in sanitized
    assert "\x1b" not in sanitized
    assert "\\x1b]52" in sanitized
    assert len(_sanitize_remote_text("a" * 500, max_len=64)) == 67

    # BitcoinCoreRpcVerifier plaintext HTTP guard: allow loopback/LAN/Tailscale, block public/link-local.
    for allowed_rpc in (
        "http://127.0.0.1:8332",
        "http://[::1]:8332",
        "http://192.168.1.50:8332",
        "http://10.0.0.5:8332",
        "http://100.64.12.34:8332",
        "http://[fd7a:115c:a1e0::1]:8332",
        "http://raspi:8332",
        "http://raspi.ts.net:8332",
        "http://node.local:8332",
        "https://btc.example.com:8332",
    ):
        BitcoinCoreRpcVerifier(rpc_url=allowed_rpc)
    for blocked_rpc in (
        "http://btc.example.com:8332",
        "http://8.8.8.8:8332",
        "http://169.254.169.254:8332",
        "http://0.0.0.0:8332",
    ):
        with pytest.raises(ConfigError, match="plaintext HTTP"):
            BitcoinCoreRpcVerifier(rpc_url=blocked_rpc)

    # Query, fragment, and embedded credentials are rejected across all OTS base-URL validators.
    for bad_suffix in ("?foo=1", "#frag"):
        with pytest.raises(ConfigError, match="query/fragment not allowed"):
            NativeOtsBackend(calendars=[f"https://cal.example/api{bad_suffix}"])
        with pytest.raises(ConfigError, match="query/fragment not allowed"):
            PublicQuorumVerifier(sources=[f"https://esplora.example/api{bad_suffix}"], quorum=1)
        with pytest.raises(ConfigError, match="query/fragment not allowed"):
            BitcoinCoreRpcVerifier(rpc_url=f"http://127.0.0.1:8332/{bad_suffix}")
    with pytest.raises(ConfigError, match="credentials not allowed"):
        NativeOtsBackend(calendars=["https://user:pass@cal.example"])
    with pytest.raises(ConfigError, match="credentials not allowed"):
        PublicQuorumVerifier(sources=["https://user:pass@esplora.example/api"], quorum=1)
    with pytest.raises(ConfigError, match="do not embed credentials"):
        BitcoinCoreRpcVerifier(rpc_url="https://user:pass@btc.example:8332")
    with pytest.raises(ConfigError, match="unsupported URL scheme or host"):
        NativeOtsBackend(calendars=["/"])

    # 2. HTTP 302 redirect is rejected outright (never followed to redirected target!).
    redirect_target_hit = {"hit": False}

    class _RedirectHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/secret":
                redirect_target_hit["hit"] = True
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"leaked")
                return
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{self.server.server_address[1]}/secret")
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            pass

    redir_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RedirectHandler)
    redir_thread = threading.Thread(target=redir_srv.serve_forever, daemon=True)
    redir_thread.start()
    try:
        rport = redir_srv.server_address[1]
        with pytest.raises(FossilsError, match="unexpected HTTP 302 redirect"):
            _http_request(
                f"http://127.0.0.1:{rport}/block-height/1", timeout=5.0, allow_http="localhost"
            )
        assert redirect_target_hit["hit"] is False
    finally:
        redir_srv.shutdown()
        redir_srv.server_close()

    # 3. Slowloris drip-feed response hits total read deadline cleanly with FossilsError.
    slow_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    slow_sock.bind(("127.0.0.1", 0))
    slow_sock.listen(4)
    sport = slow_sock.getsockname()[1]
    stop_slow = threading.Event()

    def _drip() -> None:
        conn, _ = slow_sock.accept()
        with conn:
            conn.recv(4096)
            try:
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n")
                for _ in range(40):
                    if stop_slow.is_set():
                        break
                    conn.sendall(b"x")
                    time.sleep(0.05)
            except OSError:
                pass

    slow_thread = threading.Thread(target=_drip, daemon=True)
    slow_thread.start()
    try:
        with pytest.raises(FossilsError, match="timed out"):
            _http_request(f"http://127.0.0.1:{sport}/slow", timeout=0.25, allow_http="localhost")
    finally:
        stop_slow.set()
        slow_thread.join(timeout=5)
        slow_sock.close()

    # 4. BitcoinCoreRpcVerifier bypasses HTTP_PROXY (protects Basic Auth & works over LAN/Tailscale).
    cookie_file = tmp_path / ".cookie"
    cookie_file.write_text("__cookie__:rpcsecret\n", encoding="utf-8")

    class _RpcOkHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            req = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))))
            res = _BLOCK1_HASH if req["method"] == "getblockhash" else _BLOCK1_HEADER_RAW.hex()
            body = json.dumps({"result": res, "error": None, "id": "fossils"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            pass

    rpc_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RpcOkHandler)
    rpc_thread = threading.Thread(target=rpc_srv.serve_forever, daemon=True)
    rpc_thread.start()
    try:
        # Point HTTP_PROXY at an unreachable blackhole proxy; RPC MUST bypass it and succeed!
        monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
        monkeypatch.setenv("http_proxy", "http://127.0.0.1:1")
        verifier = BitcoinCoreRpcVerifier(
            rpc_url=f"http://127.0.0.1:{rpc_srv.server_address[1]}",
            cookie_path=cookie_file,
        )
        assert verifier.get_block_header(1).block_hash == _BLOCK1_HASH
    finally:
        rpc_srv.shutdown()
        rpc_srv.server_close()


def test_cached_tls_context_enforces_tls12_and_tracks_cert_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cached HTTPS SSLContext enforces TLS >= 1.2 and reloads when SSL_CERT_FILE/DIR changes."""
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    monkeypatch.delenv("SSL_CERT_DIR", raising=False)

    def _opener_tls_ctx() -> ssl.SSLContext:
        opener = _build_hardened_opener(allow_http=False, bypass_proxy=True)
        https_handler = next(h for h in opener.handlers if isinstance(h, urllib.request.HTTPSHandler))
        return https_handler._context

    ctx_default = _opener_tls_ctx()
    assert ctx_default.minimum_version == ssl.TLSVersion.TLSv1_2
    assert _opener_tls_ctx() is ctx_default

    monkeypatch.setenv("SSL_CERT_FILE", str(tmp_path / "custom-ca.pem"))
    ctx_custom_file = _opener_tls_ctx()
    assert ctx_custom_file.minimum_version == ssl.TLSVersion.TLSv1_2
    assert ctx_custom_file is not ctx_default

    monkeypatch.setenv("SSL_CERT_DIR", str(tmp_path / "custom-certs"))
    ctx_custom_dir = _opener_tls_ctx()
    assert ctx_custom_dir.minimum_version == ssl.TLSVersion.TLSv1_2
    assert ctx_custom_dir is not ctx_custom_file
    assert ctx_custom_dir is not ctx_default


def test_frozen_ots_v1_wire_golden_vector_and_mainnet_block_358391() -> None:
    """Frozen OTS v1 binary wire vector + immutable Bitcoin mainnet Block #358391 PoW header."""
    # Real Bitcoin mainnet Block #358391 80-byte header (2015-05-28 15:41:18 UTC,
    # the block referenced by OpenTimestamps' canonical hello-world.txt.ots example).
    block358391_raw = bytes.fromhex(
        "02000000"
        "b96394585a281b7e5f438fd1c9ed492645a1fd61cb3802040000000000000000"
        "007ee445d23ad061af4a36b809501fab1ac4f2d7e7a739817dd0cbb7ec661b8a"
        "1e376755"
        "f5861618"
        "6272def6"
    )
    hdr = parse_raw_block_header(358391, block358391_raw, source="golden")
    assert hdr.block_hash == "000000000000000003e892881a8cdcdc117c06d444057c98b6f04a9ee75a2319"
    assert hdr.merkle_root[::-1].hex() == (
        "8a1b66ecb7cbd07d8139a7e7d7f2c41aab1f5009b8364aaf61d03ad245e47e00"
    )
    assert hdr.block_time == 1432827678

    # Frozen OTS v1 wire bytes: SHA256("fossils-golden-ots-v1\n") -> APPEND(01020304) -> SHA256
    #   fork -> BitcoinAttestation(height=358391, LEB128 f7 ef 15)
    #        -> PREPEND(aabb) -> RIPEMD160 -> PendingAttestation(https://a.pool.opentimestamps.org)
    golden_ots = bytes.fromhex(
        "004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e8929401"
        "083853cd5b2cf1edd0026586ff78e460cd18ea5d9a780c681566610b98dfddcc80"
        "f0040102030408ff"
        "000588960d73d7190103f7ef15"
        "f102aabb030083dfe30d2ef90c8e2221"
        "68747470733a2f2f612e706f6f6c2e6f70656e74696d657374616d70732e6f7267"
    )
    root_sha = hashlib.sha256(b"fossils-golden-ots-v1\n").digest()
    parsed = parse_ots_proof(golden_ots, expected_signed_sha256=root_sha)
    assert serialize_ots_proof(parsed) == golden_ots
    assert parsed.bitcoin_attestations() == [
        (358391, bytes.fromhex("3948139b19fb155ef152ac16291e063b4bc6c5d724ff01ba87cf2c3453406a98"))
    ]
    assert [(att.uri, node.msg) for node, att in parsed.iter_pending_nodes()] == [
        (
            "https://a.pool.opentimestamps.org",
            bytes.fromhex("8ef052868293e1a521b46b3adc026d30f0859c98"),
        )
    ]


def test_upgrade_finishes_calendar_collection_before_bitcoin_verification(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """upgrade() finishes all calendar HTTP requests before invoking Bitcoin verification."""
    cal_fast = "https://fast.cal.example"
    cal_slow = "https://slow.cal.example"
    signed = b"sequential-upgrade-phases"
    root_msg = hashlib.sha256(signed).digest()
    op_fast = OtsOp(OP_APPEND, b"fast")
    op_slow = OtsOp(OP_APPEND, b"slow")
    msg_fast = op_fast.apply(root_msg)
    msg_slow = op_slow.apply(root_msg)
    pending_ots = serialize_ots_proof(
        Timestamp(
            msg=root_msg,
            ops={
                op_fast: Timestamp(msg=msg_fast, attestations=[PendingAttestation(cal_fast)]),
                op_slow: Timestamp(msg=msg_slow, attestations=[PendingAttestation(cal_slow)]),
            },
        )
    )

    op_final = OtsOp(OP_SHA256)
    expected_root = op_final.apply(msg_fast)
    confirmed_frag = Timestamp(
        msg=msg_fast,
        ops={op_final: Timestamp(msg=expected_root, attestations=[BitcoinAttestation(1)])},
    ).serialize()

    lock = threading.Lock()
    fast_done = threading.Event()
    active_cals = 0
    completed_cals: set[str] = set()
    slow_response: dict[str, bytes | None] = {"body": None}

    def _mock_cal_req(cal_url: str, *_a: object, **_k: object) -> bytes:
        nonlocal active_cals
        with lock:
            active_cals += 1
        try:
            if cal_url == cal_fast:
                return confirmed_frag
            assert fast_done.wait(timeout=2.0)
            body = slow_response["body"]
            if body is None:
                raise HttpStatusError(404, f"HTTP 404 from {cal_url}")
            return body
        finally:
            with lock:
                active_cals -= 1
                completed_cals.add(cal_url)
            if cal_url == cal_fast:
                fast_done.set()

    monkeypatch.setattr("fossils.ots.backend_native._calendar_request", _mock_cal_req)

    observed_during_verify: list[tuple[int, set[str]]] = []

    class _PhaseCheckingVerifier:
        def __init__(self, *, fail: bool = False) -> None:
            self._fail = fail

        def get_block_header(self, height: int) -> BlockHeader:
            with lock:
                observed_during_verify.append((active_cals, set(completed_cals)))
            if self._fail:
                raise FossilsError(f"verifier unavailable for block {height}")
            return BlockHeader(
                height=height,
                block_hash=_BLOCK1_HASH,
                merkle_root=expected_root,
                block_time=_BLOCK1_TIME,
                source="stub verifier",
            )

    backend = NativeOtsBackend(
        verifier=_PhaseCheckingVerifier(),
        calendars=[cal_fast, cal_slow],
        min_calendars=1,
    )
    upgraded = backend.upgrade(pending_ots)
    assert observed_during_verify == [(0, {cal_fast, cal_slow})]
    assert backend.verify_strict(signed, upgraded).block_height == 1

    # Preserves reachable accounting: a 404 from cal_slow keeps upgrade non-fatal when verifier fails.
    fast_done.clear()
    completed_cals.clear()
    failing_backend = NativeOtsBackend(
        verifier=_PhaseCheckingVerifier(fail=True),
        calendars=[cal_fast, cal_slow],
        min_calendars=1,
    )
    assert failing_backend.upgrade(pending_ots) == pending_ots

    # When no calendar was reachable with 404 and all confirmed fragments hit verifier errors, raise.
    fast_done.clear()
    completed_cals.clear()
    slow_response["body"] = Timestamp(
        msg=msg_slow,
        ops={op_final: Timestamp(msg=op_final.apply(msg_slow), attestations=[BitcoinAttestation(1)])},
    ).serialize()
    with pytest.raises(FossilsError, match="could not verify Bitcoin attestations"):
        failing_backend.upgrade(pending_ots)


def test_two_step_header_fetchers_enforce_shared_monotonic_deadline(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Esplora and Bitcoin Core RPC two-step lookups share one monotonic timeout budget."""
    now = [100.0]
    monkeypatch.setattr("fossils.ots.verifier.time.monotonic", lambda: now[0])

    # 1. Esplora two-step lookup via PublicQuorumVerifier.
    esplora_calls: list[tuple[str, float]] = []
    esplora_elapsed = [6.5]

    def _fake_http_get(
        url: str, *, timeout: float = 15.0, allow_http: str = "none"
    ) -> bytes:
        del allow_http
        esplora_calls.append((url, timeout))
        if url.endswith("/block-height/1"):
            now[0] += esplora_elapsed[0]
            return _BLOCK1_HASH.encode("ascii")
        if url.endswith(f"/block/{_BLOCK1_HASH}/header"):
            return _BLOCK1_HEADER_RAW.hex().encode("ascii")
        raise AssertionError(f"unexpected URL: {url}")

    monkeypatch.setattr("fossils.ots.verifier.http_request", _fake_http_get)

    v_ok = PublicQuorumVerifier(sources=["https://esplora.example/api"], quorum=1, timeout=10.0)
    assert v_ok.get_block_header(1).block_hash == _BLOCK1_HASH
    assert len(esplora_calls) == 2
    assert esplora_calls[0][1] == pytest.approx(10.0)
    assert esplora_calls[1][1] == pytest.approx(3.5)

    esplora_calls.clear()
    esplora_elapsed[0] = 10.5
    v_timeout = PublicQuorumVerifier(sources=["https://esplora.example/api"], quorum=1, timeout=10.0)
    with pytest.raises(FossilsError, match="timed out"):
        v_timeout.get_block_header(1)
    assert len(esplora_calls) == 1
    assert esplora_calls[0][0].endswith("/block-height/1")

    # 2. Bitcoin Core RPC two-step lookup.
    cookie_file = tmp_path / ".cookie"
    cookie_file.write_text("__cookie__:secret\n", encoding="utf-8")
    rpc_calls: list[tuple[str, float]] = []
    rpc_elapsed = [7.0]

    def _fake_rpc_http(
        url: str,
        *,
        body: bytes | None = None,
        timeout: float = 15.0,
        **_kwargs: object,
    ) -> bytes:
        assert body is not None
        req = json.loads(body.decode("utf-8"))
        method = req["method"]
        rpc_calls.append((method, timeout))
        if method == "getblockhash":
            now[0] += rpc_elapsed[0]
            result = _BLOCK1_HASH
        elif method == "getblockheader":
            result = _BLOCK1_HEADER_RAW.hex()
        else:
            raise AssertionError(f"unexpected RPC method: {method}")
        return json.dumps({"result": result, "error": None, "id": "fossils"}).encode("utf-8")

    monkeypatch.setattr("fossils.ots.verifier.http_request", _fake_rpc_http)

    rpc_ok = BitcoinCoreRpcVerifier(
        rpc_url="http://127.0.0.1:8332", cookie_path=cookie_file, timeout=10.0
    )
    assert rpc_ok.get_block_header(1).block_hash == _BLOCK1_HASH
    assert len(rpc_calls) == 2
    assert rpc_calls[0] == ("getblockhash", pytest.approx(10.0))
    assert rpc_calls[1] == ("getblockheader", pytest.approx(3.0))

    rpc_calls.clear()
    rpc_elapsed[0] = 10.0
    rpc_timeout = BitcoinCoreRpcVerifier(
        rpc_url="http://127.0.0.1:8332", cookie_path=cookie_file, timeout=10.0
    )
    with pytest.raises(FossilsError, match="timed out"):
        rpc_timeout.get_block_header(1)
    assert len(rpc_calls) == 1
    assert rpc_calls[0][0] == "getblockhash"


def test_timestamp_clone_and_deep_trees_in_stamp_and_upgrade(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Iterative Timestamp.clone preserves order/isolation and avoids RecursionError on deep trees."""
    root_msg = hashlib.sha256(b"clone-order-and-isolation").digest()
    op_a = OtsOp(OP_APPEND, b"a")
    op_b = OtsOp(OP_APPEND, b"b")
    att_1 = PendingAttestation("https://one.cal.example")
    att_2 = UnknownAttestation(tag=b"\x01" * 8, payload=b"meta")
    orig = Timestamp(
        msg=root_msg,
        attestations=[att_1, att_2],
        ops={
            op_b: Timestamp(msg=op_b.apply(root_msg), attestations=[PendingAttestation("https://b.cal.example")]),
            op_a: Timestamp(msg=op_a.apply(root_msg), attestations=[PendingAttestation("https://a.cal.example")]),
        },
    )
    cloned = orig.clone()
    assert cloned == orig
    assert cloned.attestations == [att_1, att_2]
    assert list(cloned.ops.keys()) == [op_b, op_a]

    # Mutating the clone at root and nested levels must not alias the original.
    cloned.attestations.append(BitcoinAttestation(height=1))
    cloned.ops[op_b].attestations.append(BitcoinAttestation(height=2))
    cloned.ops[OtsOp(OP_SHA256)] = Timestamp(msg=hashlib.sha256(root_msg).digest())
    assert orig.attestations == [att_1, att_2]
    assert orig.ops[op_b].attestations == [PendingAttestation("https://b.cal.example")]
    assert list(orig.ops.keys()) == [op_b, op_a]

    # Path A: stamp() with two calendars returning valid depth-200 OP_SHA256 fragments.
    cal1 = "https://cal1.example"
    cal2 = "https://cal2.example"
    depth = 200
    deep_frag_1 = bytes([OP_SHA256]) * depth + PendingAttestation(cal1).serialize()
    deep_frag_2 = (
        OtsOp(OP_APPEND, b"2").serialize()
        + bytes([OP_SHA256]) * (depth - 1)
        + PendingAttestation(cal2).serialize()
    )

    def _mock_deep_stamp(cal_url: str, path: str, *, body: bytes | None = None, **_k: object) -> bytes:
        assert path == "/digest" and body is not None
        return deep_frag_1 if cal_url == cal1 else deep_frag_2

    monkeypatch.setattr("fossils.ots.backend_native._calendar_request", _mock_deep_stamp)
    signed = b"fossils-recursion-test-payload"
    digest = hashlib.sha256(signed).digest()
    stamp_backend = NativeOtsBackend(calendars=[cal1, cal2], min_calendars=2)
    receipt = stamp_backend.stamp(signed)
    parsed_receipt = parse_ots_proof(receipt, expected_signed_sha256=digest)
    assert {att.uri for _, att in parsed_receipt.iter_pending_nodes()} == {cal1, cal2}

    # Path B: upgrade() with a valid depth-200 .ots proof under Python's default recursion limit.
    deep_ots = OTS_V1_SHA256_PREFIX + digest + deep_frag_1
    leaf_msg = digest
    for _ in range(depth):
        leaf_msg = hashlib.sha256(leaf_msg).digest()
    op_final = OtsOp(OP_SHA256)
    merkle_root = op_final.apply(leaf_msg)
    upgrade_frag = Timestamp(
        msg=leaf_msg,
        ops={op_final: Timestamp(msg=merkle_root, attestations=[BitcoinAttestation(1)])},
    ).serialize()

    monkeypatch.setattr(
        "fossils.ots.backend_native._calendar_request",
        lambda cal_url, path, **_k: upgrade_frag,
    )
    stub_headers = {
        1: BlockHeader(
            height=1,
            block_hash=_BLOCK1_HASH,
            merkle_root=merkle_root,
            block_time=_BLOCK1_TIME,
            source="stub verifier",
        )
    }
    upgrade_backend = NativeOtsBackend(
        verifier=_StubVerifier(stub_headers),
        calendars=[cal1],
        min_calendars=1,
    )
    upgraded = upgrade_backend.upgrade(deep_ots)
    parsed_upgraded = parse_ots_proof(upgraded, expected_signed_sha256=digest)
    assert parsed_upgraded.bitcoin_attestations() == [(1, merkle_root)]
    assert upgrade_backend.verify_strict(signed, upgraded).block_height == 1


@pytest.mark.live_ots
@pytest.mark.skipif(
    not os.environ.get("FOSSILS_LIVE_OTS"),
    reason="set FOSSILS_LIVE_OTS=1 to run live network Bitcoin API tests",
)
def test_live_public_quorum_verifier_real_bitcoin_block_800000() -> None:
    """Live network check: verify real Bitcoin mainnet block 800000 across public APIs."""
    verifier = PublicQuorumVerifier()
    hdr = verifier.get_block_header(800000)
    assert hdr.block_hash == "00000000000000000002a7c4c1e48d76c5a37902165a270156b7a8d72728a054"
    assert hdr.merkle_root[::-1].hex() == "91f01a00530c8c83617190048ea8b0814d506cf24dfdbcf8893f8f0cab7f0855"
    assert hdr.block_time == 1690168629
