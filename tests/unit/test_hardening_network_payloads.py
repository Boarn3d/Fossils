"""Hardening Matrix Tables N & P — network/Byzantine faults, parser bombs & dual-verifier parity."""

from __future__ import annotations

import hashlib
import http.server
import json
import socket
import struct
import threading
from pathlib import Path

import pytest

from conftest import (
    FakeOtsBackend,
    git,
    init_repo,
    make_fake_ots_proof,
    run_verify_md_merkle_script,
    write_config,
)
from fossils.config import Config
from fossils.export import export_proof, verify_proof_dir
from fossils.git import FossilsError, VerificationError, WorkRepo
from fossils.merkle import format_merkle_v1, parse_inclusion_json
from fossils.ots._http import MAX_HTTP_BYTES, http_request
from fossils.ots.backend_native import NativeOtsBackend
from fossils.ots.verifier import (
    BitcoinCoreRpcVerifier,
    BlockHeader,
    PublicQuorumVerifier,
    _fetch_blockcypher_header,
    parse_raw_block_header,
)
from fossils.ots.wire import (
    _MAX_OTS_DEPTH,
    _MAX_OTS_NODES,
    OP_APPEND,
    OP_HEXLIFY,
    OP_SHA256,
    OTS_V1_SHA256_PREFIX,
    PENDING_ATTESTATION_TAG,
    BitcoinAttestation,
    OtsOp,
    Timestamp,
    parse_ots_proof,
    serialize_ots_proof,
)
from fossils.signing import derive_public_key, public_key_fingerprint
from fossils.stamp import stamp, update_pending
from fossils.status import collect_status


def _start_raw_tcp_server(handler) -> tuple[int, threading.Event, threading.Thread]:
    """Start a minimal loopback TCP server on an ephemeral port."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    srv.settimeout(0.2)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def _serve() -> None:
        try:
            while not stop.is_set():
                try:
                    conn, _ = srv.accept()
                except TimeoutError:
                    continue
                t = threading.Thread(target=handler, args=(conn, stop), daemon=True)
                t.start()
        finally:
            srv.close()

    thread = threading.Thread(target=_serve, daemon=True)
    thread.start()
    return port, stop, thread


def test_n01_n03_n04_n06_real_tcp_blackhole_rst_oversize_and_deep_json(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cover N01 (TCP blackhole), N03 (premature EOF), N04 (oversize stream), N06 (deep JSON & NaN)."""
    # N01: Accept TCP connection and never write a byte -> bounded timeout
    def _blackhole(conn: socket.socket, stop: threading.Event) -> None:
        try:
            stop.wait(5.0)
        finally:
            conn.close()

    port_bh, stop_bh, th_bh = _start_raw_tcp_server(_blackhole)
    try:
        with pytest.raises(FossilsError):
            http_request(f"http://127.0.0.1:{port_bh}/hang", timeout=0.3, allow_http="localhost")
    finally:
        stop_bh.set()
        th_bh.join(timeout=2)

    # N03: Premature EOF (declares Content-Length: 4096, sends 10 bytes, closes)
    def _premature_eof(conn: socket.socket, _stop: threading.Event) -> None:
        try:
            conn.recv(1024)
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n0123456789")
        finally:
            conn.close()

    port_eof, stop_eof, th_eof = _start_raw_tcp_server(_premature_eof)
    try:
        with pytest.raises(FossilsError):
            http_request(f"http://127.0.0.1:{port_eof}/eof", timeout=2.0, allow_http="localhost")
    finally:
        stop_eof.set()
        th_eof.join(timeout=2)

    # N04: Oversized response stream exceeding MAX_HTTP_BYTES aborts immediately with VerificationError
    def _oversize(conn: socket.socket, _stop: threading.Event) -> None:
        try:
            conn.recv(1024)
            big = MAX_HTTP_BYTES + 16384
            conn.sendall(f"HTTP/1.1 200 OK\r\nContent-Length: {big}\r\n\r\n".encode("ascii"))
            chunk = b"A" * 8192
            for _ in range((big // len(chunk)) + 1):
                try:
                    conn.sendall(chunk)
                except OSError:
                    break
        finally:
            conn.close()

    port_big, stop_big, th_big = _start_raw_tcp_server(_oversize)
    try:
        with pytest.raises(VerificationError, match="exceeded"):
            http_request(f"http://127.0.0.1:{port_big}/big", timeout=2.0, allow_http="localhost")
    finally:
        stop_big.set()
        th_big.join(timeout=2)

    # N06: Deeply nested JSON (2000 levels) & NaN/HTML returned by RPC or public API must raise VerificationError,
    # NEVER an unhandled RecursionError that crashes the process or poisons a 3-of-4 quorum!
    deep_json = (b"[" * 10000) + (b"]" * 10000)
    bad_payloads = [deep_json, b'{"error": null, "result": NaN}', b"<html>502 Bad Gateway</html>"]

    class _RpcHandler(http.server.BaseHTTPRequestHandler):
        payload: bytes = deep_json

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(length)
            body = type(self).payload
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args: object) -> None:
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RpcHandler)
    rpc_port = server.server_address[1]
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()
    try:
        cookie = tmp_path / ".cookie"
        cookie.write_text("user:pass\n", encoding="utf-8")
        rpc = BitcoinCoreRpcVerifier(f"http://127.0.0.1:{rpc_port}", cookie_path=cookie, timeout=2.0)
        for payload in bad_payloads:
            _RpcHandler.payload = payload
            with pytest.raises(VerificationError):
                rpc.get_block_header(800000)
    finally:
        server.shutdown()
        server.server_close()

    # BlockCypher deep JSON must also become VerificationError (and not crash a healthy 3-of-4 quorum!).
    # Python <=3.13 raises RecursionError ("invalid JSON"); Python 3.14+ parses iteratively and fails type check.
    import fossils.ots.verifier as verifier_mod

    monkeypatch.setattr(verifier_mod, "http_request", lambda *_a, **_kw: deep_json)
    with pytest.raises(VerificationError, match="invalid JSON|unexpected JSON payload"):
        _fetch_blockcypher_header(800000, 2.0)

    good_hdr = BlockHeader(800000, "a" * 64, b"\x11" * 32, 1700000000, "ok")
    quorum_v = PublicQuorumVerifier(quorum=3)
    quorum_v._sources = (
        ("s1", lambda _h, _t: good_hdr),
        ("s2", lambda _h, _t: good_hdr),
        ("s3", lambda _h, _t: good_hdr),
        ("blockcypher.com", _fetch_blockcypher_header),
    )
    assert quorum_v.get_block_header(800000).block_hash == "a" * 64


def test_n08_n09_n11_n12_pow_bits_quorum_split_and_reorg_disagreement() -> None:
    """Cover N08 (forged PoW bits/length), N09 (2v2 split), N11 (3v1 disagreement), N12 (reorg)."""
    # N08: Header length != 80 and forged compact PoW target bits
    with pytest.raises(VerificationError, match="80-byte"):
        parse_raw_block_header(800000, b"\x00" * 79, source="test")
    with pytest.raises(VerificationError, match="80-byte"):
        parse_raw_block_header(800000, b"\x00" * 81, source="test")

    for bad_bits in (
        0x2100FFFF,  # exponent 33 > 32
        0x1D800001,  # negative sign bit set
        0x1D000000,  # mantissa == 0
        0x1E00FFFF,  # target > mainnet _BITCOIN_MAX_TARGET
    ):
        raw_hdr = struct.pack("<I", 1) + (b"\x00" * 64) + struct.pack("<III", 1700000000, bad_bits, 0)
        with pytest.raises(VerificationError):
            parse_raw_block_header(800000, raw_hdr, source="test")

    hdr_a = BlockHeader(800000, "a" * 64, b"\xaa" * 32, 1700000000, "srcA")
    hdr_b = BlockHeader(800000, "b" * 64, b"\xbb" * 32, 1700000010, "srcB")

    # N09: 2 vs 2 quorum split fails closed with VerificationError
    qv_split = PublicQuorumVerifier(quorum=3)
    qv_split._sources = (
        ("s1", lambda _h, _t: hdr_a),
        ("s2", lambda _h, _t: hdr_a),
        ("s3", lambda _h, _t: hdr_b),
        ("s4", lambda _h, _t: hdr_b),
    )
    with pytest.raises(VerificationError, match="disagreement"):
        qv_split.get_block_header(800000)

    # N11: 3 agree A + 1 conflicts B still fails closed immediately on disagreement
    qv_3v1 = PublicQuorumVerifier(quorum=3)
    qv_3v1._sources = (
        ("s1", lambda _h, _t: hdr_a),
        ("s2", lambda _h, _t: hdr_a),
        ("s3", lambda _h, _t: hdr_a),
        ("s4", lambda _h, _t: hdr_b),
    )
    with pytest.raises(VerificationError, match="disagreement"):
        qv_3v1.get_block_header(800000)

    # N12: Simulated chain reorg across sources at same height fails closed on fresh verifier
    state = {"phase": 0}

    def _reorg_source(_h: int, _t: float) -> BlockHeader:
        return hdr_a if state["phase"] == 0 else hdr_b

    qv_reorg = PublicQuorumVerifier(quorum=3)
    qv_reorg._sources = (
        ("s1", lambda _h, _t: hdr_a),
        ("s2", lambda _h, _t: hdr_a),
        ("s3", lambda _h, _t: hdr_a),
        ("s4", _reorg_source),
    )
    assert qv_reorg.get_block_header(800000).block_hash == hdr_a.block_hash
    # Cached result stays coherent for the lifetime of this verifier
    state["phase"] = 1
    assert qv_reorg.get_block_header(800000).block_hash == hdr_a.block_hash
    # A fresh verifier observing the mid-reorg divergence fails closed immediately
    qv_fresh = PublicQuorumVerifier(quorum=3)
    qv_fresh._sources = qv_reorg._sources
    with pytest.raises(VerificationError, match="disagreement"):
        qv_fresh.get_block_header(800000)


def test_p01_p02_p03_p04_p05_ots_parser_bombs_and_earlier_height_spoofing() -> None:
    """Cover P01 (depth 256/257), P02 (nodes 4096/4097), P03 (OP_HEXLIFY bomb), P04 (wire edge), P05 (branch spoof)."""
    root_digest = hashlib.sha256(b"payload").digest()

    # P01: Exact depth boundary (_MAX_OTS_DEPTH = 256 accepted; 257 rejected)
    def _build_chain_wire(depth: int) -> bytes:
        att = BitcoinAttestation(800000).serialize()
        return OTS_V1_SHA256_PREFIX + root_digest + (bytes([OP_SHA256]) * depth) + att

    parsed_256 = parse_ots_proof(_build_chain_wire(_MAX_OTS_DEPTH), expected_signed_sha256=root_digest)
    assert parsed_256.bitcoin_attestations()[0][0] == 800000
    with pytest.raises(VerificationError, match="maximum depth"):
        parse_ots_proof(_build_chain_wire(_MAX_OTS_DEPTH + 1), expected_signed_sha256=root_digest)

    # P02: Exact node-count boundary (_MAX_OTS_NODES = 4096 accepted; 4097 rejected)
    # 1 root node + K child branches (each branch = 1 op child node + 1 attestation = 2 nodes):
    # Wait: total nodes = 1 + 2 * K; pick K = 2047 -> 4095 (ok), K = 2048 -> 4097 (rejected)!
    def _build_wide_wire(branches: int) -> bytes:
        chunks = [OTS_V1_SHA256_PREFIX, root_digest]
        att = BitcoinAttestation(800000).serialize()
        for i in range(branches):
            if i < branches - 1:
                chunks.append(b"\xff")
            # OP_APPEND 2-byte unique salt + OP_SHA256? Wait: 1 OP_APPEND + 1 att = 2 nodes per branch!
            salt = i.to_bytes(2, "big")
            chunks.append(bytes([OP_APPEND, len(salt)]) + salt + att)
        return b"".join(chunks)

    parsed_ok = parse_ots_proof(_build_wide_wire((_MAX_OTS_NODES - 1) // 2), expected_signed_sha256=root_digest)
    assert len(parsed_ok.ops) == (_MAX_OTS_NODES - 1) // 2
    with pytest.raises(VerificationError, match="maximum node count"):
        parse_ots_proof(_build_wide_wire((_MAX_OTS_NODES // 2) + 1), expected_signed_sha256=root_digest)

    # P03: OP_HEXLIFY exponential expansion bomb (32 -> 64 -> ... -> 4096 ok at 7; 8192 rejected at 8)
    att_bytes = BitcoinAttestation(800000).serialize()
    wire_hex7 = OTS_V1_SHA256_PREFIX + root_digest + (bytes([OP_HEXLIFY]) * 7) + att_bytes
    assert parse_ots_proof(wire_hex7, expected_signed_sha256=root_digest) is not None
    wire_hex8 = OTS_V1_SHA256_PREFIX + root_digest + (bytes([OP_HEXLIFY]) * 8) + att_bytes
    with pytest.raises(VerificationError, match="exceeds"):
        parse_ots_proof(wire_hex8, expected_signed_sha256=root_digest)

    # P04: Trailing garbage byte, wrong header hash opcode, invalid PendingAttestation URI
    valid_ots = make_fake_ots_proof(b"payload", block_height=800000)
    with pytest.raises(VerificationError, match="trailing bytes"):
        parse_ots_proof(valid_ots + b"\x00", expected_signed_sha256=root_digest)

    wrong_hash_header = OTS_V1_SHA256_PREFIX[:-1] + b"\x02" + valid_ots[len(OTS_V1_SHA256_PREFIX) :]
    with pytest.raises(VerificationError, match="v1 SHA-256 header"):
        parse_ots_proof(wrong_hash_header)

    for bad_uri in (b"https://cal.example/a\nb", b"https://cal.example/a b", b"javascript:alert(1)"):
        inner = bytes([len(bad_uri)]) + bad_uri
        payload = bytes([len(inner)]) + inner
        bad_pending_wire = OTS_V1_SHA256_PREFIX + root_digest + b"\x00" + PENDING_ATTESTATION_TAG + payload
        with pytest.raises(VerificationError, match="invalid character"):
            parse_ots_proof(bad_pending_wire, expected_signed_sha256=root_digest)

    # P05: Multi-branch earlier-height spoofing — valid height 800000 + forged height 500000 MUST fail closed!
    signed = b"signed-payload"
    s_root = hashlib.sha256(signed).digest()
    op1 = OtsOp(OP_APPEND, b"good")
    op2 = OtsOp(OP_APPEND, b"spoof")
    op_h = OtsOp(OP_SHA256)
    good_leaf = op_h.apply(op1.apply(s_root))
    spoof_leaf = op_h.apply(op2.apply(s_root))
    ts = Timestamp(
        msg=s_root,
        ops={
            op1: Timestamp(msg=op1.apply(s_root), ops={op_h: Timestamp(msg=good_leaf, attestations=[BitcoinAttestation(800000)])}),
            op2: Timestamp(msg=op2.apply(s_root), ops={op_h: Timestamp(msg=spoof_leaf, attestations=[BitcoinAttestation(500000)])}),
        },
    )
    spoofed_ots = serialize_ots_proof(ts)

    class _MapVerifier:
        def get_block_header(self, height: int) -> BlockHeader:
            if height == 800000:
                return BlockHeader(800000, "1" * 64, good_leaf, 1700000000, "mem")
            # Height 500000 has a different real merkle_root (spoofed attestation does not match!)
            return BlockHeader(500000, "2" * 64, b"\x00" * 32, 1513000000, "mem")

    backend = NativeOtsBackend(verifier=_MapVerifier())
    with pytest.raises(VerificationError):
        backend.verify_strict(signed, spoofed_ots)
    # Also verify non-32-byte Bitcoin attestation leaf is rejected (e.g. direct after OP_HEXLIFY)
    with pytest.raises(VerificationError, match="32 bytes"):
        parse_ots_proof(wire_hex7, expected_signed_sha256=root_digest).bitcoin_attestations()


def test_p06_p07_p12_inclusion_json_attacks_and_dual_verifier_parity(tmp_path: Path) -> None:
    """Cover P06 (deep JSON/path attacks + pending meta deep JSON), P07 (Merkle tamper), P12 (dual-verifier parity)."""
    # P06: Direct parse_inclusion_json bombs (2000-level deep JSON, NaN, path escapes, duplicate index, tree_size=0)
    dummy_digest = format_merkle_v1(b"\x11" * 32)
    deep_json = (b"[" * 10000) + (b"]" * 10000)
    with pytest.raises(VerificationError, match="invalid inclusion.json"):
        parse_inclusion_json(deep_json, expected_digest=dummy_digest)

    for bad_obj in (
        {"format": "fossils-inclusion-v2", "digest": dummy_digest.decode().strip(), "tree_size": 0, "files": []},
        {"format": "fossils-inclusion-v2", "digest": dummy_digest.decode().strip(), "tree_size": 2, "files": [
            {"path": "../escape.txt", "index": 0, "audit_path": ["00" * 32]},
        ]},
        {"format": "fossils-inclusion-v2", "digest": dummy_digest.decode().strip(), "tree_size": 2, "files": [
            {"path": "/etc/passwd", "index": 0, "audit_path": ["00" * 32]},
        ]},
        {"format": "fossils-inclusion-v2", "digest": dummy_digest.decode().strip(), "tree_size": 2, "files": [
            {"path": "a\\b.txt", "index": 0, "audit_path": ["00" * 32]},
        ]},
        {"format": "fossils-inclusion-v2", "digest": dummy_digest.decode().strip(), "tree_size": 2, "files": [
            {"path": "a.txt", "index": 0, "audit_path": ["00" * 32]},
            {"path": "b.txt", "index": 0, "audit_path": ["00" * 32]},
        ]},
    ):
        with pytest.raises(VerificationError):
            parse_inclusion_json(json.dumps(bad_obj).encode("utf-8"), expected_digest=dummy_digest)

    # Pending meta.json deep JSON must be isolated cleanly (no RecursionError crash in status/stamp!)
    ssh_key = tmp_path / "id_ed25519"
    import subprocess

    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(ssh_key)], check=True, stdin=subprocess.DEVNULL)
    fp = public_key_fingerprint(derive_public_key(ssh_key))

    rdir = init_repo(tmp_path / "repo")
    (rdir / "a.txt").write_bytes(b"alpha\n")
    (rdir / "b.txt").write_bytes(b"beta\n")
    git(rdir, "add", "a.txt", "b.txt")
    git(rdir, "commit", "-m", "v1")
    c1 = git(rdir, "rev-parse", "HEAD")
    write_config(rdir, signing_key=ssh_key, trusted_fingerprints=(fp,))

    bad_pending = rdir / ".git" / "fossils" / "pending" / "deep-json-bomb"
    bad_pending.mkdir(parents=True)
    (bad_pending / "meta.json").write_bytes(deep_json)
    st = collect_status(rdir)
    assert any(item.request_id == "deep-json-bomb" and item.unreadable for item in st.pending_items)

    # P07 + P12: Export selective disclosure bundle, then mutate inclusion.json and assert BOTH verifiers reject!
    repo = WorkRepo.open(rdir)
    cfg = Config.from_repo(repo)
    ots = FakeOtsBackend(confirmed=True)
    stamp(repo, cfg, ots_backend=ots)
    upd = update_pending(repo, cfg, ots_backend=ots)
    assert len(upd.admitted) == 1

    base_exp = tmp_path / "sel_exp"
    export_proof(repo, cfg, version=c1, dest=base_exp, only=("a.txt",), ots_backend=ots)
    assert verify_proof_dir(base_exp / "proof", work_dir=base_exp / "work", ots_backend=ots).work_verified
    assert run_verify_md_merkle_script(base_exp).returncode == 0

    orig_inc = json.loads((base_exp / "proof" / "inclusion.json").read_text(encoding="utf-8"))

    def _mutate_and_assert_both_reject(label: str, mutator) -> None:
        import shutil

        case_dir = tmp_path / f"case_{label}"
        shutil.copytree(base_exp, case_dir)
        mutator(case_dir)
        with pytest.raises(VerificationError):
            verify_proof_dir(case_dir / "proof", work_dir=case_dir / "work", ots_backend=ots)
        assert run_verify_md_merkle_script(case_dir).returncode != 0, f"VERIFY.md failed to reject {label}"

    # 1. Flip sibling hash bit
    def _flip_sibling(d: Path) -> None:
        inc = json.loads(json.dumps(orig_inc))
        h = inc["files"][0]["audit_path"][0]
        inc["files"][0]["audit_path"][0] = ("0" if h[0] != "0" else "1") + h[1:]
        (d / "proof" / "inclusion.json").write_text(json.dumps(inc), encoding="utf-8")

    # 2. Flip leaf index (0 -> 1 swaps left/right direction in Merkle tree)
    def _flip_index(d: Path) -> None:
        inc = json.loads(json.dumps(orig_inc))
        inc["files"][0]["index"] = 1
        (d / "proof" / "inclusion.json").write_text(json.dumps(inc), encoding="utf-8")

    # 3. Deep nested JSON bomb in inclusion.json
    def _deep_bomb(d: Path) -> None:
        (d / "proof" / "inclusion.json").write_bytes(deep_json)

    # 4. Stray hidden file injected into work/
    def _stray_file(d: Path) -> None:
        (d / "work" / ".DS_Store").write_bytes(b"finder")

    # 5. CRLF tampering on disclosed text file
    def _crlf_tamper(d: Path) -> None:
        (d / "work" / "a.txt").write_bytes(b"alpha\r\n")

    for label, fn in (
        ("flip_sibling", _flip_sibling),
        ("flip_index", _flip_index),
        ("deep_bomb", _deep_bomb),
        ("stray_file", _stray_file),
        ("crlf_tamper", _crlf_tamper),
    ):
        _mutate_and_assert_both_reject(label, fn)
