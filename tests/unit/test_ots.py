"""Unit tests for fossils.ots CLI backend (`ots info`, `stamp`, `upgrade`, `verify`)."""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
from pathlib import Path

import pytest
from conftest import make_fake_ots_proof, make_pending_ots_proof

from fossils.git import FossilsError, VerificationError
from fossils.ots import (
    MAX_OTS_BYTES,
    BlockHeader,
    CliOtsBackend,
    NativeOtsBackend,
    OtsResult,
    PendingOtsError,
    parse_ots_proof,
    serialize_ots_proof,
)
from fossils.ots.wire import (
    OP_APPEND,
    OP_SHA256,
    OTS_HEADER_MAGIC,
    OTS_V1_SHA256_PREFIX,
    BitcoinAttestation,
    OtsOp,
    Timestamp,
)


def _info_stdout(signed_bytes: bytes, *heights: int, include_pending: bool = False) -> bytes:
    digest_hex = hashlib.sha256(signed_bytes).hexdigest()
    lines = [f"File sha256 hash: {digest_hex}", "Timestamp:"]
    if include_pending:
        lines.append(" pending verify PendingAttestation('https://calendar.example')")
    for h in heights:
        lines.append(f" verify BitcoinBlockHeaderAttestation({h})")
    return ("\n".join(lines) + "\n").encode("utf-8")


def test_cli_ots_backend_inspect_structure_via_ots_info(monkeypatch: pytest.MonkeyPatch) -> None:
    signed = b"merkle-v1:digest\n-----BEGIN SSH SIGNATURE-----\n"
    expected_sha256 = hashlib.sha256(signed).digest()
    fake_ots = make_fake_ots_proof(signed, block_height=850000)

    # Multiple Bitcoin attestations -> picks minimum block height and isolates XDG_CACHE_HOME.
    info_calls: list[tuple[dict[str, str] | None, Path | None]] = []

    def _run_info_multi(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        env = kwargs.get("env")
        cwd = kwargs.get("cwd")
        assert isinstance(cwd, Path) and (cwd / "cache").is_dir()
        info_calls.append((env if isinstance(env, dict) else None, cwd))
        return subprocess.CompletedProcess(
            cmd, 0, _info_stdout(signed, 850010, 849999, 850020, include_pending=True), b""
        )

    monkeypatch.setattr(subprocess, "run", _run_info_multi)
    backend = CliOtsBackend("ots")
    assert backend.inspect_structure(fake_ots, expected_signed_sha256=expected_sha256) == OtsResult(
        849999
    )
    info_env, info_cwd = info_calls[0]
    assert info_env is not None and info_cwd is not None
    assert info_env["XDG_CACHE_HOME"] == str(info_cwd / "cache")
    assert info_env.get("HOME") == os.environ.get("HOME")

    # Wrong root digest rejected.
    with pytest.raises(VerificationError, match="root digest"):
        backend.inspect_structure(fake_ots, expected_signed_sha256=b"\x00" * 32)

    # Pending-only receipt raises PendingOtsError (even if calendar URI tries spoofing a height!).
    spoofed_pending = (
        f"File sha256 hash: {expected_sha256.hex()}\n"
        "Timestamp:\n"
        " pending verify PendingAttestation('https://evil/verify BitcoinBlockHeaderAttestation(1)')\n"
    ).encode("utf-8")
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **_k: subprocess.CompletedProcess(cmd, 0, spoofed_pending, b""),
    )
    with pytest.raises(PendingOtsError):
        backend.inspect_structure(fake_ots, expected_signed_sha256=expected_sha256)

    # Non-SHA256 OTS v1 header (e.g. OpSHA1 = 0x02) rejected BEFORE invoking `ots`!
    sha1_ots = OTS_HEADER_MAGIC + b"\x01\x02" + (b"\x00" * 32)
    with pytest.raises(VerificationError, match="v1 SHA-256 header"):
        backend.inspect_structure(sha1_ots, expected_signed_sha256=expected_sha256)
    with pytest.raises(VerificationError, match="v1 SHA-256 header"):
        backend.verify_strict(signed, sha1_ots)
    with pytest.raises(VerificationError, match="v1 SHA-256 header"):
        backend.upgrade(sha1_ots)

    # Non-SHA256 file hash rejected.
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **_k: subprocess.CompletedProcess(
            cmd, 0, b"File sha1 hash: " + b"0" * 40 + b"\n", b""
        ),
    )
    with pytest.raises(VerificationError, match="SHA-256"):
        backend.inspect_structure(fake_ots, expected_signed_sha256=expected_sha256)

    # Non-zero exit from `ots info` (corrupt/malformed proof) raises VerificationError.
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **_k: subprocess.CompletedProcess(cmd, 1, b"", b"Invalid timestamp"),
    )
    with pytest.raises(VerificationError, match="ots info failed"):
        backend.inspect_structure(fake_ots, expected_signed_sha256=expected_sha256)

    # Empty bytes and truncated (<65-byte) receipts rejected without running subprocess.
    def _forbid_run(*_a: object, **_k: object) -> subprocess.CompletedProcess[bytes]:
        raise AssertionError("ots subprocess should not be invoked")

    monkeypatch.setattr(subprocess, "run", _forbid_run)
    with pytest.raises(VerificationError, match="empty OTS proof"):
        backend.inspect_structure(b"")
    with pytest.raises(VerificationError, match="empty OTS proof"):
        backend.verify_strict(signed, b"")
    with pytest.raises(VerificationError, match="empty OTS proof"):
        backend.upgrade(b"")

    truncated_ots = OTS_V1_SHA256_PREFIX + (b"\x00" * 31)
    assert len(truncated_ots) == 64
    with pytest.raises(VerificationError, match="v1 SHA-256 header"):
        backend.inspect_structure(truncated_ots, expected_signed_sha256=expected_sha256)
    with pytest.raises(VerificationError, match="v1 SHA-256 header"):
        backend.verify_strict(signed, truncated_ots)
    with pytest.raises(VerificationError, match="v1 SHA-256 header"):
        backend.upgrade(truncated_ots)
    with pytest.raises(VerificationError, match="v1 SHA-256 header"):
        backend.upgrade(sha1_ots)


def test_cli_ots_backend_verify_strict_args_and_parsing(monkeypatch: pytest.MonkeyPatch) -> None:
    signed = b"signed-material"
    valid_ots = make_fake_ots_proof(signed, block_height=820000)
    calls: list[tuple[list[str], dict[str, str] | None, Path | None]] = []

    def _fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        env = kwargs.get("env")
        cwd = kwargs.get("cwd")
        calls.append((cmd, env if isinstance(env, dict) else None, cwd if isinstance(cwd, Path) else None))
        if "verify" in cmd:
            # Real `ots verify` sorts attestations ascending and breaks on the first verified block.
            return subprocess.CompletedProcess(
                args=cmd,
                returncode=0,
                stdout=b"",
                stderr=b"Success! Bitcoin block 820000 attests existence as of 2024-01-01\n",
            )
        if cmd[1] == "info":
            # Later confirmed block (820005), duplicate 820000, and PendingAttestation must pass.
            return subprocess.CompletedProcess(
                args=cmd,
                returncode=0,
                stdout=_info_stdout(signed, 820005, 820000, 820000, include_pending=True),
                stderr=b"",
            )
        raise AssertionError(f"unexpected cmd: {cmd}")

    monkeypatch.setattr(subprocess, "run", _fake_run)
    backend = CliOtsBackend("/usr/local/bin/ots")
    result = backend.verify_strict(signed, valid_ots)
    assert result == OtsResult(block_height=820000, verified_by="ots CLI (/usr/local/bin/ots)")
    assert len(calls) == 2
    verify_cmd, verify_env, verify_cwd = calls[0]
    info_cmd, info_env, info_cwd = calls[1]
    assert verify_cmd[0] == "/usr/local/bin/ots"
    assert "--no-cache" not in verify_cmd
    assert "--no-default-whitelist" in verify_cmd
    assert "verify" in verify_cmd
    assert verify_env is not None and verify_cwd is not None
    assert verify_env["XDG_CACHE_HOME"] == str(verify_cwd / "cache")
    assert verify_env.get("HOME") == os.environ.get("HOME")
    assert info_cmd == ["/usr/local/bin/ots", "info", verify_cmd[-1]]
    assert info_cwd == verify_cwd
    assert info_env is not None
    assert info_env["XDG_CACHE_HOME"] == str(info_cwd / "cache")
    assert info_env.get("HOME") == os.environ.get("HOME")

    # Pending-only output from `ots verify` maps cleanly to PendingOtsError.
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **_k: subprocess.CompletedProcess(
            cmd, 0, b"", b"Pending confirmation in Bitcoin blockchain\n"
        ),
    )
    with pytest.raises(PendingOtsError):
        backend.verify_strict(signed, make_pending_ots_proof(signed))

    # Missing ots binary raises FossilsError (exit 1), not VerificationError.
    def _raise_fnf(*_a: object, **_k: object) -> subprocess.CompletedProcess[bytes]:
        raise FileNotFoundError("ots")

    monkeypatch.setattr(subprocess, "run", _raise_fnf)
    with pytest.raises(FossilsError) as exc_fnf:
        backend.verify_strict(signed, valid_ots)
    assert not isinstance(exc_fnf.value, VerificationError)

    # Non-zero exit from `ots verify` raises VerificationError.
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **_k: subprocess.CompletedProcess(
            cmd, 1, b"", b"Could not connect to bitcoind"
        ),
    )
    with pytest.raises(VerificationError):
        backend.verify_strict(signed, valid_ots)


def test_cli_ots_backend_verify_strict_rejects_unverified_bitcoin_branch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    signed = b"signed-material"
    forked_ots = make_fake_ots_proof(signed, block_height=850000)
    backend = CliOtsBackend("ots")

    def _run_with_info(
        info_returncode: int, info_stdout: bytes, info_stderr: bytes = b""
    ) -> object:
        def _fake_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[bytes]:
            if "verify" in cmd:
                return subprocess.CompletedProcess(
                    args=cmd,
                    returncode=0,
                    stdout=b"",
                    stderr=(
                        b"BitcoinBlockHeaderAttestation(1) verification failed\n"
                        b"Success! Bitcoin block 850000 attests existence as of 2024-06-01\n"
                    ),
                )
            if cmd[1] == "info":
                return subprocess.CompletedProcess(cmd, info_returncode, info_stdout, info_stderr)
            raise AssertionError(f"unexpected cmd: {cmd}")

        return _fake_run

    # Forked receipt with confirmed 850000 + unverified forged block 1 must be rejected.
    monkeypatch.setattr(
        subprocess, "run", _run_with_info(0, _info_stdout(signed, 850000, 1))
    )
    with pytest.raises(VerificationError, match="unverified Bitcoin block attestations: 1"):
        backend.verify_strict(signed, forked_ots)

    # Earlier unverified block (849999) is rejected while higher unvisited block (850001) is not flagged.
    monkeypatch.setattr(
        subprocess, "run", _run_with_info(0, _info_stdout(signed, 850000, 849999, 850001))
    )
    with pytest.raises(VerificationError, match=r"unverified Bitcoin block attestations: 849999$"):
        backend.verify_strict(signed, forked_ots)

    # Non-zero exit from `ots info` cross-check must fail closed.
    monkeypatch.setattr(subprocess, "run", _run_with_info(1, b"", b"Invalid timestamp"))
    with pytest.raises(VerificationError, match="ots info failed"):
        backend.verify_strict(signed, forked_ots)

    # `ots info` reporting no Bitcoin block attestations must fail closed.
    monkeypatch.setattr(
        subprocess, "run", _run_with_info(0, _info_stdout(signed, include_pending=True))
    )
    with pytest.raises(VerificationError, match="no Bitcoin block attestations"):
        backend.verify_strict(signed, forked_ots)


def test_cli_ots_backend_stamp_and_upgrade(monkeypatch: pytest.MonkeyPatch) -> None:
    signed = b"signed-for-cli"
    pending_bytes = make_pending_ots_proof(signed)
    upgraded_bytes = make_fake_ots_proof(signed, block_height=810000)
    calls: list[tuple[list[str], dict[str, str] | None, Path | None]] = []

    def _fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        env = kwargs.get("env")
        cwd = kwargs.get("cwd")
        assert isinstance(cwd, Path) and (cwd / "cache").is_dir()
        calls.append((cmd, env if isinstance(env, dict) else None, cwd))
        if cmd[1] == "stamp":
            Path(f"{cmd[2]}.ots").write_bytes(pending_bytes)
            return subprocess.CompletedProcess(cmd, 0, b"", b"")
        if cmd[1] == "upgrade":
            Path(cmd[2]).write_bytes(upgraded_bytes)
            return subprocess.CompletedProcess(cmd, 0, b"", b"")
        raise AssertionError(f"unexpected cmd: {cmd}")

    monkeypatch.setattr(subprocess, "run", _fake_run)
    backend = CliOtsBackend("ots")
    assert backend.stamp(signed) == pending_bytes
    assert backend.upgrade(pending_bytes) == upgraded_bytes
    assert len(calls) == 2
    for _cmd, env, cwd in calls:
        assert env is not None and cwd is not None
        assert env["XDG_CACHE_HOME"] == str(cwd / "cache")
        assert env.get("HOME") == os.environ.get("HOME")

    # Exact MAX_OTS_BYTES (1048576) with valid OTS v1 SHA-256 header passes;
    # MAX_OTS_BYTES + 1 or invalid returned headers raise VerificationError.
    exact_payload = pending_bytes.ljust(MAX_OTS_BYTES, b"A")
    oversized_payload = exact_payload + b"A"

    def _run_payload(payload: bytes):
        def _inner(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[bytes]:
            target = Path(f"{cmd[2]}.ots") if cmd[1] == "stamp" else Path(cmd[2])
            target.write_bytes(payload)
            return subprocess.CompletedProcess(cmd, 0, b"", b"")

        return _inner

    monkeypatch.setattr(subprocess, "run", _run_payload(exact_payload))
    assert len(backend.stamp(signed)) == MAX_OTS_BYTES
    assert len(backend.upgrade(pending_bytes)) == MAX_OTS_BYTES

    monkeypatch.setattr(subprocess, "run", _run_payload(oversized_payload))
    with pytest.raises(VerificationError, match="exceeds maximum allowed"):
        backend.stamp(signed)
    with pytest.raises(VerificationError, match="exceeds maximum allowed"):
        backend.upgrade(pending_bytes)

    for bad_payload, pattern in (
        (b"", "empty OTS proof"),
        (b"not-an-ots-proof", "v1 SHA-256 header"),
        (OTS_HEADER_MAGIC + b"\x01\x02" + (b"\x00" * 32), "v1 SHA-256 header"),
    ):
        monkeypatch.setattr(subprocess, "run", _run_payload(bad_payload))
        with pytest.raises(VerificationError, match=pattern):
            backend.stamp(signed)
        with pytest.raises(VerificationError, match=pattern):
            backend.upgrade(pending_bytes)


def test_real_ots_binary_cli_contract() -> None:
    """Verify real `ots` CLI flags and `CliOtsBackend.inspect_structure` when `ots` is installed."""
    ots_bin = shutil.which("ots")
    if ots_bin is None:
        pytest.skip("ots binary not installed in this environment")

    help_top = subprocess.run([ots_bin, "--help"], capture_output=True, text=True, check=True)
    assert "--no-default-whitelist" in help_top.stdout
    help_verify = subprocess.run(
        [ots_bin, "verify", "--help"], capture_output=True, text=True, check=True
    )
    assert "-f" in help_verify.stdout

    backend = CliOtsBackend(ots_bin)
    signed = b"real-ots-boundary-check"
    expected_sha256 = hashlib.sha256(signed).digest()

    valid_ots = make_fake_ots_proof(signed, block_height=812345)
    assert backend.inspect_structure(valid_ots, expected_signed_sha256=expected_sha256) == OtsResult(
        812345
    )

    with pytest.raises(PendingOtsError):
        backend.inspect_structure(
            make_pending_ots_proof(signed), expected_signed_sha256=expected_sha256
        )

    # Malformed proof with duplicate OpSHA256 at the same timestamp node is rejected by real `ots`.
    leaf = BitcoinAttestation(800001).serialize()
    bad_ots = (
        OTS_V1_SHA256_PREFIX
        + expected_sha256
        + bytes([0xFF, OP_SHA256])
        + leaf
        + bytes([OP_SHA256])
        + leaf
    )
    with pytest.raises(VerificationError):
        backend.inspect_structure(bad_ots, expected_signed_sha256=expected_sha256)


def _make_multi_height_ots(signed: bytes, branches: list[tuple[bytes, int]]) -> bytes:
    """Build a valid multi-branch `.ots` tree where each `(salt, height)` produces a distinct leaf."""
    root_digest = hashlib.sha256(signed).digest()
    ops: dict[OtsOp, Timestamp] = {}
    for salt, height in branches:
        op_append = OtsOp(OP_APPEND, salt)
        op_sha = OtsOp(OP_SHA256)
        salted = op_append.apply(root_digest)
        leaf_msg = op_sha.apply(salted)
        ops[op_append] = Timestamp(
            msg=salted,
            ops={op_sha: Timestamp(msg=leaf_msg, attestations=[BitcoinAttestation(height)])},
        )
    return serialize_ots_proof(Timestamp(msg=root_digest, ops=ops))


class _MappingVerifier:
    """Minimal `BitcoinVerifier` backed by an explicit `{height: merkle_root}` map."""

    def __init__(self, headers: dict[int, bytes]) -> None:
        self._headers = headers

    def get_block_header(self, height: int) -> BlockHeader:
        merkle_root = self._headers.get(height)
        if merkle_root is None:
            raise VerificationError(f"unknown Bitcoin block {height}")
        return BlockHeader(
            height=height,
            block_hash=f"{height:064x}",
            merkle_root=merkle_root,
            block_time=1700000000 + height,
            source="stub-verifier",
        )


def _install_simulated_cli_ots(
    monkeypatch: pytest.MonkeyPatch,
    headers: dict[int, bytes],
) -> None:
    """Simulate upstream `ots info` / `ots verify` semantics (verify stops at earliest valid block)."""

    def _fake_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[bytes]:
        if cmd[1] == "info":
            ots_bytes = Path(cmd[2]).read_bytes()
            try:
                root = parse_ots_proof(ots_bytes)
            except VerificationError as exc:
                return subprocess.CompletedProcess(cmd, 1, b"", str(exc).encode("utf-8"))
            lines = [f"File sha256 hash: {root.msg.hex()}", "Timestamp:"]
            for _, pending in root.iter_pending_nodes():
                lines.append(f" pending verify PendingAttestation('{pending.uri}')")
            for height, _ in root.bitcoin_attestations():
                lines.append(f" verify BitcoinBlockHeaderAttestation({height})")
            return subprocess.CompletedProcess(cmd, 0, ("\n".join(lines) + "\n").encode("utf-8"), b"")

        if "verify" in cmd:
            signed_path = Path(cmd[cmd.index("-f") + 1])
            ots_path = Path(cmd[-1])
            expected_sha = hashlib.sha256(signed_path.read_bytes()).digest()
            try:
                root = parse_ots_proof(ots_path.read_bytes(), expected_signed_sha256=expected_sha)
            except VerificationError as exc:
                return subprocess.CompletedProcess(cmd, 1, b"", str(exc).encode("utf-8"))
            btc_atts = sorted(root.bitcoin_attestations(), key=lambda pair: pair[0])
            if not btc_atts:
                return subprocess.CompletedProcess(
                    cmd, 0, b"", b"Pending confirmation in Bitcoin blockchain\n"
                )
            notes: list[str] = []
            for height, merkle_root in btc_atts:
                if headers.get(height) == merkle_root:
                    notes.append(f"Success! Bitcoin block {height} attests existence as of 2024-01-01")
                    return subprocess.CompletedProcess(
                        cmd, 0, b"", ("\n".join(notes) + "\n").encode("utf-8")
                    )
                notes.append(f"BitcoinBlockHeaderAttestation({height}) verification failed")
            return subprocess.CompletedProcess(
                cmd, 1, b"", ("\n".join(notes) + "\n").encode("utf-8")
            )

        raise AssertionError(f"unexpected ots command: {cmd}")

    monkeypatch.setattr(subprocess, "run", _fake_run)


@pytest.mark.parametrize("backend_kind", ["native", "cli"])
def test_ots_backends_shared_strict_and_inspect_contract(
    backend_kind: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Both `NativeOtsBackend` and `CliOtsBackend` enforce the same shared OTS contract."""
    signed = b"shared-ots-contract-payload"
    expected_sha = hashlib.sha256(signed).digest()

    multi_valid = _make_multi_height_ots(signed, [(b"a", 850005), (b"b", 850000)])
    valid_roots = dict(parse_ots_proof(multi_valid).bitcoin_attestations())
    forged_earlier = _make_multi_height_ots(signed, [(b"bad", 849999), (b"b", 850000)])
    forged_later = _make_multi_height_ots(signed, [(b"b", 850000), (b"bad", 850005)])
    pending_ots = make_pending_ots_proof(signed)

    # Known authoritative headers match `multi_valid`'s 850000 and 850005 merkle roots,
    # while 849999 and the tampered 850005 branch do NOT match.
    headers = {850000: valid_roots[850000], 850005: valid_roots[850005], 849999: b"\x00" * 32}

    if backend_kind == "native":
        backend = NativeOtsBackend(verifier=_MappingVerifier(headers))
    else:
        _install_simulated_cli_ots(monkeypatch, headers)
        backend = CliOtsBackend("ots")

    # 1. Malformed/empty/non-SHA256 headers and root-digest mismatches fail closed.
    sha1_ots = OTS_HEADER_MAGIC + b"\x01\x02" + (b"\x00" * 32)
    truncated_ots = OTS_V1_SHA256_PREFIX + (b"\x00" * 31)
    for bad in (b"", sha1_ots, truncated_ots):
        with pytest.raises(VerificationError):
            backend.inspect_structure(bad, expected_signed_sha256=expected_sha)
        with pytest.raises(VerificationError):
            backend.verify_strict(signed, bad)

    with pytest.raises(VerificationError, match="root digest"):
        backend.inspect_structure(multi_valid, expected_signed_sha256=b"\x11" * 32)
    with pytest.raises(VerificationError):
        backend.verify_strict(b"different-signed-bytes", multi_valid)

    # 2. Pending-only receipt raises PendingOtsError in both inspect and verify_strict.
    with pytest.raises(PendingOtsError):
        backend.inspect_structure(pending_ots, expected_signed_sha256=expected_sha)
    with pytest.raises(PendingOtsError):
        backend.verify_strict(signed, pending_ots)

    # 3. Valid multi-branch proof returns the earliest Bitcoin block height.
    assert backend.inspect_structure(multi_valid, expected_signed_sha256=expected_sha) == OtsResult(
        block_height=850000
    )
    strict_res = backend.verify_strict(signed, multi_valid)
    assert strict_res.block_height == 850000
    if backend_kind == "native":
        assert strict_res.block_time == 1700850000
    else:
        assert strict_res.block_time is None

    # 4. Both backends reject a forged earlier height (anti-backdating invariant).
    with pytest.raises(VerificationError):
        backend.verify_strict(signed, forged_earlier)

    # 5. Documented scope difference on a forged LATER branch (> earliest verified block):
    #    native verifies every Bitcoin branch; cli stops at upstream `ots verify`'s earliest hit.
    if backend_kind == "native":
        with pytest.raises(VerificationError, match="merkle root mismatch"):
            backend.verify_strict(signed, forged_later)
    else:
        assert backend.verify_strict(signed, forged_later).block_height == 850000
