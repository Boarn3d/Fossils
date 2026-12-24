"""Unit tests for fossils.ots CLI backend (`ots info`, `stamp`, `upgrade`, `verify`)."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import (
    BITCOIN_ATTESTATION_TAG,
    OTS_HEADER_MAGIC,
    OTS_OP_SHA256,
    commit_file,
    encode_varuint,
    git,
    make_fake_ots_proof,
    make_pending_ots_proof,
)

from fossils.cli import main
from fossils.dirhash import digest_hex, format_h1, hash_tree
from fossils.git import FossilsError, VerificationError, commit_tree, find_repo, resolve_ref
from fossils.ots import CliOtsBackend, OtsResult, PendingOtsError
from fossils.records import (
    RECORDS_REF,
    ProofMaterials,
    RecordsMap,
    _build_records_tree,
    commit_admitted_proof,
    compute_proof_id,
    merge_records_commits,
    normalize_snapshot_tree,
    write_proof_tree,
)
from fossils.signing import derive_public_key, public_key_fingerprint, sign_digest


def _info_stdout(signed_bytes: bytes, *heights: int, include_pending: bool = False) -> bytes:
    digest_hex = hashlib.sha256(signed_bytes).hexdigest()
    lines = [f"File sha256 hash: {digest_hex}", "Timestamp:"]
    if include_pending:
        lines.append(" pending verify PendingAttestation('https://calendar.example')")
    for h in heights:
        lines.append(f" verify BitcoinBlockHeaderAttestation({h})")
    return ("\n".join(lines) + "\n").encode("utf-8")


def test_cli_ots_backend_inspect_structure_via_ots_info(monkeypatch: pytest.MonkeyPatch) -> None:
    signed = b"h1:digest\n-----BEGIN SSH SIGNATURE-----\n"
    expected_sha256 = hashlib.sha256(signed).digest()
    fake_ots = make_fake_ots_proof(signed, block_height=850000)

    # Multiple Bitcoin attestations -> picks minimum block height.
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **_k: subprocess.CompletedProcess(
            cmd, 0, _info_stdout(signed, 850010, 849999, 850020, include_pending=True), b""
        ),
    )
    backend = CliOtsBackend("ots")
    assert backend.inspect_structure(fake_ots, expected_signed_sha256=expected_sha256) == OtsResult(
        849999
    )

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

    # Empty bytes rejected without running subprocess.
    with pytest.raises(VerificationError, match="empty OTS proof"):
        backend.inspect_structure(b"")


def test_cli_ots_backend_verify_strict_args_and_parsing(monkeypatch: pytest.MonkeyPatch) -> None:
    signed = b"signed-material"
    valid_ots = make_fake_ots_proof(signed, block_height=820000)
    calls: list[tuple[list[str], dict[str, str] | None, Path | None]] = []

    def _fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        env = kwargs.get("env")
        cwd = kwargs.get("cwd")
        calls.append((cmd, env if isinstance(env, dict) else None, cwd if isinstance(cwd, Path) else None))
        if "verify" in cmd:
            return subprocess.CompletedProcess(
                args=cmd,
                returncode=0,
                stdout=b"",
                stderr=(
                    b"Success! Bitcoin block 820005 attests existence as of 2024-01-01\n"
                    b"Success! Bitcoin block 820000 attests existence as of 2024-01-01\n"
                ),
            )
        if cmd[1] == "info":
            return subprocess.CompletedProcess(
                args=cmd,
                returncode=0,
                stdout=_info_stdout(signed, 820005, 820000),
                stderr=b"",
            )
        raise AssertionError(f"unexpected cmd: {cmd}")

    monkeypatch.setattr(subprocess, "run", _fake_run)
    backend = CliOtsBackend("/usr/local/bin/ots")
    result = backend.verify_strict(signed, valid_ots)
    assert result == OtsResult(block_height=820000)
    # Runs `ots verify` followed by `ots info` on the exact same temp file.
    assert len(calls) == 2
    cmd, env, cwd = calls[0]
    assert cmd[0] == "/usr/local/bin/ots"
    assert "--no-cache" not in cmd
    assert "--no-default-whitelist" in cmd
    assert "verify" in cmd
    assert env is not None and cwd is not None
    assert env["XDG_CACHE_HOME"] == str(cwd / "cache")
    assert env.get("HOME") == os.environ.get("HOME")

    info_cmd, _info_env, info_cwd = calls[1]
    assert info_cmd == ["/usr/local/bin/ots", "info", cmd[-1]]
    assert info_cwd == cwd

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


def test_cli_ots_backend_verify_strict_rejects_unverified_bitcoin_forks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    signed = b"signed-material-fork-check"
    forked_ots = make_fake_ots_proof(
        signed, block_height=850000, extra_heights=(1,), include_pending=True
    )
    backend = CliOtsBackend("ots")

    # Forked receipt: block 850000 verifies, but sibling block 1 fails -> MUST reject!
    def _fake_run_forked(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[bytes]:
        if "verify" in cmd:
            return subprocess.CompletedProcess(
                cmd,
                0,
                b"",
                (
                    b"Success! Bitcoin block 850000 attests existence as of 2024-07-01\n"
                    b"Failed! BitcoinBlockHeaderAttestation(1)\n"
                ),
            )
        if cmd[1] == "info":
            return subprocess.CompletedProcess(
                cmd,
                0,
                _info_stdout(signed, 850000, 1, include_pending=True),
                b"",
            )
        raise AssertionError(f"unexpected cmd: {cmd}")

    monkeypatch.setattr(subprocess, "run", _fake_run_forked)
    with pytest.raises(VerificationError, match="unverified Bitcoin block attestation.*1"):
        backend.verify_strict(signed, forked_ots)

    # Multiple verified Bitcoin branches (including duplicate heights) + PendingAttestation -> allowed.
    multi_valid_ots = make_fake_ots_proof(
        signed, block_height=850000, extra_heights=(850000, 850005), include_pending=True
    )

    def _fake_run_multi_valid(
        cmd: list[str], **_kwargs: object
    ) -> subprocess.CompletedProcess[bytes]:
        if "verify" in cmd:
            return subprocess.CompletedProcess(
                cmd,
                0,
                b"",
                (
                    b"Success! Bitcoin block 850005 attests existence as of 2024-07-01\n"
                    b"Success! Bitcoin block 850000 attests existence as of 2024-07-01\n"
                    b"Pending confirmation in Bitcoin blockchain\n"
                ),
            )
        if cmd[1] == "info":
            return subprocess.CompletedProcess(
                cmd,
                0,
                _info_stdout(signed, 850000, 850000, 850005, include_pending=True),
                b"",
            )
        raise AssertionError(f"unexpected cmd: {cmd}")

    monkeypatch.setattr(subprocess, "run", _fake_run_multi_valid)
    assert backend.verify_strict(signed, multi_valid_ots) == OtsResult(block_height=850000)

    # If `ots info` reports no Bitcoin attestations despite `ots verify` claiming success -> reject.
    def _fake_run_empty_info(
        cmd: list[str], **_kwargs: object
    ) -> subprocess.CompletedProcess[bytes]:
        if "verify" in cmd:
            return subprocess.CompletedProcess(
                cmd,
                0,
                b"",
                b"Success! Bitcoin block 850000 attests existence as of 2024-07-01\n",
            )
        if cmd[1] == "info":
            return subprocess.CompletedProcess(
                cmd,
                0,
                _info_stdout(signed, include_pending=True),
                b"",
            )
        raise AssertionError(f"unexpected cmd: {cmd}")

    monkeypatch.setattr(subprocess, "run", _fake_run_empty_info)
    with pytest.raises(VerificationError, match="did not report any Bitcoin block attestation"):
        backend.verify_strict(signed, forked_ots)


def test_end_to_end_rejects_forked_ots_and_export_keeps_genuine_block(
    tmp_git_repo: Path,
    tmp_path: Path,
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """End-to-end CLI/records regression: forked OTS rejected by stamp --update & merge_records_commits."""
    commit_oid = commit_file(tmp_git_repo, "work.txt", b"authentic work\n", "v1")
    repo = find_repo(tmp_git_repo)

    raw_digest = hash_tree(repo, commit_oid)
    digest_h1 = format_h1(raw_digest)
    h_hex = digest_hex(raw_digest)
    author_pub = derive_public_key(ssh_ed25519_key)
    trusted_fps = frozenset({public_key_fingerprint(author_pub)})

    # 1. Admit a genuine block 800000 proof for HEAD.
    genuine_sig = sign_digest(digest_h1, ssh_ed25519_key)
    genuine_ots = make_fake_ots_proof(digest_h1 + genuine_sig, block_height=800000)
    genuine_materials = ProofMaterials(digest_h1, author_pub, genuine_sig, genuine_ots)
    genuine_pid = compute_proof_id(genuine_materials)
    commit_admitted_proof(
        repo,
        commit_oid=commit_oid,
        materials=genuine_materials,
        h_hex=h_hex,
        proof_id=genuine_pid,
        block_height=800000,
    )
    local_records_oid = resolve_ref(repo, RECORDS_REF)
    assert local_records_oid is not None

    # 2. Prepare a forked receipt with a valid block 850000 branch + forged block 1 branch.
    forked_sig = sign_digest(digest_h1, ssh_ed25519_key)
    forked_signed = digest_h1 + forked_sig
    forked_ots = make_fake_ots_proof(
        forked_signed, block_height=850000, extra_heights=(1,), include_pending=True
    )
    forked_materials = ProofMaterials(digest_h1, author_pub, forked_sig, forked_ots)
    forked_pid = compute_proof_id(forked_materials)
    assert forked_pid != genuine_pid

    # Build a fake `ots` executable that serves `upgrade`, `info`, and `verify` for real CliOtsBackend.
    forked_ots_file = tmp_path / "forked_upgraded.ots"
    forked_ots_file.write_bytes(forked_ots)

    genuine_info_text = _info_stdout(digest_h1 + genuine_sig, 800000).decode("utf-8")
    forked_info_text = _info_stdout(forked_signed, 850000, 1, include_pending=True).decode("utf-8")
    fake_ots_bin = tmp_path / "fake-ots"
    fake_ots_bin.write_text(
        f"#!{sys.executable}\n"
        "import pathlib, sys\n"
        f"GENUINE_OTS = {genuine_ots!r}\n"
        f"FORKED_OTS = {forked_ots!r}\n"
        f"GENUINE_INFO = {genuine_info_text!r}\n"
        f"FORKED_INFO = {forked_info_text!r}\n"
        "args = [a for a in sys.argv[1:] if a != '--no-default-whitelist']\n"
        "sub = args[0]\n"
        "if sub == 'upgrade':\n"
        f"    pathlib.Path(args[1]).write_bytes(pathlib.Path({str(forked_ots_file)!r}).read_bytes())\n"
        "    sys.exit(0)\n"
        "if sub == 'info':\n"
        "    data = pathlib.Path(args[1]).read_bytes()\n"
        "    if data == GENUINE_OTS:\n"
        "        sys.stdout.write(GENUINE_INFO)\n"
        "        sys.exit(0)\n"
        "    if data == FORKED_OTS:\n"
        "        sys.stdout.write(FORKED_INFO)\n"
        "        sys.exit(0)\n"
        "    sys.stderr.write('unknown ots file\\n')\n"
        "    sys.exit(1)\n"
        "if sub == 'verify':\n"
        "    ots_path = args[-1]\n"
        "    data = pathlib.Path(ots_path).read_bytes()\n"
        "    if data == GENUINE_OTS:\n"
        "        sys.stderr.write('Success! Bitcoin block 800000 attests existence as of 2023-07-24\\n')\n"
        "        sys.exit(0)\n"
        "    if data == FORKED_OTS:\n"
        "        sys.stderr.write('Success! Bitcoin block 850000 attests existence as of 2024-07-01\\n')\n"
        "        sys.stderr.write('Failed! BitcoinBlockHeaderAttestation(1)\\n')\n"
        "        sys.exit(0)\n"
        "    sys.stderr.write('unknown ots file\\n')\n"
        "    sys.exit(1)\n"
        "sys.exit(2)\n",
        encoding="utf-8",
    )
    fake_ots_bin.chmod(fake_ots_bin.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    git(tmp_git_repo, "config", "--local", "fossils.signingKey", str(ssh_ed25519_key))
    git(tmp_git_repo, "config", "--local", "fossils.otsBin", str(fake_ots_bin))

    # 3. Stage a pending request that upgrades to the forked receipt, and run `fossils stamp --update`.
    req_id = f"{h_hex[:16]}-forked01"
    pending_dir = repo.common_dir / "fossils" / "pending" / req_id
    pending_dir.mkdir(parents=True, exist_ok=True)
    (pending_dir / "meta.json").write_text(
        json.dumps({"request_id": req_id, "commit_oid": commit_oid, "digest_hex": h_hex}),
        encoding="utf-8",
    )
    (pending_dir / "digest.h1").write_bytes(digest_h1)
    (pending_dir / "author.pub").write_bytes(author_pub)
    (pending_dir / "work.sig").write_bytes(forked_sig)
    (pending_dir / "signed.ots").write_bytes(make_pending_ots_proof(forked_signed))

    monkeypatch.chdir(tmp_git_repo)
    assert main(["stamp", "--update"]) == 0
    stamp_out = capsys.readouterr().out
    assert "unverified Bitcoin block attestation" in stamp_out
    assert "admitted:" not in stamp_out
    # Records ref must not have advanced with the poisoned proof.
    assert resolve_ref(repo, RECORDS_REF) == local_records_oid

    # 4. `merge_records_commits(..., strict_ots=True)` must also reject a remote records commit with the fork.
    snap_oid = normalize_snapshot_tree(repo, commit_oid)
    poisoned_rmap = RecordsMap(
        snapshots={h_hex: snap_oid},
        proofs={
            h_hex: {
                genuine_pid: write_proof_tree(repo, genuine_materials),
                forked_pid: write_proof_tree(repo, forked_materials),
            }
        },
    )
    remote_records_oid = commit_tree(
        repo,
        _build_records_tree(repo, poisoned_rmap),
        [local_records_oid],
        "remote: poisoned forked proof",
    )
    with pytest.raises(VerificationError, match="unverified Bitcoin block attestation.*1"):
        merge_records_commits(
            repo,
            local_records_oid,
            remote_records_oid,
            trusted_fps=trusted_fps,
            ots_backend=CliOtsBackend(str(fake_ots_bin)),
            strict_ots=True,
        )

    # 5. `fossils export HEAD` selects the genuine block 800000 proof and reports `block 800000`.
    export_dir = tmp_path / "exported"
    assert main(["export", "HEAD", str(export_dir)]) == 0
    export_out = capsys.readouterr().out
    assert f"proof {genuine_pid}" in export_out
    assert "block 800000" in export_out


def test_cli_ots_backend_stamp_and_upgrade(monkeypatch: pytest.MonkeyPatch) -> None:
    signed = b"signed-for-cli"
    pending_bytes = make_pending_ots_proof(signed)
    upgraded_bytes = make_fake_ots_proof(signed, block_height=810000)

    def _fake_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[bytes]:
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
    assert backend.upgrade(pending_bytes) == (upgraded_bytes, True)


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
    leaf = b"\x00" + BITCOIN_ATTESTATION_TAG + encode_varuint(3) + encode_varuint(800001)
    bad_ots = (
        OTS_HEADER_MAGIC
        + encode_varuint(1)
        + bytes([OTS_OP_SHA256])
        + expected_sha256
        + bytes([0xFF, OTS_OP_SHA256])
        + leaf
        + bytes([OTS_OP_SHA256])
        + leaf
    )
    with pytest.raises(VerificationError):
        backend.inspect_structure(bad_ots, expected_signed_sha256=expected_sha256)
