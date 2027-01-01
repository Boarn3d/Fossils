"""End-to-end integration tests for stamp, offline export, verify, and standalone VERIFY.md."""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import (
    FakeOtsBackend,
    admit_commit_for_test,
    admit_proof_for_test,
    git as _git,
    make_fake_ots_proof,
    run_verify_md_merkle_script,
    write_config,
)

from fossils.cli import main
from fossils.config import Config
from fossils.merkle import digest_hex, format_merkle_v1, merkle_from_tree
from fossils.export import (
    _copy_and_verify_file,
    export_proof,
    export_proof_from_dir,
    verify_proof_dir,
)
from fossils.git import ConfigError, FossilsError, Repo, TreeEntry, VerificationError
from fossils.ots import OtsResult
from fossils.records import RECORDS_REF, ProofMaterials, RecordsCommit
from fossils.signing import (
    derive_public_key,
    public_key_fingerprint,
    sign_digest,
    trusted_fingerprint_set,
)
from fossils.stamp import stamp, update_pending


def test_full_lifecycle_stamp_amend_offline_export_and_two_stage_verify(
    tmp_git_repo: Path,
    tmp_path: Path,
    ssh_ed25519_key: Path,
) -> None:
    write_config(tmp_git_repo, signing_key=ssh_ed25519_key)

    # Commit v1 with regular files and an executable 100755 script.
    (tmp_git_repo / "a.md").write_bytes(b"A\n")
    (tmp_git_repo / "b.md").write_bytes(b"B")
    (tmp_git_repo / "bin").mkdir()
    script = tmp_git_repo / "bin" / "run.sh"
    script.write_bytes(b"#!/bin/sh\necho ok\n")
    _git(tmp_git_repo, "add", "-A")
    _git(tmp_git_repo, "update-index", "--chmod=+x", "bin/run.sh")
    _git(tmp_git_repo, "commit", "-m", "v1")
    v1_oid = _git(tmp_git_repo, "rev-parse", "HEAD")

    repo = Repo.open(tmp_git_repo)
    cfg = Config.from_repo(repo)
    v1_raw = merkle_from_tree(repo, v1_oid).root
    v1_hex = digest_hex(v1_raw)

    # Step 1: Stamp v1 (pending).
    backend = FakeOtsBackend(block_height=820000, confirmed=False)
    rep1 = stamp(repo, cfg, ots_backend=backend)
    assert rep1.status == "created"
    assert rep1.request_id is not None

    # Step 2: Amend history on main, replacing files completely.
    (tmp_git_repo / "a.md").write_bytes(b"COMPLETELY DIFFERENT\n")
    (tmp_git_repo / "b.md").unlink()
    _git(tmp_git_repo, "add", "-A")
    _git(tmp_git_repo, "commit", "--amend", "-m", "rewritten v2")
    assert _git(tmp_git_repo, "rev-parse", "HEAD") != v1_oid

    # Step 3: Upgrade & strictly admit v1 via stamp --update.
    backend.confirmed = True
    rep2 = update_pending(repo, cfg, ots_backend=backend)
    assert len(rep2.admitted) == 1
    admitted = rep2.admitted[0]
    admitted_h, pid_later, admitted_height = (
        admitted.digest_hex,
        admitted.proof_id,
        admitted.block_height,
    )
    assert admitted.commit_oid == v1_oid
    assert admitted_h == v1_hex
    assert admitted_height == 820000

    # Also admit an earlier-block second proof for the SAME v1 content to test selection.
    trusted = trusted_fingerprint_set(repo, cfg)
    d_bytes = format_merkle_v1(v1_raw)
    pub = derive_public_key(ssh_ed25519_key)
    sig = sign_digest(d_bytes, ssh_ed25519_key)
    earlier_ots = make_fake_ots_proof(d_bytes + sig, block_height=810000)
    _, pid_earlier, _ = admit_proof_for_test(
        repo,
        commit_oid=v1_oid,
        materials=ProofMaterials(d_bytes, pub, sig, earlier_ots),
        trusted_fps=trusted,
        ots_backend=backend,
    )

    # Step 4: Offline export (explicitly simulate NO Bitcoin node!) by 8-char merkle-v1 hex prefix.
    offline_backend = FakeOtsBackend(no_bitcoin_node=True)
    export_dir_m1 = tmp_path / "export_m1"
    res_m1 = export_proof(
        repo,
        cfg,
        version=v1_hex[:8],
        dest=export_dir_m1,
        ots_backend=offline_backend,
    )
    assert res_m1.digest_hex == v1_hex
    assert res_m1.proof_id == pid_earlier  # default picks earliest Bitcoin block height
    assert res_m1.block_height == 810000
    assert res_m1.file_count == 3
    assert res_m1.total_files == 3
    assert res_m1.selective is False
    assert offline_backend.verify_strict_calls == 0
    assert offline_backend.inspect_structure_calls >= 2
    assert (export_dir_m1 / "work" / "a.md").read_bytes() == b"A\n"
    assert (export_dir_m1 / "work" / "b.md").read_bytes() == b"B"
    assert (export_dir_m1 / "work" / "bin" / "run.sh").read_bytes() == b"#!/bin/sh\necho ok\n"
    assert (export_dir_m1 / "VERIFY.md").is_file()
    assert not (export_dir_m1 / "proof" / "inclusion.json").exists()

    # Export into an existing empty directory using full 64-char hex digest also selects earliest proof.
    export_dir_empty = tmp_path / "export_empty"
    export_dir_empty.mkdir()
    res_empty = export_proof(
        repo,
        cfg,
        version=v1_hex,
        dest=export_dir_empty,
        ots_backend=offline_backend,
    )
    assert res_empty.proof_id == pid_earlier
    assert res_empty.block_height == 810000
    assert pid_later != pid_earlier

    # Simulate Windows PermissionError when replacing an existing empty directory.
    export_dir_win = tmp_path / "export_empty_win"
    export_dir_win.mkdir()
    orig_replace = Path.replace
    raised_once = False

    def _win_style_replace(self: Path, target: Path) -> Path:
        nonlocal raised_once
        if not raised_once and target == export_dir_win.resolve() and target.is_dir():
            raised_once = True
            raise PermissionError("simulated WinError 5 replacing existing directory")
        return orig_replace(self, target)

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(Path, "replace", _win_style_replace)
        res_win = export_proof(
            repo,
            cfg,
            version=v1_hex,
            dest=export_dir_win,
            ots_backend=offline_backend,
        )
    assert raised_once is True
    assert res_win.proof_id == pid_earlier
    assert (export_dir_win / "proof" / "digest.merkle-v1").is_file()

    # If the retry replace also fails, the pre-existing empty destination dir must be restored.
    export_dir_restore = tmp_path / "export_empty_restore"
    export_dir_restore.mkdir()

    def _always_fail_replace(self: Path, target: Path) -> Path:
        if target == export_dir_restore.resolve():
            raise PermissionError("simulated persistent ACL failure")
        return orig_replace(self, target)

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(Path, "replace", _always_fail_replace)
        with pytest.raises(ConfigError):
            export_proof(
                repo,
                cfg,
                version=v1_hex,
                dest=export_dir_restore,
                ots_backend=offline_backend,
            )
    assert export_dir_restore.is_dir() and not any(export_dir_restore.iterdir())

    # Exporting into non-empty directory must fail with ConfigError.
    with pytest.raises(ConfigError):
        export_proof(
            repo,
            cfg,
            version=v1_hex[:8],
            dest=export_dir_m1,
            ots_backend=offline_backend,
        )

    # Step 5: Two-stage verification (proof-only, then proof + work).
    verify_backend = FakeOtsBackend()
    vr1 = verify_proof_dir(export_dir_m1 / "proof", ots_backend=verify_backend)
    assert vr1.digest_hex == v1_hex
    assert vr1.proof_id == pid_earlier
    assert vr1.block_height == 810000
    assert vr1.work_verified is False
    assert vr1.author_fingerprint == public_key_fingerprint(pub)

    vr2 = verify_proof_dir(
        export_dir_m1 / "proof",
        work_dir=export_dir_m1 / "work",
        trusted_fps=trusted,
        ots_backend=verify_backend,
    )
    assert vr2.work_verified is True
    assert vr2.work_mode == "full"
    assert vr2.verified_files == 3

    # Step 6: 1-byte tamper in work, digest.merkle-v1, author.pub, work.sig, or signed.ots must fail!
    # 6a. Tamper work file
    work_a = export_dir_m1 / "work" / "a.md"
    orig_a = work_a.read_bytes()
    work_a.write_bytes(b"X\n")
    with pytest.raises(VerificationError, match="mismatch"):
        verify_proof_dir(
            export_dir_m1 / "proof",
            work_dir=export_dir_m1 / "work",
            ots_backend=verify_backend,
        )
    work_a.write_bytes(orig_a)

    # 6b. Tamper each of the 4 proof files by 1 byte
    for fname in ("digest.merkle-v1", "author.pub", "work.sig", "signed.ots"):
        fpath = export_dir_m1 / "proof" / fname
        orig = fpath.read_bytes()
        idx = len(orig) // 2
        fpath.write_bytes(orig[:idx] + bytes([orig[idx] ^ 0x01]) + orig[idx + 1 :])
        with pytest.raises(VerificationError):
            verify_proof_dir(export_dir_m1 / "proof", ots_backend=verify_backend)
        fpath.write_bytes(orig)


def test_independent_verification_from_exported_verify_md(
    tmp_git_repo: Path,
    tmp_path: Path,
    ssh_ed25519_key: Path,
) -> None:
    """Execute the standalone commands from exported VERIFY.md without importing fossils."""
    write_config(tmp_git_repo, signing_key=ssh_ed25519_key)
    (tmp_git_repo / "a.md").write_bytes(b"A\n")
    (tmp_git_repo / "b.md").write_bytes(b"B")
    _git(tmp_git_repo, "add", "-A")
    _git(tmp_git_repo, "commit", "-m", "vector")

    repo = Repo.open(tmp_git_repo)
    cfg = Config.from_repo(repo)
    backend = FakeOtsBackend(block_height=830000, confirmed=True)
    stamp(repo, cfg, ots_backend=backend)
    update_pending(repo, cfg, ots_backend=backend)
    assert repo.resolve_ref(RECORDS_REF) is not None

    export_dir = tmp_path / "standalone_delivery"
    head_oid = repo.resolve_commit("HEAD")
    assert head_oid is not None
    export_proof(
        repo,
        cfg,
        version=head_oid[:8],
        dest=export_dir,
        ots_backend=FakeOtsBackend(no_bitcoin_node=True),
    )

    verify_md = (export_dir / "VERIFY.md").read_text(encoding="utf-8")
    sh_blocks = re.findall(r"```sh\n(.*?)```", verify_md, flags=re.DOTALL)
    assert len(sh_blocks) == 2

    # Run block 1 (format check + ssh-keygen -lf + ssh-keygen -Y verify + build `signed`) on POSIX,
    # stripping the final `ots verify signed.ots` line since `ots` binary is optional in sandbox.
    if sys.platform != "win32":
        block1_lines = [
            line for line in sh_blocks[0].splitlines() if not line.strip().startswith("ots verify")
        ]
        clean_env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}

        proc1 = subprocess.run(
            ["sh", "-eu"],
            cwd=export_dir,
            input=("\n".join(block1_lines) + "\n").encode("utf-8"),
            env=clean_env,
            capture_output=True,
            check=False,
        )
        assert proc1.returncode == 0, (proc1.stdout, proc1.stderr)
        assert b'Good "fossils-v2" signature' in proc1.stdout + proc1.stderr

        # Verify the assembled `signed` file matches the OTS proof root SHA-256.
        signed_bytes = (export_dir / "signed").read_bytes()
        ots_bytes = (export_dir / "signed.ots").read_bytes()
        assert hashlib.sha256(signed_bytes).digest() in ots_bytes

    # Run block 2 (standalone Python Merkle script checking work/ vs proof/digest.merkle-v1).
    proc2 = run_verify_md_merkle_script(export_dir)
    assert proc2.returncode == 0, (proc2.stdout, proc2.stderr)
    assert b"Full snapshot (2 files) matches signed Merkle root (merkle-v1)." in proc2.stdout


def test_cli_stamp_export_verify_and_arg_validation(
    tmp_git_repo: Path,
    tmp_path: Path,
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    write_config(tmp_git_repo, signing_key=ssh_ed25519_key)
    (tmp_git_repo / "a.md").write_bytes(b"A\n")
    (tmp_git_repo / "b.md").write_bytes(b"B")
    _git(tmp_git_repo, "add", "-A")
    _git(tmp_git_repo, "commit", "-m", "v1")

    backend = FakeOtsBackend(block_height=840000, confirmed=False)
    monkeypatch.setattr("fossils.stamp.build_ots_backend", lambda *_a, **_k: backend)
    monkeypatch.setattr("fossils.export.build_ots_backend", lambda *_a, **_k: backend)
    monkeypatch.setattr("fossils.cli.build_ots_backend", lambda *_a, **_k: backend)

    monkeypatch.chdir(tmp_git_repo)

    # Mutual exclusion: stamp --update <commit> -> exit 2.
    assert main(["stamp", "HEAD", "--update"]) == 2
    capsys.readouterr()

    # stamp -> creates pending and prints commit prefix, signer fingerprint, and next-step hint.
    expected_fp = public_key_fingerprint(derive_public_key(ssh_ed25519_key))
    head_oid = _git(tmp_git_repo, "rev-parse", "HEAD")
    assert main(["stamp"]) == 0
    stamp_out = capsys.readouterr().out
    assert "pending created:" in stamp_out
    assert f"commit {head_oid[:8]}" in stamp_out
    assert f"signer: {expected_fp}" in stamp_out
    assert "not uploaded by epush" in stamp_out
    assert "fossils stamp --update" in stamp_out

    # re-stamping while pending reuses the pending receipt with the same commit/next-step context.
    assert main(["stamp"]) == 0
    reused_out = capsys.readouterr().out
    assert "already pending:" in reused_out
    assert f"commit {head_oid[:8]}" in reused_out
    assert "fossils stamp --update" in reused_out

    # confirm + stamp --update -> admits.
    backend.confirmed = True
    assert main(["stamp", "--update"]) == 0
    assert "admitted:" in capsys.readouterr().out

    # export via CLI (using 8-char commit hash).
    out_dir = tmp_path / "cli_export"
    assert main(["export", head_oid[:8], str(out_dir)]) == 0
    assert "exported merkle-v1/" in capsys.readouterr().out

    # Mutual exclusion: verify <proof> <work> --work <work> -> exit 2.
    rc = main(["verify", str(out_dir / "proof"), str(out_dir / "work"), "--work", str(out_dir)])
    assert rc == 2
    capsys.readouterr()

    # verify OUTSIDE any Git repository succeeds cleanly!
    outside = tmp_path / "outside"
    outside.mkdir()
    monkeypatch.chdir(outside)
    assert main(["verify", str(out_dir / "proof"), "--work", str(out_dir / "work")]) == 0
    out = capsys.readouterr().out
    assert "block 840000" in out
    assert "work:        verified (full snapshot, 2 files)" in out

    # When the backend reports a block header timestamp, CLI labels it explicitly as `header time`.
    orig_verify = backend.verify_strict
    monkeypatch.setattr(
        backend,
        "verify_strict",
        lambda signed, ots: OtsResult(
            block_height=orig_verify(signed, ots).block_height,
            block_time=1713571767,
            verified_by="stub",
        ),
    )
    assert main(["verify", str(out_dir / "proof")]) == 0
    out_ts = capsys.readouterr().out
    assert "bitcoin:     block 840000 (header time 2024-04-20T00:09:27Z, verified via stub)" in out_ts
    monkeypatch.setattr(backend, "verify_strict", orig_verify)

    # verify INSIDE a repo with a broken config.toml must fail loudly (exit 2), not silently ignore!
    monkeypatch.chdir(tmp_git_repo)
    Config.path_for(Repo.open(tmp_git_repo)).write_text('[keys]\nsign_key = "typo"\n', encoding="utf-8")
    assert main(["verify", str(out_dir / "proof")]) == 2
    assert "unknown config key" in capsys.readouterr().err

    # verify_proof_dir rejects symlink proof file and oversized digest.merkle-v1 (>64 bytes).
    bad_proof = tmp_path / "bad_proof"
    bad_proof.mkdir()
    for fname in ("author.pub", "work.sig", "signed.ots"):
        (bad_proof / fname).write_bytes((out_dir / "proof" / fname).read_bytes())
    try:
        (bad_proof / "digest.merkle-v1").symlink_to(out_dir / "proof" / "digest.merkle-v1")
    except OSError:
        pass
    else:
        with pytest.raises(VerificationError, match="symlink"):
            verify_proof_dir(bad_proof, ots_backend=backend)
        (bad_proof / "digest.merkle-v1").unlink()
    (bad_proof / "digest.merkle-v1").write_bytes(b"A" * 200)
    with pytest.raises(VerificationError, match="exceeds maximum"):
        verify_proof_dir(bad_proof, ots_backend=backend)
    # Named pipe (FIFO) in proof directory must fail immediately without blocking.
    if hasattr(os, "mkfifo"):
        (bad_proof / "digest.merkle-v1").unlink()
        os.mkfifo(bad_proof / "digest.merkle-v1")
        with pytest.raises(VerificationError, match="regular file"):
            verify_proof_dir(bad_proof, ots_backend=backend)


def test_cli_stamp_update_rejects_oversized_ots_upgrade_from_shim(
    tmp_git_repo: Path,
    tmp_path: Path,
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """An OTS shim returning a 1048577-byte signed.ots on upgrade must fail without admission."""
    from conftest import make_python_shim

    shim = make_python_shim(
        tmp_path,
        "fake-ots",
        (
            "import hashlib, pathlib, sys\n"
            "HDR = b'\\x00OpenTimestamps\\x00\\x00Proof\\x00\\xbf\\x89\\xe2\\xe8\\x84\\xe8\\x92\\x94\\x01\\x08'\n"
            "PENDING_ATT = b'\\x00\\x83\\xdf\\xe3\\r.\\xf9\\x0c\\x8e\\x14\\x13https://cal.example'\n"
            "cmd, path = sys.argv[1], pathlib.Path(sys.argv[2])\n"
            "if cmd == 'stamp':\n"
            "    root = hashlib.sha256(path.read_bytes()).digest()\n"
            "    path.with_name(path.name + '.ots').write_bytes(HDR + root + PENDING_ATT)\n"
            "elif cmd == 'upgrade':\n"
            "    prefix = path.read_bytes()[:65]\n"
            "    path.write_bytes(prefix + b'\\x00' * (1024 * 1024 + 1 - len(prefix)))\n"
            "else:\n"
            "    sys.exit(2)\n"
        ),
    )

    write_config(
        tmp_git_repo, signing_key=ssh_ed25519_key, ots_backend="cli", ots_bin=str(shim)
    )
    (tmp_git_repo / "work.txt").write_bytes(b"hello\n")
    _git(tmp_git_repo, "add", "work.txt")
    _git(tmp_git_repo, "commit", "-m", "v1")

    monkeypatch.chdir(tmp_git_repo)
    assert main(["stamp"]) == 0
    assert "pending created:" in capsys.readouterr().out

    assert main(["stamp", "--update"]) == 0
    out = capsys.readouterr()
    assert "upgrade deferred" in out.out
    assert "exceeds maximum allowed" in out.out
    assert "admitted:" not in out.out

    assert main(["stamp", "--update", "--strict"]) == 3
    capsys.readouterr()

    repo = Repo.open(tmp_git_repo)
    assert repo.resolve_ref(RECORDS_REF) is None
    pending_dirs = list((repo.common_dir / "fossils" / "pending").iterdir())
    assert len(pending_dirs) == 1


def test_cli_stamp_update_strict_exit_codes_and_precedence(
    tmp_git_repo: Path,
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """`stamp --update --strict` distinguishes admitted (0), pending (5), I/O (1), and verify (3)."""

    class _PerReceiptBackend(FakeOtsBackend):
        def __init__(self) -> None:
            super().__init__(block_height=840001, confirmed=False)
            self.actions: dict[bytes, str] = {}

        def upgrade(self, ots_bytes: bytes) -> bytes:
            action = self.actions.get(ots_bytes, "pending")
            if action == "network":
                raise FossilsError("simulated calendar timeout")
            if action == "verify":
                raise VerificationError("simulated corrupt calendar response")
            if action == "confirm":
                signed = self._pending_to_signed[ots_bytes]
                return make_fake_ots_proof(signed, block_height=self.block_height)
            return ots_bytes

    write_config(tmp_git_repo, signing_key=ssh_ed25519_key)
    backend = _PerReceiptBackend()
    monkeypatch.setattr("fossils.stamp.build_ots_backend", lambda *_a, **_k: backend)
    monkeypatch.chdir(tmp_git_repo)

    # `--strict` requires `--update`, and an empty queue exits 0.
    assert main(["stamp", "--strict"]) == 2
    capsys.readouterr()
    assert main(["stamp", "--update", "--strict"]) == 0
    assert "no pending requests" in capsys.readouterr().out

    # Create 4 independent pending receipts across 4 commits.
    repo = Repo.open(tmp_git_repo)
    pending_root = repo.common_dir / "fossils" / "pending"
    receipts: list[tuple[Path, bytes]] = []
    for idx in range(4):
        (tmp_git_repo / "work.txt").write_bytes(f"draft-{idx}\n".encode())
        _git(tmp_git_repo, "add", "work.txt")
        _git(tmp_git_repo, "commit", "-m", f"v{idx}")
        before = {p.name for p in pending_root.iterdir()} if pending_root.is_dir() else set()
        assert main(["stamp"]) == 0
        capsys.readouterr()
        req_dir = next(p for p in pending_root.iterdir() if p.name not in before)
        receipts.append((req_dir, (req_dir / "signed.ots").read_bytes()))

    # Pure pending wait: default exits 0, strict exits 5.
    assert main(["stamp", "--update"]) == 0
    capsys.readouterr()
    assert main(["stamp", "--update", "--strict"]) == 5
    capsys.readouterr()

    # Mixed batch: 1 confirm + 1 pending + 1 network error + 1 verify error -> admits healthy item, exits 3.
    backend.actions[receipts[0][1]] = "confirm"
    backend.actions[receipts[1][1]] = "pending"
    backend.actions[receipts[2][1]] = "network"
    backend.actions[receipts[3][1]] = "verify"
    assert main(["stamp", "--update", "--strict"]) == 3
    out = capsys.readouterr().out
    assert "admitted:" in out
    assert not receipts[0][0].exists()
    assert len(RecordsCommit.load(repo, RECORDS_REF).proofs) == 1

    # Once verify error is confirmed, network error (1) takes precedence over pending (5); default stays 0.
    backend.actions[receipts[3][1]] = "confirm"
    assert main(["stamp", "--update"]) == 0
    capsys.readouterr()
    assert main(["stamp", "--update", "--strict"]) == 1
    capsys.readouterr()
    assert len(RecordsCommit.load(repo, RECORDS_REF).proofs) == 2

    # Resolve network error into confirm while 1 item still waits -> exits 5, no duplicate admissions.
    backend.actions[receipts[2][1]] = "confirm"
    assert main(["stamp", "--update", "--strict"]) == 5
    capsys.readouterr()
    assert len(RecordsCommit.load(repo, RECORDS_REF).proofs) == 3

    # Confirm final item -> exits 0 and queue is empty; re-running stays 0 without duplicating proofs.
    backend.actions[receipts[1][1]] = "confirm"
    assert main(["stamp", "--update", "--strict"]) == 0
    capsys.readouterr()
    assert list(pending_root.iterdir()) == []
    assert len(RecordsCommit.load(repo, RECORDS_REF).proofs) == 4
    assert main(["stamp", "--update", "--strict"]) == 0
    capsys.readouterr()


def test_cli_stamp_update_aligned_output_omits_empty_sections(
    tmp_git_repo: Path,
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """`stamp --update` prints aligned commit summaries for admitted/pending and hides 0-count sections."""

    class _PerReceiptBackend(FakeOtsBackend):
        def __init__(self) -> None:
            super().__init__(block_height=840100, confirmed=False)
            self.actions: dict[bytes, str] = {}

        def upgrade(self, ots_bytes: bytes) -> bytes:
            action = self.actions.get(ots_bytes, "pending")
            if action == "network":
                raise FossilsError("calendar timeout")
            if action == "confirm":
                return make_fake_ots_proof(self._pending_to_signed[ots_bytes], block_height=self.block_height)
            return ots_bytes

    write_config(tmp_git_repo, signing_key=ssh_ed25519_key)
    backend = _PerReceiptBackend()
    monkeypatch.setattr("fossils.stamp.build_ots_backend", lambda *_a, **_k: backend)
    monkeypatch.chdir(tmp_git_repo)

    repo = Repo.open(tmp_git_repo)
    pending_root = repo.common_dir / "fossils" / "pending"
    commits: list[str] = []
    ots_blobs: list[bytes] = []
    for idx, msg in enumerate(("first release", "second draft", "third draft")):
        (tmp_git_repo / "work.txt").write_bytes(f"body-{idx}\n".encode())
        _git(tmp_git_repo, "add", "work.txt")
        _git(tmp_git_repo, "commit", "-m", msg)
        oid = _git(tmp_git_repo, "rev-parse", "HEAD")
        if idx == 0:
            _git(tmp_git_repo, "tag", "v1.0", oid)
        commits.append(oid)
        before = {p.name for p in pending_root.iterdir()} if pending_root.is_dir() else set()
        assert main(["stamp"]) == 0
        capsys.readouterr()
        req_dir = next(p for p in pending_root.iterdir() if p.name not in before)
        ots_blobs.append((req_dir / "signed.ots").read_bytes())

    # 1. All waiting: no `admitted:` section, header carries `(waiting for Bitcoin)`.
    assert main(["stamp", "--update"]) == 0
    out_wait = capsys.readouterr().out
    assert "admitted:" not in out_wait
    assert "pending: 3 (waiting for Bitcoin)" in out_wait
    assert f"[{commits[0][:8]}] (v1.0)  first release" in out_wait
    assert f"[{commits[1][:8]}]  second draft" in out_wait
    assert "next:" not in out_wait

    # 2. Mixed: 1 admitted + 1 waiting + 1 deferred error.
    backend.actions[ots_blobs[0]] = "confirm"
    backend.actions[ots_blobs[2]] = "network"
    assert main(["stamp", "--update"]) == 0
    out_mixed = capsys.readouterr().out
    assert "admitted: 1\n" in out_mixed
    assert f"[{commits[0][:8]}] (v1.0)  first release  (block 840100, proof " in out_mixed
    assert "pending: 2\n" in out_mixed
    assert f"[{commits[1][:8]}]  second draft  (waiting for Bitcoin)" in out_mixed
    assert f"[{commits[2][:8]}]  third draft  (upgrade deferred: calendar timeout)" in out_mixed
    assert "warning:" not in out_mixed
    assert "next:" not in out_mixed

    # 3. Remaining 2 confirm: `pending:` section omitted completely.
    backend.actions[ots_blobs[1]] = "confirm"
    backend.actions[ots_blobs[2]] = "confirm"
    assert main(["stamp", "--update"]) == 0
    out_done = capsys.readouterr().out
    assert "admitted: 2\n" in out_done
    assert "pending:" not in out_done
    assert f"[{commits[1][:8]}]  second draft  (block 840100, proof " in out_done
    assert f"[{commits[2][:8]}]  third draft  (block 840100, proof " in out_done
    assert "next:" not in out_done


def test_selective_disclosure_repo_and_standalone_dir_and_verify_md(
    tmp_git_repo: Path,
    tmp_path: Path,
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Selective `--only` export works from repo and standalone plain dir, and passes VERIFY.md."""
    write_config(tmp_git_repo, signing_key=ssh_ed25519_key)
    snapshot_files = {
        "README.md": b"book overview\n",
        "chapters/ch01.md": b"Chapter 1 secret draft\n",
        "chapters/ch02.md": b"Chapter 2 private draft\n",
        "chapters/ch03.md": b"Chapter 3 unpublished\n",
        "figures/fig1.png": b"\x89PNG-fig1-bytes",
        "notes/private.txt": b"do not disclose\n",
    }
    for rel, data in snapshot_files.items():
        p = tmp_git_repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    _git(tmp_git_repo, "add", "-A")
    _git(tmp_git_repo, "commit", "-m", "manuscript v1")

    repo = Repo.open(tmp_git_repo)
    cfg = Config.from_repo(repo)
    backend = FakeOtsBackend(block_height=860000, confirmed=True)
    stamp(repo, cfg, ots_backend=backend)
    update_pending(repo, cfg, ots_backend=backend)

    # 1. Repo selective export: 1 file + 1 directory -> 2 of 6 files disclosed, zero others leaked.
    head_oid = repo.resolve_commit("HEAD")
    assert head_oid is not None
    sel_dir = tmp_path / "selective_repo"
    res_sel = export_proof(
        repo,
        cfg,
        version=head_oid[:8],
        dest=sel_dir,
        only=["chapters/ch01.md", "figures/"],
        ots_backend=FakeOtsBackend(no_bitcoin_node=True),
    )
    assert res_sel.selective is True
    assert res_sel.file_count == 2
    assert res_sel.total_files == 6
    assert (sel_dir / "proof" / "inclusion.json").is_file()
    exported_work_files = sorted(
        p.relative_to(sel_dir / "work").as_posix()
        for p in (sel_dir / "work").rglob("*")
        if p.is_file()
    )
    assert exported_work_files == ["chapters/ch01.md", "figures/fig1.png"]
    # Undisclosed filenames must NOT appear anywhere in inclusion.json!
    inc_text = (sel_dir / "proof" / "inclusion.json").read_text(encoding="utf-8")
    for hidden in ("ch02.md", "ch03.md", "private.txt", "README.md"):
        assert hidden not in inc_text

    # Verify selective directory succeeds.
    vr_sel = verify_proof_dir(sel_dir / "proof", work_dir=sel_dir / "work", ots_backend=backend)
    assert vr_sel.work_verified is True
    assert vr_sel.work_mode == "selective"
    assert vr_sel.verified_files == 2
    assert vr_sel.total_files == 6

    # Standalone VERIFY.md script verifies the selective disclosure package without fossils!
    proc = run_verify_md_merkle_script(sel_dir)
    assert proc.returncode == 0, (proc.stdout, proc.stderr)
    assert b"Verified 2 of 6 files against Merkle root (merkle-v1)." in proc.stdout

    # 2. Full export first, then carve out a DIFFERENT single-file selective package completely
    #    standalone (outside any Git repo) from the plain unencrypted directory + 4 proof files!
    full_dir = tmp_path / "full_archive"
    export_proof(
        repo, cfg, version=head_oid[:8], dest=full_dir, ots_backend=FakeOtsBackend(no_bitcoin_node=True)
    )
    outside = tmp_path / "no_git_here"
    outside.mkdir()
    monkeypatch.chdir(outside)
    monkeypatch.setattr("fossils.cli.build_ots_backend", lambda *_a, **_k: backend)

    single_dir = tmp_path / "standalone_single"
    rc_exp = main(
        [
            "export",
            "--work",
            str(full_dir / "work"),
            "--proof",
            str(full_dir / "proof"),
            str(single_dir),
            "--only",
            "chapters/ch02.md",
        ]
    )
    assert rc_exp == 0
    assert "selective 1 of 6 files" in capsys.readouterr().out

    # Verify via CLI: both directory form AND standalone single-file convenience form!
    assert main(["verify", str(single_dir / "proof"), str(single_dir / "work")]) == 0
    assert "verified (selective disclosure, 1 of 6 files)" in capsys.readouterr().out

    standalone_copy = tmp_path / "emailed_ch02.md"
    standalone_copy.write_bytes(snapshot_files["chapters/ch02.md"])
    assert main(["verify", str(single_dir / "proof"), str(standalone_copy)]) == 0
    assert (
        "verified (selective disclosure, 1 of 6 files: chapters/ch02.md)"
        in capsys.readouterr().out
    )

    # Multi-file inclusion proof must reject passing a single file instead of a directory.
    with pytest.raises(VerificationError, match="covers 2 files"):
        verify_proof_dir(sel_dir / "proof", work_dir=standalone_copy, ots_backend=backend)

    # 3. Fail-closed negative checks on selective disclosure & CLI guards.
    # 3a. Extra unverified smuggled file in work/ must fail.
    smuggled = sel_dir / "work" / "extra.txt"
    smuggled.write_bytes(b"unverified")
    with pytest.raises(VerificationError, match="unexpected unverified file"):
        verify_proof_dir(sel_dir / "proof", work_dir=sel_dir / "work", ots_backend=backend)
    smuggled.unlink()

    # 3b. Missing disclosed file in work/ must fail.
    ch1_path = sel_dir / "work" / "chapters" / "ch01.md"
    orig_ch1 = ch1_path.read_bytes()
    ch1_path.unlink()
    with pytest.raises(VerificationError, match="missing disclosed file"):
        verify_proof_dir(sel_dir / "proof", work_dir=sel_dir / "work", ots_backend=backend)

    # 3c. 1-byte tamper in disclosed file must fail.
    ch1_path.write_bytes(b"Chapter 1 TAMPERED!\n")
    with pytest.raises(VerificationError, match="Merkle inclusion proof mismatch"):
        verify_proof_dir(sel_dir / "proof", work_dir=sel_dir / "work", ots_backend=backend)
    ch1_path.write_bytes(orig_ch1)

    # 3d. Corrupt inclusion.json must fail EVEN on proof-only verify (work_dir=None).
    inc_path = sel_dir / "proof" / "inclusion.json"
    orig_inc = inc_path.read_bytes()
    inc_path.write_bytes(b"{corrupt")
    with pytest.raises(VerificationError, match="invalid inclusion.json"):
        verify_proof_dir(sel_dir / "proof", ots_backend=backend)
    inc_path.write_bytes(orig_inc)

    # 3e. Unmatched --only selector and mismatched CLI --work/--proof flags fail closed (exit 2).
    with pytest.raises(ConfigError, match="matched no files"):
        export_proof_from_dir(
            work_dir=full_dir / "work",
            proof_dir=full_dir / "proof",
            dest=tmp_path / "never_created",
            only=["no/such/file.md"],
            ots_backend=backend,
        )
    assert main(["export", "--work", str(full_dir / "work"), str(tmp_path / "x")]) == 2
    capsys.readouterr()

    # 4. Standalone full export (no --only) verifies cleanly; 1-byte source mismatch fails closed.
    standalone_full = tmp_path / "standalone_full"
    res_sfull = export_proof_from_dir(
        work_dir=full_dir / "work",
        proof_dir=full_dir / "proof",
        dest=standalone_full,
        ots_backend=FakeOtsBackend(no_bitcoin_node=True),
    )
    assert res_sfull.selective is False
    assert res_sfull.file_count == 6
    assert not (standalone_full / "proof" / "inclusion.json").exists()
    vr_sfull = verify_proof_dir(
        standalone_full / "proof",
        work_dir=standalone_full / "work",
        ots_backend=backend,
    )
    assert vr_sfull.work_verified is True
    assert vr_sfull.work_mode == "full"

    # Tamper 1 byte in standalone work_dir -> export_proof_from_dir fails closed before creating dest.
    tampered_readme = full_dir / "work" / "README.md"
    orig_readme = tampered_readme.read_bytes()
    tampered_readme.write_bytes(b"TAMPERED\n")
    with pytest.raises(VerificationError, match="work directory digest mismatch"):
        export_proof_from_dir(
            work_dir=full_dir / "work",
            proof_dir=full_dir / "proof",
            dest=tmp_path / "should_not_exist",
            ots_backend=backend,
        )
    assert not (tmp_path / "should_not_exist").exists()
    tampered_readme.write_bytes(orig_readme)

    # Standalone CLI export inside a repo with broken config.toml must fail loudly (exit 2).
    monkeypatch.chdir(tmp_git_repo)
    Config.path_for(Repo.open(tmp_git_repo)).write_text(
        '[keys]\nsign_key = "typo"\n', encoding="utf-8"
    )
    assert (
        main(
            [
                "export",
                "--work",
                str(full_dir / "work"),
                "--proof",
                str(full_dir / "proof"),
                str(tmp_path / "broken_cfg_export"),
            ]
        )
        == 2
    )
    assert "unknown config key" in capsys.readouterr().err


def test_copy_and_verify_file_rejects_fifo_without_creating_dest(tmp_path: Path) -> None:
    fifo_path = tmp_path / "pipe"
    try:
        os.mkfifo(fifo_path)
    except (AttributeError, OSError):
        pytest.skip("FIFO creation unsupported on this filesystem")

    dst_path = tmp_path / "nested" / "out.txt"
    with pytest.raises(VerificationError, match="non-regular"):
        _copy_and_verify_file(fifo_path, dst_path, b"pipe", b"\x00" * 32)

    assert not dst_path.exists()
    assert not dst_path.parent.exists()


def test_stamp_deduplicates_per_signer_allowing_key_rotation_and_cosigning(
    tmp_git_repo: Path,
    tmp_path: Path,
    ssh_ed25519_key: Path,
) -> None:
    """Rotating to a new signing key allows re-stamping the same snapshot while same-key remains idempotent."""
    key_b = tmp_path / "id_ed25519_b"
    subprocess.run(
        ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key_b), "-C", "b@host", "-q"],
        check=True,
        capture_output=True,
    )
    fp_a = public_key_fingerprint(derive_public_key(ssh_ed25519_key))
    fp_b = public_key_fingerprint(derive_public_key(key_b))

    (tmp_git_repo / "paper.md").write_bytes(b"Unchanged paper\n")
    _git(tmp_git_repo, "add", "paper.md")
    _git(tmp_git_repo, "commit", "-m", "v1")

    repo = Repo.open(tmp_git_repo)
    backend = FakeOtsBackend(block_height=895000, confirmed=False)

    # 1. Stamp with key A (pending -> same-key A reuses pending -> confirm -> same-key A reuses formal proof).
    write_config(tmp_git_repo, signing_key=ssh_ed25519_key)
    r_a1 = stamp(repo, Config.from_repo(repo), ots_backend=backend)
    assert r_a1.status == "created"
    assert r_a1.request_id is not None
    r_a_dup = stamp(repo, Config.from_repo(repo), ots_backend=backend)
    assert r_a_dup.status == "already_pending"
    assert r_a_dup.request_id == r_a1.request_id

    backend.confirmed = True
    r_a_admit = update_pending(repo, Config.from_repo(repo), ots_backend=backend)
    assert len(r_a_admit.admitted) == 1
    m_hex = r_a_admit.admitted[0].digest_hex
    pid_a = r_a_admit.admitted[0].proof_id

    r_a_reuse = stamp(repo, Config.from_repo(repo), ots_backend=backend)
    assert r_a_reuse.status == "already_stamped"
    assert r_a_reuse.digest_hex == m_hex
    assert r_a_reuse.request_id is None

    # 2. Switch active signing_key to key B (keeping A trusted) -> creates a new proof for the SAME snapshot!
    backend.confirmed = False
    backend.block_height = 895100
    write_config(tmp_git_repo, signing_key=key_b, trusted_fingerprints=[fp_a])
    r_b1 = stamp(repo, Config.from_repo(repo), ots_backend=backend)
    assert r_b1.status == "created"
    assert r_b1.request_id is not None

    # Same-key B reuses its own pending request, then admits alongside A's proof.
    r_b_dup = stamp(repo, Config.from_repo(repo), ots_backend=backend)
    assert r_b_dup.status == "already_pending"
    assert r_b_dup.request_id == r_b1.request_id

    backend.confirmed = True
    r_b_admit = update_pending(repo, Config.from_repo(repo), ots_backend=backend)
    assert len(r_b_admit.admitted) == 1
    pid_b = r_b_admit.admitted[0].proof_id
    assert pid_b != pid_a

    # Both proofs now coexist under proofs/merkle-v1/<M>/, and key B is now idempotent too.
    records_oid = repo.resolve_ref(RECORDS_REF)
    assert records_oid is not None
    proof_dirs = {e.path.decode("ascii") for e in repo.ls_tree(f"{records_oid}:proofs/merkle-v1/{m_hex}")}
    assert proof_dirs == {pid_a, pid_b}
    r_b_reuse = stamp(repo, Config.from_repo(repo), ots_backend=backend)
    assert r_b_reuse.status == "already_stamped"
    assert r_b_reuse.digest_hex == m_hex
    assert fp_a != fp_b


def test_cli_verify_require_signer_enforces_expected_fingerprint(
    tmp_git_repo: Path,
    tmp_path: Path,
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    write_config(tmp_git_repo, signing_key=ssh_ed25519_key)
    (tmp_git_repo / "doc.md").write_bytes(b"signed content\n")
    _git(tmp_git_repo, "add", "doc.md")
    _git(tmp_git_repo, "commit", "-m", "v1")

    repo = Repo.open(tmp_git_repo)
    backend = FakeOtsBackend(block_height=896000, confirmed=True)
    cfg = Config.from_repo(repo)
    stamp(repo, cfg, ots_backend=backend)
    update_pending(repo, cfg, ots_backend=backend)

    exported = tmp_path / "exported"
    head_oid = repo.resolve_commit("HEAD")
    assert head_oid is not None
    export_proof(repo, cfg, version=head_oid[:8], dest=exported, ots_backend=backend)
    author_fp = public_key_fingerprint(derive_public_key(ssh_ed25519_key))

    monkeypatch.setattr("fossils.cli.build_ots_backend", lambda _cfg=None: backend)
    monkeypatch.chdir(tmp_path)

    # Matching fingerprint succeeds (exit 0); mismatched fails closed (exit 3); empty fails config (exit 2).
    assert (
        main(["verify", str(exported / "proof"), str(exported / "work"), "--require-signer", author_fp])
        == 0
    )
    assert f"author key:  {author_fp}" in capsys.readouterr().out

    wrong_fp = "SHA256:0000000000000000000000000000000000000000000"
    assert (
        main(["verify", str(exported / "proof"), str(exported / "work"), "--require-signer", wrong_fp])
        == 3
    )
    assert "untrusted author public key fingerprint" in capsys.readouterr().err

    assert main(["verify", str(exported / "proof"), "--require-signer", "  "]) == 2
    capsys.readouterr()


def test_export_signer_selects_requested_proof_for_multi_signer_snapshot(
    tmp_git_repo: Path,
    tmp_path: Path,
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """When a snapshot has proofs from multiple signers, default export picks earliest and --signer picks a specific signer."""
    key_b = tmp_path / "id_ed25519_b"
    subprocess.run(
        ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key_b), "-C", "b@host", "-q"],
        check=True,
        capture_output=True,
    )
    fp_a = public_key_fingerprint(derive_public_key(ssh_ed25519_key))
    fp_b = public_key_fingerprint(derive_public_key(key_b))

    (tmp_git_repo / "paper.md").write_bytes(b"Shared paper\n")
    (tmp_git_repo / "notes.md").write_bytes(b"Private notes\n")
    _git(tmp_git_repo, "add", "paper.md", "notes.md")
    _git(tmp_git_repo, "commit", "-m", "v1")

    repo = Repo.open(tmp_git_repo)
    backend = FakeOtsBackend(block_height=897000, confirmed=True)
    write_config(tmp_git_repo, signing_key=ssh_ed25519_key)
    stamp(repo, Config.from_repo(repo), ots_backend=backend)
    r_a = update_pending(repo, Config.from_repo(repo), ots_backend=backend)
    pid_a = r_a.admitted[0].proof_id

    backend.block_height = 897010
    write_config(tmp_git_repo, signing_key=key_b, trusted_fingerprints=[fp_a])
    stamp(repo, Config.from_repo(repo), ots_backend=backend)
    r_b = update_pending(repo, Config.from_repo(repo), ots_backend=backend)
    pid_b = r_b.admitted[0].proof_id
    assert pid_a != pid_b

    cfg = Config.from_repo(repo)
    head_oid = repo.resolve_commit("HEAD")
    assert head_oid is not None
    # Default export selects earliest proof (key A, height 897000).
    out_default = tmp_path / "out_default"
    res_default = export_proof(repo, cfg, version=head_oid[:8], dest=out_default, ots_backend=backend)
    assert res_default.proof_id == pid_a
    vr_default = verify_proof_dir(
        out_default / "proof",
        work_dir=out_default / "work",
        trusted_fps=frozenset({fp_a}),
        ots_backend=backend,
    )
    assert vr_default.author_fingerprint == fp_a

    # CLI --signer selects key B's proof for both full and selective (--only) exports.
    monkeypatch.setattr("fossils.cli.build_ots_backend", lambda _cfg=None: backend)
    monkeypatch.setattr("fossils.export.build_ots_backend", lambda _cfg=None: backend)
    monkeypatch.chdir(tmp_git_repo)

    out_b = tmp_path / "out_b"
    assert main(["export", head_oid[:8], str(out_b), "--signer", fp_b, "--only", "paper.md"]) == 0
    assert pid_b in capsys.readouterr().out
    assert main(["verify", str(out_b / "proof"), str(out_b / "work"), "--require-signer", fp_b]) == 0
    assert f"author key:  {fp_b}" in capsys.readouterr().out

    # Unknown signer fails closed (exit 3) and lists available signers.
    unknown_fp = "SHA256:0000000000000000000000000000000000000000000"
    assert main(["export", head_oid[:8], str(tmp_path / "out_missing"), "--signer", unknown_fp]) == 3
    err = capsys.readouterr().err
    assert fp_a in err and fp_b in err

    # Blank --signer or --signer combined with --work/--proof fails config validation (exit 2).
    assert main(["export", head_oid[:8], str(tmp_path / "out_blank"), "--signer", "  "]) == 2
    capsys.readouterr()
    assert (
        main(
            [
                "export",
                "--work",
                str(out_default / "work"),
                "--proof",
                str(out_default / "proof"),
                str(tmp_path / "out_bad_combo"),
                "--signer",
                fp_b,
            ]
        )
        == 2
    )
    assert "cannot be combined" in capsys.readouterr().err


def test_verify_and_standalone_verify_md_conformance_matrix(
    tmp_git_repo: Path,
    tmp_path: Path,
    ssh_ed25519_key: Path,
) -> None:
    """Main `verify_proof_dir` and standalone `VERIFY.md` script must agree on all positive & adversarial cases."""
    import base64
    import json
    import shutil
    import sys

    from fossils.templates import VERIFY_MD

    sh_blocks = re.findall(r"```sh\n(.*?)```", VERIFY_MD, flags=re.DOTALL)
    assert len(sh_blocks) == 2
    proof_fmt_py = sh_blocks[0].split("<<'PYTHON'\n", 1)[1].rsplit("\nPYTHON", 1)[0]
    verify_py = sh_blocks[1].split("<<'PYTHON'\n", 1)[1].rsplit("\nPYTHON", 1)[0]
    clean_env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}

    def _run_standalone(bundle_dir: Path, script: str = verify_py) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(
            [sys.executable, "-c", script],
            cwd=bundle_dir,
            env=clean_env,
            capture_output=True,
            check=False,
        )

    write_config(tmp_git_repo, signing_key=ssh_ed25519_key)
    repo = Repo.open(tmp_git_repo)
    cfg = Config.from_repo(repo)
    backend = FakeOtsBackend(block_height=898000, confirmed=True)

    # 1. Positive conformance matrix: empty snapshot (0 files), 1 file, 5-file full, 5-file selective.
    _git(tmp_git_repo, "commit", "--allow-empty", "-m", "empty")
    c_empty = _git(tmp_git_repo, "rev-parse", "HEAD")

    (tmp_git_repo / "solo.txt").write_bytes(b"only one\n")
    _git(tmp_git_repo, "add", "-A")
    _git(tmp_git_repo, "commit", "-m", "one")
    c_one = _git(tmp_git_repo, "rev-parse", "HEAD")

    (tmp_git_repo / "chapters").mkdir()
    (tmp_git_repo / "chapters" / "ch01.md").write_bytes(b"ch1\n")
    (tmp_git_repo / "chapters" / "ch02.md").write_bytes(b"ch2\n")
    (tmp_git_repo / "img").mkdir()
    (tmp_git_repo / "img" / "a.bin").write_bytes(b"\x00\x01\x02")
    (tmp_git_repo / "z.txt").write_bytes(b"")
    _git(tmp_git_repo, "add", "-A")
    _git(tmp_git_repo, "commit", "-m", "five")
    c_five = _git(tmp_git_repo, "rev-parse", "HEAD")

    for rev in (c_empty, c_one, c_five):
        stamp(repo, cfg, target=rev, ots_backend=backend)
    update_pending(repo, cfg, ots_backend=backend)

    pos_bundles: list[tuple[str, Path, list[str] | None, str]] = [
        ("empty", tmp_path / "pos_empty", None, c_empty),
        ("one", tmp_path / "pos_one", None, c_one),
        ("five_full", tmp_path / "pos_five_full", None, c_five),
        ("five_sel_one", tmp_path / "pos_sel_one", ["chapters/ch01.md"], c_five),
        ("five_sel_multi", tmp_path / "pos_sel_multi", ["chapters/", "z.txt"], c_five),
    ]
    for label, dest, only_sel, rev in pos_bundles:
        export_proof(repo, cfg, version=rev, dest=dest, only=only_sel, ots_backend=backend)
        vr = verify_proof_dir(dest / "proof", work_dir=dest / "work", ots_backend=backend)
        assert vr.work_verified is True, label
        proc = _run_standalone(dest)
        assert proc.returncode == 0, (label, proc.stdout, proc.stderr)
        fmt_proc = _run_standalone(dest, proof_fmt_py)
        assert fmt_proc.returncode == 0, (label, fmt_proc.stdout, fmt_proc.stderr)

    # 2. Adversarial conformance matrix: both verifiers must reject every single case.
    base_full = tmp_path / "pos_five_full"
    base_sel = tmp_path / "pos_sel_multi"
    lfs_stub = (
        b"version https://git-lfs.github.com/spec/v1\n"
        b"oid sha256:" + b"a" * 64 + b"\n"
        b"size 42\n"
    )

    def _mutate_inc(bundle: Path, fn) -> None:
        inc_p = bundle / "proof" / "inclusion.json"
        obj = json.loads(inc_p.read_text(encoding="utf-8"))
        fn(obj)
        inc_p.write_text(json.dumps(obj), encoding="utf-8")

    def _mutate_noncanonical_b64(bundle: Path) -> None:
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        digest_p = bundle / "proof" / "digest.merkle-v1"
        raw = digest_p.read_bytes()
        b64 = raw[len(b"merkle-v1:") : -1].decode("ascii")
        # Flip one unused padding bit in the 43rd base64 char: decodes identically, yet non-canonical.
        mutated_char = alphabet[alphabet.index(b64[42]) + 1]
        mutated = b"merkle-v1:" + (b64[:42] + mutated_char + "=").encode("ascii") + b"\n"
        assert base64.b64decode(mutated[10:-1], validate=True) == base64.b64decode(
            raw[10:-1], validate=True
        )
        digest_p.write_bytes(mutated)

    adversarial_cases: list[tuple[str, Path, object]] = [
        (
            "full_tampered_byte",
            base_full,
            lambda d: (d / "work" / "solo.txt").write_bytes(b"only ONE\n"),
        ),
        (
            "full_extra_file",
            base_full,
            lambda d: (d / "work" / "extra.txt").write_bytes(b"x"),
        ),
        (
            "full_symlink_in_work",
            base_full,
            lambda d: (d / "work" / "link.txt").symlink_to(d / "work" / "solo.txt"),
        ),
        (
            "full_lfs_pointer_in_work",
            base_full,
            lambda d: (d / "work" / "solo.txt").write_bytes(lfs_stub),
        ),
        (
            "full_dotgit_component",
            base_full,
            lambda d: ((d / "work" / ".git").mkdir(), (d / "work" / ".git" / "x").write_bytes(b"1")),
        ),
        (
            "full_windows_reserved_name",
            base_full,
            lambda d: (d / "work" / "CON.txt").write_bytes(b"bad"),
        ),
        (
            "full_casefold_collision",
            base_full,
            lambda d: (d / "work" / "SOLO.TXT").write_bytes(b"dup"),
        ),
        (
            "full_malformed_digest",
            base_full,
            lambda d: (d / "proof" / "digest.merkle-v1").write_bytes(b"merkle-v1:bad\n"),
        ),
        (
            "full_crlf_digest",
            base_full,
            lambda d: (d / "proof" / "digest.merkle-v1").write_bytes(
                (d / "proof" / "digest.merkle-v1").read_bytes().replace(b"\n", b"\r\n")
            ),
        ),
        (
            "full_noncanonical_base64_digest",
            base_full,
            _mutate_noncanonical_b64,
        ),
        (
            "sel_empty_files_list_and_empty_work",
            base_sel,
            lambda d: (
                shutil.rmtree(d / "work"),
                (d / "work").mkdir(),
                _mutate_inc(d, lambda o: o.__setitem__("files", [])),
            ),
        ),
        (
            "sel_bool_tree_size",
            base_sel,
            lambda d: _mutate_inc(d, lambda o: o.__setitem__("tree_size", True)),
        ),
        (
            "sel_bool_index",
            base_sel,
            lambda d: _mutate_inc(d, lambda o: o["files"][0].__setitem__("index", True)),
        ),
        (
            "sel_zero_tree_size",
            base_sel,
            lambda d: _mutate_inc(d, lambda o: o.__setitem__("tree_size", 0)),
        ),
        (
            "sel_duplicate_index",
            base_sel,
            lambda d: _mutate_inc(
                d, lambda o: o["files"][1].__setitem__("index", o["files"][0]["index"])
            ),
        ),
        (
            "sel_extra_top_level_key",
            base_sel,
            lambda d: _mutate_inc(d, lambda o: o.__setitem__("extra", 1)),
        ),
        (
            "sel_extra_entry_key",
            base_sel,
            lambda d: _mutate_inc(d, lambda o: o["files"][0].__setitem__("extra", 1)),
        ),
        (
            "sel_uppercase_audit_hex",
            base_sel,
            lambda d: _mutate_inc(
                d,
                lambda o: o["files"][0].__setitem__(
                    "audit_path", [h.upper() for h in o["files"][0]["audit_path"]]
                ),
            ),
        ),
        (
            "sel_wrong_format",
            base_sel,
            lambda d: _mutate_inc(d, lambda o: o.__setitem__("format", "fossils-inclusion-v1")),
        ),
        (
            "sel_mismatched_digest",
            base_sel,
            lambda d: _mutate_inc(
                d, lambda o: o.__setitem__("digest", "merkle-v1:" + "A" * 43 + "=")
            ),
        ),
        (
            "sel_inclusion_symlink",
            base_sel,
            lambda d: (
                (d / "proof" / "inc_real.json").write_bytes(
                    (d / "proof" / "inclusion.json").read_bytes()
                ),
                (d / "proof" / "inclusion.json").unlink(),
                (d / "proof" / "inclusion.json").symlink_to(d / "proof" / "inc_real.json"),
            ),
        ),
        (
            "sel_tampered_disclosed_file",
            base_sel,
            lambda d: (d / "work" / "chapters" / "ch01.md").write_bytes(b"CH1!\n"),
        ),
        (
            "sel_extra_work_file",
            base_sel,
            lambda d: (d / "work" / "unverified.txt").write_bytes(b"sneak"),
        ),
    ]

    for idx, (label, src, mutate) in enumerate(adversarial_cases):
        if sys.platform == "win32" and label == "full_windows_reserved_name":
            continue
        case_dir = tmp_path / f"adv_{idx}_{label}"
        shutil.copytree(src, case_dir)
        try:
            mutate(case_dir)
        except OSError:
            if sys.platform == "win32" and "symlink" in label:
                continue
            raise

        with pytest.raises(VerificationError) as exc_info:
            verify_proof_dir(case_dir / "proof", work_dir=case_dir / "work", ots_backend=backend)
        proc = _run_standalone(case_dir)
        assert proc.returncode != 0, (
            f"standalone VERIFY.md unexpectedly ACCEPTED adversarial case {label!r}: "
            f"{proc.stdout!r} {proc.stderr!r}"
        )
        if label in ("full_malformed_digest", "full_crlf_digest", "full_noncanonical_base64_digest"):
            fmt_proc = _run_standalone(case_dir, proof_fmt_py)
            assert fmt_proc.returncode != 0, (
                f"standalone VERIFY.md Section 2 unexpectedly ACCEPTED {label!r}: "
                f"{fmt_proc.stdout!r} {fmt_proc.stderr!r}"
            )
            if label == "full_crlf_digest":
                assert "CRLF" in str(exc_info.value)
                assert b"CRLF" in proc.stderr
                assert b"CRLF" in fmt_proc.stderr


def test_mixed_lf_crlf_binary_without_gitattributes_under_autocrlf_sync_and_export(
    tmp_git_repo: Path,
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
    ssh_ed25519_key: Path,
) -> None:
    """Without `.gitattributes`, mixed LF/CRLF/binary files survive `epull --strict` under `core.autocrlf=true`,
    `fossils export` restores exact committed bytes, manual CRLF copies fail closed in both verifiers,
    and later CRLF commits remain distinct from earlier LF snapshots.
    """
    from fossils.sync import epull, epush

    _recipient, age_id = age_keypair
    lf_bytes = b"alpha\nbeta\n"
    crlf_bytes = b"row1\r\nrow2\r\n"
    bin_bytes = b"\x89PNG\r\n\x1a\n\x00\x01\r\nend"

    # Device A (no .gitattributes): commit LF text, intentional CRLF text, and binary with CRLF + 0x1A.
    write_config(
        tmp_git_repo,
        signing_key=ssh_ed25519_key,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[age_id],
    )
    (tmp_git_repo / "lf.txt").write_bytes(lf_bytes)
    (tmp_git_repo / "intentional_crlf.txt").write_bytes(crlf_bytes)
    (tmp_git_repo / "blob.bin").write_bytes(bin_bytes)
    _git(tmp_git_repo, "add", "-A")
    _git(tmp_git_repo, "commit", "-m", "v1 mixed lf crlf binary")
    c1 = _git(tmp_git_repo, "rev-parse", "HEAD")

    repo_a = Repo.open(tmp_git_repo)
    cfg_a = Config.from_repo(repo_a)
    backend = FakeOtsBackend(block_height=899000, confirmed=True)
    stamp(repo_a, cfg_a, ots_backend=backend)
    rep1 = update_pending(repo_a, cfg_a, ots_backend=backend)
    m1_hex = rep1.admitted[0].digest_hex
    epush(repo_a, cfg_a)

    # Device B has NO .gitattributes and simulates Git for Windows default `core.autocrlf=true`.
    dev_b = tmp_path / "dev_b_autocrlf"
    dev_b.mkdir()
    _git(dev_b, "init", "-b", "main")
    _git(dev_b, "config", "core.autocrlf", "true")
    _git(dev_b, "config", "core.longpaths", "true")
    _git(dev_b, "config", "user.name", "Author")
    _git(dev_b, "config", "user.email", "author@example.com")
    write_config(
        dev_b,
        signing_key=ssh_ed25519_key,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[age_id],
    )
    repo_b = Repo.open(dev_b)
    cfg_b = Config.from_repo(repo_b)
    pull_res = epull(repo_b, cfg_b, strict=True, ots_backend=backend)
    assert pull_res.work_status == "checked_out"

    # Git rewrote text `lf.txt` to CRLF in the worktree, while leaving binary `blob.bin` intact.
    assert (dev_b / "lf.txt").read_bytes() == b"alpha\r\nbeta\r\n"
    assert (dev_b / "blob.bin").read_bytes() == bin_bytes

    # Full and selective `fossils export` on Device B still recover exact committed bytes.
    full_out = tmp_path / "exported_full"
    export_proof(repo_b, cfg_b, version=c1[:8], dest=full_out, ots_backend=backend)
    assert (full_out / "work" / "lf.txt").read_bytes() == lf_bytes
    assert (full_out / "work" / "intentional_crlf.txt").read_bytes() == crlf_bytes
    assert (full_out / "work" / "blob.bin").read_bytes() == bin_bytes
    assert verify_proof_dir(full_out / "proof", work_dir=full_out / "work", ots_backend=backend).work_verified
    assert run_verify_md_merkle_script(full_out).returncode == 0

    sel_out = tmp_path / "exported_sel"
    export_proof(repo_b, cfg_b, version=m1_hex[:8], dest=sel_out, only=["lf.txt"], ots_backend=backend)
    assert (sel_out / "work" / "lf.txt").read_bytes() == lf_bytes
    assert verify_proof_dir(sel_out / "proof", work_dir=sel_out / "work", ots_backend=backend).work_verified
    assert run_verify_md_merkle_script(sel_out).returncode == 0

    # Replacing `lf.txt` with the CRLF worktree copy fails closed in BOTH verifiers (full & selective).
    (full_out / "work" / "lf.txt").write_bytes((dev_b / "lf.txt").read_bytes())
    with pytest.raises(VerificationError, match="digest mismatch"):
        verify_proof_dir(full_out / "proof", work_dir=full_out / "work", ots_backend=backend)
    assert run_verify_md_merkle_script(full_out).returncode != 0

    (sel_out / "work" / "lf.txt").write_bytes((dev_b / "lf.txt").read_bytes())
    with pytest.raises(VerificationError):
        verify_proof_dir(sel_out / "proof", work_dir=sel_out / "work", ots_backend=backend)
    assert run_verify_md_merkle_script(sel_out).returncode != 0

    # Later commit rewrites `lf.txt` to CRLF in Git (exact-byte fidelity): produces a distinct digest,
    # while the earlier LF snapshot remains independently exportable and verifiable.
    (tmp_git_repo / "lf.txt").write_bytes(b"alpha\r\nbeta\r\n")
    _git(tmp_git_repo, "add", "-A")
    _git(tmp_git_repo, "commit", "-m", "v2 editor converted lf to crlf")
    c2 = _git(tmp_git_repo, "rev-parse", "HEAD")
    backend.block_height = 899001
    stamp(repo_a, cfg_a, ots_backend=backend)
    rep2 = update_pending(repo_a, cfg_a, ots_backend=backend)
    m2_hex = rep2.admitted[0].digest_hex
    assert m2_hex != m1_hex

    v1_again = tmp_path / "v1_from_history"
    export_proof(repo_a, cfg_a, version=m1_hex[:8], dest=v1_again, ots_backend=backend)
    assert (v1_again / "work" / "lf.txt").read_bytes() == lf_bytes
    assert verify_proof_dir(v1_again / "proof", work_dir=v1_again / "work", ots_backend=backend).work_verified

    v2_out = tmp_path / "v2_crlf_faithful"
    export_proof(repo_a, cfg_a, version=c2[:8], dest=v2_out, ots_backend=backend)
    assert (v2_out / "work" / "lf.txt").read_bytes() == b"alpha\r\nbeta\r\n"
    assert verify_proof_dir(v2_out / "proof", work_dir=v2_out / "work", ots_backend=backend).work_verified


def test_stamp_update_and_fsck_reject_tampered_pending_before_upgrade(
    tmp_git_repo: Path,
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Tampered author.pub, untrusted key, and mismatched meta.json fields fail closed before upgrade."""
    import json

    from fossils.git import rmtree_force
    from fossils.stamp import audit_pending_items

    write_config(tmp_git_repo, signing_key=ssh_ed25519_key)
    (tmp_git_repo / "doc.md").write_bytes(b"v1\n")
    _git(tmp_git_repo, "add", "-A")
    _git(tmp_git_repo, "commit", "-m", "v1")
    v1_oid = _git(tmp_git_repo, "rev-parse", "HEAD")

    (tmp_git_repo / "doc.md").write_bytes(b"v2\n")
    _git(tmp_git_repo, "add", "-A")
    _git(tmp_git_repo, "commit", "-m", "v2")
    v2_oid = _git(tmp_git_repo, "rev-parse", "HEAD")

    repo = Repo.open(tmp_git_repo)
    cfg = Config.from_repo(repo)
    backend = FakeOtsBackend(block_height=880000, confirmed=False)

    req1 = stamp(repo, cfg, target=v1_oid, ots_backend=backend).request_id
    assert req1 is not None
    req1_dir = repo.common_dir / "fossils" / "pending" / req1
    orig_pub = (req1_dir / "author.pub").read_bytes()
    orig_meta = (req1_dir / "meta.json").read_text(encoding="utf-8")

    upgrade_calls: list[bytes] = []
    orig_upgrade = backend.upgrade

    def _counting_upgrade(ots_bytes: bytes) -> bytes:
        upgrade_calls.append(ots_bytes)
        return orig_upgrade(ots_bytes)

    monkeypatch.setattr(backend, "upgrade", _counting_upgrade)

    # 1. Tampered author.pub fails closed before upgrade and is not reused in pending_keys.
    (req1_dir / "author.pub").write_bytes(orig_pub.rstrip(b"\n") + b" tampered@host\n")
    rep_pub = update_pending(repo, cfg, ots_backend=backend)
    assert upgrade_calls == []
    assert rep_pub.strict_exit_code() == VerificationError.exit_code
    assert rep_pub.upgrade_errors[0].request_id == req1

    rep_retry = stamp(repo, cfg, target=v1_oid, ots_backend=backend)
    assert rep_retry.status == "created"
    assert rep_retry.request_id is not None
    rmtree_force(repo.common_dir / "fossils" / "pending" / rep_retry.request_id)
    (req1_dir / "author.pub").write_bytes(orig_pub)
    upgrade_calls.clear()

    # 2. Untrusted signer fails closed before upgrade.
    untrusted_cfg = Config(signing_key=None, trusted_fingerprints=("SHA256:other-key",))
    rep_untrusted = update_pending(repo, untrusted_cfg, ots_backend=backend)
    assert upgrade_calls == []
    assert rep_untrusted.strict_exit_code() == VerificationError.exit_code
    assert "untrusted" in rep_untrusted.upgrade_errors[0].message

    # 3. Mismatched meta.json request_id (e.g., renamed directory) fails closed in audit & upgrade.
    bad_req_meta = json.loads(orig_meta)
    bad_req_meta["request_id"] = "renamed-other-id"
    (req1_dir / "meta.json").write_text(json.dumps(bad_req_meta), encoding="utf-8")
    _, audit_errs = audit_pending_items(repo)
    assert dict(audit_errs)[req1].startswith("meta.json request_id")
    rep_req_id = update_pending(repo, cfg, ots_backend=backend)
    assert upgrade_calls == []
    assert rep_req_id.strict_exit_code() == VerificationError.exit_code

    # 4. Mismatched meta.json digest_hex fails closed before upgrade, while healthy item admits.
    bad_digest_meta = json.loads(orig_meta)
    bad_digest_meta["digest_hex"] = "0" * 64
    (req1_dir / "meta.json").write_text(json.dumps(bad_digest_meta), encoding="utf-8")

    req2 = stamp(repo, cfg, target=v2_oid, ots_backend=backend).request_id
    assert req2 is not None
    backend.confirmed = True
    upgrade_calls.clear()
    rep_mixed = update_pending(repo, cfg, ots_backend=backend)
    assert len(upgrade_calls) == 1
    assert len(rep_mixed.admitted) == 1
    assert rep_mixed.admitted[0].block_height == 880000
    assert [entry.request_id for entry in rep_mixed.pending_remaining] == [req1]
    assert [err.request_id for err in rep_mixed.upgrade_errors] == [req1]
    assert rep_mixed.strict_exit_code() == VerificationError.exit_code


def test_export_preserves_restrictive_dir_mode_and_defaults_private(
    tmp_git_repo: Path,
    tmp_path: Path,
    ssh_ed25519_key: Path,
) -> None:
    """Exported directories default to 0o700 and never widen an existing empty directory's mode."""
    if os.name != "posix":
        pytest.skip("POSIX directory mode bits only")

    import stat

    write_config(tmp_git_repo, signing_key=ssh_ed25519_key)
    (tmp_git_repo / "secret.txt").write_text("private draft\n", encoding="utf-8")
    (tmp_git_repo / "public.txt").write_text("shareable excerpt\n", encoding="utf-8")
    _git(tmp_git_repo, "add", "-A")
    _git(tmp_git_repo, "commit", "-m", "v1")
    v1_oid = _git(tmp_git_repo, "rev-parse", "HEAD")

    repo = Repo.open(tmp_git_repo)
    cfg = Config.from_repo(repo)
    backend = FakeOtsBackend(block_height=885000, confirmed=True)
    stamp(repo, cfg, ots_backend=backend)
    update_pending(repo, cfg, ots_backend=backend)

    dest_new = tmp_path / "export_new"
    dest_full_0700 = tmp_path / "export_full_0700"
    dest_sel_0700 = tmp_path / "export_sel_0700"
    dest_dir_0700 = tmp_path / "export_from_dir_0700"
    dest_wide_0755 = tmp_path / "export_wide_0755"
    dest_ro_0500 = tmp_path / "export_ro_0500"

    old_umask = os.umask(0o022)
    try:
        dest_full_0700.mkdir(mode=0o700)
        dest_sel_0700.mkdir(mode=0o700)
        dest_dir_0700.mkdir(mode=0o700)
        dest_wide_0755.mkdir(mode=0o755)
        dest_ro_0500.mkdir(mode=0o500)

        export_proof(repo, cfg, version=v1_oid, dest=dest_new, ots_backend=backend)
        export_proof(repo, cfg, version=v1_oid, dest=dest_full_0700, ots_backend=backend)
        export_proof(
            repo, cfg, version=v1_oid, dest=dest_sel_0700, only=["public.txt"], ots_backend=backend
        )
        export_proof_from_dir(
            work_dir=dest_full_0700 / "work",
            proof_dir=dest_full_0700 / "proof",
            dest=dest_dir_0700,
            only=["public.txt"],
            ots_backend=backend,
        )
        export_proof(repo, cfg, version=v1_oid, dest=dest_wide_0755, ots_backend=backend)
        export_proof(repo, cfg, version=v1_oid, dest=dest_ro_0500, ots_backend=backend)

        assert stat.S_IMODE(dest_new.stat().st_mode) == 0o700
        assert stat.S_IMODE(dest_full_0700.stat().st_mode) == 0o700
        assert stat.S_IMODE(dest_sel_0700.stat().st_mode) == 0o700
        assert stat.S_IMODE(dest_dir_0700.stat().st_mode) == 0o700
        assert stat.S_IMODE(dest_wide_0755.stat().st_mode) == 0o700
        assert stat.S_IMODE(dest_ro_0500.stat().st_mode) == 0o500
    finally:
        os.umask(old_umask)
        if dest_ro_0500.exists():
            dest_ro_0500.chmod(0o700)


def test_export_rejects_unicode_filename_collisions(
    tmp_git_repo: Path, tmp_path: Path, ssh_ed25519_key: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    write_config(tmp_git_repo, signing_key=ssh_ed25519_key)
    repo = Repo.open(tmp_git_repo)
    cfg = Config.from_repo(repo)
    backend = FakeOtsBackend(confirmed=True)
    nfc, nfd = "\u00e9.txt", "e\u0301.txt"
    # Construct both names in Git even if the host filesystem aliases them.
    tree = repo.mktree([
        TreeEntry("100644", "blob", repo.hash_object_write(name.encode()), name.encode())
        for name in (nfc, nfd)
    ])
    oid = repo.commit_tree(tree, [], "distinct Unicode paths")
    admit_commit_for_test(tmp_git_repo, oid, ssh_ed25519_key, backend, block_height=886000)

    dest = tmp_path / "export"
    (tmp_path / nfc).touch()
    if not (tmp_path / nfd).exists():
        # On a normalization-sensitive volume, simulate an insensitive destination only.
        source = tmp_path / "source"
        export_proof(repo, cfg, version=oid, dest=source, ots_backend=backend)
        original_open = Path.open

        def alias_open(path: Path, *args, **kwargs):
            if path.name == nfd and path.parent.name == "work":
                path = path.with_name(nfc)
            return original_open(path, *args, **kwargs)

        monkeypatch.setattr(Path, "open", alias_open)
        with pytest.raises(FileExistsError):
            export_proof_from_dir(
                work_dir=source / "work", proof_dir=source / "proof", dest=dest, ots_backend=backend
            )
        assert not dest.exists()

    with pytest.raises(FileExistsError):
        export_proof(repo, cfg, version=oid, dest=dest, ots_backend=backend)
    assert not dest.exists()
    assert not list(tmp_path.glob(".fossils-export-*"))


def test_non_ascii_nfc_paths_stamp_export_and_verify_round_trip(
    tmp_git_repo: Path,
    tmp_path: Path,
    ssh_ed25519_key: Path,
) -> None:
    """Non-ASCII NFC paths survive stamp, full/selective export, standalone re-export, and verify."""
    write_config(tmp_git_repo, signing_key=ssh_ed25519_key)
    nfc_file = "caf\u00e9.md"
    cjk_rel = "\u7b14\u8bb0/\u8349\u7a3f.md"
    (tmp_git_repo / nfc_file).write_bytes(b"espresso\n")
    (tmp_git_repo / "\u7b14\u8bb0").mkdir()
    (tmp_git_repo / cjk_rel).write_bytes("初稿\n".encode("utf-8"))
    _git(tmp_git_repo, "add", "-A")
    _git(tmp_git_repo, "commit", "-m", "non-ascii nfc snapshot")
    v1_oid = _git(tmp_git_repo, "rev-parse", "HEAD")

    repo = Repo.open(tmp_git_repo)
    cfg = Config.from_repo(repo)
    backend = FakeOtsBackend(block_height=886000, confirmed=True)
    stamp(repo, cfg, ots_backend=backend)
    update_pending(repo, cfg, ots_backend=backend)

    dest_full = tmp_path / "full_nfc"
    dest_sel = tmp_path / "sel_nfc"
    dest_dir_sel = tmp_path / "dir_sel_nfc"

    export_proof(repo, cfg, version=v1_oid, dest=dest_full, ots_backend=backend)
    export_proof(repo, cfg, version=v1_oid, dest=dest_sel, only=[nfc_file], ots_backend=backend)
    export_proof_from_dir(
        work_dir=dest_full / "work",
        proof_dir=dest_full / "proof",
        dest=dest_dir_sel,
        only=[cjk_rel],
        ots_backend=backend,
    )

    exported_names = {os.fsencode(entry.name) for entry in os.scandir(dest_full / "work")}
    assert nfc_file.encode("utf-8") in exported_names

    full_res = verify_proof_dir(dest_full / "proof", work_dir=dest_full / "work", ots_backend=backend)
    assert full_res.work_verified and full_res.verified_files == 2

    sel_res = verify_proof_dir(dest_sel / "proof", work_dir=dest_sel / "work", ots_backend=backend)
    assert sel_res.work_verified and sel_res.verified_files == 1 and sel_res.total_files == 2

    dir_res = verify_proof_dir(
        dest_dir_sel / "proof", work_dir=dest_dir_sel / "work", ots_backend=backend
    )
    assert dir_res.work_verified and dir_res.verified_files == 1 and dir_res.total_files == 2

    for bundle in (dest_full, dest_sel, dest_dir_sel):
        proc = run_verify_md_merkle_script(bundle)
        assert proc.returncode == 0, (bundle.name, proc.stdout, proc.stderr)
