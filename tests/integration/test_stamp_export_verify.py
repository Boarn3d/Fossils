"""End-to-end integration tests for stamp, offline export, verify, and standalone VERIFY.md."""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
from pathlib import Path

import pytest
from conftest import FakeOtsBackend, admit_proof_for_test, git as _git, make_fake_ots_proof

from fossils.cli import main
from fossils.dirhash import digest_hex, format_h1, hash_tree
from fossils.export import export_proof, verify_proof_dir
from fossils.git import ConfigError, VerificationError, find_repo, load_config, resolve_ref
from fossils.records import RECORDS_REF, ProofMaterials
from fossils.signing import (
    derive_public_key,
    public_key_fingerprint,
    sign_digest,
    trusted_fingerprint_set,
)
from fossils.stamp import stamp


def test_full_lifecycle_stamp_amend_offline_export_and_two_stage_verify(
    tmp_git_repo: Path,
    tmp_path: Path,
    ssh_ed25519_key: Path,
) -> None:
    _git(tmp_git_repo, "config", "--local", "fossils.signingKey", str(ssh_ed25519_key))

    # Commit v1 with regular files and an executable 100755 script.
    (tmp_git_repo / "a.md").write_bytes(b"A\n")
    (tmp_git_repo / "b.md").write_bytes(b"B")
    (tmp_git_repo / "bin").mkdir()
    script = tmp_git_repo / "bin" / "run.sh"
    script.write_bytes(b"#!/bin/sh\necho ok\n")
    os.chmod(script, 0o755)
    _git(tmp_git_repo, "add", "-A")
    _git(tmp_git_repo, "commit", "-m", "v1")
    v1_oid = _git(tmp_git_repo, "rev-parse", "HEAD")

    repo = find_repo(tmp_git_repo)
    cfg = load_config(repo)
    v1_raw = hash_tree(repo, v1_oid)
    v1_h1 = format_h1(v1_raw).decode("ascii").strip()
    v1_hex = digest_hex(v1_raw)

    # Step 1: Stamp v1 (pending).
    backend = FakeOtsBackend(block_height=820000, confirmed=False)
    rep1 = stamp(repo, cfg, ots_backend=backend)
    assert rep1.created_request_id is not None

    # Step 2: Amend history on main, replacing files completely.
    (tmp_git_repo / "a.md").write_bytes(b"COMPLETELY DIFFERENT\n")
    (tmp_git_repo / "b.md").unlink()
    _git(tmp_git_repo, "add", "-A")
    _git(tmp_git_repo, "commit", "--amend", "-m", "rewritten v2")
    assert _git(tmp_git_repo, "rev-parse", "HEAD") != v1_oid

    # Step 3: Upgrade & strictly admit v1 via stamp --update.
    backend.confirmed = True
    rep2 = stamp(repo, cfg, update_only=True, ots_backend=backend)
    assert len(rep2.admitted) == 1
    admitted_h, pid_later, admitted_height = rep2.admitted[0]
    assert admitted_h == v1_hex
    assert admitted_height == 820000

    # Also admit an earlier-block second proof for the SAME v1 content to test selection.
    trusted = trusted_fingerprint_set(repo, cfg)
    d_bytes = format_h1(v1_raw)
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

    # Step 4: Offline export (explicitly simulate NO Bitcoin node!) by both h1: and h1-hex:.
    offline_backend = FakeOtsBackend(no_bitcoin_node=True)
    export_dir_h1 = tmp_path / "export_h1"
    res_h1 = export_proof(
        repo,
        cfg,
        version=v1_h1,
        dest=export_dir_h1,
        ots_backend=offline_backend,
    )
    assert res_h1.digest_hex == v1_hex
    assert res_h1.proof_id == pid_earlier  # default picks earliest Bitcoin block height
    assert res_h1.block_height == 810000
    assert res_h1.file_count == 3
    assert offline_backend.verify_strict_calls == 0
    assert offline_backend.inspect_structure_calls >= 2
    assert (export_dir_h1 / "work" / "a.md").read_bytes() == b"A\n"
    assert (export_dir_h1 / "work" / "b.md").read_bytes() == b"B"
    assert (export_dir_h1 / "work" / "bin" / "run.sh").read_bytes() == b"#!/bin/sh\necho ok\n"
    assert (export_dir_h1 / "VERIFY.md").is_file()

    # Export into an existing empty directory using h1:<base64> also selects earliest proof.
    export_dir_empty = tmp_path / "export_empty"
    export_dir_empty.mkdir()
    res_empty = export_proof(
        repo,
        cfg,
        version=v1_h1,
        dest=export_dir_empty,
        ots_backend=offline_backend,
    )
    assert res_empty.proof_id == pid_earlier
    assert res_empty.block_height == 810000
    assert pid_later != pid_earlier

    # Exporting into non-empty directory must fail with ConfigError.
    with pytest.raises(ConfigError):
        export_proof(
            repo,
            cfg,
            version=v1_h1,
            dest=export_dir_h1,
            ots_backend=offline_backend,
        )

    # Step 5: Two-stage verification (proof-only, then proof + work).
    verify_backend = FakeOtsBackend()
    vr1 = verify_proof_dir(export_dir_h1 / "proof", ots_backend=verify_backend)
    assert vr1.digest_hex == v1_hex
    assert vr1.proof_id == pid_earlier
    assert vr1.block_height == 810000
    assert vr1.work_verified is False
    assert vr1.author_fingerprint == public_key_fingerprint(pub)

    vr2 = verify_proof_dir(
        export_dir_h1 / "proof",
        work_dir=export_dir_h1 / "work",
        trusted_fps=trusted,
        ots_backend=verify_backend,
    )
    assert vr2.work_verified is True

    # Step 6: 1-byte tamper in work, digest.h1, author.pub, work.sig, or signed.ots must fail!
    # 6a. Tamper work file
    work_a = export_dir_h1 / "work" / "a.md"
    orig_a = work_a.read_bytes()
    work_a.write_bytes(b"X\n")
    with pytest.raises(VerificationError, match="mismatch"):
        verify_proof_dir(
            export_dir_h1 / "proof",
            work_dir=export_dir_h1 / "work",
            ots_backend=verify_backend,
        )
    work_a.write_bytes(orig_a)

    # 6b. Tamper each of the 4 proof files by 1 byte
    for fname in ("digest.h1", "author.pub", "work.sig", "signed.ots"):
        fpath = export_dir_h1 / "proof" / fname
        orig = fpath.read_bytes()
        idx = len(orig) // 2
        fpath.write_bytes(orig[:idx] + bytes([orig[idx] ^ 0x01]) + orig[idx + 1 :])
        with pytest.raises(VerificationError):
            verify_proof_dir(export_dir_h1 / "proof", ots_backend=verify_backend)
        fpath.write_bytes(orig)


def test_independent_verification_from_exported_verify_md(
    tmp_git_repo: Path,
    tmp_path: Path,
    ssh_ed25519_key: Path,
) -> None:
    """Execute the standalone commands from exported VERIFY.md without importing fossils."""
    _git(tmp_git_repo, "config", "--local", "fossils.signingKey", str(ssh_ed25519_key))
    (tmp_git_repo / "a.md").write_bytes(b"A\n")
    (tmp_git_repo / "b.md").write_bytes(b"B")
    _git(tmp_git_repo, "add", "-A")
    _git(tmp_git_repo, "commit", "-m", "vector")

    repo = find_repo(tmp_git_repo)
    cfg = load_config(repo)
    backend = FakeOtsBackend(block_height=830000, confirmed=True)
    stamp(repo, cfg, ots_backend=backend)
    stamp(repo, cfg, update_only=True, ots_backend=backend)
    assert resolve_ref(repo, RECORDS_REF) is not None

    export_dir = tmp_path / "standalone_delivery"
    export_proof(
        repo,
        cfg,
        version="HEAD",
        dest=export_dir,
        ots_backend=FakeOtsBackend(no_bitcoin_node=True),
    )

    verify_md = (export_dir / "VERIFY.md").read_text(encoding="utf-8")
    sh_blocks = re.findall(r"```sh\n(.*?)```", verify_md, flags=re.DOTALL)
    assert len(sh_blocks) == 2

    # Run block 1 (format check + ssh-keygen -lf + ssh-keygen -Y verify + build `signed`),
    # stripping the final `ots verify signed.ots` line since `ots` binary is optional in sandbox.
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
    assert b'Good "fossils-v1" signature' in proc1.stdout + proc1.stderr

    # Verify the assembled `signed` file matches the OTS proof root SHA-256.
    signed_bytes = (export_dir / "signed").read_bytes()
    ots_bytes = (export_dir / "signed.ots").read_bytes()
    assert hashlib.sha256(signed_bytes).digest() in ots_bytes

    # Run block 2 (standalone Python Go dirhash script checking work/ vs proof/digest.h1).
    proc2 = subprocess.run(
        ["sh", "-eu"],
        cwd=export_dir,
        input=sh_blocks[1].encode("utf-8"),
        env=clean_env,
        capture_output=True,
        check=False,
    )
    assert proc2.returncode == 0, (proc2.stdout, proc2.stderr)
    assert b"Snapshot matches the signed Go dirhash (h1)." in proc2.stdout


def test_cli_stamp_export_verify_and_arg_validation(
    tmp_git_repo: Path,
    tmp_path: Path,
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _git(tmp_git_repo, "config", "--local", "fossils.signingKey", str(ssh_ed25519_key))
    (tmp_git_repo / "a.md").write_bytes(b"A\n")
    (tmp_git_repo / "b.md").write_bytes(b"B")
    _git(tmp_git_repo, "add", "-A")
    _git(tmp_git_repo, "commit", "-m", "v1")

    backend = FakeOtsBackend(block_height=840000, confirmed=False)
    monkeypatch.setattr("fossils.stamp.CliOtsBackend", lambda *_a, **_k: backend)
    monkeypatch.setattr("fossils.export.CliOtsBackend", lambda *_a, **_k: backend)
    monkeypatch.setattr("fossils.cli.CliOtsBackend", lambda *_a, **_k: backend)

    monkeypatch.chdir(tmp_git_repo)

    # Mutual exclusion: stamp --update <commit> -> exit 2.
    assert main(["stamp", "HEAD", "--update"]) == 2
    capsys.readouterr()

    # stamp -> creates pending.
    assert main(["stamp"]) == 0
    assert "pending created:" in capsys.readouterr().out

    # confirm + stamp --update -> admits.
    backend.confirmed = True
    assert main(["stamp", "--update"]) == 0
    assert "admitted:" in capsys.readouterr().out

    # export via CLI.
    out_dir = tmp_path / "cli_export"
    assert main(["export", "HEAD", str(out_dir)]) == 0
    assert "exported h1/" in capsys.readouterr().out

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
    assert "work:        verified" in out

    # verify_proof_dir rejects symlink proof file and oversized digest.h1 (>64 bytes).
    bad_proof = tmp_path / "bad_proof"
    bad_proof.mkdir()
    for fname in ("author.pub", "work.sig", "signed.ots"):
        (bad_proof / fname).write_bytes((out_dir / "proof" / fname).read_bytes())
    (bad_proof / "digest.h1").symlink_to(out_dir / "proof" / "digest.h1")
    with pytest.raises(VerificationError, match="symlink"):
        verify_proof_dir(bad_proof, ots_backend=backend)
    (bad_proof / "digest.h1").unlink()
    (bad_proof / "digest.h1").write_bytes(b"A" * 200)
    with pytest.raises(VerificationError, match="exceeds maximum"):
        verify_proof_dir(bad_proof, ots_backend=backend)
    # Named pipe (FIFO) in proof directory must fail immediately without blocking.
    (bad_proof / "digest.h1").unlink()
    os.mkfifo(bad_proof / "digest.h1")
    with pytest.raises(VerificationError, match="regular file"):
        verify_proof_dir(bad_proof, ots_backend=backend)


def test_export_after_key_rotation_selects_trusted_proof_and_fails_when_none_trusted(
    tmp_git_repo: Path,
    tmp_path: Path,
    ssh_ed25519_key: Path,
) -> None:
    key_a = ssh_ed25519_key
    key_b = tmp_path / "key_b_ed25519"
    subprocess.run(
        ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key_b), "-q"],
        check=True,
        capture_output=True,
    )
    fp_a = public_key_fingerprint(derive_public_key(key_a))
    fp_b = public_key_fingerprint(derive_public_key(key_b))

    (tmp_git_repo / "work.md").write_bytes(b"v1\n")
    _git(tmp_git_repo, "add", "-A")
    _git(tmp_git_repo, "commit", "-m", "v1")
    c1 = _git(tmp_git_repo, "rev-parse", "HEAD")

    (tmp_git_repo / "work.md").write_bytes(b"v2\n")
    _git(tmp_git_repo, "add", "-A")
    _git(tmp_git_repo, "commit", "-m", "v2")
    c2 = _git(tmp_git_repo, "rev-parse", "HEAD")

    repo = find_repo(tmp_git_repo)
    backend = FakeOtsBackend(confirmed=True)

    # Stamp c1 with both key_a (earlier) and key_b (later), and c2 with key_a only.
    for commit_oid, key_path, height in (
        (c1, key_a, 810001),
        (c1, key_b, 810010),
        (c2, key_a, 810002),
    ):
        d = format_h1(hash_tree(repo, commit_oid))
        pub = derive_public_key(key_path)
        sig = sign_digest(d, key_path)
        ots = make_fake_ots_proof(d + sig, block_height=height)
        admit_proof_for_test(
            repo,
            commit_oid=commit_oid,
            materials=ProofMaterials(d, pub, sig, ots),
            trusted_fps=frozenset({public_key_fingerprint(pub)}),
            ots_backend=backend,
        )

    # Rotate away from key_a: only key_b is trusted now.
    _git(tmp_git_repo, "config", "--local", "fossils.signingKey", str(key_b))
    cfg = load_config(repo)

    out_c1 = tmp_path / "export_c1"
    res = export_proof(
        repo,
        cfg,
        version=c1,
        dest=out_c1,
        ots_backend=FakeOtsBackend(no_bitcoin_node=True),
    )
    assert res.block_height == 810010
    assert public_key_fingerprint((out_c1 / "proof" / "author.pub").read_bytes()) == fp_b

    # Exporting c2 (which only has key_a's untrusted proof) raises VerificationError listing fp_a.
    with pytest.raises(VerificationError, match=re.escape(fp_a)):
        export_proof(
            repo,
            cfg,
            version=c2,
            dest=tmp_path / "export_c2",
            ots_backend=FakeOtsBackend(no_bitcoin_node=True),
        )
