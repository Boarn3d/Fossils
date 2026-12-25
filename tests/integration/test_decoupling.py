"""Full acceptance matrix tests for decoupling, portability, open protocol, and tamper detection."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from conftest import (
    FakeOtsBackend,
    admit_proof_for_test,
    commit_files as _commit_files,
    git as _git,
    init_repo as _init_repo,
    make_age_keypair,
    make_fake_ots_proof,
    write_config,
)

from fossils.config import Config
from fossils.merkle import digest_hex, format_merkle_v1, merkle_from_tree
from fossils.export import export_proof, verify_proof_dir
from fossils.git import Repo, VerificationError
from fossils.records import (
    RECORDS_REF,
    ProofMaterials,
    load_records_map,
    read_proofs_subtree_batch,
    validate_records_tree,
)
from fossils.signing import derive_public_key, normalize_public_key, public_key_fingerprint
from fossils.stamp import stamp
from fossils.sync import epull, epush


def test_timestamp_and_standalone_export_without_age_or_remote(
    tmp_path: Path,
    ssh_ed25519_key: Path,
) -> None:
    """With zero age/remote configuration, stamp + offline export + standalone verify work."""
    repo_dir = _init_repo(tmp_path / "local_only")
    write_config(repo_dir, signing_key=ssh_ed25519_key)
    _commit_files(repo_dir, {"a.md": b"A\n", "b.md": b"B"}, "v1")

    repo = Repo.open(repo_dir)
    cfg = Config.from_repo(repo)
    assert cfg.remote is None
    assert cfg.age_recipients == ()
    assert cfg.age_identities == ()

    backend = FakeOtsBackend(block_height=890000, confirmed=True)
    stamp(repo, cfg, ots_backend=backend)
    rep = stamp(repo, cfg, update_only=True, ots_backend=backend)
    assert len(rep.admitted) == 1

    out_dir = tmp_path / "offline_delivery"
    head_oid = repo.resolve_commit("HEAD")
    assert head_oid is not None
    export_proof(
        repo,
        cfg,
        version=head_oid[:8],
        dest=out_dir,
        ots_backend=FakeOtsBackend(no_bitcoin_node=True),
    )

    # Verify standalone VERIFY.md Merkle script works with no fossils on PYTHONPATH.
    verify_md = (out_dir / "VERIFY.md").read_text(encoding="utf-8")
    sh_blocks = re.findall(r"```sh\n(.*?)```", verify_md, flags=re.DOTALL)
    clean_env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    proc = subprocess.run(
        ["sh", "-eu"],
        cwd=out_dir,
        input=sh_blocks[1].encode("utf-8"),
        env=clean_env,
        capture_output=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert b"Full snapshot (2 files) matches signed Merkle root (merkle-v1)." in proc.stdout


def test_changing_recipient_chunk_size_and_backend_preserves_exact_proof_bytes(
    tmp_path: Path,
    ssh_ed25519_key: Path,
) -> None:
    """Changing hosting backend, chunk size, and age recipients leaves work+proof byte-identical."""
    rec1, id1 = make_age_keypair(tmp_path, "age1.key")
    rec2, id2 = make_age_keypair(tmp_path, "age2.key")

    backend1 = tmp_path / "host1.git"
    backend2 = tmp_path / "host2.git"
    backend1.mkdir()
    backend2.mkdir()
    _git(backend1, "init", "--bare")
    _git(backend2, "init", "--bare")

    dev_a = _init_repo(tmp_path / "dev_a")
    write_config(
        dev_a,
        signing_key=ssh_ed25519_key,
        work_branch="main",
        remote=backend1,
        remote_branch="main",
        age_recipients=[rec1],
    )
    _commit_files(dev_a, {"a.md": b"A\n", "payload.bin": os.urandom(120 * 1024)}, "v1")

    repo_a = Repo.open(dev_a)
    ots = FakeOtsBackend(block_height=891000, confirmed=True)
    stamp(repo_a, Config.from_repo(repo_a), ots_backend=ots)
    stamp(repo_a, Config.from_repo(repo_a), update_only=True, ots_backend=ots)

    # Push to host1 with rec1 and 1 MiB chunks.
    epush(repo_a, Config.from_repo(repo_a), chunk_size_bytes=1024 * 1024)

    # Migrate to host2 with rec2 and 64 KiB chunks (clear local tracking refs/cache for fresh host).
    write_config(
        dev_a,
        signing_key=ssh_ed25519_key,
        work_branch="main",
        remote=backend2,
        remote_branch="main",
        age_recipients=[rec2],
    )
    shutil.rmtree(repo_a.common_dir / "fossils" / "outer_cache.git")
    _git(dev_a, "update-ref", "-d", "refs/fossils/remote/work")
    _git(dev_a, "update-ref", "-d", "refs/fossils/remote/records")
    epush(repo_a, Config.from_repo(repo_a), full=True, chunk_size_bytes=64 * 1024)

    # Recover from host1 on dev_b1 and from host2 on dev_b2; compare every byte!
    author_fp = public_key_fingerprint(derive_public_key(ssh_ed25519_key))
    recovered: list[tuple[bytes, ProofMaterials]] = []
    for label, host, identity in (("b1", backend1, id1), ("b2", backend2, id2)):
        dev_b = _init_repo(tmp_path / f"dev_{label}")
        write_config(
            dev_b,
            work_branch="main",
            remote_branch="main",
            age_identities=[identity],
            trusted_fingerprints=[author_fp],
        )
        repo_b = Repo.open(dev_b)
        epull(repo_b, Config.from_repo(repo_b), remote=str(host), ots_backend=ots)
        rec_oid = repo_b.resolve_ref(RECORDS_REF)
        assert rec_oid is not None
        rmap = load_records_map(repo_b, rec_oid)
        h_hex = next(iter(rmap.proofs))
        pid = next(iter(rmap.proofs[h_hex]))
        proofs_oid = repo_b.resolve_ref(f"{rec_oid}:proofs")
        assert proofs_oid is not None
        _, materials = read_proofs_subtree_batch(repo_b, proofs_oid, only_keys={(h_hex, pid)})
        mat = materials[(h_hex, pid)]
        recovered.append(((dev_b / "payload.bin").read_bytes(), mat))

    assert recovered[0][0] == recovered[1][0]
    assert recovered[0][1] == recovered[1][1]


def test_open_protocol_manual_proof_accepted_and_stranger_rejected(
    tmp_path: Path,
    ssh_ed25519_key: Path,
) -> None:
    """Manually assembled §5.1 proof by trusted key is accepted; stranger key is rejected."""
    repo_dir = _init_repo(tmp_path / "open_proto")
    c1 = _commit_files(repo_dir, {"a.md": b"A\n", "b.md": b"B"}, "v1")
    repo = Repo.open(repo_dir)

    # Completely bypass `fossils.signing.sign_digest` and `stamp()`: construct proof using raw
    # `ssh-keygen -Y sign` + OpenTimestamps binary format directly!
    digest_m1 = format_merkle_v1(merkle_from_tree(repo, c1).root)
    raw_pub = ssh_ed25519_key.with_name(f"{ssh_ed25519_key.name}.pub").read_bytes()
    author_pub = normalize_public_key(raw_pub)
    trusted_fp = public_key_fingerprint(author_pub)

    msg_file = tmp_path / "manual.m1"
    msg_file.write_bytes(digest_m1)
    subprocess.run(
        ["ssh-keygen", "-Y", "sign", "-f", str(ssh_ed25519_key), "-n", "fossils-v2", str(msg_file)],
        check=True,
        capture_output=True,
    )
    work_sig = Path(f"{msg_file}.sig").read_bytes()
    signed_ots = make_fake_ots_proof(digest_m1 + work_sig, block_height=892000)

    manual_mat = ProofMaterials(digest_m1, author_pub, work_sig, signed_ots)
    ots = FakeOtsBackend()
    trusted = frozenset({trusted_fp})

    m_hex, pid, height = admit_proof_for_test(
        repo, commit_oid=c1, materials=manual_mat, trusted_fps=trusted, ots_backend=ots
    )
    assert m_hex == digest_hex(merkle_from_tree(repo, c1).root)
    assert height == 892000
    rec_oid = repo.resolve_ref(RECORDS_REF)
    assert rec_oid is not None
    validate_records_tree(repo, rec_oid, trusted_fps=trusted, ots_backend=ots)

    # Stranger key produces a cryptographically valid proof, yet MUST be rejected (exit 3).
    stranger = tmp_path / "stranger"
    subprocess.run(
        ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(stranger), "-q"],
        check=True,
        capture_output=True,
    )
    s_msg = tmp_path / "stranger.m1"
    s_msg.write_bytes(digest_m1)
    subprocess.run(
        ["ssh-keygen", "-Y", "sign", "-f", str(stranger), "-n", "fossils-v2", str(s_msg)],
        check=True,
        capture_output=True,
    )
    s_sig = Path(f"{s_msg}.sig").read_bytes()
    s_pub = normalize_public_key(stranger.with_name("stranger.pub").read_bytes())
    s_ots = make_fake_ots_proof(digest_m1 + s_sig, block_height=892001)
    with pytest.raises(VerificationError) as exc_info:
        admit_proof_for_test(
            repo,
            commit_oid=c1,
            materials=ProofMaterials(digest_m1, s_pub, s_sig, s_ots),
            trusted_fps=trusted,
            ots_backend=ots,
        )
    assert exc_info.value.exit_code == 3


def test_single_byte_tamper_matrix_all_six_vectors_fail(
    tmp_path: Path,
    ssh_ed25519_key: Path,
) -> None:
    """Tampering work content, file path, digest.merkle-v1, author.pub, work.sig, or signed.ots fails."""
    repo_dir = _init_repo(tmp_path / "tamper_repo")
    write_config(repo_dir, signing_key=ssh_ed25519_key)
    _commit_files(repo_dir, {"a.md": b"A\n", "b.md": b"B"}, "v1")

    repo = Repo.open(repo_dir)
    cfg = Config.from_repo(repo)
    ots = FakeOtsBackend(block_height=893000, confirmed=True)
    stamp(repo, cfg, ots_backend=ots)
    stamp(repo, cfg, update_only=True, ots_backend=ots)

    export_dir = tmp_path / "exported"
    head_oid = repo.resolve_commit("HEAD")
    assert head_oid is not None
    export_proof(
        repo,
        cfg,
        version=head_oid[:8],
        dest=export_dir,
        ots_backend=FakeOtsBackend(no_bitcoin_node=True),
    )
    proof_dir = export_dir / "proof"
    work_dir = export_dir / "work"

    # Baseline passes.
    assert verify_proof_dir(proof_dir, work_dir=work_dir, ots_backend=ots).work_verified is True

    # 1. Tamper work file content (1 byte).
    a_path = work_dir / "a.md"
    orig_a = a_path.read_bytes()
    a_path.write_bytes(b"Z\n")
    with pytest.raises(VerificationError) as exc1:
        verify_proof_dir(proof_dir, work_dir=work_dir, ots_backend=ots)
    assert exc1.value.exit_code == 3
    a_path.write_bytes(orig_a)

    # 2. Tamper file path (rename b.md -> c.md).
    b_path = work_dir / "b.md"
    c_path = work_dir / "c.md"
    b_path.rename(c_path)
    with pytest.raises(VerificationError) as exc2:
        verify_proof_dir(proof_dir, work_dir=work_dir, ots_backend=ots)
    assert exc2.value.exit_code == 3
    c_path.rename(b_path)

    # 3-6. Tamper each of the 4 proof files by 1 byte.
    for fname in ("digest.merkle-v1", "author.pub", "work.sig", "signed.ots"):
        fpath = proof_dir / fname
        orig = fpath.read_bytes()
        idx = len(orig) // 2
        fpath.write_bytes(orig[:idx] + bytes([orig[idx] ^ 0x01]) + orig[idx + 1 :])
        with pytest.raises(VerificationError) as exc:
            verify_proof_dir(proof_dir, work_dir=work_dir, ots_backend=ots)
        assert exc.value.exit_code == 3
        fpath.write_bytes(orig)
