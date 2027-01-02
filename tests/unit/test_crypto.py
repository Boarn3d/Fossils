"""Unit tests for fossils.crypto (real `age` streaming + `.part` chunking via Git blobs)."""

from __future__ import annotations

import io
import os
import subprocess
from pathlib import Path

import pytest
from conftest import make_age_keypair

from fossils.age import (
    age_recipient_targets_digest,
    decrypt_git_blobs_to_file,
    encrypt_stream_to_tree,
    ordered_part_items,
)
from fossils.git import ConfigError, FossilsError, Repo, VerificationError


def _store_output_blobs(repo: Repo, enc_path: Path) -> list[str]:
    if enc_path.is_file():
        return repo.hash_files_write([enc_path])
    parts = ordered_part_items(((p.name, p) for p in enc_path.iterdir()), str(enc_path))
    return repo.hash_files_write(parts)


def test_single_file_encrypt_decrypt_roundtrip(
    tmp_path: Path,
    tmp_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    recipient, identity = age_keypair
    repo = Repo.open(tmp_git_repo)
    plaintext = b"Fossils encrypted bundle test payload\n" * 100

    out_dir = tmp_path / "outer"
    encrypt_stream_to_tree(
        io.BytesIO(plaintext),
        out_dir,
        "base.age",
        recipients=[recipient],
        chunk_size_bytes=1024 * 1024,
    )
    enc_path = out_dir / "base.age"
    assert enc_path.is_file()

    blob_oids = _store_output_blobs(repo, enc_path)
    dec_path = tmp_path / "restored.bin"
    decrypt_git_blobs_to_file(repo, blob_oids, dec_path, identities=[str(identity)])
    assert dec_path.read_bytes() == plaintext


def test_chunked_multipart_roundtrip_and_multi_recipient(
    tmp_path: Path,
    tmp_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    rec1, id1 = age_keypair
    rec2, id2 = make_age_keypair(tmp_path, "age2.key")
    repo = Repo.open(tmp_git_repo)

    # 200 KiB incompressible random payload split at 64 KiB -> at least 4 parts.
    plaintext = os.urandom(200 * 1024)
    out_dir = tmp_path / "outer"
    encrypt_stream_to_tree(
        io.BytesIO(plaintext),
        out_dir,
        "base.age",
        recipients=[rec1, rec2],
        chunk_size_bytes=64 * 1024,
    )

    chunk_dir = out_dir / "base.age"
    assert chunk_dir.is_dir()
    parts = sorted(p.name for p in chunk_dir.iterdir())
    assert parts[:3] == ["000001.part", "000002.part", "000003.part"]
    assert len(parts) >= 4
    assert all((chunk_dir / name).stat().st_size > 0 for name in parts)

    blob_oids = _store_output_blobs(repo, chunk_dir)
    for idx, identity in enumerate((id1, id2), 1):
        dec_path = tmp_path / f"restored-{idx}.bin"
        decrypt_git_blobs_to_file(repo, blob_oids, dec_path, identities=[str(identity)])
        assert dec_path.read_bytes() == plaintext


def test_ordered_parts_validation_and_tampered_blob_decryption(
    tmp_path: Path,
    tmp_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    recipient, identity = age_keypair
    repo = Repo.open(tmp_git_repo)
    plaintext = os.urandom(150 * 1024)

    out_dir = tmp_path / "outer"
    encrypt_stream_to_tree(
        io.BytesIO(plaintext),
        out_dir,
        "base.age",
        recipients=[recipient],
        chunk_size_bytes=64 * 1024,
    )
    chunk_dir = out_dir / "base.age"
    part_paths = ordered_part_items(((p.name, p) for p in chunk_dir.iterdir()), "base.age")

    # 1. Extra unexpected filename rejected.
    with pytest.raises(VerificationError, match="unexpected file"):
        ordered_part_items([("000001.part", "a"), ("README.txt", "b")], "base.age")

    # 2. Missing middle part (gap) rejected.
    with pytest.raises(VerificationError, match="consecutively"):
        ordered_part_items([("000001.part", "a"), ("000003.part", "c")], "base.age")

    # 3. Not starting at 000001.part rejected.
    with pytest.raises(VerificationError, match="consecutively"):
        ordered_part_items([("000002.part", "b"), ("000003.part", "c")], "base.age")

    # 4. Empty list rejected.
    with pytest.raises(VerificationError, match="consecutively"):
        ordered_part_items([], "base.age")

    # 5. Non-ASCII Unicode decimal digits rejected.
    with pytest.raises(VerificationError, match="unexpected file"):
        ordered_part_items([("\uff10\uff10\uff10\uff10\uff10\uff11.part", "a")], "base.age")

    # 6. Tampered ciphertext blob fails decryption and cleans up dest file.
    blob_oids = repo.hash_files_write(part_paths)
    tampered = bytearray(part_paths[1].read_bytes())
    tampered[len(tampered) // 2] ^= 0xFF
    blob_oids[1] = repo.hash_object_write(bytes(tampered))

    dec_path = tmp_path / "out.bin"
    with pytest.raises(VerificationError, match="decryption failed"):
        decrypt_git_blobs_to_file(repo, blob_oids, dec_path, identities=[str(identity)])
    assert not dec_path.exists()


def test_crypto_config_validation_errors(
    tmp_path: Path,
    tmp_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    recipient, identity = age_keypair
    repo = Repo.open(tmp_git_repo)
    dummy_oid = repo.hash_object_write(b"not-real")

    with pytest.raises(ConfigError):
        encrypt_stream_to_tree(
            io.BytesIO(b"x"),
            tmp_path,
            "base.age",
            recipients=[],
            chunk_size_bytes=1024,
        )

    with pytest.raises(ConfigError):
        encrypt_stream_to_tree(
            io.BytesIO(b"x"),
            tmp_path,
            "base.age",
            recipients=[recipient],
            chunk_size_bytes=0,
        )

    with pytest.raises(VerificationError):
        decrypt_git_blobs_to_file(repo, [], tmp_path / "out", identities=[str(identity)])

    with pytest.raises(ConfigError):
        decrypt_git_blobs_to_file(repo, [dummy_oid], tmp_path / "out", identities=[])

    with pytest.raises(ConfigError):
        decrypt_git_blobs_to_file(
            repo,
            [dummy_oid],
            tmp_path / "out",
            identities=[str(tmp_path / "missing.key")],
        )


def test_missing_age_binary_and_failed_encrypt_cleanup(
    tmp_path: Path,
    tmp_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    recipient, identity = age_keypair
    repo = Repo.open(tmp_git_repo)
    dummy_oid = repo.hash_object_write(b"not-real")

    out_dir = tmp_path / "outer"
    with pytest.raises(FossilsError, match="age executable not found"):
        encrypt_stream_to_tree(
            io.BytesIO(b"hello"),
            out_dir,
            "base.age",
            recipients=[recipient],
            chunk_size_bytes=1024,
            age_bin="nonexistent-age-binary-xyz",
        )
    assert list(out_dir.iterdir()) == []

    dec_path = tmp_path / "restored.bin"
    with pytest.raises(FossilsError, match="age executable not found"):
        decrypt_git_blobs_to_file(
            repo,
            [dummy_oid],
            dec_path,
            identities=[str(identity)],
            age_bin="nonexistent-age-binary-xyz",
        )
    assert not dec_path.exists()

    with pytest.raises(FossilsError, match="age encryption failed"):
        encrypt_stream_to_tree(
            io.BytesIO(b"hello"),
            out_dir,
            "base.age",
            recipients=["not-a-valid-age-recipient"],
            chunk_size_bytes=1024,
        )
    assert list(out_dir.iterdir()) == []


def test_encrypt_staging_preserves_sibling_tmp_paths(
    tmp_path: Path,
    age_keypair: tuple[str, Path],
) -> None:
    recipient, _ = age_keypair
    out_dir = tmp_path / "outer"
    out_dir.mkdir()

    sibling_single = out_dir / ".tmp-base.age"
    sibling_single.write_bytes(b"other-process-single")
    sibling_parts = out_dir / ".tmp-base.age-parts"
    sibling_parts.mkdir()
    (sibling_parts / "keep.txt").write_bytes(b"other-process-parts")

    with pytest.raises(FossilsError, match="age encryption failed"):
        encrypt_stream_to_tree(
            io.BytesIO(b"hello"),
            out_dir,
            "base.age",
            recipients=["not-a-valid-age-recipient"],
            chunk_size_bytes=1024,
        )
    assert sibling_single.read_bytes() == b"other-process-single"
    assert (sibling_parts / "keep.txt").read_bytes() == b"other-process-parts"
    assert sorted(p.name for p in out_dir.iterdir()) == [".tmp-base.age", ".tmp-base.age-parts"]

    encrypt_stream_to_tree(
        io.BytesIO(os.urandom(150 * 1024)),
        out_dir,
        "base.age",
        recipients=[recipient],
        chunk_size_bytes=64 * 1024,
    )
    assert (out_dir / "base.age").is_dir()
    assert sibling_single.read_bytes() == b"other-process-single"
    assert (sibling_parts / "keep.txt").read_bytes() == b"other-process-parts"
    assert sorted(p.name for p in out_dir.iterdir()) == [
        ".tmp-base.age",
        ".tmp-base.age-parts",
        "base.age",
    ]


def test_encrypt_replace_failure_preserves_existing_target(
    tmp_path: Path,
    age_keypair: tuple[str, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recipient, _ = age_keypair
    out_dir = tmp_path / "outer"
    target = out_dir / "base.age"

    orig_replace = Path.replace

    def _fail_staged_replace(self: Path, dst: Path | str) -> Path:
        if Path(dst) == target and self.name in ("output", "parts"):
            raise OSError("simulated replace failure")
        return orig_replace(self, dst)

    # 1. Existing directory target survives a failed replacement.
    target.mkdir(parents=True)
    (target / "000001.part").write_bytes(b"existing-dir-part")
    with monkeypatch.context() as mp:
        mp.setattr(Path, "replace", _fail_staged_replace)
        with pytest.raises(OSError, match="simulated replace failure"):
            encrypt_stream_to_tree(
                io.BytesIO(b"replacement payload"),
                out_dir,
                "base.age",
                recipients=[recipient],
                chunk_size_bytes=1024 * 1024,
            )
    assert target.is_dir()
    assert (target / "000001.part").read_bytes() == b"existing-dir-part"
    assert [p.name for p in out_dir.iterdir()] == ["base.age"]

    # Successful directory -> file replacement replaces cleanly without leftover temp dirs.
    encrypt_stream_to_tree(
        io.BytesIO(b"replacement payload"),
        out_dir,
        "base.age",
        recipients=[recipient],
        chunk_size_bytes=1024 * 1024,
    )
    assert target.is_file()
    assert [p.name for p in out_dir.iterdir()] == ["base.age"]

    # 2. Existing file target survives a failed file -> directory replacement.
    target.write_bytes(b"existing-file-bytes")
    with monkeypatch.context() as mp:
        mp.setattr(Path, "replace", _fail_staged_replace)
        with pytest.raises(OSError, match="simulated replace failure"):
            encrypt_stream_to_tree(
                io.BytesIO(os.urandom(150 * 1024)),
                out_dir,
                "base.age",
                recipients=[recipient],
                chunk_size_bytes=64 * 1024,
            )
    assert target.is_file()
    assert target.read_bytes() == b"existing-file-bytes"
    assert [p.name for p in out_dir.iterdir()] == ["base.age"]


def test_encrypt_with_identities_alone_and_union_with_recipients(
    tmp_path: Path,
    tmp_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    _, id1 = age_keypair
    rec2, id2 = make_age_keypair(tmp_path, "age2.key")
    repo = Repo.open(tmp_git_repo)
    plaintext = b"union identity + recipient payload\n" * 50

    out_dir = tmp_path / "outer"
    # 1. Identity only (no recipients needed).
    encrypt_stream_to_tree(
        io.BytesIO(plaintext),
        out_dir,
        "id-only.age",
        identities=[str(id1)],
        chunk_size_bytes=1024 * 1024,
    )
    blobs_only = _store_output_blobs(repo, out_dir / "id-only.age")
    dec1 = tmp_path / "dec1.bin"
    decrypt_git_blobs_to_file(repo, blobs_only, dec1, identities=[str(id1)])
    assert dec1.read_bytes() == plaintext

    # 2. Union of identity + extra recipient: both id1 and id2 decrypt.
    encrypt_stream_to_tree(
        io.BytesIO(plaintext),
        out_dir,
        "union.age",
        identities=[str(id1)],
        recipients=[rec2],
        chunk_size_bytes=1024 * 1024,
    )
    blobs_union = _store_output_blobs(repo, out_dir / "union.age")
    for idx, identity in enumerate((id1, id2), 2):
        dec = tmp_path / f"dec{idx}.bin"
        decrypt_git_blobs_to_file(repo, blobs_union, dec, identities=[str(identity)])
        assert dec.read_bytes() == plaintext


def test_age_recipient_targets_digest_cross_device_canonical_equivalence(tmp_path: Path) -> None:
    pub_a, id_a = make_age_keypair(tmp_path, "a.key")
    pub_b, id_b = make_age_keypair(tmp_path, "b.key")
    pub_c, _ = make_age_keypair(tmp_path, "c.key")

    d_a = age_recipient_targets_digest([pub_b], [str(id_a)])
    d_b = age_recipient_targets_digest([pub_a], [str(id_b)])
    d_redundant = age_recipient_targets_digest([pub_a, pub_b, pub_b], [str(id_a)])
    d_recipients_only = age_recipient_targets_digest([pub_b, pub_a], [])
    d_with_c = age_recipient_targets_digest([pub_b, pub_c], [str(id_a)])
    d_only_b = age_recipient_targets_digest([], [str(id_b)])

    assert d_a == d_b == d_redundant == d_recipients_only
    assert d_a != d_with_c
    assert d_a != d_only_b


def test_age_recipient_targets_digest_supports_pq_via_age_keygen_and_fails_closed(
    tmp_path: Path,
) -> None:
    from conftest import make_python_shim

    bin_dir = tmp_path / "age14"
    bin_dir.mkdir()
    fake_age = make_python_shim(bin_dir, "age", "import sys\nsys.exit(0)\n")
    make_python_shim(
        bin_dir,
        "age-keygen",
        (
            "import sys\n"
            "if sys.argv[1:] != ['-y']:\n"
            "    sys.exit(2)\n"
            "lines = [l.strip() for l in sys.stdin.read().splitlines() if l.strip() and not l.lstrip().startswith('#')]\n"
            "line = lines[0] if lines else ''\n"
            "mapping = {'AGE-SECRET-KEY-PQ-1AAA': 'age1pq1aaa', 'AGE-SECRET-KEY-PQ-1BBB': 'age1pq1bbb'}\n"
            "if line in mapping:\n"
            "    print(mapping[line])\n"
            "else:\n"
            "    sys.stderr.write('unsupported identity\\n')\n"
            "    sys.exit(1)\n"
        ),
    )

    id_a = tmp_path / "pq_a.key"
    id_b = tmp_path / "pq_b.key"
    bad_id = tmp_path / "plugin.key"
    id_a.write_text("# age 1.4 PQ key\nAGE-SECRET-KEY-PQ-1AAA\n", encoding="utf-8")
    id_b.write_text("# age 1.4 PQ key\nAGE-SECRET-KEY-PQ-1BBB\n", encoding="utf-8")
    bad_id.write_text("AGE-PLUGIN-YUBIKEY-1FAKE\n", encoding="utf-8")

    d_a = age_recipient_targets_digest(["age1pq1bbb"], [str(id_a)], age_bin=str(fake_age))
    d_b = age_recipient_targets_digest(["age1pq1aaa"], [str(id_b)], age_bin=str(fake_age))
    assert d_a == d_b

    with pytest.raises(ConfigError, match="age-keygen -y"):
        age_recipient_targets_digest([], [str(bad_id)], age_bin=str(fake_age))

    with pytest.raises(ConfigError, match="age-keygen -y"):
        age_recipient_targets_digest([], [str(bad_id)])


def test_age_recipient_targets_digest_rejects_non_utf8_keygen_output(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    id_file = tmp_path / "non_utf8_out.key"
    id_file.write_text("AGE-SECRET-KEY-1FAKE\n", encoding="utf-8")

    def _fake_run(*args: object, **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess(
            args=["age-keygen", "-y"],
            returncode=0,
            stdout=b"\xff\xfe\n",
            stderr=b"",
        )

    monkeypatch.setattr("fossils.age.subprocess.run", _fake_run)
    with pytest.raises(ConfigError, match="non-UTF-8") as exc_info:
        age_recipient_targets_digest([], [str(id_file)])
    msg = str(exc_info.value)
    assert str(id_file.resolve()) in msg
    assert "age-keygen -y" in msg


def test_frozen_age_targets_v2_golden_vector() -> None:
    """Frozen cross-version golden vector for `fossils-age-targets-v2` recipient sealing."""
    age_rec = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"
    ssh_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGoldenTestKeyPayload0000000000000000000000"
    expected = "a7c925c430afcfb8320bcf9837f148b3d8a9cada99fc8d1ff6dc10ef8026aeee"

    assert age_recipient_targets_digest([f"  {ssh_key} laptop@example  ", age_rec, age_rec], []) == expected
    assert age_recipient_targets_digest([age_rec, f"{ssh_key} desktop@example"], []) == expected
