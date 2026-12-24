"""Unit tests for fossils.crypto (real `age` streaming + `.part` chunking via Git blobs)."""

from __future__ import annotations

import io
import os
import sys
import threading
import time
from pathlib import Path

import pytest
from conftest import make_age_keypair

from fossils import age as age_mod
from fossils.age import (
    decrypt_git_blobs_to_file,
    encrypt_stream_to_tree,
    ordered_part_items,
)
from fossils.git import (
    ConfigError,
    FossilsError,
    Repo,
    VerificationError,
    find_repo,
    hash_file_write,
    hash_object_write,
)
from fossils.subproc import DEFAULT_MAX_STDERR_BYTES, StreamingSubprocess


def _store_output_blobs(repo: Repo, enc_path: Path) -> list[str]:
    if enc_path.is_file():
        return [hash_file_write(repo, enc_path)]
    parts = ordered_part_items(((p.name, p) for p in enc_path.iterdir()), str(enc_path))
    return [hash_file_write(repo, part) for part in parts]


def test_single_file_encrypt_decrypt_roundtrip(
    tmp_path: Path,
    tmp_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    recipient, identity = age_keypair
    repo = find_repo(tmp_git_repo)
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
    repo = find_repo(tmp_git_repo)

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
    repo = find_repo(tmp_git_repo)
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

    # 5. Tampered ciphertext blob fails decryption and cleans up dest file.
    blob_oids = [hash_file_write(repo, p) for p in part_paths]
    tampered = bytearray(part_paths[1].read_bytes())
    tampered[len(tampered) // 2] ^= 0xFF
    blob_oids[1] = hash_object_write(repo, bytes(tampered))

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
    repo = find_repo(tmp_git_repo)
    dummy_oid = hash_object_write(repo, b"not-real")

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


def _write_executable(path: Path, script: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"#!{sys.executable}\n{script}", encoding="utf-8")
    path.chmod(0o755)
    return path


def _wait_process_gone(pid: int, timeout: float = 2.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        time.sleep(0.02)
    return False


def test_encrypt_and_decrypt_large_stderr_do_not_deadlock(
    tmp_path: Path,
    tmp_git_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Mock age emitting >128 KiB to stderr before stdout must not deadlock encrypt or decrypt."""
    repo = find_repo(tmp_git_repo)
    identity = tmp_path / "dummy.key"
    identity.write_text("AGE-SECRET-KEY-1DUMMY\n", encoding="utf-8")

    mock_age = _write_executable(
        tmp_path / "mock_age.py",
        """
import os, sys

# Emit 256 KiB (> 128 KiB and >> OS pipe buffer) to stderr BEFORE reading stdin or writing stdout.
sys.stderr.buffer.write(b"WARN: verbose diagnostic line\\n" + b"E" * (256 * 1024))
sys.stderr.buffer.flush()

data = sys.stdin.buffer.read()
if os.environ.get("MOCK_AGE_FAIL") == "1":
    sys.exit(1)

if "-e" in sys.argv:
    sys.stdout.buffer.write(b"ENC:" + data)
elif "-d" in sys.argv:
    sys.stdout.buffer.write(data.removeprefix(b"ENC:"))
sys.stdout.buffer.flush()
""",
    )

    payload = b"streaming payload with verbose stderr\n" * 64
    out_dir = tmp_path / "enc_out"

    start = time.monotonic()
    encrypt_stream_to_tree(
        io.BytesIO(payload),
        out_dir,
        "base.age",
        recipients=["age1dummyrecipient"],
        chunk_size_bytes=1024 * 1024,
        age_bin=str(mock_age),
    )
    assert time.monotonic() - start < 5.0
    enc_file = out_dir / "base.age"
    assert enc_file.read_bytes() == b"ENC:" + payload

    blob_oid = hash_file_write(repo, enc_file)
    dec_file = tmp_path / "dec.bin"
    start = time.monotonic()
    decrypt_git_blobs_to_file(
        repo,
        [blob_oid],
        dec_file,
        identities=[str(identity)],
        age_bin=str(mock_age),
    )
    assert time.monotonic() - start < 5.0
    assert dec_file.read_bytes() == payload

    # Verify non-zero exit preserves bounded stderr without hanging and cleans up outputs.
    monkeypatch.setenv("MOCK_AGE_FAIL", "1")
    with pytest.raises(FossilsError, match=r"age encryption failed \(exit 1\): WARN:") as enc_exc:
        encrypt_stream_to_tree(
            io.BytesIO(payload),
            tmp_path / "enc_fail",
            "fail.age",
            recipients=["age1dummyrecipient"],
            chunk_size_bytes=1024 * 1024,
            age_bin=str(mock_age),
        )
    assert len(str(enc_exc.value).encode("utf-8")) <= DEFAULT_MAX_STDERR_BYTES + 256
    assert not (tmp_path / "enc_fail" / "fail.age").exists()

    fail_dec = tmp_path / "fail_dec.bin"
    with pytest.raises(
        VerificationError, match=r"age decryption failed \(exit 1\): WARN:"
    ) as dec_exc:
        decrypt_git_blobs_to_file(
            repo,
            [blob_oid],
            fail_dec,
            identities=[str(identity)],
            age_bin=str(mock_age),
        )
    assert len(str(dec_exc.value).encode("utf-8")) <= DEFAULT_MAX_STDERR_BYTES + 256
    assert not fail_dec.exists()


def test_decrypt_early_age_exit_cancels_stalled_git_cat_file(
    tmp_path: Path,
    tmp_git_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Early age -d exit must immediately kill stalled git cat-file --batch and join feeder once."""
    repo = find_repo(tmp_git_repo)
    blob_oid = hash_object_write(repo, b"ciphertext-bytes")
    identity = tmp_path / "dummy.key"
    identity.write_text("AGE-SECRET-KEY-1DUMMY\n", encoding="utf-8")

    git_pid_file = tmp_path / "stalled_git.pid"
    mock_bin = tmp_path / "bin"
    _write_executable(
        mock_bin / "git",
        f"""
import os, sys, time
from pathlib import Path

if sys.argv[1:3] == ["cat-file", "--batch"]:
    Path({str(git_pid_file)!r}).write_text(str(os.getpid()), encoding="ascii")
    time.sleep(60)
    sys.exit(0)
sys.exit(2)
""",
    )

    mock_age = _write_executable(
        tmp_path / "early_fail_age.py",
        f"""
import sys, time
from pathlib import Path

pid_file = Path({str(git_pid_file)!r})
deadline = time.monotonic() + 2.0
while not pid_file.exists() and time.monotonic() < deadline:
    time.sleep(0.01)

sys.stderr.write("age: no identity matched any of the recipients\\n")
sys.stderr.flush()
sys.exit(1)
""",
    )

    join_counts: list[int] = []
    orig_runner_cls = age_mod.StreamingSubprocess

    class _TrackedRunner(orig_runner_cls):
        def start_feeder(self, target, args=()):
            thread = super().start_feeder(target, args)
            orig_join = thread.join

            def _counting_join(timeout=None):
                join_counts.append(1)
                return orig_join(timeout=timeout)

            thread.join = _counting_join  # type: ignore[method-assign]
            return thread

    monkeypatch.setattr(age_mod, "StreamingSubprocess", _TrackedRunner)
    monkeypatch.setenv("PATH", f"{mock_bin}{os.pathsep}{os.environ.get('PATH', '')}")

    dest_file = tmp_path / "partial.bin"
    start = time.monotonic()
    with pytest.raises(
        VerificationError,
        match=r"age decryption failed \(exit 1\): age: no identity matched",
    ):
        decrypt_git_blobs_to_file(
            repo,
            [blob_oid],
            dest_file,
            identities=[str(identity)],
            age_bin=str(mock_age),
        )
    elapsed = time.monotonic() - start

    assert elapsed < 1.5, f"expected prompt cancellation under 1.5s, took {elapsed:.2f}s"
    assert not dest_file.exists()
    assert len(join_counts) == 1
    assert git_pid_file.exists()
    git_pid = int(git_pid_file.read_text(encoding="ascii").strip())
    assert _wait_process_gone(git_pid), f"stalled git process {git_pid} still alive"


def test_encrypt_midstream_failure_closes_stdin_kills_age_joins_once_and_cleans_tmp(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Mid-stream encrypt error must close stdin, kill age, join feeder once, and remove tmp files."""
    age_pid_file = tmp_path / "mock_age.pid"
    mock_age = _write_executable(
        tmp_path / "slow_age.py",
        f"""
import os, sys, time
from pathlib import Path

Path({str(age_pid_file)!r}).write_text(str(os.getpid()), encoding="ascii")
# Emit one full _IO_CHUNK (64 KiB) to trigger chunk rollover (chunk_size_bytes=4096), then stall.
sys.stdout.buffer.write(b"C" * 65536)
sys.stdout.buffer.flush()
time.sleep(60)
""",
    )

    created_runners: list[StreamingSubprocess] = []
    join_counts: list[int] = []
    orig_runner_cls = age_mod.StreamingSubprocess

    class _TrackedRunner(orig_runner_cls):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            created_runners.append(self)

        def start_feeder(self, target, args=()):
            thread = super().start_feeder(target, args)
            orig_join = thread.join

            def _counting_join(timeout=None):
                join_counts.append(1)
                return orig_join(timeout=timeout)

            thread.join = _counting_join  # type: ignore[method-assign]
            return thread

    class _SlowStream:
        def __init__(self) -> None:
            self._stop = threading.Event()

        def read(self, size: int = -1) -> bytes:
            if self._stop.wait(timeout=0.05):
                return b""
            return b"A" * (size if size > 0 else 4096)

    dest_dir = tmp_path / "enc_out"
    orig_open = Path.open

    def _failing_open(self: Path, *args, **kwargs):
        if self.name == "000002.part":
            raise OSError("simulated disk full on part 2")
        return orig_open(self, *args, **kwargs)

    monkeypatch.setattr(age_mod, "StreamingSubprocess", _TrackedRunner)
    monkeypatch.setattr(Path, "open", _failing_open)

    stream = _SlowStream()
    try:
        start = time.monotonic()
        with pytest.raises(OSError, match="simulated disk full on part 2"):
            encrypt_stream_to_tree(
                stream,  # type: ignore[arg-type]
                dest_dir,
                "base.age",
                recipients=["age1dummyrecipient"],
                chunk_size_bytes=4096,
                age_bin=str(mock_age),
            )
        elapsed = time.monotonic() - start
    finally:
        stream._stop.set()

    assert elapsed < 2.0
    assert len(created_runners) == 1
    assert created_runners[0].stdin.closed
    assert len(join_counts) == 1
    assert age_pid_file.exists()
    age_pid = int(age_pid_file.read_text(encoding="ascii").strip())
    assert _wait_process_gone(age_pid), f"age process {age_pid} still alive"
    assert list(dest_dir.iterdir()) == []
