"""Unit tests for fossils.dirhash (Go dirhash Hash1 / h1:)."""

from __future__ import annotations

import hashlib
import os
import subprocess
from pathlib import Path

import pytest

from fossils.dirhash import digest_hex, format_h1, hash_directory, hash_tree, validate_path
from fossils.git import TreeEntry, VerificationError, find_repo

_EMPTY_TREE_OID = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
_VECTOR_H1 = b"h1:d1qlo+v86jD69+vuMm3hwQ7M7YeHOQXvrFBgf8uzytM=\n"
_VECTOR_HEX = "775aa5a3ebfcea30faf7ebee326de1c10ecced87873905efac50607fcbb3cad3"


def _git(repo_dir: Path, *args: str, input_bytes: bytes | None = None) -> bytes:
    proc = subprocess.run(
        ["git", *args],
        cwd=repo_dir,
        input=input_bytes,
        capture_output=True,
        check=True,
    )
    return proc.stdout


def _commit_files(repo_dir: Path, files: dict[str, bytes], *, msg: str = "commit") -> str:
    for rel, content in files.items():
        target = repo_dir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
    _git(repo_dir, "add", "-A")
    _git(repo_dir, "commit", "-m", msg)
    return _git(repo_dir, "rev-parse", "HEAD").strip().decode("ascii")


def test_official_cross_test_vector(tmp_path: Path, tmp_git_repo: Path) -> None:
    work_dir = tmp_path / "work"
    work_dir.mkdir()
    (work_dir / "a.md").write_bytes(b"A\n")
    (work_dir / "b.md").write_bytes(b"B")

    dir_raw = hash_directory(work_dir)
    assert len(dir_raw) == 32
    assert format_h1(dir_raw) == _VECTOR_H1
    assert len(format_h1(dir_raw)) == 48
    assert digest_hex(dir_raw) == _VECTOR_HEX

    commit_oid = _commit_files(tmp_git_repo, {"a.md": b"A\n", "b.md": b"B"})
    repo = find_repo(tmp_git_repo)
    tree_raw = hash_tree(repo, commit_oid)
    assert tree_raw == dir_raw
    assert format_h1(tree_raw) == _VECTOR_H1
    assert digest_hex(tree_raw) == _VECTOR_HEX


def test_crlf_preserved_verbatim(tmp_path: Path, tmp_git_repo: Path) -> None:
    crlf_dir = tmp_path / "crlf"
    lf_dir = tmp_path / "lf"
    crlf_dir.mkdir()
    lf_dir.mkdir()
    (crlf_dir / "doc.txt").write_bytes(b"hello\r\nworld\r\n")
    (lf_dir / "doc.txt").write_bytes(b"hello\nworld\n")

    crlf_digest = hash_directory(crlf_dir)
    lf_digest = hash_directory(lf_dir)
    assert crlf_digest != lf_digest

    commit_oid = _commit_files(tmp_git_repo, {"doc.txt": b"hello\r\nworld\r\n"})
    repo = find_repo(tmp_git_repo)
    assert hash_tree(repo, commit_oid) == crlf_digest


def test_executable_mode_100755_matches_100644(tmp_git_repo: Path) -> None:
    repo = find_repo(tmp_git_repo)
    blob_oid = _git(
        tmp_git_repo,
        "hash-object",
        "-w",
        "--stdin",
        input_bytes=b"#!/bin/sh\necho hi\n",
    )
    oid = blob_oid.strip().decode("ascii")

    tree_644 = (
        _git(tmp_git_repo, "mktree", input_bytes=f"100644 blob {oid}\trun.sh\n".encode())
        .strip()
        .decode("ascii")
    )
    tree_755 = (
        _git(tmp_git_repo, "mktree", input_bytes=f"100755 blob {oid}\trun.sh\n".encode())
        .strip()
        .decode("ascii")
    )

    assert hash_tree(repo, tree_644) == hash_tree(repo, tree_755)


def test_empty_directories_ignored_and_empty_tree(tmp_path: Path, tmp_git_repo: Path) -> None:
    empty_dir = tmp_path / "empty"
    (empty_dir / "nested" / "deep").mkdir(parents=True)

    expected_empty = hashlib.sha256(b"").digest()
    assert hash_directory(empty_dir) == expected_empty

    repo = find_repo(tmp_git_repo)
    assert hash_tree(repo, _EMPTY_TREE_OID) == expected_empty

    # Adding an empty directory alongside a file must not change the digest.
    dir_a = tmp_path / "with_empty"
    dir_b = tmp_path / "without_empty"
    (dir_a / "empty_sub").mkdir(parents=True)
    (dir_a / "note.md").write_bytes(b"content")
    dir_b.mkdir()
    (dir_b / "note.md").write_bytes(b"content")
    assert hash_directory(dir_a) == hash_directory(dir_b)


def test_ordering_trap_a_dash_b_vs_a_slash_b(
    tmp_path: Path,
    tmp_git_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    files = {
        "a-b": b"dash",
        "a/b": b"slash",
        "a.b": b"dot",
        "a0": b"zero",
        "a_b": b"underscore",
        "a-b-c/x": b"nested-dash",
        "中文/文档.md": b"utf8",
    }
    work_dir = tmp_path / "ordering"
    for rel, content in files.items():
        p = work_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(content)

    commit_oid = _commit_files(tmp_git_repo, files)
    repo = find_repo(tmp_git_repo)

    dir_digest = hash_directory(work_dir)
    tree_digest = hash_tree(repo, commit_oid)
    assert tree_digest == dir_digest

    # Even if ls_tree_recursive returns entries in reverse/scrambled order,
    # hash_tree must re-sort by full relative path UTF-8 bytes and match identically.
    from fossils import dirhash as dirhash_mod
    from fossils import git as git_mod

    real_entries = git_mod.ls_tree_recursive(repo, commit_oid)
    monkeypatch.setattr(
        dirhash_mod,
        "ls_tree_recursive",
        lambda _r, _t: list(reversed(real_entries)),
    )
    assert hash_tree(repo, commit_oid) == dir_digest


def test_large_file_streaming_and_duplicate_blobs(tmp_path: Path, tmp_git_repo: Path) -> None:
    payload = b"0123456789abcdef" * 16384  # 256 KiB (> 64 KiB chunk size)
    files = {"big1.bin": payload, "sub/big2.bin": payload}

    work_dir = tmp_path / "large"
    for rel, content in files.items():
        p = work_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(content)

    commit_oid = _commit_files(tmp_git_repo, files)
    repo = find_repo(tmp_git_repo)
    assert hash_tree(repo, commit_oid) == hash_directory(work_dir)


@pytest.mark.parametrize(
    "bad_path",
    [
        b"",
        b"/leading.txt",
        b"trailing/",
        b"a//b.txt",
        b"./a.txt",
        b"a/../b.txt",
        b"line\nbreak.txt",
        b"carriage\rreturn.txt",
        b"null\x00byte.txt",
        b"tab\tchar.txt",
        b"ctrl\x1fchar.txt",
        b"del\x7fchar.txt",
        b"\xff\xfe.txt",
        b".git",
        b".git/config",
        b"sub/.GIT/hooks/post-checkout",
    ],
)
def test_validate_path_rejects_unsafe_paths(bad_path: bytes) -> None:
    with pytest.raises(VerificationError) as exc_info:
        validate_path(bad_path, set())
    assert exc_info.value.exit_code == 3


def test_casefold_collision_in_validate_path_and_git_tree(tmp_git_repo: Path) -> None:
    seen: set[str] = set()
    validate_path(b"dir/Note.md", seen)
    with pytest.raises(VerificationError):
        validate_path(b"DIR/note.md", seen)

    # Build a synthetic Git tree containing both a.md and A.md directly via mktree
    # (works even on case-insensitive host mounts).
    repo = find_repo(tmp_git_repo)
    blob_a = (
        _git(tmp_git_repo, "hash-object", "-w", "--stdin", input_bytes=b"lower").strip().decode()
    )
    blob_u = (
        _git(tmp_git_repo, "hash-object", "-w", "--stdin", input_bytes=b"upper").strip().decode()
    )
    tree_input = f"100644 blob {blob_u}\tA.md\n100644 blob {blob_a}\ta.md\n".encode()
    tree_oid = _git(tmp_git_repo, "mktree", input_bytes=tree_input).strip().decode()

    with pytest.raises(VerificationError, match="case-folding"):
        hash_tree(repo, tree_oid)


def test_file_vs_dir_casefold_collision_both_orders(
    tmp_path: Path,
    tmp_git_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Direct validate_path in both orders (root and nested).
    for first, second in [
        (b"foo", b"FOO/bar.txt"),
        (b"FOO/bar.txt", b"foo"),
        (b"sub/foo", b"SUB/FOO/bar.txt"),
        (b"SUB/FOO/bar.txt", b"sub/foo"),
    ]:
        seen: set[str] = set()
        validate_path(first, seen)
        with pytest.raises(VerificationError, match="case-folding"):
            validate_path(second, seen)

    # hash_directory: file-before-dir and dir-before-file orders.
    root1 = tmp_path / "file_vs_dir_root"
    (root1 / "FOO").mkdir(parents=True)
    (root1 / "foo").write_bytes(b"file")
    (root1 / "FOO" / "bar.txt").write_bytes(b"nested")
    with pytest.raises(VerificationError, match="case-folding"):
        hash_directory(root1)

    root2 = tmp_path / "nested_both_orders"
    (root2 / "a" / "FOO").mkdir(parents=True)
    (root2 / "a" / "FOO" / "bar.txt").write_bytes(b"nested")
    (root2 / "A").mkdir(parents=True)
    (root2 / "A" / "foo").write_bytes(b"file")

    real_scandir = os.scandir

    class _OrderedScanDir:
        def __init__(self, path: os.PathLike[str] | str, *, reverse: bool) -> None:
            self._cm = real_scandir(path)
            self._reverse = reverse

        def __enter__(self) -> list[os.DirEntry[str]]:
            entries = list(self._cm.__enter__())
            entries.sort(key=lambda e: e.name, reverse=self._reverse)
            return entries

        def __exit__(self, *args: object) -> None:
            self._cm.__exit__(*args)

    for reverse in (False, True):
        monkeypatch.setattr(
            os,
            "scandir",
            lambda p, _rev=reverse: _OrderedScanDir(p, reverse=_rev),
        )
        with pytest.raises(VerificationError, match="case-folding"):
            hash_directory(root2)
    monkeypatch.setattr(os, "scandir", real_scandir)

    # hash_tree: synthetic Git tree containing both `foo` and `FOO/bar.txt`.
    repo = find_repo(tmp_git_repo)
    blob_oid = (
        _git(tmp_git_repo, "hash-object", "-w", "--stdin", input_bytes=b"data").strip().decode()
    )
    sub_tree = (
        _git(tmp_git_repo, "mktree", input_bytes=f"100644 blob {blob_oid}\tbar.txt\n".encode())
        .strip()
        .decode()
    )
    root_tree = (
        _git(
            tmp_git_repo,
            "mktree",
            input_bytes=(f"040000 tree {sub_tree}\tFOO\n100644 blob {blob_oid}\tfoo\n").encode(),
        )
        .strip()
        .decode()
    )
    with pytest.raises(VerificationError, match="case-folding"):
        hash_tree(repo, root_tree)

    # Explicitly test both entry iteration orders in hash_tree.
    from fossils import dirhash as dirhash_mod

    entry_file = TreeEntry(mode="100644", obj_type="blob", oid=blob_oid, path=b"foo")
    entry_nested = TreeEntry(mode="100644", obj_type="blob", oid=blob_oid, path=b"FOO/bar.txt")
    for ordered in ([entry_file, entry_nested], [entry_nested, entry_file]):
        monkeypatch.setattr(dirhash_mod, "ls_tree_recursive", lambda _r, _t, _e=ordered: _e)
        with pytest.raises(VerificationError, match="case-folding"):
            hash_tree(repo, _EMPTY_TREE_OID)


def test_tree_rejects_control_char_in_filename(
    tmp_git_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = find_repo(tmp_git_repo)
    blob_oid = _git(tmp_git_repo, "hash-object", "-w", "--stdin", input_bytes=b"x").strip().decode()

    from fossils import dirhash as dirhash_mod

    monkeypatch.setattr(
        dirhash_mod,
        "ls_tree_recursive",
        lambda _r, _t: [TreeEntry(mode="100644", obj_type="blob", oid=blob_oid, path=b"bad\nname")],
    )
    with pytest.raises(VerificationError, match="control character"):
        hash_tree(repo, _EMPTY_TREE_OID)


def test_directory_rejects_symlink_and_non_regular_file(tmp_path: Path) -> None:
    root = tmp_path / "with_symlink"
    root.mkdir()
    target = root / "real.txt"
    target.write_bytes(b"real")
    (root / "link.txt").symlink_to(target)

    with pytest.raises(VerificationError, match="symlink"):
        hash_directory(root)

    # Symlink as root itself must also be rejected.
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    link_dir = tmp_path / "link_dir"
    link_dir.symlink_to(real_dir)
    with pytest.raises(VerificationError, match="symlink"):
        hash_directory(link_dir)

    # Non-regular file (FIFO) must be rejected.
    fifo_dir = tmp_path / "with_fifo"
    fifo_dir.mkdir()
    fifo_path = fifo_dir / "pipe"
    try:
        os.mkfifo(fifo_path)
    except (AttributeError, OSError):
        pytest.skip("FIFO creation unsupported on this filesystem")
    with pytest.raises(VerificationError, match="non-regular"):
        hash_directory(fifo_dir)


def test_tree_rejects_symlink_120000_and_submodule_160000(tmp_git_repo: Path) -> None:
    repo = find_repo(tmp_git_repo)
    blob_oid = (
        _git(tmp_git_repo, "hash-object", "-w", "--stdin", input_bytes=b"target").strip().decode()
    )

    symlink_tree = (
        _git(tmp_git_repo, "mktree", input_bytes=f"120000 blob {blob_oid}\tlink\n".encode())
        .strip()
        .decode()
    )
    with pytest.raises(VerificationError, match="symlink"):
        hash_tree(repo, symlink_tree)

    commit_oid = _commit_files(tmp_git_repo, {"readme.txt": b"base"})
    submodule_tree = (
        _git(tmp_git_repo, "mktree", input_bytes=f"160000 commit {commit_oid}\tsubmod\n".encode())
        .strip()
        .decode()
    )
    with pytest.raises(VerificationError, match="submodule"):
        hash_tree(repo, submodule_tree)


def test_format_helpers_reject_wrong_length() -> None:
    with pytest.raises(VerificationError):
        format_h1(b"short")
    with pytest.raises(VerificationError):
        digest_hex(b"short")
