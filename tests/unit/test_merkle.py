"""Unit tests for fossils.merkle (RFC 6962 Merkle Tree, inclusion proofs, path safety, LFS)."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import pytest
from conftest import commit_files, git

from fossils.git import ConfigError, Repo, TreeEntry, VerificationError
from fossils.merkle import (
    EMPTY_TREE_ROOT,
    build_inclusion_proof,
    build_merkle_tree,
    digest_hex,
    encode_inclusion_json,
    format_merkle_v1,
    leaf_hash,
    merkle_from_directory,
    merkle_from_tree,
    merkle_roots_for_trees,
    node_hash,
    parse_inclusion_json,
    select_snapshot_indices,
    validate_path,
    verify_inclusion_proof,
)

_EMPTY_TREE_OID = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
_VECTOR_DIGEST = b"merkle-v1:vUmipNhRdKHF9gLh9fGUYjyugK3rN/m52ELluN2Pdu0=\n"
_VECTOR_HEX = "bd49a2a4d85174a1c5f602e1f5f194623cae80adeb37f9b9d842e5b8dd8f76ed"


def test_official_cross_test_vector(tmp_path: Path, tmp_git_repo: Path) -> None:
    work_dir = tmp_path / "work"
    work_dir.mkdir()
    (work_dir / "a.md").write_bytes(b"A\n")
    (work_dir / "b.md").write_bytes(b"B")

    dir_tree = merkle_from_directory(work_dir)
    assert len(dir_tree.root) == 32
    assert format_merkle_v1(dir_tree.root) == _VECTOR_DIGEST
    assert len(format_merkle_v1(dir_tree.root)) == 55
    assert digest_hex(dir_tree.root) == _VECTOR_HEX

    # Independent manual check of domain-separated leaf + internal node formulas.
    l0 = hashlib.sha256(b"\x00" + hashlib.sha256(b"A\n").digest() + b"a.md").digest()
    l1 = hashlib.sha256(b"\x00" + hashlib.sha256(b"B").digest() + b"b.md").digest()
    assert dir_tree.root == hashlib.sha256(b"\x01" + l0 + l1).digest()

    commit_oid = commit_files(tmp_git_repo, {"a.md": b"A\n", "b.md": b"B"})
    repo = Repo.open(tmp_git_repo)
    git_tree = merkle_from_tree(repo, commit_oid)
    assert git_tree.root == dir_tree.root
    assert format_merkle_v1(git_tree.root) == _VECTOR_DIGEST
    assert digest_hex(git_tree.root) == _VECTOR_HEX


@pytest.mark.parametrize("n", [1, 2, 3, 4, 5, 6, 7, 8, 9, 15, 16, 17])
def test_rfc6962_inclusion_proofs_every_leaf_and_tamper_detection(n: int) -> None:
    files = [
        (f"f{i:02d}.txt".encode("ascii"), hashlib.sha256(f"payload-{i}".encode()).digest())
        for i in range(n)
    ]
    tree = build_merkle_tree(files)
    assert len(tree.leaves) == n

    for idx, (path_b, f_sha) in enumerate(files):
        audit = tree.inclusion_proof(idx)
        verify_inclusion_proof(
            path_b,
            f_sha,
            index=idx,
            tree_size=n,
            audit_path=audit,
            expected_root=tree.root,
        )

        # Tampered content, path, or sibling hash must fail.
        bad_sha = bytes([f_sha[0] ^ 0x01]) + f_sha[1:]
        with pytest.raises(VerificationError):
            verify_inclusion_proof(
                path_b, bad_sha, index=idx, tree_size=n, audit_path=audit, expected_root=tree.root
            )
        with pytest.raises(VerificationError):
            verify_inclusion_proof(
                path_b + b".x",
                f_sha,
                index=idx,
                tree_size=n,
                audit_path=audit,
                expected_root=tree.root,
            )
        if audit:
            bad_sib = bytes([audit[0][0] ^ 0x01]) + audit[0][1:]
            with pytest.raises(VerificationError):
                verify_inclusion_proof(
                    path_b,
                    f_sha,
                    index=idx,
                    tree_size=n,
                    audit_path=(bad_sib, *audit[1:]),
                    expected_root=tree.root,
                )
            with pytest.raises(VerificationError, match="length mismatch"):
                verify_inclusion_proof(
                    path_b,
                    f_sha,
                    index=idx,
                    tree_size=n,
                    audit_path=audit[:-1],
                    expected_root=tree.root,
                )
        with pytest.raises(VerificationError, match="length mismatch"):
            verify_inclusion_proof(
                path_b,
                f_sha,
                index=idx,
                tree_size=n,
                audit_path=(*audit, b"\x00" * 32),
                expected_root=tree.root,
            )


def test_domain_separation_and_empty_tree(tmp_path: Path, tmp_git_repo: Path) -> None:
    empty_dir = tmp_path / "empty"
    (empty_dir / "nested" / "deep").mkdir(parents=True)

    assert merkle_from_directory(empty_dir).root == EMPTY_TREE_ROOT
    repo = Repo.open(tmp_git_repo)
    assert merkle_from_tree(repo, _EMPTY_TREE_OID).root == EMPTY_TREE_ROOT

    # Domain separation: an internal node's 64-byte payload cannot collide with a leaf hash.
    a = hashlib.sha256(b"left").digest()
    b = hashlib.sha256(b"right").digest()
    assert node_hash(a, b) != leaf_hash(b, a)
    assert EMPTY_TREE_ROOT != leaf_hash(b"", hashlib.sha256(b"").digest())

    # Adding an empty directory alongside a file must not change the root.
    dir_a = tmp_path / "with_empty"
    dir_b = tmp_path / "without_empty"
    (dir_a / "empty_sub").mkdir(parents=True)
    (dir_a / "note.md").write_bytes(b"content")
    dir_b.mkdir()
    (dir_b / "note.md").write_bytes(b"content")
    assert merkle_from_directory(dir_a).root == merkle_from_directory(dir_b).root


def test_select_snapshot_indices_and_inclusion_json_validation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from fossils import merkle as merkle_mod

    paths = [
        b"README.md",
        b"chapters/ch01.md",
        b"chapters/ch02.md",
        b"figures/fig1.png",
    ]
    assert select_snapshot_indices(paths, ["chapters/ch01.md"]) == [1]
    assert select_snapshot_indices(paths, ["chapters"]) == [1, 2]
    assert select_snapshot_indices(paths, ["chapters/", "chapters/ch01.md", "README.md"]) == [
        0,
        1,
        2,
    ]

    for bad in (
        [],
        [""],
        ["../etc/passwd"],
        ["/abs.md"],
        ["missing.md"],
        ["chapters/ch99.md"],
        ["\ud800bad"],
    ):
        with pytest.raises(ConfigError):
            select_snapshot_indices(paths, bad)

    files = [(p, hashlib.sha256(p).digest()) for p in paths]
    tree = build_merkle_tree(files)
    inc = build_inclusion_proof(tree, [1, 3])
    raw = encode_inclusion_json(inc)
    parsed = parse_inclusion_json(raw, expected_digest=format_merkle_v1(tree.root))
    assert parsed == inc

    # Oversized inclusion.json must fail at export/encode time with ConfigError.
    monkeypatch.setattr(merkle_mod, "INCLUSION_MAX_BYTES", 64)
    with pytest.raises(ConfigError, match="use a full export instead of --only"):
        encode_inclusion_json(inc)
    monkeypatch.undo()

    # Malformed or mismatched inclusion.json must fail closed (including surrogates & huge ints).
    wrong_digest = format_merkle_v1(b"\x00" * 32)
    with pytest.raises(VerificationError, match="does not match digest.merkle-v1"):
        parse_inclusion_json(raw, expected_digest=wrong_digest)

    raw_huge_int = (
        f'{{"format":"fossils-inclusion-v2","digest":"{format_merkle_v1(tree.root).decode().strip()}",'
        f'"tree_size":{"9" * 5000},"files":[]}}'
    ).encode("utf-8")
    with pytest.raises(VerificationError, match="invalid inclusion.json"):
        parse_inclusion_json(raw_huge_int, expected_digest=format_merkle_v1(tree.root))

    raw_surrogate = (
        f'{{"format":"fossils-inclusion-v2","digest":"{format_merkle_v1(tree.root).decode().strip()}",'
        f'"tree_size":4,"files":[{{"path":"\\ud800","index":0,"audit_path":[]}}]}}'
    ).encode("utf-8")
    with pytest.raises(VerificationError, match="invalid UTF-8 path"):
        parse_inclusion_json(raw_surrogate, expected_digest=format_merkle_v1(tree.root))

    obj = json.loads(raw.decode("utf-8"))
    bad_cases = [
        {**obj, "format": "fossils-inclusion-v1"},
        {**obj, "tree_size": True},
        {**obj, "tree_size": 0},
        {**obj, "files": []},
        {**obj, "files": [{**obj["files"][0], "index": True}]},
        {**obj, "files": [obj["files"][0], obj["files"][0]]},
        {**obj, "files": [{**obj["files"][0], "audit_path": []}]},
        {**obj, "files": [{**obj["files"][0], "audit_path": ["zz" * 32, "00" * 32]}]},
    ]
    for bad_obj in bad_cases:
        with pytest.raises(VerificationError):
            parse_inclusion_json(
                json.dumps(bad_obj).encode("utf-8"),
                expected_digest=format_merkle_v1(tree.root),
            )


def test_crlf_preserved_verbatim(tmp_path: Path, tmp_git_repo: Path) -> None:
    crlf_dir = tmp_path / "crlf"
    lf_dir = tmp_path / "lf"
    crlf_dir.mkdir()
    lf_dir.mkdir()
    (crlf_dir / "doc.txt").write_bytes(b"hello\r\nworld\r\n")
    (lf_dir / "doc.txt").write_bytes(b"hello\nworld\n")

    crlf_digest = merkle_from_directory(crlf_dir).root
    lf_digest = merkle_from_directory(lf_dir).root
    assert crlf_digest != lf_digest

    commit_oid = commit_files(tmp_git_repo, {"doc.txt": b"hello\r\nworld\r\n"})
    repo = Repo.open(tmp_git_repo)
    assert merkle_from_tree(repo, commit_oid).root == crlf_digest


def test_executable_mode_100755_matches_100644(tmp_git_repo: Path) -> None:
    repo = Repo.open(tmp_git_repo)
    oid = git(
        tmp_git_repo,
        "hash-object",
        "-w",
        "--stdin",
        input_bytes=b"#!/bin/sh\necho hi\n",
    )

    tree_644 = git(tmp_git_repo, "mktree", input_bytes=f"100644 blob {oid}\trun.sh\n".encode())
    tree_755 = git(tmp_git_repo, "mktree", input_bytes=f"100755 blob {oid}\trun.sh\n".encode())

    assert merkle_from_tree(repo, tree_644).root == merkle_from_tree(repo, tree_755).root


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

    commit_oid = commit_files(tmp_git_repo, files)
    repo = Repo.open(tmp_git_repo)

    dir_digest = merkle_from_directory(work_dir).root
    tree_digest = merkle_from_tree(repo, commit_oid).root
    assert tree_digest == dir_digest

    real_entries = repo.ls_tree_recursive(commit_oid)
    monkeypatch.setattr(
        Repo,
        "ls_tree_recursive",
        lambda _self, _t: list(reversed(real_entries)),
    )
    assert merkle_from_tree(repo, commit_oid).root == dir_digest


def test_large_file_streaming_and_duplicate_blobs(tmp_path: Path, tmp_git_repo: Path) -> None:
    payload = b"0123456789abcdef" * 16384
    files = {"big1.bin": payload, "sub/big2.bin": payload}

    work_dir = tmp_path / "large"
    for rel, content in files.items():
        p = work_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(content)

    commit_oid = commit_files(tmp_git_repo, files)
    repo = Repo.open(tmp_git_repo)
    assert merkle_from_tree(repo, commit_oid).root == merkle_from_directory(work_dir).root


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
        b"..\\..\\canary.txt",
        b"dir\\file.txt",
        b"C:\\canary.txt",
        b"bad<name.txt",
        b"bad>name.txt",
        b"2026:12:25.md",
        b'quote"name.txt',
        b"pipe|name.txt",
        b"what?.md",
        b"star*.md",
        b"trailing-space ",
        b"dir /file.md",
        b"trailing-dot.",
        b"dir./file.md",
        b"CON",
        b"con.txt",
        b"dir/PRN.md",
        b"AUX",
        b"sub/nul.tar.gz",
        b"COM1",
        b"com9.log",
        b"LPT1.bin",
        b"dir/lpt9",
        b"CON .txt",
    ],
)
def test_validate_path_rejects_unsafe_paths(bad_path: bytes) -> None:
    with pytest.raises(VerificationError) as exc_info:
        validate_path(bad_path, {})
    assert exc_info.value.exit_code == 3


@pytest.mark.parametrize(
    "good_path",
    [
        b".gitignore",
        b"dir/.hidden.md",
        b"console.md",
        b"common.py",
        b"null.txt",
        b"com10.txt",
        b"lpt0.txt",
        b"a.b.c.md",
        b"space inside/file name.md",
    ],
)
def test_validate_path_accepts_safe_cross_platform_paths(good_path: bytes) -> None:
    assert validate_path(good_path, {}) == good_path


def test_casefold_collision_in_validate_path_and_git_tree(tmp_git_repo: Path) -> None:
    seen: dict[str, str] = {}
    validate_path(b"dir/Note.md", seen)
    with pytest.raises(VerificationError):
        validate_path(b"DIR/note.md", seen)

    repo = Repo.open(tmp_git_repo)
    blob_a = git(tmp_git_repo, "hash-object", "-w", "--stdin", input_bytes=b"lower")
    blob_u = git(tmp_git_repo, "hash-object", "-w", "--stdin", input_bytes=b"upper")
    tree_input = f"100644 blob {blob_u}\tA.md\n100644 blob {blob_a}\ta.md\n".encode()
    tree_oid = git(tmp_git_repo, "mktree", input_bytes=tree_input)

    with pytest.raises(VerificationError, match="case-folding"):
        merkle_from_tree(repo, tree_oid)


def test_parent_dir_casefold_collision_rejected(tmp_path: Path, tmp_git_repo: Path) -> None:
    """Conflicting parent directory casings (`Notes/a.md` vs `notes/b.md`) are rejected fail-closed."""
    # Consistent directory casing across sibling/nested files passes and round-trips identically.
    ok_seen: dict[str, str] = {}
    validate_path(b"Notes/a.md", ok_seen)
    validate_path(b"Notes/b.md", ok_seen)
    validate_path(b"Notes/Sub/c.md", ok_seen)

    for first, second in [
        (b"Notes/a.md", b"notes/b.md"),
        (b"notes/b.md", b"Notes/a.md"),
        (b"A/B/x.md", b"A/b/y.md"),
        (b"A/B/x.md", b"a/B/y.md"),
    ]:
        seen: dict[str, str] = {}
        validate_path(first, seen)
        with pytest.raises(VerificationError, match="case-folding"):
            validate_path(second, seen)

    # Git object database is always case-sensitive (even on Windows), so build a real Git tree
    # with `Notes/a.md` and `notes/b.md` and confirm tree hashing rejects it.
    repo = Repo.open(tmp_git_repo)
    blob_a = git(tmp_git_repo, "hash-object", "-w", "--stdin", input_bytes=b"alpha\n")
    blob_b = git(tmp_git_repo, "hash-object", "-w", "--stdin", input_bytes=b"beta\n")
    tree_upper = git(tmp_git_repo, "mktree", input_bytes=f"100644 blob {blob_a}\ta.md\n".encode())
    tree_lower = git(tmp_git_repo, "mktree", input_bytes=f"100644 blob {blob_b}\tb.md\n".encode())
    root_tree = git(
        tmp_git_repo,
        "mktree",
        input_bytes=(
            f"040000 tree {tree_upper}\tNotes\n"
            f"040000 tree {tree_lower}\tnotes\n"
        ).encode(),
    )
    with pytest.raises(VerificationError, match="case-folding"):
        merkle_from_tree(repo, root_tree)

    # Standalone VERIFY.md template script must enforce the exact same parent-dir collision rule.
    from fossils.templates import VERIFY_MD

    script = VERIFY_MD.rsplit("python3 - <<'PYTHON'\n", 1)[1].split("\nPYTHON", 1)[0]
    ns: dict[str, object] = {}
    exec(script.split("\nroot_dir = ", 1)[0], ns)
    tpl_validate = ns["validate_path"]
    assert callable(tpl_validate)
    tpl_seen: dict[str, str] = {}
    tpl_validate(b"Notes/a.md", tpl_seen)
    with pytest.raises(ValueError, match="case-folding"):
        tpl_validate(b"notes/b.md", tpl_seen)

    # Mixed-case consistent directory tree round-trips identically between Git tree and disk.
    consistent_root = git(
        tmp_git_repo,
        "mktree",
        input_bytes=f"040000 tree {tree_upper}\tNotes\n".encode(),
    )
    work_dir = tmp_path / "roundtrip_work"
    (work_dir / "Notes").mkdir(parents=True)
    (work_dir / "Notes" / "a.md").write_bytes(b"alpha\n")
    assert merkle_from_tree(repo, consistent_root).root == merkle_from_directory(work_dir).root


def test_file_vs_dir_casefold_collision_both_orders(
    tmp_path: Path,
    tmp_git_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for first, second in [
        (b"foo", b"FOO/bar.txt"),
        (b"FOO/bar.txt", b"foo"),
        (b"sub/foo", b"SUB/FOO/bar.txt"),
        (b"SUB/FOO/bar.txt", b"sub/foo"),
    ]:
        seen: dict[str, str] = {}
        validate_path(first, seen)
        with pytest.raises(VerificationError, match="case-folding"):
            validate_path(second, seen)

    case_probe = tmp_path / "case_probe_A"
    case_probe.mkdir()
    if not (tmp_path / "case_probe_a").exists():
        root1 = tmp_path / "file_vs_dir_root"
        (root1 / "FOO").mkdir(parents=True)
        (root1 / "foo").write_bytes(b"file")
        (root1 / "FOO" / "bar.txt").write_bytes(b"nested")
        with pytest.raises(VerificationError, match="case-folding"):
            merkle_from_directory(root1)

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
                merkle_from_directory(root2)
        monkeypatch.setattr(os, "scandir", real_scandir)

    repo = Repo.open(tmp_git_repo)
    blob_oid = git(tmp_git_repo, "hash-object", "-w", "--stdin", input_bytes=b"data")
    sub_tree = git(tmp_git_repo, "mktree", input_bytes=f"100644 blob {blob_oid}\tbar.txt\n".encode())
    root_tree = git(
        tmp_git_repo,
        "mktree",
        input_bytes=(f"040000 tree {sub_tree}\tFOO\n100644 blob {blob_oid}\tfoo\n").encode(),
    )
    with pytest.raises(VerificationError, match="case-folding"):
        merkle_from_tree(repo, root_tree)

    entry_file = TreeEntry(mode="100644", obj_type="blob", oid=blob_oid, path=b"foo")
    entry_nested = TreeEntry(mode="100644", obj_type="blob", oid=blob_oid, path=b"FOO/bar.txt")
    for ordered in ([entry_file, entry_nested], [entry_nested, entry_file]):
        monkeypatch.setattr(Repo, "ls_tree_recursive", lambda _self, _t, _e=ordered: _e)
        with pytest.raises(VerificationError, match="case-folding"):
            merkle_from_tree(repo, _EMPTY_TREE_OID)


def test_tree_rejects_control_char_in_filename(
    tmp_git_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = Repo.open(tmp_git_repo)
    blob_oid = git(tmp_git_repo, "hash-object", "-w", "--stdin", input_bytes=b"x")

    monkeypatch.setattr(
        Repo,
        "ls_tree_recursive",
        lambda _self, _t: [
            TreeEntry(mode="100644", obj_type="blob", oid=blob_oid, path=b"bad\nname")
        ],
    )
    with pytest.raises(VerificationError, match="control character"):
        merkle_from_tree(repo, _EMPTY_TREE_OID)


def test_directory_rejects_symlink_and_non_regular_file(tmp_path: Path) -> None:
    import sys

    root = tmp_path / "with_symlink"
    root.mkdir()
    target = root / "real.txt"
    target.write_bytes(b"real")
    try:
        (root / "link.txt").symlink_to(target)
    except OSError:
        if sys.platform == "win32":
            pytest.skip("symlink creation requires privileges on Windows")
        raise

    with pytest.raises(VerificationError, match="symlink"):
        merkle_from_directory(root)

    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    link_dir = tmp_path / "link_dir"
    link_dir.symlink_to(real_dir)
    with pytest.raises(VerificationError, match="symlink"):
        merkle_from_directory(link_dir)

    fifo_dir = tmp_path / "with_fifo"
    fifo_dir.mkdir()
    fifo_path = fifo_dir / "pipe"
    try:
        os.mkfifo(fifo_path)
    except (AttributeError, OSError):
        pytest.skip("FIFO creation unsupported on this filesystem")
    with pytest.raises(VerificationError, match="non-regular"):
        merkle_from_directory(fifo_dir)


def test_tree_rejects_symlink_120000_and_submodule_160000(tmp_git_repo: Path) -> None:
    repo = Repo.open(tmp_git_repo)
    blob_oid = git(tmp_git_repo, "hash-object", "-w", "--stdin", input_bytes=b"target")

    symlink_tree = git(
        tmp_git_repo, "mktree", input_bytes=f"120000 blob {blob_oid}\tlink\n".encode()
    )
    with pytest.raises(VerificationError, match="symlink"):
        merkle_from_tree(repo, symlink_tree)

    commit_oid = commit_files(tmp_git_repo, {"readme.txt": b"base"})
    submodule_tree = git(
        tmp_git_repo, "mktree", input_bytes=f"160000 commit {commit_oid}\tsubmod\n".encode()
    )
    with pytest.raises(VerificationError, match="submodule"):
        merkle_from_tree(repo, submodule_tree)


def test_format_helpers_reject_wrong_length() -> None:
    with pytest.raises(VerificationError):
        format_merkle_v1(b"short")
    with pytest.raises(VerificationError):
        digest_hex(b"short")


def test_frozen_merkle_v1_and_proof_v2_golden_vectors() -> None:
    """Frozen cross-version golden vectors for merkle-v1, inclusion-v2, and proof-id."""
    from fossils.records import ProofMaterials, compute_proof_id

    # Empty tree uses domain-separated SHA256(0x02), distinct from RFC 6962 Section 2.1 SHA256("").
    empty_tree = build_merkle_tree([])
    assert empty_tree.root == EMPTY_TREE_ROOT
    assert empty_tree.root != hashlib.sha256(b"").digest()
    assert format_merkle_v1(empty_tree.root) == (
        b"merkle-v1:28G0yQD/5I1XW12lxjgEASX2XbD+PiRJS3bqmGRX2YY=\n"
    )
    assert digest_hex(empty_tree.root) == (
        "dbc1b4c900ffe48d575b5da5c638040125f65db0fe3e24494b76ea986457d986"
    )

    # Non-power-of-2 5-file snapshot (including nested dirs, binary bytes, empty file).
    files = [
        (b"alpha.txt", b"hello\n"),
        (b"chapters/ch01.md", b"# Chapter 1\nBody\n"),
        (b"chapters/ch02.md", b"# Chapter 2\n"),
        (b"img/pic.bin", b"\x89PNG\r\n\x1a\n\x00\x01\x02"),
        (b"z.txt", b""),
    ]
    tree5 = build_merkle_tree([(p, hashlib.sha256(c).digest()) for p, c in files])
    d5 = format_merkle_v1(tree5.root)
    assert d5 == b"merkle-v1:7LoFrQT1W7IZxyHzQzA280i8bQZi2OJ4DOxH7ryp8gg=\n"
    assert digest_hex(tree5.root) == (
        "ecba05ad04f55bb219c721f3433036f348bc6d0662d8e2780cec47eebca9f208"
    )

    inc5 = encode_inclusion_json(build_inclusion_proof(tree5, [1, 3]))
    assert hashlib.sha256(inc5).hexdigest() == (
        "aa2165713d465bc604a273756c952190917ca9d67a2e4cbfd4128d576d28021a"
    )
    parsed = parse_inclusion_json(inc5, expected_digest=d5)
    assert parsed.tree_size == 5
    assert [(e.path, e.index) for e in parsed.files] == [
        (b"chapters/ch01.md", 1),
        (b"img/pic.bin", 3),
    ]

    mat = ProofMaterials(
        digest_merkle_v1=d5,
        author_pub=(
            b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGoldenTestKey000000000000000000000000000000\n"
        ),
        work_sig=b"-----BEGIN SSH SIGNATURE-----\nGOLDEN\n-----END SSH SIGNATURE-----\n",
        signed_ots=b"golden-ots-bytes",
    )
    assert compute_proof_id(mat) == (
        "f8be88f85564d4de76d4129152582141895198cacfd0486536f7383412beb517"
    )


def test_lfs_pointer_rejected_in_tree_and_skipped_in_batch_roots(tmp_git_repo: Path) -> None:
    lfs_pointer = (
        b"version https://git-lfs.github.com/spec/v1\n"
        b"oid sha256:4d7a214614ab2935c943f9e0ff69d22eadbb8f32b1258daaa5e2ca24d17e2393\n"
        b"size 65536\n"
    )
    valid_commit = commit_files(tmp_git_repo, {"doc.txt": b"hello\n"})
    lfs_commit = commit_files(tmp_git_repo, {"media.bin": lfs_pointer})
    lfs_shared_commit = commit_files(tmp_git_repo, {"doc.txt": b"hello\n", "copy.bin": lfs_pointer})

    valid_tree = git(tmp_git_repo, "rev-parse", f"{valid_commit}^{{tree}}")
    lfs_tree = git(tmp_git_repo, "rev-parse", f"{lfs_commit}^{{tree}}")
    lfs_shared_tree = git(tmp_git_repo, "rev-parse", f"{lfs_shared_commit}^{{tree}}")

    repo = Repo.open(tmp_git_repo)
    with pytest.raises(VerificationError, match="Git LFS pointer"):
        merkle_from_tree(repo, lfs_tree)

    roots = merkle_roots_for_trees(repo, [valid_tree, lfs_tree, lfs_shared_tree, _EMPTY_TREE_OID])
    assert roots == {
        valid_tree: digest_hex(merkle_from_tree(repo, valid_tree).root),
        _EMPTY_TREE_OID: digest_hex(EMPTY_TREE_ROOT),
    }


def test_directory_hash_preserves_crlf_and_ctrl_z_bytes(tmp_git_repo: Path, tmp_path: Path) -> None:
    """`open_regular_file` must open in binary mode so CRLF and 0x1A (Ctrl-Z) are never altered."""
    payload = b"line1\r\nline2\x1a\x00after-ctrl-z\r\n"
    commit_oid = commit_files(tmp_git_repo, {"bin.dat": payload})
    export_dir = tmp_path / "binary_work"
    export_dir.mkdir()
    (export_dir / "bin.dat").write_bytes(payload)

    repo = Repo.open(tmp_git_repo)
    assert merkle_from_directory(export_dir).root == merkle_from_tree(repo, commit_oid).root
