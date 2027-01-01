"""Unit & CLI tests for offline bidirectional `fossils search` and CSV export."""

from __future__ import annotations

import ast
import csv
import io
import json
import os
import re
import sys
import textwrap
from pathlib import Path

import pytest
from conftest import FakeOtsBackend, commit_file, commit_files, git, write_config

from fossils.cli import main
from fossils.config import Config
from fossils.export import export_proof
from fossils.git import ConfigError, Repo, TreeEntry
from fossils.merkle import DIGEST_FILENAME, DIGEST_SCHEME, digest_hex, format_merkle_v1, merkle_from_tree
from fossils.publish import publish_proofs
from fossils.records import RECORDS_REF
from fossils.render import render_json
from fossils.search import (
    _CSV_COLUMNS,
    ProofInfo,
    SearchEntry,
    SearchReport,
    format_search_report,
    search_repo,
    write_search_csv,
)
from fossils.signing import derive_public_key, public_key_fingerprint
from fossils.stamp import stamp, update_pending


def test_search_bidirectional_local_confirmed_pending_and_csv(
    tmp_git_repo: Path,
    tmp_path: Path,
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    write_config(tmp_git_repo, signing_key=ssh_ed25519_key, work_branch="main")
    c1 = commit_file(tmp_git_repo, "doc.md", b"v1\n", "release v1")
    git(tmp_git_repo, "tag", "v0.1.0", c1)
    c2 = commit_file(tmp_git_repo, "doc.md", b"v2\n", "work in progress")
    c3 = commit_file(tmp_git_repo, "doc.md", b"v3\n", "unstamped commit")

    repo = Repo.open(tmp_git_repo)
    cfg = Config.from_repo(repo)
    m1 = digest_hex(merkle_from_tree(repo, c1).root)
    m2 = digest_hex(merkle_from_tree(repo, c2).root)
    m3 = digest_hex(merkle_from_tree(repo, c3).root)

    # Confirm c1, leave c2 pending, leave c3 unstamped.
    backend = FakeOtsBackend(block_height=910001, confirmed=True)
    stamp(repo, cfg, target=c1, ots_backend=backend)
    update_pending(repo, cfg, ots_backend=backend)
    stamp(repo, cfg, target=c2, ots_backend=FakeOtsBackend(confirmed=False))

    # 1. Lookup by exact Git tag -> finds commit + confirmed proof (with block height & disclaimer).
    r_tag = search_repo(repo, "v0.1.0")
    assert r_tag.batch is False
    assert len(r_tag.entries) == 1
    e1 = r_tag.entries[0]
    assert e1.digest_hex == m1
    assert [c.oid for c in e1.commits] == [c1]
    assert len(e1.proofs) == 1
    assert e1.proofs[0].status == "confirmed"
    assert e1.proofs[0].block_height == 910001
    out_tag = format_search_report(r_tag)
    assert f"[{c1[:8]}] (v0.1.0)" in out_tag
    assert "block=910001" in out_tag
    assert "offline read-only lookup" in out_tag

    # 2. Lookup by 8-char digest hex prefix -> finds pending entry + commit.
    r_pend = search_repo(repo, m2[:8])
    assert r_pend.entries[0].digest_hex == m2
    assert [c.oid for c in r_pend.entries[0].commits] == [c2]
    assert r_pend.entries[0].proofs[0].status == "pending"

    # 3. Lookup unstamped commit by 8-char commit hash -> finds commit, 0 proofs.
    r_unstamped = search_repo(repo, c3[:8])
    assert r_unstamped.entries[0].digest_hex == m3
    assert [c.oid for c in r_unstamped.entries[0].commits] == [c3]
    assert r_unstamped.entries[0].proofs == ()

    # 4. CSV export via CLI (`--csv -` and `--csv <file>`), plus symlink refusal.
    monkeypatch.chdir(tmp_git_repo)
    assert main(["search", c1[:8], "--csv", "-"]) == 0
    reader = csv.DictReader(io.StringIO(capsys.readouterr().out))
    assert reader.fieldnames == [
        "digest_hex",
        "digest_merkle_v1",
        "commit_oid",
        "commit_short",
        "tags",
        "commit_date",
        "commit_subject",
        "proof_status",
        "proof_id",
        "signer_fingerprint",
        "block_height",
        "proof_source",
    ]
    rows = list(reader)
    assert len(rows) == 1
    assert rows[0]["digest_hex"] == m1
    assert rows[0]["commit_short"] == c1[:8]
    assert rows[0]["tags"] == "v0.1.0"
    assert rows[0]["proof_status"] == "confirmed"
    assert rows[0]["block_height"] == "910001"

    csv_file = tmp_path / "out" / "single.csv"
    assert main(["search", "v0.1.0", "--csv", str(csv_file)]) == 0
    capsys.readouterr()
    expected_buf = io.StringIO()
    write_search_csv(r_tag, expected_buf)
    assert csv_file.read_text(encoding="utf-8") == expected_buf.getvalue()
    assert b"\r\n" not in csv_file.read_bytes()

    sym_csv = tmp_path / "link.csv"
    try:
        sym_csv.symlink_to(csv_file)
    except OSError:
        pass
    else:
        assert main(["search", "v0.1.0", "--csv", str(sym_csv)]) == 2
        assert "symlink" in capsys.readouterr().err

    # 5. Moving refs, merkle-v1:<base64>, and <8-char prefixes are rejected fail-closed.
    for bad in ("HEAD", "HEAD~1", "main", c1[:7], m1[:7], f"merkle-v1:{'A' * 43}="):
        with pytest.raises(ConfigError):
            search_repo(repo, bad)


def test_search_csv_atomic_tempfile_and_utf8_stdout_under_non_utf8_stream(
    tmp_git_repo: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """`--csv <file>` replaces atomically without truncating on failure; `--csv -` streams UTF-8 LF even on GBK/cp1252 stdout."""
    c1 = commit_file(tmp_git_repo, "doc.md", b"v1\n", "中文标题 + 🚀 + café")
    monkeypatch.chdir(tmp_git_repo)

    # 1. Atomic replace failure preserves existing CSV and cleans up staged `.tmp-search-*`.
    csv_file = tmp_path / "existing.csv"
    csv_file.write_text("keep,me\n", encoding="utf-8")
    with monkeypatch.context() as mp:
        mp.setattr(os, "replace", lambda _s, _d: (_ for _ in ()).throw(OSError("replace denied")))
        assert main(["search", c1[:8], "--csv", str(csv_file)]) == 1
    assert "replace denied" in capsys.readouterr().err
    assert csv_file.read_text(encoding="utf-8") == "keep,me\n"
    assert list(tmp_path.glob(".tmp-search-*")) == []

    # 2. `--csv -` streams UTF-8 + LF bytes even when sys.stdout is a strict GBK / cp1252 wrapper.
    for enc in ("gbk", "cp1252"):
        raw_buf = io.BytesIO()
        strict_stream = io.TextIOWrapper(raw_buf, encoding=enc, errors="strict", newline="\r\n")
        with monkeypatch.context() as mp:
            mp.setattr(sys, "stdout", strict_stream)
            assert main(["search", c1[:8], "--csv", "-"]) == 0
        payload = raw_buf.getvalue()
        assert b"\r\n" not in payload
        assert "中文标题 + 🚀 + café" in payload.decode("utf-8")


def test_search_escapes_proof_paths_only_in_terminal_output() -> None:
    name = "归档 café\n\r\x1b[31m\x7f\x9b2J"
    source = f"proofs/{name}"
    proofs = (ProofInfo("external", source=source), ProofInfo("pending", proof_id=name))
    report = SearchReport("a" * 8, False, (SearchEntry("a" * 64, proofs=proofs),))

    text = format_search_report(report)
    assert text.count(r"归档 café\x0a\x0d\x1b[31m\x7f\x9b2J") == 2
    assert name not in text
    data = json.loads(render_json(command="search", exit_code=0, data=report))["data"]
    assert data["entries"][0]["proofs"][0]["source"] == source
    buf = io.StringIO()
    write_search_csv(report, buf)
    assert next(csv.DictReader(io.StringIO(buf.getvalue())))["proof_source"] == source


def test_search_external_proofs_batch_plain_repo_and_csv(
    tmp_git_repo: Path,
    tmp_path: Path,
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Reverse-match a public proofs checkout against a plain Git repo with NO refs/fossils/records."""
    write_config(tmp_git_repo, signing_key=ssh_ed25519_key, work_branch="main")
    c1 = commit_files(
        tmp_git_repo,
        {"book.md": b"Chapter 1\n", "run.sh": b"#!/bin/sh\necho hi\n"},
        "v1 with exec",
    )
    # Mark run.sh executable (100755) on c1 to verify mode-normalized reverse matching!
    git(tmp_git_repo, "update-index", "--chmod=+x", "run.sh")
    git(tmp_git_repo, "commit", "--amend", "--no-edit")
    c1 = git(tmp_git_repo, "rev-parse", "HEAD")
    git(tmp_git_repo, "tag", "v1.0", c1)

    c2 = commit_file(tmp_git_repo, "book.md", b"Chapter 1 + 2\n", "v2")
    # Create a detached commit that will later be orphaned (to test unmatched proof).
    c_orphan = commit_file(tmp_git_repo, "temp.txt", b"ephemeral\n", "orphan draft")

    repo = Repo.open(tmp_git_repo)
    cfg = Config.from_repo(repo)
    backend = FakeOtsBackend(block_height=920001, confirmed=True)
    for target, height in ((c1, 920001), (c2, 920002), (c_orphan, 920003)):
        backend.block_height = height
        stamp(repo, cfg, target=target, ots_backend=backend)
        update_pending(repo, cfg, ots_backend=backend)

    # Publish all 3 proofs to a bare public repo, then check out the public proofs branch.
    pub_bare = tmp_path / "public.git"
    pub_bare.mkdir()
    git(pub_bare, "init", "--bare")
    publish_proofs(
        repo,
        cfg,
        publish_all=True,
        remote=str(pub_bare),
        branch="proofs",
        ots_backend=backend,
    )
    pub_checkout = tmp_path / "public_proofs"
    git(
        tmp_path,
        "clone",
        "-c",
        "core.longpaths=true",
        "--branch",
        "proofs",
        str(pub_bare),
        str(pub_checkout),
    )

    # Export single evidence package for c1 to test single proof dir & evidence root lookup.
    evidence_dir = tmp_path / "evidence_v1"
    export_proof(repo, cfg, version="v1.0", dest=evidence_dir, ots_backend=FakeOtsBackend(no_bitcoin_node=True))

    # Drop c_orphan from main, then clone a completely plain repo (ZERO refs/fossils/*).
    git(tmp_git_repo, "reset", "--hard", c2)
    plain_clone = tmp_path / "plain_work"
    git(tmp_path, "clone", str(tmp_git_repo), str(plain_clone))
    plain_repo = Repo.open(plain_clone)
    assert plain_repo.resolve_ref("refs/fossils/records") is None

    # 1. Batch reverse-match entire public proofs checkout against plain repo.
    batch_report = search_repo(plain_repo, str(pub_checkout))
    assert batch_report.batch is True
    assert len(batch_report.entries) == 3
    matched_commits = {c.oid for e in batch_report.entries for c in e.commits}
    assert matched_commits == {c1, c2}
    unmatched = [e for e in batch_report.entries if not e.commits]
    assert len(unmatched) == 1
    assert unmatched[0].proofs[0].block_height == 920003

    rendered = format_search_report(batch_report)
    assert "Matched 2/3 digests to repository commits:" in rendered
    assert f"[{c1[:8]}] (v1.0)" in rendered
    assert f"[{c2[:8]}]" in rendered
    assert "(no matching commit)" in rendered
    assert "offline read-only lookup" in rendered

    # 2. Single proof lookup via evidence root AND via `proof/digest.merkle-v1` file.
    r_ev = search_repo(plain_repo, str(evidence_dir))
    assert r_ev.batch is False
    assert [c.oid for c in r_ev.entries[0].commits] == [c1]
    assert r_ev.entries[0].proofs[0].block_height == 920001

    r_file = search_repo(plain_repo, str(evidence_dir / "proof" / "digest.merkle-v1"))
    assert [c.oid for c in r_file.entries[0].commits] == [c1]

    # 3. Forward lookup in plain repo using `--proofs <public_proofs>` + batch CSV export.
    monkeypatch.chdir(plain_clone)
    assert main(["search", c1[:8], "--proofs", str(pub_checkout)]) == 0
    fwd_out = capsys.readouterr().out
    assert "block=920001" in fwd_out
    assert f"[{c1[:8]}] (v1.0)" in fwd_out

    batch_csv = tmp_path / "alignment.csv"
    assert main(["search", str(pub_checkout), "--csv", str(batch_csv)]) == 0
    capsys.readouterr()
    csv_rows = list(csv.DictReader(io.StringIO(batch_csv.read_text(encoding="utf-8"))))
    assert len(csv_rows) == 3
    assert {row["commit_short"] for row in csv_rows} == {c1[:8], c2[:8], ""}

    # 4. Combining a path target with `--proofs` is rejected cleanly (exit 2).
    assert main(["search", str(pub_checkout), "--proofs", str(pub_checkout)]) == 2
    assert "--proofs" in capsys.readouterr().err


def test_search_rejects_symlinked_intermediate_proofs_dir_and_malformed_digests(
    tmp_git_repo: Path,
    tmp_path: Path,
    ssh_ed25519_key: Path,
) -> None:
    """`fossils search` refuses symlinked intermediate `proofs/` and malformed hex candidates."""
    write_config(tmp_git_repo, signing_key=ssh_ed25519_key, work_branch="main")
    c1 = commit_file(tmp_git_repo, "doc.md", b"hello\n", "initial")
    repo = Repo.open(tmp_git_repo)
    cfg = Config.from_repo(repo)
    m1 = digest_hex(merkle_from_tree(repo, c1).root)

    backend = FakeOtsBackend(block_height=930001, confirmed=True)
    stamp(repo, cfg, target=c1, ots_backend=backend)
    update_pending(repo, cfg, ots_backend=backend)

    # 1. Symlinked intermediate `proofs/` directory is rejected; real `proofs/merkle-v1/` works.
    ext_bytes = b"\xab" * 32
    ext_hex = digest_hex(ext_bytes)
    pid_hex = "cd" * 32

    external_store = tmp_path / "external_store"
    ext_pid_dir = external_store / DIGEST_SCHEME / ext_hex / pid_hex
    ext_pid_dir.mkdir(parents=True)
    (ext_pid_dir / DIGEST_FILENAME).write_bytes(format_merkle_v1(ext_bytes))

    untrusted = tmp_path / "untrusted_bundle"
    untrusted.mkdir()
    try:
        (untrusted / "proofs").symlink_to(external_store)
    except OSError:
        pass
    else:
        with pytest.raises(ConfigError):
            search_repo(repo, str(untrusted))
        with pytest.raises(ConfigError):
            search_repo(repo, c1[:8], proofs_dir=untrusted)

    valid_bundle = tmp_path / "valid_bundle"
    valid_pid_dir = valid_bundle / "proofs" / DIGEST_SCHEME / ext_hex / pid_hex
    valid_pid_dir.mkdir(parents=True)
    (valid_pid_dir / DIGEST_FILENAME).write_bytes(format_merkle_v1(ext_bytes))
    assert [e.digest_hex for e in search_repo(repo, str(valid_bundle)).entries] == [ext_hex]
    # External `--proofs` lookup stays isolated from local `refs/fossils/records`.
    assert search_repo(repo, ext_hex[:8], proofs_dir=valid_bundle).entries[0].digest_hex == ext_hex
    with pytest.raises(ConfigError):
        search_repo(repo, m1[:8], proofs_dir=valid_bundle)

    # 2. Malformed pending digest_hex and non-hex records tree entries fail closed with ConfigError.
    pending_root = repo.common_dir / "fossils" / "pending"
    bad_pending = pending_root / "bad-pending"
    bad_pending.mkdir(parents=True)
    (bad_pending / "meta.json").write_text(
        json.dumps({"request_id": "bad-pending", "digest_hex": "deadbeef"}),
        encoding="utf-8",
    )
    with pytest.raises(ConfigError):
        search_repo(repo, "deadbeef")

    # Duplicate digest across records and local pending resolves without ambiguity.
    dup_pending = pending_root / "dup-pending"
    dup_pending.mkdir(parents=True)
    (dup_pending / "meta.json").write_text(
        json.dumps({"request_id": "dup-pending", "digest_hex": m1}),
        encoding="utf-8",
    )
    dup_report = search_repo(repo, m1[:8])
    assert dup_report.entries[0].digest_hex == m1
    assert {p.status for p in dup_report.entries[0].proofs} == {"confirmed", "pending"}

    # Non-hex `refs/fossils/records:proofs/merkle-v1` tree name never crashes with ValueError.
    (bad_pending / "meta.json").unlink()
    blob_oid = repo.hash_object_write(b"stub")
    leaf = repo.mktree([TreeEntry("100644", "blob", blob_oid, b"digest.merkle-v1")])
    bad_dir = repo.mktree([TreeEntry("040000", "tree", leaf, ("0" * 64).encode("ascii"))])
    scheme = repo.mktree([TreeEntry("040000", "tree", bad_dir, b"deadbeefzz")])
    proofs = repo.mktree([TreeEntry("040000", "tree", scheme, b"merkle-v1")])
    rec_root = repo.mktree([TreeEntry("040000", "tree", proofs, b"proofs")])
    old_rec = repo.resolve_ref(RECORDS_REF)
    rec_commit = repo.commit_tree(rec_root, [], "malformed records")
    repo.update_refs_atomic([(RECORDS_REF, rec_commit, old_rec)])
    with pytest.raises(ConfigError):
        search_repo(repo, "deadbeef")


def test_search_single_digest_ignores_unrelated_corrupt_record_and_worktree_pending_source(
    tmp_git_repo: Path,
    tmp_path: Path,
    ssh_ed25519_key: Path,
) -> None:
    """Single-digest search tolerates unrelated corrupt records and formats worktree pending paths."""
    write_config(tmp_git_repo, signing_key=ssh_ed25519_key, work_branch="main")
    c1 = commit_file(tmp_git_repo, "doc.md", b"v1\n", "confirmed commit")
    c2 = commit_file(tmp_git_repo, "doc.md", b"v2\n", "pending commit")
    repo = Repo.open(tmp_git_repo)
    cfg = Config.from_repo(repo)
    expected_fp = public_key_fingerprint(derive_public_key(ssh_ed25519_key))

    backend = FakeOtsBackend(block_height=940001, confirmed=True)
    stamp(repo, cfg, target=c1, ots_backend=backend)
    update_pending(repo, cfg, ots_backend=backend)
    pending_rep = stamp(repo, cfg, target=c2, ots_backend=FakeOtsBackend(confirmed=False))
    assert pending_rep.status == "created"
    assert pending_rep.request_id is not None

    # Inject an unrelated malformed digest directory into refs/fossils/records:proofs/merkle-v1/.
    old_rec = repo.resolve_ref(RECORDS_REF)
    assert old_rec is not None
    scheme_oid = repo.resolve_ref(f"{old_rec}:proofs/{DIGEST_SCHEME}")
    assert scheme_oid is not None
    bad_leaf = repo.mktree([TreeEntry("100644", "blob", repo.hash_object_write(b"x"), b"author.pub")])
    bad_dir = repo.mktree([TreeEntry("040000", "tree", bad_leaf, ("e" * 64).encode("ascii"))])
    corrupt_scheme = repo.mktree(
        [*repo.ls_tree(scheme_oid), TreeEntry("040000", "tree", bad_dir, ("f" * 64).encode("ascii"))]
    )
    corrupt_proofs = repo.mktree([TreeEntry("040000", "tree", corrupt_scheme, b"merkle-v1")])
    snaps_oid = repo.resolve_ref(f"{old_rec}:snapshots")
    assert snaps_oid is not None
    corrupt_root = repo.mktree(
        [
            TreeEntry("040000", "tree", corrupt_proofs, b"proofs"),
            TreeEntry("040000", "tree", snaps_oid, b"snapshots"),
        ]
    )
    corrupt_commit = repo.commit_tree(corrupt_root, [old_rec], "add unrelated corrupt digest")
    repo.update_refs_atomic([(RECORDS_REF, corrupt_commit, old_rec)])

    # 1. Single-digest confirmed search still succeeds despite unrelated corrupt digest.
    r_confirmed = search_repo(repo, c1[:8])
    assert len(r_confirmed.entries[0].proofs) == 1
    assert r_confirmed.entries[0].proofs[0].status == "confirmed"
    assert r_confirmed.entries[0].proofs[0].block_height == 940001
    assert r_confirmed.entries[0].proofs[0].signer_fingerprint == expected_fp

    # 2. Standard repo pending search formats `.git/fossils/pending/<id>` and reports signer fp.
    r_main_pending = search_repo(repo, c2[:8])
    p_main = r_main_pending.entries[0].proofs[0]
    assert p_main.status == "pending"
    assert p_main.signer_fingerprint == expected_fp
    assert p_main.source == f".git/fossils/pending/{pending_rep.request_id}"

    # 3. Linked Git worktree pending search reports signer fp and accurate common_dir path.
    wt_dir = tmp_path / "linked_wt"
    git(tmp_git_repo, "worktree", "add", "--detach", str(wt_dir), c2)
    wt_repo = Repo.open(wt_dir)
    r_wt_pending = search_repo(wt_repo, c2[:8])
    p_wt = r_wt_pending.entries[0].proofs[0]
    assert p_wt.status == "pending"
    assert p_wt.signer_fingerprint == expected_fp
    assert Path(p_wt.source) == wt_repo.common_dir / "fossils" / "pending" / pending_rep.request_id
    assert not p_wt.source.startswith(".git/")


def test_attach_proofs_workflow_csv_columns_match_search_contract() -> None:
    """`.github/workflows/attach-proofs.yml` only reads CSV columns emitted by `fossils search --csv`."""
    workflow = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "attach-proofs.yml"
    text = workflow.read_text(encoding="utf-8")
    match = re.search(r"python - <<'PY'\n(.*?)\n[ \t]*PY\b", text, re.DOTALL)
    assert match is not None
    tree = ast.parse(textwrap.dedent(match.group(1)), filename=str(workflow))

    keys: set[str] = set()
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "row"
            and node.func.attr == "get"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
        ):
            keys.add(node.args[0].value)
        elif (
            isinstance(node, ast.Subscript)
            and isinstance(node.value, ast.Name)
            and node.value.id == "row"
            and isinstance(node.slice, ast.Constant)
            and isinstance(node.slice.value, str)
        ):
            keys.add(node.slice.value)

    assert keys, "expected at least one CSV row column lookup in attach-proofs.yml"
    assert keys <= set(_CSV_COLUMNS), (
        f"unknown CSV columns in attach-proofs.yml: {sorted(keys - set(_CSV_COLUMNS))}"
    )


def test_search_ambiguous_path_and_tag_fails_closed(
    tmp_git_repo: Path,
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Bare targets matching both a local path (dir/file/symlink) and a Git tag fail closed with explicit hints."""
    write_config(tmp_git_repo, signing_key=ssh_ed25519_key, work_branch="main")
    c1 = commit_file(tmp_git_repo, "doc.md", b"v1\n", "draft 1")
    git(tmp_git_repo, "tag", "draft1", c1)
    git(tmp_git_repo, "tag", "notes.txt", c1)
    git(tmp_git_repo, "tag", "归档/初稿", c1)
    git(tmp_git_repo, "update-ref", "refs/tags/--csv", c1)
    c2 = commit_file(tmp_git_repo, "doc.md", b"v2\n", "draft 2")

    repo = Repo.open(tmp_git_repo)
    cfg = Config.from_repo(repo)
    backend = FakeOtsBackend(block_height=950001, confirmed=True)
    stamp(repo, cfg, target=c1, ots_backend=backend)
    stamp(repo, cfg, target=c2, ots_backend=backend)
    update_pending(repo, cfg, ots_backend=backend)

    m1 = digest_hex(merkle_from_tree(repo, c1).root)
    m2 = digest_hex(merkle_from_tree(repo, c2).root)
    export_proof(repo, cfg, version=c2[:8], dest=tmp_git_repo / "draft1")
    ext_proof = tmp_git_repo / "ext_c1"
    export_proof(repo, cfg, version=c1[:8], dest=ext_proof)

    # Plain non-proof file and nested Unicode directory colliding with tags.
    (tmp_git_repo / "notes.txt").write_text("ordinary file\n", encoding="utf-8")
    (tmp_git_repo / "归档" / "初稿").mkdir(parents=True)

    monkeypatch.chdir(tmp_git_repo)
    # 1. Proof dir vs tag (both default and with `--proofs`).
    for kwargs in ({}, {"proofs_dir": ext_proof}):
        with pytest.raises(ConfigError, match="ambiguous") as exc_info:
            search_repo(repo, "draft1", **kwargs)
        assert "refs/tags/draft1" in str(exc_info.value)
        assert "./draft1" in str(exc_info.value)
    assert search_repo(repo, "refs/tags/draft1").entries[0].digest_hex == m1
    assert search_repo(repo, "refs/tags/draft1", proofs_dir=ext_proof).entries[0].proofs[0].status == "external"
    assert search_repo(repo, "./draft1").entries[0].digest_hex == m2

    # Explicit tag and path selectors remain distinct even when their names coincide.
    export_proof(repo, cfg, version=c2[:8], dest=tmp_git_repo / "refs" / "tags" / "draft1")
    assert search_repo(repo, "refs/tags/draft1").entries[0].digest_hex == m1
    assert search_repo(repo, "refs/tags/draft1", proofs_dir=ext_proof).entries[0].digest_hex == m1
    assert search_repo(repo, "./refs/tags/draft1").entries[0].digest_hex == m2

    # 2. Ordinary file and nested Unicode directory colliding with tags fail closed as ambiguous.
    for bare in ("notes.txt", "归档/初稿"):
        with pytest.raises(ConfigError, match="ambiguous"):
            search_repo(repo, bare)
        assert search_repo(repo, f"refs/tags/{bare}").entries[0].digest_hex == m1

    # 3. Broken symlink colliding with a tag fails closed; `refs/tags/<tag>` works; `./<link>` refuses symlink.
    broken_link = tmp_git_repo / "broken-link"
    try:
        broken_link.symlink_to(tmp_git_repo / "does-not-exist")
    except OSError:
        pass
    else:
        git(tmp_git_repo, "tag", "broken-link", c1)
        with pytest.raises(ConfigError, match="ambiguous"):
            search_repo(repo, "broken-link")
        assert search_repo(repo, "refs/tags/broken-link").entries[0].digest_hex == m1
        with pytest.raises(ConfigError, match="symlink"):
            search_repo(repo, "./broken-link")

    # 4. CLI `--` separator cleanly passes a leading-dash tag (`--csv`) without triggering `--csv`.
    assert main(["search", "--json", "--", "--csv"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["data"]["entries"][0]["digest_hex"] == m1


def test_search_escapes_terminal_control_chars_in_proof_source(
    tmp_git_repo: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """`format_search_report` escapes C0, DEL, and C1 controls in `proof.source` while preserving normal paths and JSON."""
    m_bytes = b"\xaa" * 32
    m_hex = digest_hex(m_bytes)

    # 1. Direct report formatting check (works on all platforms including Windows).
    normal_source = "proofs/merkle-v1/归档/café normal path"
    tricky_source = "dir/\x00\t\n\r\x1b[31mINERT\x1b[0m\x7f\x80\x9b2J\x9f"
    report = SearchReport(
        query=m_hex[:12],
        batch=False,
        entries=(
            SearchEntry(
                digest_hex=m_hex,
                proofs=(
                    ProofInfo(status="external", source=normal_source),
                    ProofInfo(status="external", source=tricky_source),
                ),
            ),
        ),
    )
    rendered = format_search_report(report)
    assert f"({normal_source})" in rendered
    assert (
        "(dir/\\x00\\x09\\x0a\\x0d\\x1b[31mINERT\\x1b[0m\\x7f\\x80\\x9b2J\\x9f)" in rendered
    )
    proof_lines = [line for line in rendered.splitlines() if line.startswith("  - external")]
    assert len(proof_lines) == 2
    assert all(
        not (ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F) for line in proof_lines for ch in line
    )

    # 2. End-to-end CLI check via `fossils search <digest> --proofs <dir>` when host FS allows control chars.
    ext_root = tmp_path / "external"
    esc_name = "\x1b[31mINERT_MARKER\x1b[0m\r\x9b2J"
    esc_dir = ext_root / "proofs" / DIGEST_SCHEME / m_hex / esc_name
    try:
        esc_dir.mkdir(parents=True)
    except OSError:
        return
    (esc_dir / DIGEST_FILENAME).write_bytes(format_merkle_v1(m_bytes))

    monkeypatch.chdir(tmp_git_repo)
    assert main(["search", m_hex[:12], "--proofs", str(ext_root)]) == 0
    cli_out = capsys.readouterr().out
    assert "\\x1b[31mINERT_MARKER\\x1b[0m\\x0d\\x9b2J" in cli_out
    assert "\x1b" not in cli_out
    assert "\r" not in cli_out
    assert "\x9b" not in cli_out

    # `--json` preserves the exact unescaped path value on `ProofInfo.source`.
    assert main(["search", "--json", m_hex[:12], "--proofs", str(ext_root)]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert esc_name in payload["data"]["entries"][0]["proofs"][0]["source"]
