"""Unit & CLI tests for offline bidirectional `fossils search` and CSV export."""

from __future__ import annotations

import csv
import io
from pathlib import Path

import pytest
from conftest import FakeOtsBackend, commit_file, commit_files, git, write_config

from fossils.cli import main
from fossils.config import Config
from fossils.export import export_proof
from fossils.git import ConfigError, Repo
from fossils.merkle import DIGEST_FILENAME, DIGEST_SCHEME, digest_hex, format_merkle_v1, merkle_from_tree
from fossils.publish import publish_proofs
from fossils.search import format_search_csv, format_search_report, search_repo
from fossils.stamp import stamp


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
    stamp(repo, cfg, update_only=True, ots_backend=backend)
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
    assert e1.proofs[0].bitcoin_block == 910001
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
    rows = list(csv.DictReader(io.StringIO(capsys.readouterr().out)))
    assert len(rows) == 1
    assert rows[0]["digest_hex"] == m1
    assert rows[0]["commit_short"] == c1[:8]
    assert rows[0]["tags"] == "v0.1.0"
    assert rows[0]["proof_status"] == "confirmed"
    assert rows[0]["bitcoin_block"] == "910001"

    csv_file = tmp_path / "out" / "single.csv"
    assert main(["search", "v0.1.0", "--csv", str(csv_file)]) == 0
    capsys.readouterr()
    assert csv_file.read_text(encoding="utf-8") == format_search_csv(r_tag)

    sym_csv = tmp_path / "link.csv"
    sym_csv.symlink_to(csv_file)
    assert main(["search", "v0.1.0", "--csv", str(sym_csv)]) == 2
    assert "symlink" in capsys.readouterr().err

    # 5. Moving refs, merkle-v1:<base64>, and <8-char prefixes are rejected fail-closed.
    for bad in ("HEAD", "HEAD~1", "main", c1[:7], m1[:7], f"merkle-v1:{'A' * 43}="):
        with pytest.raises(ConfigError):
            search_repo(repo, bad)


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
        stamp(repo, cfg, update_only=True, ots_backend=backend)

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
    git(tmp_path, "clone", "--branch", "proofs", str(pub_bare), str(pub_checkout))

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
    assert unmatched[0].proofs[0].bitcoin_block == 920003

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
    assert r_ev.entries[0].proofs[0].bitcoin_block == 920001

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


def test_search_rejects_symlinked_intermediate_proofs_dir(
    tmp_git_repo: Path,
    tmp_path: Path,
) -> None:
    """`fossils search` refuses to traverse a symlinked intermediate `proofs/` directory."""
    c1 = commit_file(tmp_git_repo, "doc.md", b"hello\n", "initial")
    repo = Repo.open(tmp_git_repo)

    digest_bytes = b"\xab" * 32
    digest_hex_str = digest_hex(digest_bytes)
    pid_hex = "cd" * 32

    external_store = tmp_path / "external_store"
    ext_pid_dir = external_store / DIGEST_SCHEME / digest_hex_str / pid_hex
    ext_pid_dir.mkdir(parents=True)
    (ext_pid_dir / DIGEST_FILENAME).write_bytes(format_merkle_v1(digest_bytes))

    untrusted_bundle = tmp_path / "untrusted_bundle"
    untrusted_bundle.mkdir()
    (untrusted_bundle / "proofs").symlink_to(external_store)

    with pytest.raises(ConfigError):
        search_repo(repo, str(untrusted_bundle))
    with pytest.raises(ConfigError):
        search_repo(repo, c1[:8], proofs_dir=untrusted_bundle)

    # A valid non-symlink `proofs/merkle-v1/` layout still succeeds.
    valid_bundle = tmp_path / "valid_bundle"
    valid_pid_dir = valid_bundle / "proofs" / DIGEST_SCHEME / digest_hex_str / pid_hex
    valid_pid_dir.mkdir(parents=True)
    (valid_pid_dir / DIGEST_FILENAME).write_bytes(format_merkle_v1(digest_bytes))

    report = search_repo(repo, str(valid_bundle))
    assert report.batch is True
    assert [e.digest_hex for e in report.entries] == [digest_hex_str]
