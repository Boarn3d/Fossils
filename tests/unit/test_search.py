"""Unit & CLI tests for offline bidirectional `fossils search` and CSV export."""

from __future__ import annotations

import csv
import io
import json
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
    stamp(repo, cfg, update_only=True, ots_backend=backend)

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
    (untrusted / "proofs").symlink_to(external_store)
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


def test_search_snapshot_fast_path_and_fallbacks(
    tmp_git_repo: Path,
    tmp_path: Path,
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Confirmed snapshots use tree-OID fast path; 100755 and plain repos align cleanly."""
    import fossils.records as records_mod

    write_config(tmp_git_repo, signing_key=ssh_ed25519_key, work_branch="main")
    c_norm = commit_file(tmp_git_repo, "doc.md", b"v1\n", "normal 100644 commit")
    git(tmp_git_repo, "tag", "v1.0", c_norm)
    c_exec = commit_files(
        tmp_git_repo,
        {"doc.md": b"v2\n", "run.sh": b"#!/bin/sh\necho hi\n"},
        "exec 100755 commit",
    )
    git(tmp_git_repo, "update-index", "--chmod=+x", "run.sh")
    git(tmp_git_repo, "commit", "--amend", "--no-edit")
    c_exec = git(tmp_git_repo, "rev-parse", "HEAD")

    repo = Repo.open(tmp_git_repo)
    cfg = Config.from_repo(repo)
    m_norm = digest_hex(merkle_from_tree(repo, c_norm).root)
    m_exec = digest_hex(merkle_from_tree(repo, c_exec).root)

    backend = FakeOtsBackend(block_height=930001, confirmed=True)
    for target in (c_norm, c_exec):
        stamp(repo, cfg, target=target, ots_backend=backend)
        stamp(repo, cfg, update_only=True, ots_backend=backend)

    # 1. Confirmed 100644 and 100755 lookups resolve via snapshot tree OIDs without hashing all blobs.
    def _fail_merkle_roots(*_args: object, **_kwargs: object) -> dict[str, str]:
        raise AssertionError("merkle_roots_for_trees should not be called on snapshot fast path")

    with monkeypatch.context() as mp:
        mp.setattr(records_mod, "merkle_roots_for_trees", _fail_merkle_roots)
        for query in ("v1.0", c_norm[:8], m_norm[:8]):
            report = search_repo(repo, query)
            assert report.entries[0].digest_hex == m_norm
            assert [c.oid for c in report.entries[0].commits] == [c_norm]
            assert report.entries[0].proofs[0].status == "confirmed"

        r_exec = search_repo(repo, m_exec[:8])
        assert r_exec.entries[0].digest_hex == m_exec
        assert [c.oid for c in r_exec.entries[0].commits] == [c_exec]
        assert r_exec.entries[0].proofs[0].status == "confirmed"

    # 2. Plain repo without refs/fossils/records falls back cleanly.
    plain_clone = tmp_path / "plain"
    git(tmp_path, "clone", str(tmp_git_repo), str(plain_clone))
    plain_repo = Repo.open(plain_clone)
    assert plain_repo.resolve_ref("refs/fossils/records") is None
    r_plain = search_repo(plain_repo, c_norm[:8])
    assert r_plain.entries[0].digest_hex == m_norm
    assert [c.oid for c in r_plain.entries[0].commits] == [c_norm]
    assert r_plain.entries[0].proofs == ()
