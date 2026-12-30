"""Unit tests for fossils.status and fossils.cli."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest
from conftest import commit_file, git, write_config

from fossils import __version__
from fossils.cli import main
from fossils.git import ConfigError, Repo
from fossils.status import collect_status, format_status


def _make_records_commit(repo_dir: Path, proof_keys: list[tuple[str, str]]) -> str:
    """Create an orphan commit with `proofs/merkle-v1/<M>/<proof-id>/digest.merkle-v1` entries."""
    blob_oid = git(repo_dir, "hash-object", "-w", "--stdin", input_bytes=b"merkle-v1:stub\n")

    by_hash: dict[str, list[str]] = {}
    for m_hex, proof_id in proof_keys:
        by_hash.setdefault(m_hex, []).append(proof_id)

    m_entries: list[str] = []
    for m_hex, proof_ids in sorted(by_hash.items()):
        pid_entries: list[str] = []
        for pid in sorted(proof_ids):
            leaf_tree = git(
                repo_dir,
                "mktree",
                input_bytes=f"100644 blob {blob_oid}\tdigest.merkle-v1\n".encode(),
            )
            pid_entries.append(f"040000 tree {leaf_tree}\t{pid}\n")
        m_tree = git(repo_dir, "mktree", input_bytes="".join(pid_entries).encode())
        m_entries.append(f"040000 tree {m_tree}\t{m_hex}\n")

    scheme_tree = git(repo_dir, "mktree", input_bytes="".join(m_entries).encode())
    proofs_tree = git(
        repo_dir, "mktree", input_bytes=f"040000 tree {scheme_tree}\tmerkle-v1\n".encode()
    )
    root_tree = git(
        repo_dir,
        "mktree",
        input_bytes=f"040000 tree {proofs_tree}\tproofs\n".encode(),
    )
    return git(repo_dir, "commit-tree", root_tree, "-m", "synthetic records")


def test_status_outside_git_repo(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    outside = tmp_path / "plain_dir"
    outside.mkdir()

    report = collect_status(outside)
    assert report.in_repo is False
    assert len(report.tools) == 4

    rendered = format_status(report)
    assert "not inside a Git repository" in rendered

    monkeypatch.chdir(outside)
    assert main(["status"]) == 0
    captured = capsys.readouterr()
    assert "not inside a Git repository" in captured.out


def test_status_unconfigured_repo_is_strictly_readonly(tmp_git_repo: Path) -> None:
    report = collect_status(tmp_git_repo)
    assert report.in_repo is True
    assert report.config_exists is False
    assert report.proof_count == 0
    assert report.confirmed_items == ()
    assert report.pending_items == ()
    assert report.effective_trusted_fingerprints == ()
    assert report.work_sync is None
    assert report.records_sync is not None and report.records_sync.state == "not_synced"

    # Must not create refs/fossils/records or .git/fossils/.
    repo = Repo.open(tmp_git_repo)
    assert repo.resolve_ref("refs/fossils/records") is None
    assert not (repo.common_dir / "fossils").exists()


def test_status_missing_tools_degrade_gracefully(
    tmp_git_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Default native OTS backend reports built-in availability even without external `ots` binary.
    native_report = collect_status(tmp_git_repo)
    native_by_name = {t.name: t for t in native_report.tools}
    assert native_by_name["ots"].available is True
    assert "built-in native" in (native_by_name["ots"].version or "")

    write_config(
        tmp_git_repo,
        ots_backend="cli",
        ots_bin="nonexistent-ots-binary-xyz",
        age_bin="nonexistent-age-binary-xyz",
    )

    report = collect_status(tmp_git_repo)
    by_name = {t.name: t for t in report.tools}
    assert by_name["git"].available is True
    assert by_name["ots"].available is False
    assert by_name["age"].available is False
    assert "not installed (optional; only needed for epush/epull)" in format_status(report)

    # Simulate missing ssh-keygen too.
    orig_which = shutil.which
    monkeypatch.setattr(
        shutil,
        "which",
        lambda cmd: None if cmd == "ssh-keygen" else orig_which(cmd),
    )
    report2 = collect_status(tmp_git_repo)
    by_name2 = {t.name: t for t in report2.tools}
    assert by_name2["ssh-keygen"].available is False
    assert "missing" in format_status(report2)


def test_status_missing_git_reports_not_in_repo_and_git_unavailable(
    tmp_git_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import json

    orig_which = shutil.which
    orig_run = subprocess.run

    def _run_without_git(cmd: list[str], *args: object, **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        if cmd and cmd[0] == "git":
            raise FileNotFoundError("git")
        return orig_run(cmd, *args, **kwargs)

    monkeypatch.setattr(shutil, "which", lambda cmd: None if cmd == "git" else orig_which(cmd))
    monkeypatch.setattr(subprocess, "run", _run_without_git)

    report = collect_status(tmp_git_repo)
    assert report.in_repo is False
    by_name = {t.name: t for t in report.tools}
    assert by_name["git"].available is False
    assert by_name["git"].error == "not found"
    assert "not inside a Git repository" in format_status(report)

    monkeypatch.chdir(tmp_git_repo)
    assert main(["status", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["data"]["in_repo"] is False
    git_tool = next(t for t in payload["data"]["tools"] if t["name"] == "git")
    assert git_tool["available"] is False
    assert git_tool["error"] == "not found"


def test_status_synthetic_records_pending_and_trusted_dedup(
    tmp_git_repo: Path,
    tmp_path: Path,
) -> None:
    repo = Repo.open(tmp_git_repo)

    # Generate a real temporary Ed25519 key to verify `ssh-keygen -lf` fingerprint resolution.
    key_path = tmp_path / "id_ed25519"
    subprocess.run(
        ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key_path), "-q"],
        check=True,
        capture_output=True,
    )
    fp_out = subprocess.run(
        ["ssh-keygen", "-lf", str(key_path)],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    key_fp = fp_out.split()[1]

    write_config(
        tmp_git_repo,
        signing_key=key_path,
        trusted_fingerprints=[key_fp, "SHA256:extra", "SHA256:extra"],
    )

    # Synthetic records commit with 3 proofs across 2 content hashes.
    records_oid = _make_records_commit(
        tmp_git_repo,
        [
            ("a" * 64, "1" * 64),
            ("a" * 64, "2" * 64),
            ("b" * 64, "3" * 64),
        ],
    )
    repo.update_refs_atomic([("refs/fossils/records", records_oid, None)])

    # Synthetic pending directories (plus a non-dir file that should be ignored).
    pending_root = repo.common_dir / "fossils" / "pending"
    (pending_root / "req-2").mkdir(parents=True)
    (pending_root / "req-1").mkdir(parents=True)
    (pending_root / "stray.tmp").write_text("ignore", encoding="utf-8")

    report = collect_status(tmp_git_repo)
    assert report.signing_key_exists is True
    assert report.signing_key_fingerprint == key_fp
    assert report.effective_trusted_fingerprints == (key_fp, "SHA256:extra")
    assert report.proof_count == 3
    assert [item.short_id for item in report.pending_items] == ["req-1", "req-2"]
    assert len(report.confirmed_items) == 2

    rendered = format_status(report)
    assert key_fp in rendered
    assert "trusted:     2 key(s)" in rendered
    assert "    - SHA256:extra" in rendered
    assert "confirmed:   3" in rendered
    assert "aaaaaaaa  (snapshot only; no matching commit)  (2 proofs)" in rendered
    assert "pending:     2 (waiting for Bitcoin; run `fossils stamp --update`)" in rendered
    assert "req-1  (unreadable metadata)" in rendered
    assert "req-2  (unreadable metadata)" in rendered
    assert "encrypted sync (epush/epull): not configured" in rendered
    assert "public publish (publish):     not configured" in rendered


def test_status_ignores_malformed_non_hex_proof_paths(tmp_git_repo: Path) -> None:
    """`fossils status` counts only valid 64-hex `040000` proof trees under `proofs/merkle-v1/`."""
    repo = Repo.open(tmp_git_repo)
    blob_oid = git(tmp_git_repo, "hash-object", "-w", "--stdin", input_bytes=b"merkle-v1:stub\n")
    leaf_tree = git(
        tmp_git_repo,
        "mktree",
        input_bytes=f"100644 blob {blob_oid}\tdigest.merkle-v1\n".encode(),
    )

    valid_m_tree = git(
        tmp_git_repo,
        "mktree",
        input_bytes=(
            f"040000 tree {leaf_tree}\t{'1' * 64}\n"
            f"100644 blob {blob_oid}\t{'2' * 64}\n"
            f"040000 tree {leaf_tree}\t{'p' * 64}\n"
        ).encode(),
    )
    bad_m_tree = git(
        tmp_git_repo,
        "mktree",
        input_bytes=f"040000 tree {leaf_tree}\t{'3' * 64}\n".encode(),
    )
    scheme_tree = git(
        tmp_git_repo,
        "mktree",
        input_bytes=(
            f"040000 tree {valid_m_tree}\t{'a' * 64}\n"
            f"040000 tree {bad_m_tree}\tnot-hex-digest\n"
        ).encode(),
    )
    proofs_tree = git(
        tmp_git_repo,
        "mktree",
        input_bytes=f"040000 tree {scheme_tree}\tmerkle-v1\n".encode(),
    )
    root_tree = git(
        tmp_git_repo,
        "mktree",
        input_bytes=f"040000 tree {proofs_tree}\tproofs\n".encode(),
    )
    records_oid = git(tmp_git_repo, "commit-tree", root_tree, "-m", "malformed proof paths")
    repo.update_refs_atomic([("refs/fossils/records", records_oid, None)])

    report = collect_status(tmp_git_repo)
    assert report.proof_count == 1
    assert len(report.confirmed_items) == 1
    assert report.confirmed_items[0].short_id == "a" * 8
    assert report.confirmed_items[0].proof_count == 1


def test_status_aligns_pending_and_confirmed_commits_with_tag_and_truncation(
    tmp_git_repo: Path,
    tmp_path: Path,
) -> None:
    import json
    from fossils.merkle import digest_hex, merkle_from_tree

    repo = Repo.open(tmp_git_repo)
    long_msg = "feat: " + "x" * 80
    c_tagged = commit_file(tmp_git_repo, "a.txt", b"v1\n", "release v1")
    git(tmp_git_repo, "tag", "v0.1.0", c_tagged)
    c_untagged = commit_file(tmp_git_repo, "a.txt", b"v2\n", long_msg)

    # Create 6 confirmed commits (plus c_tagged/c_untagged) to verify the 5-item cap.
    confirmed_commits: list[tuple[str, str]] = []
    for idx in range(6):
        c_oid = commit_file(tmp_git_repo, "seq.txt", f"s{idx}\n".encode(), f"snapshot {idx}")
        m_hex = digest_hex(merkle_from_tree(repo, c_oid).root)
        confirmed_commits.append((c_oid, m_hex))

    # Build records commit with all 6 confirmed digests.
    records_oid = _make_records_commit(
        tmp_git_repo,
        [(m_hex, f"{idx:064x}") for idx, (_, m_hex) in enumerate(confirmed_commits)],
    )
    repo.update_refs_atomic([("refs/fossils/records", records_oid, None)])

    # Add two readable pending directories: one tagged, one untagged with >60-char subject.
    pending_root = repo.common_dir / "fossils" / "pending"
    m_tagged = digest_hex(merkle_from_tree(repo, c_tagged).root)
    m_untagged = digest_hex(merkle_from_tree(repo, c_untagged).root)
    for req_id, c_oid, m_hex in (
        (f"{m_tagged[:16]}-111111111111", c_tagged, m_tagged),
        (f"{m_untagged[:16]}-222222222222", c_untagged, m_untagged),
    ):
        d = pending_root / req_id
        d.mkdir(parents=True)
        (d / "meta.json").write_text(
            json.dumps({"request_id": req_id, "commit_oid": c_oid, "digest_hex": m_hex}),
            encoding="utf-8",
        )

    rendered = format_status(collect_status(tmp_git_repo))
    # Pending: Style C with [8-char commit], (tag) when present, no empty () when absent, <=60 subject.
    assert f"    - {m_tagged[:8]}  [{c_tagged[:8]}] (v0.1.0)  release v1" in rendered
    expected_trunc = long_msg[:57] + "..."
    assert f"    - {m_untagged[:8]}  [{c_untagged[:8]}]  {expected_trunc}" in rendered
    assert "()" not in rendered

    # Confirmed: shows 5 most recent and summarizes the hidden remainder.
    assert "confirmed:   6" in rendered
    newest_c, newest_m = confirmed_commits[-1]
    assert f"    - {newest_m[:8]}  [{newest_c[:8]}]  snapshot 5" in rendered
    assert "    ... and 1 more (use `fossils search` to inspect)" in rendered


def test_status_and_search_align_identically_across_100644_and_100755_commits(
    tmp_git_repo: Path,
    ssh_ed25519_key: Path,
) -> None:
    """`status` and `search` must both pick the newest matching commit across 100644/100755 mode changes."""
    from conftest import FakeOtsBackend, admit_commit_for_test

    from fossils.search import search_repo

    write_config(tmp_git_repo, signing_key=ssh_ed25519_key)
    script = tmp_git_repo / "bin" / "run.sh"
    script.parent.mkdir()
    script.write_bytes(b"#!/bin/sh\necho ok\n")
    git(tmp_git_repo, "add", "-A")
    git(tmp_git_repo, "update-index", "--chmod=-x", "bin/run.sh")
    git(tmp_git_repo, "commit", "-m", "earlier 100644")
    commit_a = git(tmp_git_repo, "rev-parse", "HEAD")

    git(tmp_git_repo, "update-index", "--chmod=+x", "bin/run.sh")
    git(tmp_git_repo, "commit", "-m", "later 100755")
    commit_b = git(tmp_git_repo, "rev-parse", "HEAD")

    assert git(tmp_git_repo, "rev-parse", f"{commit_a}^{{tree}}") != git(
        tmp_git_repo, "rev-parse", f"{commit_b}^{{tree}}"
    )

    repo = Repo.open(tmp_git_repo)
    m_hex, _ = admit_commit_for_test(
        tmp_git_repo,
        commit_a,
        ssh_ed25519_key,
        FakeOtsBackend(block_height=912000),
        block_height=912000,
    )

    status_report = collect_status(tmp_git_repo)
    assert len(status_report.confirmed_items) == 1
    assert status_report.confirmed_items[0].commit is not None
    assert status_report.confirmed_items[0].commit.oid == commit_b

    search_report = search_repo(repo, m_hex[:8])
    assert len(search_report.entries) == 1
    assert [c.oid for c in search_report.entries[0].commits] == [commit_b, commit_a]


def test_status_missing_signing_key_file(tmp_git_repo: Path) -> None:
    write_config(tmp_git_repo, signing_key="/no/such/key")
    report = collect_status(tmp_git_repo)
    assert report.signing_key_exists is False
    assert report.signing_key_fingerprint is None
    assert "(missing)" in format_status(report)


def test_status_encrypted_key_prefers_pub_and_never_hangs(
    tmp_git_repo: Path,
    tmp_path: Path,
) -> None:
    key_path = tmp_path / "id_ed25519_enc"
    subprocess.run(
        [
            "ssh-keygen",
            "-t",
            "ed25519",
            "-N",
            "secretpass",
            "-f",
            str(key_path),
            "-q",
        ],
        check=True,
        capture_output=True,
    )
    pub_path = tmp_path / "id_ed25519_enc.pub"
    expected_fp = subprocess.run(
        ["ssh-keygen", "-lf", str(pub_path)],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.split()[1]

    write_config(tmp_git_repo, signing_key=key_path)

    # With companion .pub present, fingerprint is resolved cleanly without prompting.
    report_with_pub = collect_status(tmp_git_repo)
    assert report_with_pub.signing_key_exists is True
    assert report_with_pub.signing_key_fingerprint == expected_fp

    # Without .pub on an encrypted Ed25519 key, must fail fast (no /dev/tty hang).
    pub_path.unlink()
    report_without_pub = collect_status(tmp_git_repo)
    assert report_without_pub.signing_key_exists is True
    assert report_without_pub.signing_key_fingerprint is None
    assert "fingerprint unavailable" in format_status(report_without_pub)


def test_status_sync_states_synced_ahead_behind_diverged(tmp_git_repo: Path) -> None:
    write_config(tmp_git_repo, work_branch="main")
    c1 = commit_file(tmp_git_repo, "w.txt", b"1", "c1")
    c2 = commit_file(tmp_git_repo, "w.txt", b"2", "c2")
    git(tmp_git_repo, "checkout", "-b", "side", c1)
    c_side = commit_file(tmp_git_repo, "s.txt", b"side", "side")
    git(tmp_git_repo, "checkout", "main")

    repo = Repo.open(tmp_git_repo)

    # Synced (main == remote/work == c2).
    repo.update_refs_atomic([("refs/fossils/remote/work", c2, None)])
    r_synced = collect_status(tmp_git_repo)
    assert r_synced.work_sync is not None
    assert r_synced.work_sync.state == "synced"
    assert "synced" in format_status(r_synced)

    # Ahead (main == c2, remote/work == c1).
    repo.update_refs_atomic([("refs/fossils/remote/work", c1, c2)])
    r_ahead = collect_status(tmp_git_repo)
    assert r_ahead.work_sync is not None
    assert (r_ahead.work_sync.state, r_ahead.work_sync.ahead) == ("ahead", 1)
    assert "ahead 1" in format_status(r_ahead)

    # Diverged (main == c2, remote/work == c_side).
    repo.update_refs_atomic([("refs/fossils/remote/work", c_side, c1)])
    r_div = collect_status(tmp_git_repo)
    assert r_div.work_sync is not None
    assert (r_div.work_sync.state, r_div.work_sync.ahead, r_div.work_sync.behind) == (
        "diverged",
        1,
        1,
    )
    assert "diverged (+1/-1)" in format_status(r_div)

    # Behind (records == c1, remote/records == c2).
    repo.update_refs_atomic(
        [
            ("refs/fossils/records", c1, None),
            ("refs/fossils/remote/records", c2, None),
        ],
    )
    r_behind = collect_status(tmp_git_repo)
    assert r_behind.records_sync is not None
    assert (r_behind.records_sync.state, r_behind.records_sync.behind) == ("behind", 1)
    assert "behind 1" in format_status(r_behind)


def test_cli_version_status_and_error_exit_code(
    tmp_git_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["--version"]) == 0
    assert f"fossils {__version__}" in capsys.readouterr().out

    monkeypatch.chdir(tmp_git_repo)
    assert main(["status"]) == 0
    out = capsys.readouterr().out
    assert f"Fossils {__version__}" in out
    assert "Tools:" in out
    assert "Proofs (local):" in out
    assert "Channels:" in out
    assert "encrypted sync (epush/epull): not configured" in out
    assert "not synced" not in out

    # Configured publish channel displays both remote and branch clearly.
    write_config(
        tmp_git_repo,
        work_branch="main",
        publish_remote="origin",
        publish_branch="proofs",
    )
    assert main(["status"]) == 0
    pub_out = capsys.readouterr().out
    assert "encrypted sync (epush/epull): not configured" in pub_out
    assert "public publish (publish):     origin -> branch `proofs`" in pub_out

    # No subcommand returns exit code 2.
    assert main([]) == 2
    capsys.readouterr()

    # FossilsError subclass maps cleanly to its exit code on stderr.
    def _boom():
        raise ConfigError("broken config")

    monkeypatch.setattr("fossils.cli.collect_status", _boom)
    assert main(["status"]) == 2
    assert "broken config" in capsys.readouterr().err


def test_list_pending_entries_batched_refs_fallback_and_unreadable(
    tmp_git_repo: Path,
) -> None:
    """`list_pending_entries` batches refs, peels tags, falls back to meta.json, and isolates bad items."""
    import json
    from fossils.stamp import PENDING_REF_PREFIX, PendingSummary, list_pending_entries

    repo = Repo.open(tmp_git_repo)
    assert list_pending_entries(repo) == ()

    c1 = commit_file(tmp_git_repo, "a.txt", b"v1", "c1")
    c2 = commit_file(tmp_git_repo, "a.txt", b"v2", "c2")
    c3 = commit_file(tmp_git_repo, "a.txt", b"v3", "c3")

    git(tmp_git_repo, "update-ref", f"{PENDING_REF_PREFIX}req-1", c1)
    tag_c2 = git(
        tmp_git_repo,
        "mktag",
        input_bytes=(
            f"object {c2}\n"
            "type commit\n"
            "tag pending-c2\n"
            "tagger Test <test@example.com> 1700000000 +0000\n\n"
            "peeled pending ref\n"
        ).encode("ascii"),
    )
    git(tmp_git_repo, "update-ref", f"{PENDING_REF_PREFIX}req-2", tag_c2)
    git(tmp_git_repo, "update-ref", f"{PENDING_REF_PREFIX}req-4", c3)

    pending_root = repo.common_dir / "fossils" / "pending"
    # req-1: direct ref takes precedence over stale meta.json commit_oid.
    (pending_root / "req-1").mkdir(parents=True)
    (pending_root / "req-1" / "meta.json").write_text(
        json.dumps({"digest_hex": "1" * 64, "commit_oid": c3}),
        encoding="utf-8",
    )
    # req-2: annotated tag ref peels to c2.
    (pending_root / "req-2").mkdir(parents=True)
    (pending_root / "req-2" / "meta.json").write_text(
        json.dumps({"digest_hex": "2" * 64}),
        encoding="utf-8",
    )
    # req-3: no pending ref -> falls back to meta.json commit_oid.
    (pending_root / "req-3").mkdir(parents=True)
    (pending_root / "req-3" / "meta.json").write_text(
        json.dumps({"digest_hex": "3" * 64, "commit_oid": c3}),
        encoding="utf-8",
    )
    # req-4: corrupt JSON -> isolated as unreadable while keeping ref commit_oid.
    (pending_root / "req-4").mkdir(parents=True)
    (pending_root / "req-4" / "meta.json").write_text("{not-json", encoding="utf-8")
    # req-5: missing meta.json and no ref -> isolated as unreadable with None commit_oid.
    (pending_root / "req-5").mkdir(parents=True)

    assert list_pending_entries(repo) == (
        PendingSummary(request_id="req-1", digest_hex="1" * 64, commit_oid=c1, unreadable=False),
        PendingSummary(request_id="req-2", digest_hex="2" * 64, commit_oid=c2, unreadable=False),
        PendingSummary(request_id="req-3", digest_hex="3" * 64, commit_oid=c3, unreadable=False),
        PendingSummary(request_id="req-4", digest_hex=None, commit_oid=c3, unreadable=True),
        PendingSummary(request_id="req-5", digest_hex=None, commit_oid=None, unreadable=True),
    )


def test_probe_tool_uses_sibling_ssh_preserving_exe_suffix(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import fossils.status as status_mod

    bin_dir = tmp_path / "OpenSSH"
    bin_dir.mkdir()
    fake_keygen = bin_dir / "ssh-keygen.exe"
    fake_ssh = bin_dir / "ssh.exe"
    fake_keygen.write_bytes(b"")
    fake_ssh.write_bytes(b"")

    seen_cmds: list[list[str]] = []

    def _fake_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[bytes]:
        seen_cmds.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, b"", b"OpenSSH_for_Windows_9.5p1\r\n")

    monkeypatch.setattr(status_mod.shutil, "which", lambda name: str(fake_keygen) if name == "ssh-keygen" else None)
    monkeypatch.setattr(status_mod.subprocess, "run", _fake_run)

    res = status_mod._probe_tool("ssh-keygen", "ssh-keygen", ("-V",))
    assert res.available is True
    assert res.version == "OpenSSH_for_Windows_9.5p1"
    assert seen_cmds == [[str(fake_ssh), "-V"]]


def test_cli_status_succeeds_on_gbk_and_cp1252_stdout_with_unicode_subject(
    tmp_git_repo: Path,
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`main(['status'])` degrades unencodable glyphs on GBK/cp1252 streams without crashing."""
    import io
    import sys

    from conftest import FakeOtsBackend, admit_commit_for_test

    write_config(tmp_git_repo, signing_key=ssh_ed25519_key, work_branch="main")
    c1 = commit_file(tmp_git_repo, "doc.md", b"v1\n", "中文记录 🚀")
    admit_commit_for_test(
        tmp_git_repo,
        c1,
        ssh_ed25519_key,
        FakeOtsBackend(block_height=915000),
        block_height=915000,
    )
    monkeypatch.chdir(tmp_git_repo)

    for enc in ("gbk", "cp1252"):
        raw = io.BytesIO()
        stream = io.TextIOWrapper(raw, encoding=enc, errors="strict")
        with monkeypatch.context() as mp:
            mp.setattr(sys, "stdout", stream)
            assert main(["status"]) == 0
        stream.flush()
        decoded = raw.getvalue().decode(enc)
        assert c1[:8] in decoded
        if enc == "gbk":
            assert "中文记录" in decoded


def test_pending_boundary_rejects_bad_root_symlinks_stray_files_and_oversized_meta(
    tmp_git_repo: Path,
    tmp_path: Path,
) -> None:
    """Layer 1 & 2A guard bad pending roots, stray files, symlinks, and oversized meta.json."""
    import json
    import shutil

    from conftest import FakeOtsBackend

    from fossils.config import Config
    from fossils.git import VerificationError
    from fossils.stamp import (
        PendingSummary,
        audit_pending_items,
        list_pending_entries,
        list_pending_ids,
        update_pending,
    )

    repo = Repo.open(tmp_git_repo)
    pending_root = repo.common_dir / "fossils" / "pending"
    outside = tmp_path / "outside"
    outside.mkdir()

    # 1. Mixed entries inside a valid pending root.
    good_dir = pending_root / "req-good"
    good_dir.mkdir(parents=True)
    (good_dir / "meta.json").write_text(json.dumps({"digest_hex": "a" * 64}), encoding="utf-8")

    oversized_dir = pending_root / "req-oversized"
    oversized_dir.mkdir(parents=True)
    (oversized_dir / "meta.json").write_text(
        json.dumps({"digest_hex": "b" * 64, "pad": "x" * 4096}),
        encoding="utf-8",
    )

    stray_file = pending_root / "stray-file"
    stray_file.write_bytes(b"not a directory\n")

    ext_meta = outside / "bad_type_meta.json"
    ext_meta.write_text(json.dumps({"digest_hex": 12345}), encoding="utf-8")
    ext_req = outside / "ext_req"
    ext_req.mkdir()
    (ext_req / "meta.json").write_text(
        json.dumps({"digest_hex": "cafebabe" * 8}),
        encoding="utf-8",
    )

    file_link_dir = pending_root / "req-file-link"
    file_link_dir.mkdir(parents=True)
    symlinks_created = True
    try:
        (file_link_dir / "meta.json").symlink_to(ext_meta)
        (pending_root / "req-dir-link").symlink_to(ext_req, target_is_directory=True)
    except OSError:
        symlinks_created = False
        file_link_dir.rmdir()

    listed_ids = set(list_pending_ids(repo))
    assert "req-good" in listed_ids
    assert "req-oversized" in listed_ids
    assert "stray-file" not in listed_ids
    assert "req-dir-link" not in listed_ids

    entries = {e.request_id: e for e in list_pending_entries(repo)}
    assert entries["req-good"] == PendingSummary(
        request_id="req-good", digest_hex="a" * 64, commit_oid=None, unreadable=False
    )
    assert entries["req-oversized"].unreadable is True
    assert "stray-file" not in entries
    if symlinks_created:
        assert entries["req-file-link"].unreadable is True
        assert entries["req-dir-link"].unreadable is True

    _, audit_errors = audit_pending_items(repo)
    err_map = dict(audit_errors)
    assert "exceeds maximum allowed" in err_map["req-oversized"]
    assert "stray-file" not in err_map
    if symlinks_created:
        assert "symlink" in err_map["req-file-link"]
        assert "invalid meta.json field" not in err_map["req-file-link"]
        assert "not a regular directory" in err_map["req-dir-link"]

    # 2. Regular file as `.git/fossils/pending` root fails closed on audit/stamp, safe on status.
    shutil.rmtree(pending_root)
    pending_root.write_bytes(b"not a dir\n")
    assert list_pending_ids(repo) == ()
    assert list_pending_entries(repo) == ()
    with pytest.raises(VerificationError, match="not a directory"):
        audit_pending_items(repo)
    with pytest.raises(VerificationError, match="not a directory"):
        update_pending(repo, Config.from_repo(repo), ots_backend=FakeOtsBackend())

    # 3. Symlink as `.git/fossils/pending` root fails closed on audit/stamp, safe on status.
    pending_root.unlink()
    try:
        pending_root.symlink_to(outside, target_is_directory=True)
    except OSError:
        return
    assert list_pending_ids(repo) == ()
    assert list_pending_entries(repo) == ()
    status_report = collect_status(tmp_git_repo)
    assert status_report.pending_items == ()
    assert "cafebabe" not in format_status(status_report)
    with pytest.raises(VerificationError, match="symlink"):
        audit_pending_items(repo)
    with pytest.raises(VerificationError, match="symlink"):
        update_pending(repo, Config.from_repo(repo), ots_backend=FakeOtsBackend())
