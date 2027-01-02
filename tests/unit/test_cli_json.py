"""Behavioral tests for `--json` structured CLI output across non-interactive commands."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from conftest import (
    FakeOtsBackend,
    admit_commit_for_test,
    commit_file,
    commit_files,
    git,
    init_repo,
    write_config,
)

from fossils import __version__
from fossils.cli import main
from fossils.config import Config
from fossils.git import Repo
from fossils.publish import PublishResult
from fossils.progress import report_progress
from fossils.records import RECORDS_REF
from fossils.render import PushReport, render_json, render_result, render_text
from fossils.stamp import (
    PendingSummary,
    PendingUpdate,
    UpdatePendingReport,
    UpdatePendingResult,
    UpgradeError,
)
from fossils.sync import PullResult, PushResult


def _patch_ots(monkeypatch: pytest.MonkeyPatch, backend: FakeOtsBackend) -> None:
    for mod in (
        "fossils.cli",
        "fossils.export",
        "fossils.fsck",
        "fossils.publish",
        "fossils.records",
        "fossils.stamp",
    ):
        monkeypatch.setattr(f"{mod}.build_ots_backend", lambda _cfg=None: backend)


def _run_json(capsys: pytest.CaptureFixture[str], argv: list[str]) -> tuple[int, dict[str, object]]:
    code = main(argv)
    captured = capsys.readouterr()
    assert captured.err == "", f"unexpected stderr for {argv}: {captured.err!r}"
    assert "\n  " in captured.out, "expected pretty-printed JSON (indent=2)"
    payload = json.loads(captured.out)
    assert payload["schema_version"] == 1
    assert payload["fossils_version"] == __version__
    assert payload["exit_code"] == code
    assert payload["ok"] is (code == 0)
    return code, payload


def test_config_json_actions_redaction_and_error(
    tmp_git_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_git_repo)
    cfg_path = Config.path_for(Repo.open(tmp_git_repo))

    code, res = _run_json(capsys, ["config", "path", "--json"])
    assert code == 0
    assert res["command"] == "config"
    assert res["data"] == {"action": "path", "path": str(cfg_path)}

    code, res = _run_json(capsys, ["config", "--json"])
    assert code == 0
    assert res["data"] == {"action": "show", "path": str(cfg_path), "exists": False, "config": None}

    code, res = _run_json(capsys, ["config", "init", "--json"])
    assert code == 0
    assert res["data"] == {"action": "init", "path": str(cfg_path)}

    # Re-running `config init --json` fails with structured JSON error and exit 2.
    code, res = _run_json(capsys, ["config", "init", "--json"])
    assert code == 2
    assert set(res) == {"schema_version", "fossils_version", "ok", "command", "exit_code", "error"}
    assert set(res["error"]) == {"type", "message"}
    assert res["error"]["type"] == "config_error"
    assert "already exists" in res["error"]["message"]

    # Credentials in URLs must be redacted in JSON output.
    cfg_path.write_text(
        Config(
            signing_key="/keys/fossils_ed25519",
            sync_remote="https://sync-user:sync-secret@vault.example/repo.git",
            publish_remote="https://pub-user:pub-secret@public.example/proofs.git",
            ots_verify_mode="bitcoin_rpc",
            bitcoin_rpc_url="https://rpc-user:rpc-secret@node.example:8332",
            ots_calendars=("https://cal-user:cal-secret@cal.example",),
            ots_public_sources=("https://api-user:api-secret@esplora.example/api",),
        ).to_toml(),
        encoding="utf-8",
    )
    code, res = _run_json(capsys, ["config", "--json"])
    assert code == 0
    raw = json.dumps(res)
    for secret in ("sync-secret", "pub-secret", "rpc-secret", "cal-secret", "api-secret"):
        assert secret not in raw
    cfg_data = res["data"]["config"]
    assert cfg_data["sync"]["remote"] == "https://***@vault.example/repo.git"
    assert cfg_data["publish"]["remote"] == "https://***@public.example/proofs.git"
    assert cfg_data["ots"]["bitcoin_rpc_url"] == "https://***@node.example:8332"


def test_status_json_outside_repo_and_untruncated_full_ids(
    tmp_path: Path,
    tmp_git_repo: Path,
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    monkeypatch.chdir(outside)
    code, res = _run_json(capsys, ["status", "--json"])
    assert code == 0
    assert res["command"] == "status"
    assert res["data"]["in_repo"] is False
    assert res["data"]["work_branch"] is None
    assert res["data"]["proof_count"] == 0
    assert res["data"]["confirmed"] == []

    # Inside repo: create 7 confirmed snapshots (> terminal display limit of 5) + 1 pending.
    monkeypatch.chdir(tmp_git_repo)
    write_config(tmp_git_repo, signing_key=ssh_ed25519_key, work_branch="main")
    backend = FakeOtsBackend(block_height=850000, confirmed=False)
    _patch_ots(monkeypatch, backend)

    digests: list[str] = []
    for idx in range(7):
        oid = commit_file(tmp_git_repo, "notes.md", f"v{idx}\n".encode(), f"commit {idx}")
        m_hex, _ = admit_commit_for_test(
            tmp_git_repo, oid, ssh_ed25519_key, backend, block_height=850000 + idx
        )
        digests.append(m_hex)

    pending_oid = commit_file(tmp_git_repo, "notes.md", b"pending\n", "pending commit")
    code, stamp_res = _run_json(capsys, ["stamp", "--json"])
    assert code == 0
    assert stamp_res["data"]["action"] == "stamp"
    assert stamp_res["data"]["status"] == "created"
    req_id = stamp_res["data"]["request_id"]
    assert req_id is not None

    code, res = _run_json(capsys, ["status", "--json"])
    assert code == 0
    data = res["data"]
    assert set(data) == {
        "in_repo",
        "repo_root",
        "config_path",
        "config_exists",
        "work_branch",
        "tools",
        "signing_key_exists",
        "signing_key_fingerprint",
        "effective_trusted_fingerprints",
        "proof_count",
        "confirmed",
        "pending",
        "work_sync",
        "records_sync",
    }
    assert set(data["tools"][0]) == {"name", "available", "version", "error"}
    assert set(data["confirmed"][0]) == {"digest_hex", "proof_count", "commit"}
    assert set(data["confirmed"][0]["commit"]) == {"oid", "tree_oid", "date_iso", "tags", "subject"}
    assert set(data["pending"][0]) == {"request_id", "digest_hex", "commit_oid", "commit", "unreadable"}
    assert set(data["work_sync"]) == {"state", "ahead", "behind"}
    assert set(data["records_sync"]) == {"state", "ahead", "behind"}
    assert data["in_repo"] is True
    assert data["work_branch"] == "main"
    assert data["proof_count"] == 7
    assert len(data["confirmed"]) == 7
    assert {item["digest_hex"] for item in data["confirmed"]} == set(digests)
    assert all(len(item["digest_hex"]) == 64 for item in data["confirmed"])
    assert len(data["pending"]) == 1
    assert data["pending"][0]["request_id"] == req_id
    assert data["pending"][0]["commit_oid"] == pending_oid
    assert len(data["pending"][0]["digest_hex"]) == 64


def test_stamp_export_verify_search_publish_fsck_json_round_trip(
    tmp_path: Path,
    tmp_git_repo: Path,
    bare_git_repo: Path,
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_git_repo)
    write_config(
        tmp_git_repo,
        signing_key=ssh_ed25519_key,
        work_branch="main",
        publish_remote=bare_git_repo,
        publish_branch="proofs",
    )
    oid = commit_files(
        tmp_git_repo, {"笔记/草稿.md": b"alpha\n", "b.md": b"beta\n"}, "中文草稿 café"
    )
    git(tmp_git_repo, "tag", "v1.0")
    backend = FakeOtsBackend(block_height=860000, confirmed=False)
    _patch_ots(monkeypatch, backend)

    # 1. stamp creates pending; repeat stamp reports already_pending; strict update returns exit 5
    #    with BOTH `data` and `error`.
    code, res = _run_json(capsys, ["stamp", "--json"])
    assert code == 0
    assert set(res["data"]) == {
        "action",
        "status",
        "request_id",
        "digest_hex",
        "commit_oid",
        "signer_fingerprint",
        "pending_remaining",
    }
    assert res["data"]["action"] == "stamp"
    assert res["data"]["status"] == "created"
    req_id = res["data"]["request_id"]
    target_digest = res["data"]["digest_hex"]
    signer_fp = res["data"]["signer_fingerprint"]
    assert isinstance(signer_fp, str) and signer_fp.startswith("SHA256:")
    assert res["data"]["commit_oid"] == oid

    code, dup_res = _run_json(capsys, ["stamp", "--json"])
    assert code == 0
    assert dup_res["data"]["action"] == "stamp"
    assert dup_res["data"]["status"] == "already_pending"
    assert dup_res["data"]["request_id"] == req_id
    assert dup_res["data"]["signer_fingerprint"] == signer_fp

    code, waiting = _run_json(capsys, ["stamp", "--update", "--json"])
    assert code == 0
    assert "error" not in waiting

    code, res = _run_json(capsys, ["stamp", "--update", "--strict", "--json"])
    assert code == 5
    assert res["data"] == waiting["data"]
    assert res["ok"] is False
    assert res["error"] == {
        "type": "pending",
        "message": "1 pending request(s) still waiting for Bitcoin confirmation",
    }
    assert set(res["data"]) == {"action", "admitted", "pending_remaining", "upgrade_errors"}
    assert res["data"]["action"] == "update"
    assert res["data"]["pending_remaining"] == [
        {
            "request_id": req_id,
            "digest_hex": target_digest,
            "commit_oid": oid,
            "unreadable": False,
        }
    ]

    # Calendar offline triggers upgrade_errors (exit 1) while preserving both `data` and `error`.
    backend.calendar_offline = True
    code, res = _run_json(capsys, ["stamp", "--update", "--strict", "--json"])
    assert code == 1
    assert res["ok"] is False
    assert res["error"]["type"] == "error"
    assert req_id in res["error"]["message"]
    assert len(res["data"]["upgrade_errors"]) == 1
    assert res["data"]["upgrade_errors"][0]["request_id"] == req_id
    assert len(res["data"]["pending_remaining"]) == 1
    backend.calendar_offline = False

    # 2. Confirm and admit via strict update; repeat stamp reports already_stamped.
    backend.confirmed = True
    code, res = _run_json(capsys, ["stamp", "--update", "--strict", "--json"])
    assert code == 0
    assert "error" not in res
    assert res["data"]["action"] == "update"
    assert len(res["data"]["admitted"]) == 1
    assert res["data"]["admitted"][0]["digest_hex"] == target_digest
    assert res["data"]["admitted"][0]["block_height"] == 860000

    code, reuse_res = _run_json(capsys, ["stamp", "--json"])
    assert code == 0
    assert reuse_res["data"]["action"] == "stamp"
    assert reuse_res["data"]["status"] == "already_stamped"
    assert reuse_res["data"]["request_id"] is None
    assert reuse_res["data"]["digest_hex"] == target_digest
    assert reuse_res["data"]["signer_fingerprint"] == signer_fp

    # 3. export + verify (selective non-ASCII path + require-signer failure).
    export_dir = tmp_path / "bundle"
    code, res = _run_json(
        capsys, ["export", "v1.0", str(export_dir), "--only", "笔记/草稿.md", "--json"]
    )
    assert code == 0
    assert set(res["data"]) == {
        "dest",
        "digest_hex",
        "proof_id",
        "block_height",
        "file_count",
        "total_files",
        "selective",
    }
    assert res["data"]["digest_hex"] == target_digest
    assert res["data"]["selective"] is True
    assert res["data"]["file_count"] == 1
    assert res["data"]["total_files"] == 2

    code, res = _run_json(
        capsys,
        ["verify", str(export_dir / "proof"), str(export_dir / "work" / "笔记" / "草稿.md"), "--json"],
    )
    assert code == 0
    assert set(res["data"]) == {
        "digest_hex",
        "proof_id",
        "author_fingerprint",
        "block_height",
        "block_time",
        "verified_by",
        "work_verified",
        "work_mode",
        "verified_files",
        "total_files",
        "matched_path",
    }
    assert res["data"]["digest_hex"] == target_digest
    assert res["data"]["work_verified"] is True
    assert res["data"]["work_mode"] == "selective"
    assert res["data"]["matched_path"] == "笔记/草稿.md"

    code, res = _run_json(
        capsys,
        [
            "verify",
            str(export_dir / "proof"),
            "--require-signer",
            "SHA256:wrongfingerprint",
            "--json",
        ],
    )
    assert code == 3
    assert res["error"]["type"] == "verification_error"

    # 4. search (Unicode commit subject round-trip) + --csv mutual exclusion.
    code, res = _run_json(capsys, ["search", "v1.0", "--json"])
    assert code == 0
    assert set(res["data"]) == {"query", "entries"}
    assert len(res["data"]["entries"]) == 1
    assert set(res["data"]["entries"][0]) == {"digest_hex", "commits", "proofs"}
    assert set(res["data"]["entries"][0]["proofs"][0]) == {
        "status",
        "proof_id",
        "signer_fingerprint",
        "block_height",
        "source",
    }
    assert res["data"]["entries"][0]["digest_hex"] == target_digest
    assert res["data"]["entries"][0]["commits"][0]["subject"] == "中文草稿 café"
    assert res["data"]["entries"][0]["proofs"][0]["block_height"] == 860000

    code, res = _run_json(capsys, ["search", "v1.0", "--csv", "-", "--json"])
    assert code == 2
    assert res["error"]["type"] == "config_error"

    # 5. Text uses the selected alias; JSON reports the resolved push URL.
    git(tmp_git_repo, "remote", "add", "archive", str(bare_git_repo))
    code, res = _run_json(capsys, ["publish", "v1.0", "--remote", "archive", "--json"])
    assert code == 0
    assert res["data"]["remote_url"] == str(bare_git_repo.resolve())
    assert set(res["data"]) == {
        "remote_url",
        "branch",
        "commit_oid",
        "published_paths",
        "nothing_to_publish",
    }
    assert res["data"]["branch"] == "proofs"
    assert res["data"]["nothing_to_publish"] is False
    assert len(res["data"]["published_paths"]) == 1
    assert main(["publish", "v1.0", "--remote", "archive"]) == 0
    assert "up to date: archive (proofs @" in capsys.readouterr().out

    code, res = _run_json(capsys, ["fsck", "--local", "--publish", "--offline", "--json"])
    assert code == 0
    assert set(res["data"]) == {"offline_ots", "ots_source", "skipped", "local", "remote", "publish"}
    assert set(res["data"]["local"]) == {
        "object_format",
        "records_present",
        "snapshot_count",
        "proof_count",
        "pending_healthy",
        "work_commit_date",
    }
    assert set(res["data"]["publish"]) == {
        "remote_url",
        "branch",
        "commit_oid",
        "snapshot_count",
        "proof_count",
    }
    assert res["data"]["offline_ots"] is True
    assert res["data"]["local"]["proof_count"] == 1
    assert res["data"]["remote"] is None
    assert res["data"]["publish"]["proof_count"] == 1

    # 6. Interactive `init` rejects `--json`.
    assert main(["init", "--json"]) == 2
    capsys.readouterr()


def test_epush_and_epull_json_and_conflict_error(
    tmp_path: Path,
    bare_git_repo: Path,
    ssh_ed25519_key: Path,
    age_keypair: tuple[str, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    recipient, age_id = age_keypair
    dev_a = init_repo(tmp_path / "dev_a")
    dev_b = init_repo(tmp_path / "dev_b")
    for repo_dir in (dev_a, dev_b):
        write_config(
            repo_dir,
            signing_key=ssh_ed25519_key,
            age_identities=[age_id],
            age_recipients=[recipient],
            work_branch="main",
            remote=bare_git_repo,
            remote_branch="main",
        )

    commit_file(dev_a, "chapter1.md", b"hello\n", "ch1")
    monkeypatch.chdir(dev_a)
    code, res = _run_json(capsys, ["epush", "--json"])
    assert code == 0
    assert set(res["data"]) == {
        "mode",
        "nothing_to_push",
        "outer_commit",
        "package_name",
        "work_oid",
        "records_oid",
        "records_untouched",
        "work_branch",
        "current_branch",
        "pending_ids",
    }
    assert res["data"]["mode"] == "full"
    assert res["data"]["nothing_to_push"] is False
    assert res["data"]["work_branch"] == "main"
    assert res["data"]["current_branch"] == "main"
    assert res["data"]["pending_ids"] == []

    # Switching off the configured work_branch warns in text output and reports both
    # `current_branch` and unuploaded `pending_ids` in `--json` output.
    backend = FakeOtsBackend(block_height=870000, confirmed=False)
    _patch_ots(monkeypatch, backend)
    git(dev_a, "checkout", "-b", "draft")
    commit_file(dev_a, "draft.md", b"wip\n", "draft commit")
    code, stamp_res = _run_json(capsys, ["stamp", "--json"])
    assert code == 0
    pending_id = stamp_res["data"]["request_id"]
    assert pending_id is not None

    assert main(["epush"]) == 0
    text_out = capsys.readouterr().out
    assert "up to date: nothing to push (main @ " in text_out
    assert "\n\nwarning: HEAD is on branch 'draft', not configured [sync].work_branch 'main'" in text_out
    assert f"1 local pending request(s) NOT uploaded ({pending_id})" in text_out

    code, res = _run_json(capsys, ["epush", "--json"])
    assert code == 0
    assert res["data"]["nothing_to_push"] is True
    assert res["data"]["work_branch"] == "main"
    assert res["data"]["current_branch"] == "draft"
    assert res["data"]["pending_ids"] == [pending_id]

    git(dev_a, "checkout", "main")

    # Exercise RemoteFsckResult serialization against the synced encrypted remote.
    code, res = _run_json(capsys, ["fsck", "--remote", "--offline", "--json"])
    assert code == 0
    assert res["data"]["local"] is None
    assert res["data"]["publish"] is None
    assert set(res["data"]["remote"]) == {
        "remote_url",
        "remote_branch",
        "outer_commit",
        "delta_count",
        "inner_object_format",
        "work_oid",
        "records_oid",
        "work_commit_date",
        "snapshot_count",
        "proof_count",
        "work_relation",
        "records_relation",
    }
    assert res["data"]["remote"]["remote_branch"] == "main"
    assert res["data"]["remote"]["delta_count"] == 0
    assert res["data"]["remote"]["work_relation"] == "synced"

    monkeypatch.chdir(dev_b)
    code, res = _run_json(capsys, ["epull", "--json"])
    assert code == 0
    assert set(res["data"]) == {
        "outer_commit",
        "skipped_download",
        "records_status",
        "work_status",
        "untrusted_fingerprints",
        "deferred_reason",
        "recipients_mismatch",
    }
    assert res["data"]["work_status"] == "checked_out"
    assert res["data"]["skipped_download"] is False

    # Dirty worktree + `epull --strict --json` yields structured exit 4 conflict_error.
    commit_file(dev_a, "chapter1.md", b"v2\n", "ch2")
    monkeypatch.chdir(dev_a)
    code, _ = _run_json(capsys, ["epush", "--json"])
    assert code == 0

    (dev_b / "chapter1.md").write_bytes(b"dirty local edit\n")
    monkeypatch.chdir(dev_b)
    code, res = _run_json(capsys, ["epull", "--strict", "--json"])
    assert code == 4
    assert res["error"]["type"] == "conflict_error"


def test_json_corruption_reporting_and_runtime_boundaries(
    tmp_path: Path,
    tmp_git_repo: Path,
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_git_repo)
    write_config(tmp_git_repo, signing_key=ssh_ed25519_key, work_branch="main")
    oid = commit_file(tmp_git_repo, "book.md", b"chapter\n", "v1")
    git(tmp_git_repo, "tag", "v1")
    backend = FakeOtsBackend(block_height=880000, confirmed=True)
    _patch_ots(monkeypatch, backend)
    admit_commit_for_test(tmp_git_repo, oid, ssh_ed25519_key, backend, block_height=880000)

    # 1. Corrupted pending entry on disk is reported by status, stamp --strict, and fsck.
    repo = Repo.open(tmp_git_repo)
    bad_pending = repo.common_dir / "fossils" / "pending" / "corrupt-req"
    bad_pending.mkdir(parents=True)
    (bad_pending / "meta.json").write_bytes(b"\xff{not-json")
    (bad_pending / "signed.ots").write_bytes(b"garbage")

    code, res = _run_json(capsys, ["status", "--json"])
    assert code == 0
    assert res["data"]["pending"] == [
        {
            "request_id": "corrupt-req",
            "digest_hex": None,
            "commit_oid": None,
            "commit": None,
            "unreadable": True,
        }
    ]

    code, res = _run_json(capsys, ["stamp", "--update", "--strict", "--json"])
    assert code == 3
    assert res["error"]["type"] == "verification_error"
    assert "corrupt-req" in res["error"]["message"]
    assert res["data"]["upgrade_errors"][0]["request_id"] == "corrupt-req"
    assert res["data"]["pending_remaining"][0]["unreadable"] is True

    code, res = _run_json(capsys, ["fsck", "--local", "--offline", "--json"])
    assert code == 3
    assert res["error"]["type"] == "verification_error"
    assert "corrupt-req" in res["error"]["message"]

    # Remove bad pending; now corrupt an admitted proof blob inside `.git/objects/` (disk bitrot).
    for child in bad_pending.iterdir():
        child.unlink()
    bad_pending.rmdir()
    records_oid = repo.resolve_commit(RECORDS_REF)
    assert records_oid is not None
    sig_blob = next(
        e.oid for e in repo.ls_tree_recursive(records_oid) if e.path.endswith(b"/work.sig")
    )
    obj_path = repo.common_dir / "objects" / sig_blob[:2] / sig_blob[2:]
    obj_path.chmod(0o644)
    obj_path.write_bytes(b"bitrot-corrupted-object")

    code, res = _run_json(capsys, ["fsck", "--local", "--offline", "--json"])
    assert code in (1, 3)
    assert res["ok"] is False
    assert res["error"]["type"] in ("error", "verification_error")

    code, res = _run_json(capsys, ["export", "v1", str(tmp_path / "exp"), "--json"])
    assert code in (1, 3)
    assert res["ok"] is False

    # 2. Runtime OSError (exit 1) and KeyboardInterrupt (exit 130) produce valid JSON envelopes,
    #    and `--json` suppresses terminal progress even when stderr is a TTY.
    def _raise_oserror() -> object:
        report_progress("should not be printed under --json")
        raise OSError("simulated I/O error")

    monkeypatch.setattr("fossils.cli.collect_status", _raise_oserror)
    monkeypatch.setattr(sys.stderr, "isatty", lambda: True)
    code, res = _run_json(capsys, ["status", "--json"])
    assert code == 1
    assert res["error"] == {"type": "error", "message": "simulated I/O error"}

    monkeypatch.setattr("fossils.cli.collect_status", lambda: (_ for _ in ()).throw(KeyboardInterrupt()))
    code, res = _run_json(capsys, ["status", "--json"])
    assert code == 130
    assert res["error"] == {"type": "interrupted", "message": "interrupted"}

    # 3. Raw unredacted `Config` fails closed instead of bypassing `Config.redacted_dict()`.
    with pytest.raises(TypeError, match="unsupported JSON value type"):
        render_json(command="config", data=Config(sync_remote="https://u:secret@example.com/r.git"))


def test_status_pending_without_digest_keeps_original_ids_and_commit_hints(
    tmp_git_repo: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_git_repo)
    repo = Repo.open(tmp_git_repo)
    pending = repo.common_dir / "fossils" / "pending"
    missing_oid = "a" * len(repo.empty_tree_oid())
    for request_id, meta in (
        ("missing-commit", {"commit_oid": missing_oid}),
        ("unknown-commit", {}),
        ("unreadable-request", None),
    ):
        directory = pending / request_id
        directory.mkdir(parents=True)
        (directory / "meta.json").write_text(json.dumps(meta), encoding="utf-8")

    assert main(["status"]) == 0
    text = capsys.readouterr().out
    assert "missing-  [aaaaaaaa] (commit missing)" in text
    assert "unknown-  (commit unknown)" in text
    assert "unreadable-request  (unreadable metadata)" in text
    code, payload = _run_json(capsys, ["status", "--json"])
    assert code == 0
    missing, unknown, unreadable = payload["data"]["pending"]
    assert missing == {
        "request_id": "missing-commit", "digest_hex": None, "commit_oid": missing_oid,
        "commit": None, "unreadable": False,
    }
    assert unknown["commit_oid"] is None
    assert unreadable["unreadable"] is True


def test_update_report_keeps_missing_commit_and_shared_commit_per_request_errors(
    tmp_git_repo: Path,
) -> None:
    repo = Repo.open(tmp_git_repo)
    missing_oid = "a" * len(repo.empty_tree_oid())
    result = UpdatePendingResult(
        remaining=(
            PendingUpdate(PendingSummary("first-request", None, missing_oid)),
            PendingUpdate(
                PendingSummary("second-request", None, missing_oid),
                UpgradeError("second-request", "offline", 1),
            ),
            PendingUpdate(
                PendingSummary("third", None, None, unreadable=True),
                UpgradeError("third", "bad config", 2),
            ),
        ),
    )
    report = UpdatePendingReport.collect(repo, result, strict=True)
    text, code = render_result(report, command="stamp", as_json=False)
    assert code == 2
    assert "first-request  [aaaaaaaa] (commit missing)  (waiting for Bitcoin)" in text
    assert "second-request  [aaaaaaaa] (commit missing)  (upgrade deferred: offline)" in text
    assert "third  (upgrade deferred: bad config)" in text
    payload, code = render_result(report, command="stamp", as_json=True)
    assert code == 2
    data = json.loads(payload)["data"]
    assert [entry["request_id"] for entry in data["pending_remaining"]] == [
        "first-request",
        "second-request",
        "third",
    ]
    assert data["pending_remaining"][0]["commit_oid"] == missing_oid
    assert data["pending_remaining"][1]["commit_oid"] == missing_oid
    assert [err["request_id"] for err in data["upgrade_errors"]] == ["second-request", "third"]


def test_publish_remote_override_redacts_credentials_and_rejects_empty_override(
    tmp_git_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    write_config(tmp_git_repo, publish_remote="pub", publish_branch="proofs")
    monkeypatch.chdir(tmp_git_repo)

    seen_remotes: list[str | None] = []

    def _fake_publish(_repo: Repo, _cfg: Config, **kwargs: object) -> PublishResult:
        remote = kwargs.get("remote")
        assert remote is None or isinstance(remote, str)
        seen_remotes.append(remote)
        return PublishResult(
            remote_url="https://***@example.com/org/proofs.git",
            branch="proofs",
            commit_oid="a" * 40,
            published_paths=("proofs/merkle-v1/deadbeef/pid/",),
            nothing_to_publish=False,
        )

    monkeypatch.setattr("fossils.cli.publish_proofs", _fake_publish)

    # Alias override: text displays chosen alias, JSON displays redacted actual push URL.
    assert main(["publish", "--all", "--remote", "archive"]) == 0
    text = capsys.readouterr().out
    assert "published to archive (proofs @" in text
    assert seen_remotes[-1] == "archive"

    code, payload = _run_json(capsys, ["publish", "--all", "--remote", "archive", "--json"])
    assert code == 0
    assert payload["data"]["remote_url"] == "https://***@example.com/org/proofs.git"
    assert "archive" not in json.dumps(payload)

    # Explicit credentialed URL override: passed raw to publish_proofs, redacted in output.
    cred_url = "https://alice:secret@example.com/org/proofs.git"
    assert main(["publish", "--all", "--remote", cred_url]) == 0
    cred_text = capsys.readouterr().out
    assert "published to https://***@example.com/org/proofs.git (proofs @" in cred_text
    assert "alice" not in cred_text and "secret" not in cred_text
    assert seen_remotes[-1] == cred_url

    # Explicit empty string override must NOT fall back to configured `[publish].remote`.
    monkeypatch.undo()
    monkeypatch.chdir(tmp_git_repo)
    assert main(["publish", "--all", "--remote", ""]) == 2
    assert "no publish remote specified" in capsys.readouterr().err


def test_json_argparse_usage_errors_emit_json_envelope(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """CLI usage errors on JSON-capable commands emit schema-v1 JSON on stdout with exit 2."""
    # Missing required positional argument.
    code, res = _run_json(capsys, ["verify", "--json"])
    assert code == 2
    assert res["command"] == "verify"
    assert res["error"]["type"] == "config_error"
    assert "proof_dir" in res["error"]["message"]

    # Mutually exclusive flags.
    code, res = _run_json(capsys, ["epush", "--full", "--delta", "--json"])
    assert code == 2
    assert res["command"] == "epush"
    assert res["error"]["type"] == "config_error"
    assert "not allowed with" in res["error"]["message"]

    # Unknown option caught by root parser.
    code, res = _run_json(capsys, ["status", "--unknown-flag", "--json"])
    assert code == 2
    assert res["command"] == "status"
    assert res["error"]["type"] == "config_error"
    assert "--unknown-flag" in res["error"]["message"]

    # `--help` with `--json` still prints help and exits 0 cleanly.
    assert main(["status", "--json", "--help"]) == 0
    help_cap = capsys.readouterr()
    assert "usage:" in help_cap.out
    assert help_cap.err == ""

    # Interactive `init` rejects `--json` on stderr as before.
    assert main(["init", "--json"]) == 2
    init_cap = capsys.readouterr()
    assert init_cap.out == ""
    assert "--json" in init_cap.err


def test_render_epush_and_epull_notices_do_not_contradict() -> None:
    """Each render notice reports only its own state without contradicting sibling notices."""
    # Deferred/untrusted records + dirty worktree must not claim "work was recovered".
    deferred_dirty = PullResult(
        outer_commit="a" * 40,
        skipped_download=False,
        records_status="deferred",
        work_status="dirty_skipped",
        deferred_reason="network timeout",
    )
    text = render_text(deferred_dirty)
    assert "work was recovered" not in text
    assert "formal records remain in refs/fossils/remote/records." in text
    assert "working branch was not modified automatically" in text

    untrusted_diverged = PullResult(
        outer_commit="b" * 40,
        skipped_download=False,
        records_status="untrusted_pending",
        work_status="diverged",
        untrusted_fingerprints=("SHA256:unknownkey",),
    )
    text = render_text(untrusted_diverged)
    assert "work was recovered" not in text
    assert "formal records remain in refs/fossils/remote/records:" in text
    assert "working branch was not modified automatically" in text

    # Nothing to push + untouched remote proofs + detached HEAD must stay consistent.
    noop_untouched = PushReport(
        result=PushResult(
            mode="delta",
            outer_commit=None,
            package_name=None,
            work_oid="c" * 40,
            records_oid="d" * 40,
            nothing_to_push=True,
            records_untouched=True,
        ),
        work_branch="main",
        current_branch=None,
    )
    text = render_text(noop_untouched)
    assert "up to date: nothing to push (main @ cccccccccccc)" in text
    assert "pushed work only" not in text
    assert "remote proofs were left untouched." in text
    assert "\n\nwarning: HEAD is detached, not on configured [sync].work_branch 'main'" in text


def test_standalone_verify_and_export_succeed_without_git_while_repo_cmd_fails(
    tmp_path: Path,
    tmp_git_repo: Path,
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Standalone `verify` and `export --work --proof` work without `git`; repo commands still fail."""
    import shutil
    import subprocess

    monkeypatch.chdir(tmp_git_repo)
    write_config(tmp_git_repo, signing_key=ssh_ed25519_key, work_branch="main")
    oid = commit_files(tmp_git_repo, {"a.md": b"alpha\n", "b.md": b"beta\n"}, "v1")
    backend = FakeOtsBackend(block_height=890000, confirmed=True)
    _patch_ots(monkeypatch, backend)
    target_digest, _ = admit_commit_for_test(
        tmp_git_repo, oid, ssh_ed25519_key, backend, block_height=890000
    )

    bundle_dir = tmp_path / "bundle"
    code, _ = _run_json(capsys, ["export", oid, str(bundle_dir), "--json"])
    assert code == 0

    orig_which = shutil.which
    orig_run = subprocess.run

    def _run_without_git(
        cmd: list[str], *args: object, **kwargs: object
    ) -> subprocess.CompletedProcess[bytes]:
        if cmd and cmd[0] == "git":
            raise FileNotFoundError("git")
        return orig_run(cmd, *args, **kwargs)

    monkeypatch.setattr(shutil, "which", lambda cmd: None if cmd == "git" else orig_which(cmd))
    monkeypatch.setattr(subprocess, "run", _run_without_git)

    # Standalone verify succeeds without git.
    code, verify_res = _run_json(
        capsys, ["verify", str(bundle_dir / "proof"), str(bundle_dir / "work"), "--json"]
    )
    assert code == 0
    assert verify_res["data"]["digest_hex"] == target_digest
    assert verify_res["data"]["work_verified"] is True

    # Standalone export --work --proof succeeds without git.
    re_export_dir = tmp_path / "re_export"
    code, export_res = _run_json(
        capsys,
        [
            "export",
            "--work",
            str(bundle_dir / "work"),
            "--proof",
            str(bundle_dir / "proof"),
            str(re_export_dir),
            "--only",
            "a.md",
            "--json",
        ],
    )
    assert code == 0
    assert export_res["data"]["digest_hex"] == target_digest
    assert export_res["data"]["selective"] is True
    assert export_res["data"]["file_count"] == 1

    # Repo-requiring command still exits 1 with error.type == "error".
    code, err_res = _run_json(capsys, ["config", "path", "--json"])
    assert code == 1
    assert err_res["error"]["type"] == "error"
    assert "git executable not found in PATH" in err_res["error"]["message"]
