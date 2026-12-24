"""Unit tests for fossils.git_ops."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from fossils.git import (
    ConflictError,
    FossilsError,
    VerificationError,
    ahead_behind,
    bundle_list_heads,
    bundle_verify,
    find_repo,
    hash_blobs_batch,
    init_isolated_repo,
    push_branch,
    resolve_ref,
    update_refs_atomic,
)


def _git(repo_dir: Path, *args: str) -> str:
    proc = subprocess.run(["git", *args], cwd=repo_dir, check=True, capture_output=True)
    return proc.stdout.decode("ascii").strip()


def _commit(repo_dir: Path, filename: str, content: str, msg: str) -> str:
    (repo_dir / filename).write_text(content, encoding="utf-8")
    _git(repo_dir, "add", filename)
    _git(repo_dir, "commit", "-m", msg)
    return _git(repo_dir, "rev-parse", "HEAD")


def test_update_refs_atomic_create_update_delete_and_rollback(tmp_git_repo: Path) -> None:
    c1 = _commit(tmp_git_repo, "a.txt", "1", "c1")
    c2 = _commit(tmp_git_repo, "a.txt", "2", "c2")
    repo = find_repo(tmp_git_repo)

    # Atomic batch create.
    update_refs_atomic(
        repo,
        [
            ("refs/fossils/r1", c1, None),
            ("refs/fossils/r2", c1, None),
        ],
    )
    assert resolve_ref(repo, "refs/fossils/r1") == c1
    assert resolve_ref(repo, "refs/fossils/r2") == c1

    # CAS mismatch on second item must roll back the entire batch (r1 stays at c1).
    with pytest.raises(ConflictError) as exc_info:
        update_refs_atomic(
            repo,
            [
                ("refs/fossils/r1", c2, c1),
                ("refs/fossils/r2", c2, c2),  # wrong old OID (actual is c1)
            ],
        )
    assert exc_info.value.exit_code == 4
    assert resolve_ref(repo, "refs/fossils/r1") == c1
    assert resolve_ref(repo, "refs/fossils/r2") == c1

    # Duplicate create must also reject and roll back new refs in the same batch.
    with pytest.raises(ConflictError):
        update_refs_atomic(
            repo,
            [
                ("refs/fossils/r3", c2, None),
                ("refs/fossils/r1", c2, None),  # already exists
            ],
        )
    assert resolve_ref(repo, "refs/fossils/r3") is None
    assert resolve_ref(repo, "refs/fossils/r1") == c1

    # Valid CAS update + CAS delete in one atomic batch.
    update_refs_atomic(
        repo,
        [
            ("refs/fossils/r1", c2, c1),
            ("refs/fossils/r2", None, c1),
        ],
    )
    assert resolve_ref(repo, "refs/fossils/r1") == c2
    assert resolve_ref(repo, "refs/fossils/r2") is None

    # Unconditional update (old_oid="") and unconditional delete (old_oid=None).
    update_refs_atomic(repo, [("refs/fossils/r1", c1, "")])
    assert resolve_ref(repo, "refs/fossils/r1") == c1
    update_refs_atomic(repo, [("refs/fossils/r1", None, None)])
    assert resolve_ref(repo, "refs/fossils/r1") is None


def test_ahead_behind_all_relations(tmp_git_repo: Path) -> None:
    c1 = _commit(tmp_git_repo, "file.txt", "v1", "c1")
    c2 = _commit(tmp_git_repo, "file.txt", "v2", "c2")
    c3 = _commit(tmp_git_repo, "file.txt", "v3", "c3")

    _git(tmp_git_repo, "checkout", "-b", "other", c1)
    c4 = _commit(tmp_git_repo, "other.txt", "side", "c4")
    _git(tmp_git_repo, "checkout", "main")

    repo = find_repo(tmp_git_repo)
    assert ahead_behind(repo, c3, c3) == (0, 0)
    assert ahead_behind(repo, c3, c1) == (2, 0)
    assert ahead_behind(repo, c1, c3) == (0, 2)
    assert ahead_behind(repo, c3, c4) == (2, 1)
    assert ahead_behind(repo, c2, c4) == (1, 1)


def test_hash_blobs_batch_edge_cases(tmp_git_repo: Path) -> None:
    c1 = _commit(tmp_git_repo, "a.txt", "hello", "c1")
    repo = find_repo(tmp_git_repo)

    assert hash_blobs_batch(repo, []) == {}

    with pytest.raises(FossilsError):
        hash_blobs_batch(repo, [c1])  # commit, not blob

    with pytest.raises(FossilsError):
        hash_blobs_batch(repo, ["0" * 40])  # missing object


@pytest.mark.parametrize(
    "bad_oid",
    [
        "abc\ndef",
        "0" * 40 + "\x00delete refs/heads/main\x00\x00",
        "not-a-hex-oid",
        "g" * 40,
        "a" * 39,
        "a" * 41,
        "a" * 40 + "\n",
    ],
)
def test_update_refs_atomic_rejects_invalid_oids(tmp_git_repo: Path, bad_oid: str) -> None:
    c1 = _commit(tmp_git_repo, "a.txt", "1", "c1")
    repo = find_repo(tmp_git_repo)

    # Invalid new_oid must raise FossilsError (NOT ConflictError).
    with pytest.raises(FossilsError) as exc_new:
        update_refs_atomic(repo, [("refs/fossils/bad", bad_oid, None)])
    assert not isinstance(exc_new.value, ConflictError)
    assert exc_new.value.exit_code == 1

    # Invalid old_oid on update and delete must also raise FossilsError (NOT ConflictError).
    with pytest.raises(FossilsError) as exc_old_upd:
        update_refs_atomic(repo, [("refs/fossils/bad", c1, bad_oid)])
    assert not isinstance(exc_old_upd.value, ConflictError)
    assert exc_old_upd.value.exit_code == 1

    with pytest.raises(FossilsError) as exc_old_del:
        update_refs_atomic(repo, [("refs/fossils/bad", None, bad_oid)])
    assert not isinstance(exc_old_del.value, ConflictError)
    assert exc_old_del.value.exit_code == 1

    # Empty string new_oid is also invalid.
    with pytest.raises(FossilsError) as exc_empty:
        update_refs_atomic(repo, [("refs/fossils/bad", "", None)])
    assert not isinstance(exc_empty.value, ConflictError)
    assert resolve_ref(repo, "refs/fossils/bad") is None
    assert resolve_ref(repo, "refs/heads/main") == c1


def test_run_git_disables_terminal_prompts_and_stdin(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """run_git must isolate stdin and set GIT_TERMINAL_PROMPT=0 so commands never hang."""
    from fossils import git as git_mod

    seen: list[dict[str, object]] = []

    def _fake_run(cmd, **kwargs):
        seen.append({"cmd": cmd, **kwargs})
        return subprocess.CompletedProcess(cmd, 0, b"ok\n", b"")

    monkeypatch.setenv("GIT_TERMINAL_PROMPT", "1")
    monkeypatch.setattr(subprocess, "run", _fake_run)
    git_mod.run_git(["status"])
    assert seen[0]["stdin"] == subprocess.DEVNULL
    assert isinstance(seen[0]["env"], dict)
    assert seen[0]["env"]["GIT_TERMINAL_PROMPT"] == "0"
    assert "GIT_DIR" not in seen[0]["env"]

    git_mod.run_git(["hash-object", "--stdin"], input_bytes=b"abc")
    assert seen[1]["stdin"] is None
    assert seen[1]["input"] == b"abc"
    assert seen[1]["env"]["GIT_TERMINAL_PROMPT"] == "0"
    assert seen[1]["env"]["GIT_NO_REPLACE_OBJECTS"] == "1"


def test_find_repo_ignores_foreign_git_dir_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Host GIT_DIR pointing to another repo must never cross-contaminate find_repo/load_config."""
    from conftest import init_repo

    repo_a = init_repo(tmp_path / "repo_a")
    repo_b = init_repo(tmp_path / "repo_b")
    monkeypatch.setenv("GIT_DIR", str(repo_b / ".git"))
    monkeypatch.setenv("GIT_WORK_TREE", str(repo_b))

    found = find_repo(repo_a)
    assert found.toplevel == repo_a.resolve()
    assert found.common_dir == (repo_a / ".git").resolve()


def test_remote_url_rejects_option_injection(tmp_git_repo: Path) -> None:
    """Leading `-` URLs like `--upload-pack=false:x` must be rejected with ConfigError."""
    from fossils.git import ConfigError, ls_remote_head, resolve_remote_url, resolve_sync_remote_url

    repo = find_repo(tmp_git_repo)
    for bad_url in ("--upload-pack=false:x", "--receive-pack=id:x", "-oProxyCommand=id:x"):
        with pytest.raises(ConfigError):
            resolve_remote_url(repo, bad_url)
        with pytest.raises(ConfigError):
            resolve_sync_remote_url(repo, bad_url)
        with pytest.raises(ConfigError):
            ls_remote_head(bad_url, "main")


def test_bundle_list_heads_valid_utf8_and_rejects_non_utf8_ref(
    tmp_git_repo: Path,
    tmp_path: Path,
) -> None:
    """Valid UTF-8 bundle heads parse normally; non-UTF-8 refnames fail closed with exit code 3."""
    c1 = _commit(tmp_git_repo, "a.txt", "1", "c1")
    repo = find_repo(tmp_git_repo)

    utf8_ref = "refs/heads/café"
    _git(tmp_git_repo, "update-ref", utf8_ref, c1)
    valid_bundle = tmp_path / "valid.bundle"
    _git(tmp_git_repo, "bundle", "create", str(valid_bundle), "refs/heads/main", utf8_ref)
    bundle_verify(repo, valid_bundle)
    assert set(bundle_list_heads(repo, valid_bundle)) == {
        (c1, "refs/heads/main"),
        (c1, utf8_ref),
    }

    bad_ref = b"refs/heads/bad-\xff-ref"
    subprocess.run(
        [b"git", b"update-ref", bad_ref, c1.encode("ascii")],
        cwd=tmp_git_repo,
        check=True,
        capture_output=True,
    )
    bad_bundle = tmp_path / "bad.bundle"
    subprocess.run(
        [b"git", b"bundle", b"create", str(bad_bundle).encode("utf-8"), bad_ref],
        cwd=tmp_git_repo,
        check=True,
        capture_output=True,
    )
    bundle_verify(repo, bad_bundle)
    with pytest.raises(VerificationError) as exc_info:
        bundle_list_heads(repo, bad_bundle)
    assert exc_info.value.exit_code == 3


@pytest.mark.parametrize(
    "stdout",
    [
        b"deadbeef\n",
        b"\xff" * 40 + b" refs/heads/main\n",
        b"a" * 40 + b" refs/heads/bad-\xff-ref\n",
        b"not-a-hex-oid refs/heads/main\n",
        b"a" * 40 + b" \n",
    ],
)
def test_bundle_list_heads_rejects_malformed_lines(
    tmp_git_repo: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    stdout: bytes,
) -> None:
    """Malformed list-heads lines must raise VerificationError (exit code 3)."""
    from fossils import git as git_mod

    repo = find_repo(tmp_git_repo)
    monkeypatch.setattr(
        git_mod,
        "run_git",
        lambda args, **kwargs: subprocess.CompletedProcess(args, 0, stdout, b""),
    )
    with pytest.raises(VerificationError) as exc_info:
        bundle_list_heads(repo, tmp_path / "dummy.bundle")
    assert exc_info.value.exit_code == 3


def test_push_branch_fast_forward_and_non_fast_forward_conflict(
    tmp_git_repo: Path,
    tmp_path: Path,
) -> None:
    """push_branch succeeds on fast-forward and raises ConflictError (exit 4) on non-ff."""
    c1 = _commit(tmp_git_repo, "a.txt", "1", "c1")
    c2 = _commit(tmp_git_repo, "a.txt", "2", "c2")
    _git(tmp_git_repo, "checkout", "-b", "side", c1)
    c_side = _commit(tmp_git_repo, "side.txt", "side", "c_side")
    _git(tmp_git_repo, "checkout", "main")

    repo = find_repo(tmp_git_repo)
    remote_dir = tmp_path / "remote.git"
    remote_repo = init_isolated_repo(remote_dir, bare=True)

    push_branch(
        repo,
        str(remote_dir),
        c1,
        "main",
        conflict_prefix="conflict",
        error_prefix="push failed",
    )
    assert resolve_ref(remote_repo, "refs/heads/main") == c1

    push_branch(
        repo,
        str(remote_dir),
        c2,
        "main",
        conflict_prefix="conflict",
        error_prefix="push failed",
    )
    assert resolve_ref(remote_repo, "refs/heads/main") == c2

    with pytest.raises(ConflictError) as exc_info:
        push_branch(
            repo,
            str(remote_dir),
            c_side,
            "main",
            conflict_prefix="remote push rejected",
            error_prefix="push failed",
        )
    assert exc_info.value.exit_code == 4
    assert "remote push rejected:" in str(exc_info.value)
    assert resolve_ref(remote_repo, "refs/heads/main") == c2


def test_push_branch_generic_error_and_redacts_url_credentials(
    tmp_git_repo: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Generic push failure raises FossilsError (exit 1) and redacts embedded URL credentials."""
    from fossils import git as git_mod

    c1 = _commit(tmp_git_repo, "a.txt", "1", "c1")
    repo = find_repo(tmp_git_repo)

    # Real generic failure against a nonexistent local remote path.
    missing_remote = tmp_path / "does-not-exist.git"
    with pytest.raises(FossilsError) as exc_info:
        push_branch(
            repo,
            str(missing_remote),
            c1,
            "main",
            conflict_prefix="conflict",
            error_prefix="git push failed",
        )
    assert not isinstance(exc_info.value, ConflictError)
    assert exc_info.value.exit_code == 1
    assert "git push failed:" in str(exc_info.value)

    # Invalid commit OID is rejected before invoking git.
    with pytest.raises(FossilsError) as bad_oid_exc:
        push_branch(
            repo,
            str(missing_remote),
            "not-an-oid",
            "main",
            conflict_prefix="conflict",
            error_prefix="git push failed",
        )
    assert not isinstance(bad_oid_exc.value, ConflictError)
    assert bad_oid_exc.value.exit_code == 1

    # Credential redaction in both generic and conflict error messages.
    secret = "super-secret-token"
    monkeypatch.setattr(
        git_mod,
        "run_git",
        lambda args, **kwargs: subprocess.CompletedProcess(
            args,
            1,
            b"",
            f"fatal: unable to access 'https://alice:{secret}@example.com/repo.git/': 403\n".encode(),
        ),
    )
    with pytest.raises(FossilsError) as cred_err:
        push_branch(
            repo,
            f"https://alice:{secret}@example.com/repo.git",
            c1,
            "main",
            conflict_prefix="conflict",
            error_prefix="git push failed",
        )
    assert not isinstance(cred_err.value, ConflictError)
    assert secret not in str(cred_err.value)
    assert "https://***@example.com/repo.git/" in str(cred_err.value)

    monkeypatch.setattr(
        git_mod,
        "run_git",
        lambda args, **kwargs: subprocess.CompletedProcess(
            args,
            1,
            b"",
            f"To https://alice:{secret}@example.com/repo.git\n ! [rejected] main -> main (fetch first)\n".encode(),
        ),
    )
    with pytest.raises(ConflictError) as cred_conflict:
        push_branch(
            repo,
            f"https://alice:{secret}@example.com/repo.git",
            c1,
            "main",
            conflict_prefix="push rejected",
            error_prefix="git push failed",
        )
    assert cred_conflict.value.exit_code == 4
    assert secret not in str(cred_conflict.value)
    assert "https://***@example.com/repo.git" in str(cred_conflict.value)


