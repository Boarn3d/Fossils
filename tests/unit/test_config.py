"""Unit tests for fossils.config."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from fossils.git import Config, ConfigError, find_repo, load_config


def _git(repo_dir: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=repo_dir, check=True, capture_output=True)


def test_load_config_defaults(tmp_git_repo: Path) -> None:
    repo = find_repo(tmp_git_repo)
    cfg = load_config(repo)
    assert cfg == Config(
        work_branch="main",
        signing_key=None,
        trusted_fingerprints=(),
        remote=None,
        remote_branch="main",
        age_recipients=(),
        age_identities=(),
        chunk_size_mib=32,
        publish_remote=None,
        publish_branch="proofs",
        ots_bin="ots",
        age_bin="age",
    )


def test_load_config_single_override_and_multivalue_order(tmp_git_repo: Path) -> None:
    _git(tmp_git_repo, "config", "--local", "fossils.workBranch", "draft")
    _git(tmp_git_repo, "config", "--local", "--add", "fossils.workBranch", "release")
    _git(tmp_git_repo, "config", "--local", "fossils.signingKey", "~/.ssh/id_ed25519")
    _git(tmp_git_repo, "config", "--local", "--add", "fossils.trustedFingerprint", "SHA256:first")
    _git(tmp_git_repo, "config", "--local", "--add", "fossils.trustedFingerprint", "SHA256:second")
    _git(tmp_git_repo, "config", "--local", "fossils.remote", "vault")
    _git(tmp_git_repo, "config", "--local", "fossils.remoteBranch", "encrypted")
    _git(tmp_git_repo, "config", "--local", "--add", "fossils.ageRecipient", "age1aaa")
    _git(tmp_git_repo, "config", "--local", "--add", "fossils.ageRecipient", "age1bbb")
    _git(tmp_git_repo, "config", "--local", "--add", "fossils.ageIdentity", "/keys/a.key")
    _git(tmp_git_repo, "config", "--local", "--add", "fossils.ageIdentity", "/keys/b.key")
    _git(tmp_git_repo, "config", "--local", "fossils.chunkSizeMiB", "64")
    _git(tmp_git_repo, "config", "--local", "fossils.publishRemote", "public")
    _git(tmp_git_repo, "config", "--local", "fossils.publishBranch", "attestations")
    _git(tmp_git_repo, "config", "--local", "fossils.otsBin", "/opt/bin/ots")
    _git(tmp_git_repo, "config", "--local", "fossils.ageBin", "/opt/bin/age")

    repo = find_repo(tmp_git_repo)
    cfg = load_config(repo)

    assert cfg.work_branch == "release"
    assert cfg.signing_key == "~/.ssh/id_ed25519"
    assert cfg.trusted_fingerprints == ("SHA256:first", "SHA256:second")
    assert cfg.remote == "vault"
    assert cfg.remote_branch == "encrypted"
    assert cfg.age_recipients == ("age1aaa", "age1bbb")
    assert cfg.age_identities == ("/keys/a.key", "/keys/b.key")
    assert cfg.chunk_size_mib == 64
    assert cfg.publish_remote == "public"
    assert cfg.publish_branch == "attestations"
    assert cfg.ots_bin == "/opt/bin/ots"
    assert cfg.age_bin == "/opt/bin/age"


def test_load_config_case_insensitive_keys(
    tmp_git_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = find_repo(tmp_git_repo)
    raw = (
        b"FOSSILS.WORKBRANCH\nbook\x00"
        b"Fossils.ChunkSizeMiB\n16\x00"
        b"fossils.TrustedFingerprint\nSHA256:one\x00"
        b"FOSSILS.TRUSTEDFINGERPRINT\nSHA256:two\x00"
        b"fossils.UnknownKey\nignored\x00"
    )
    monkeypatch.setattr(
        "fossils.git.run_git",
        lambda args, **_kw: subprocess.CompletedProcess(args, 0, raw, b""),
    )

    cfg = load_config(repo)
    assert cfg.work_branch == "book"
    assert cfg.chunk_size_mib == 16
    assert cfg.trusted_fingerprints == ("SHA256:one", "SHA256:two")


def test_load_config_empty_optional_and_valueless_keys(tmp_git_repo: Path) -> None:
    config_file = tmp_git_repo / ".git" / "config"
    with config_file.open("a", encoding="utf-8") as handle:
        handle.write("\n[fossils]\n\tsigningKey =\n\tremote =\n\tunknownFlag\n")

    repo = find_repo(tmp_git_repo)
    cfg = load_config(repo)
    assert cfg.signing_key is None
    assert cfg.remote is None


@pytest.mark.parametrize("bad_value", ["0", "-5", "abc", "3.5", "", "²"])
def test_load_config_invalid_chunk_size_raises(tmp_git_repo: Path, bad_value: str) -> None:
    _git(tmp_git_repo, "config", "--local", "fossils.chunkSizeMiB", bad_value)
    repo = find_repo(tmp_git_repo)
    with pytest.raises(ConfigError) as exc_info:
        load_config(repo)
    assert exc_info.value.exit_code == 2


def test_load_config_empty_work_branch_raises(tmp_git_repo: Path) -> None:
    _git(tmp_git_repo, "config", "--local", "fossils.workBranch", "")
    repo = find_repo(tmp_git_repo)
    with pytest.raises(ConfigError):
        load_config(repo)


def test_find_repo_outside_git_raises_config_error(tmp_path: Path) -> None:
    outside = tmp_path / "not_a_repo"
    outside.mkdir()
    with pytest.raises(ConfigError) as exc_info:
        find_repo(outside)
    assert exc_info.value.exit_code == 2
