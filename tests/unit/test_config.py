"""Unit tests for `.git/fossils/config.toml` loading, validation, and `fossils config` CLI."""

from __future__ import annotations

import tomllib
from pathlib import Path

import pytest
from conftest import write_config

from fossils.cli import main
from fossils.config import (
    _SCHEMA,
    Config,
    annotate_blank_config,
    edit_config,
    format_config,
    init_config,
)
from fossils.git import ConfigError, Repo


def test_load_config_when_missing_has_no_branch_or_key_defaults(tmp_git_repo: Path) -> None:
    repo = Repo.open(tmp_git_repo)
    cfg = Config.from_repo(repo)
    assert cfg == Config(
        work_branch=None,
        signing_key=None,
        trusted_fingerprints=(),
        remote=None,
        remote_branch=None,
        age_recipients=(),
        age_identities=(),
        chunk_size_mib=32,
        publish_remote=None,
        publish_branch=None,
        ots_bin="ots",
        age_bin="age",
    )


def test_load_config_full_toml_and_list_order(tmp_git_repo: Path) -> None:
    write_config(
        tmp_git_repo,
        signing_key="/keys/fossils_ed25519",
        trusted_fingerprints=["SHA256:first", "SHA256:second"],
        age_identities=["/keys/a.key", "/keys/b.key"],
        age_recipients=["age1aaa", "age1bbb"],
        work_branch="release",
        remote="vault",
        remote_branch="encrypted",
        chunk_size_mib=64,
        publish_remote="public",
        publish_branch="attestations",
        ots_bin="/opt/bin/ots",
        age_bin="/opt/bin/age",
    )

    repo = Repo.open(tmp_git_repo)
    cfg = Config.from_repo(repo)

    assert cfg.work_branch == "release"
    assert cfg.signing_key == "/keys/fossils_ed25519"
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

    # Bidirectional round-trip: Config -> dict/to_toml() -> from_toml() preserves every field,
    # including DEL (U+007F) and non-ASCII characters in strings and lists.
    assert Config.from_toml(repo, cfg.to_toml()) == cfg
    minimal = Config(signing_key="/keys/only_sign")
    assert Config.from_toml(repo, minimal.to_toml()) == minimal
    tricky = Config(
        signing_key="/keys/a\x7fb",
        trusted_fingerprints=("SHA256:emoji-\U0001f511-\x7f",),
    )
    assert Config.from_toml(repo, tricky.to_toml()) == tricky

    # Pure blank TOML has no comments and parses to the same non-empty values after decoration
    # (decoration may include empty optional section headers like `[publish]`).
    pure_blank = Config.blank().to_toml()
    assert "#" not in pure_blank
    annotated = annotate_blank_config(pure_blank)
    assert {k: v for k, v in tomllib.loads(annotated).items() if v} == tomllib.loads(pure_blank)
    assert tomllib.loads(annotated)["publish"] == {}
    alt_blank = Config(
        signing_key="", work_branch="", remote="", remote_branch="", chunk_size_mib=64
    ).to_toml()
    alt_annotated = annotate_blank_config(alt_blank)
    assert "\n[publish]\n" in alt_annotated
    assert {k: v for k, v in tomllib.loads(alt_annotated).items() if v} == tomllib.loads(alt_blank)


@pytest.mark.parametrize(
    "bad_toml",
    [
        "not = [valid toml",
        '[unknown]\nfoo = "bar"\n',
        'top_level = "nope"\n',
        '[keys]\nsign_key = "/typo"\n',
        '[keys]\nsigning_key = ""\n',
        '[keys]\ntrusted_fingerprints = "not-a-list"\n',
        '[keys]\nage_identities = [""]\n',
        '[keys]\nage_recipients = ["age1\\u0000bad"]\n',
        '[tools]\nage_bin = "age\\u0000bad"\n',
        "[sync]\nchunk_size_mib = 0\n",
        "[sync]\nchunk_size_mib = -5\n",
        "[sync]\nchunk_size_mib = true\n",
        '[sync]\nchunk_size_mib = "32"\n',
        '[sync]\nwork_branch = ""\n',
        '[sync]\nwork_branch = "bad..branch"\n',
        'keys = "not-a-table"\n',
        '[ots]\nbackend = "unknown"\n',
        '[ots]\nverify_mode = "magic"\n',
        '[ots]\nbitcoin_rpc_url = "http://127.0.0.1:8332"\n',
        '[ots]\nquorum = 0\n',
        '[ots]\nquorum = 5\n',
        '[ots]\npublic_sources = ["mempool.space"]\nquorum = 2\n',
    ],
)
def test_load_config_rejects_invalid_toml_unknown_keys_and_types(
    tmp_git_repo: Path,
    bad_toml: str,
) -> None:
    repo = Repo.open(tmp_git_repo)
    cfg_path = Config.path_for(repo)
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    cfg_path.write_text(bad_toml, encoding="utf-8")

    with pytest.raises(ConfigError) as exc_info:
        Config.from_repo(repo)
    assert exc_info.value.exit_code == 2


def test_config_cli_init_path_show_and_template_unconfigured(
    tmp_git_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_git_repo)
    repo = Repo.open(tmp_git_repo)
    cfg_path = Config.path_for(repo)

    assert main(["config", "path"]) == 0
    assert capsys.readouterr().out.strip() == str(cfg_path)

    assert main(["config"]) == 0
    assert "not initialized" in capsys.readouterr().out

    # `init` creates valid TOML with empty required values that fail validation until edited.
    assert main(["config", "init"]) == 0
    capsys.readouterr()
    assert cfg_path.is_file()
    raw = cfg_path.read_text(encoding="utf-8")
    assert "id_ed25519" not in raw
    assert "your-fossils-age.key" in raw
    parsed = tomllib.loads(raw)
    assert parsed["keys"]["signing_key"] == ""
    assert parsed["sync"]["work_branch"] == ""
    assert parsed["sync"]["chunk_size_mib"] == 32
    assert parsed["tools"] == {"age_bin": "age"}
    assert '# ots_bin = "ots"' in raw
    with pytest.raises(ConfigError, match="must be a non-empty string"):
        Config.from_repo(repo)

    # Re-running `init` refuses to clobber existing config.
    assert main(["config", "init"]) == 2
    assert "already exists" in capsys.readouterr().err

    # Unedited template fails loudly on both `config` and `config edit`.
    import sys

    noop_editor = tmp_git_repo.parent / "noop_editor.py"
    noop_editor.write_text("pass\n", encoding="utf-8")
    noop_cmd = f'"{sys.executable}" "{noop_editor}"'

    assert main(["config"]) == 2
    assert "must be a non-empty string" in capsys.readouterr().err
    monkeypatch.setenv("VISUAL", noop_cmd)
    assert main(["config", "edit"]) == 2
    assert "must be a non-empty string" in capsys.readouterr().err

    # Once filled in, `config` and `config edit` validate and succeed.
    write_config(tmp_git_repo, signing_key="/keys/fossils_ed25519")
    orig_text = cfg_path.read_text(encoding="utf-8")
    assert main(["config"]) == 0
    out = capsys.readouterr().out
    assert "signing_key          = /keys/fossils_ed25519" in out
    assert "work_branch          = (not set)" in out

    assert main(["config", "edit"]) == 0
    assert "Config:" in capsys.readouterr().out

    # Malformed VISUAL returns exit 2 cleanly without traceback.
    monkeypatch.setenv("VISUAL", 'vim "')
    assert main(["config", "edit"]) == 2
    assert "invalid VISUAL/EDITOR" in capsys.readouterr().err

    # Failed edit (non-zero exit or invalid TOML) leaves original config untouched!
    bad_editor = tmp_git_repo.parent / "bad_editor.py"
    bad_editor.write_text(
        "import pathlib, sys\npathlib.Path(sys.argv[1]).write_text('[keys]\\nbad_key = 1\\n', encoding='utf-8')\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("VISUAL", f'"{sys.executable}" "{bad_editor}"')
    assert main(["config", "edit"]) == 2
    assert "unknown config key" in capsys.readouterr().err
    assert cfg_path.read_text(encoding="utf-8") == orig_text

    abort_editor = tmp_git_repo.parent / "abort_editor.py"
    abort_editor.write_text(
        "import pathlib, sys\npathlib.Path(sys.argv[1]).write_text('broken\\n', encoding='utf-8')\nsys.exit(1)\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("VISUAL", f'"{sys.executable}" "{abort_editor}"')
    assert main(["config", "edit"]) == 1
    assert "editor exited" in capsys.readouterr().err
    assert cfg_path.read_text(encoding="utf-8") == orig_text

    # `config init` refuses a dangling symlink and never writes through into worktree.
    cfg_path.unlink()
    leaked_target = tmp_git_repo / "leaked.toml"
    try:
        cfg_path.symlink_to(leaked_target)
    except OSError:
        return
    assert main(["config", "init"]) == 2
    assert "symlink" in capsys.readouterr().err
    assert not leaked_target.exists()
    assert main(["config", "edit"]) == 2
    assert "symlink" in capsys.readouterr().err
    assert not leaked_target.exists()


def test_config_edit_invalid_utf8_returns_config_error(
    tmp_git_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import sys

    monkeypatch.chdir(tmp_git_repo)
    monkeypatch.setenv("VISUAL", f'"{sys.executable}"')
    repo = Repo.open(tmp_git_repo)
    cfg_path = Config.path_for(repo)
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    raw_bytes = b"\xff\xfeinvalid\n"
    cfg_path.write_bytes(raw_bytes)

    assert main(["config", "edit"]) == 2
    err = capsys.readouterr().err
    assert "error:" in err
    assert "cannot read config" in err
    assert cfg_path.read_bytes() == raw_bytes


def test_split_editor_command_preserves_windows_backslashes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import fossils.config as config_mod

    monkeypatch.setattr(config_mod.os, "name", "nt")
    assert config_mod._split_editor_command(r'"C:\Program Files\VS Code\code.exe" --wait') == [
        r"C:\Program Files\VS Code\code.exe",
        "--wait",
    ]
    assert config_mod._split_editor_command(r"C:\Windows\notepad.exe") == [
        r"C:\Windows\notepad.exe"
    ]


def test_format_config_renders_all_schema_keys_and_redacts_urls(tmp_path: Path) -> None:
    cfg_path = tmp_path / "config.toml"
    cfg = Config(
        signing_key="/keys/fossils_ed25519",
        trusted_fingerprints=("SHA256:aaa", "SHA256:bbb"),
        remote="https://alice:topsecret@example.com/vault.git",
        publish_remote="https://bob:pubsecret@example.com/public.git",
        ots_verify_mode="bitcoin_rpc",
        bitcoin_rpc_url="https://rpcuser:rpcpass@127.0.0.1:8332",
    )

    rendered = format_config(cfg_path, cfg)
    lines = rendered.splitlines()
    assert lines[0] == f"Config: {cfg_path}"

    expected_order: list[str] = []
    for section, fields in _SCHEMA.items():
        expected_order.append(f"[{section}]")
        for _, key, _ in fields:
            expected_order.append(f"  {key:<20} = ")

    assert len(lines) == 1 + len(expected_order)
    for actual, prefix in zip(lines[1:], expected_order, strict=True):
        assert actual.startswith(prefix), f"expected {actual!r} to start with {prefix!r}"

    assert "topsecret" not in rendered
    assert "pubsecret" not in rendered
    assert "rpcpass" not in rendered
    assert "https://***@example.com/vault.git" in rendered
    assert "https://***@example.com/public.git" in rendered
    assert "https://***@127.0.0.1:8332" in rendered
    assert "trusted_fingerprints = SHA256:aaa, SHA256:bbb" in rendered
    assert "age_identities       = (none)" in rendered
    assert "work_branch          = (not set)" in rendered


def test_config_edit_write_error_leaves_no_tempfiles(
    tmp_git_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import sys

    monkeypatch.chdir(tmp_git_repo)
    monkeypatch.setenv("VISUAL", f'"{sys.executable}"')
    repo = Repo.open(tmp_git_repo)
    cfg_path = Config.path_for(repo)
    fossils_dir = cfg_path.parent

    orig_write_text = Path.write_text

    def fail_tmp_write(self: Path, *args: object, **kwargs: object) -> int:
        if self.name.startswith(".tmp-config-"):
            raise OSError("simulated disk full")
        return orig_write_text(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Path, "write_text", fail_tmp_write)

    assert main(["config", "edit"]) == 1
    assert "simulated disk full" in capsys.readouterr().err
    assert list(fossils_dir.glob(".tmp-config-*.toml")) == []


def test_config_init_and_edit_reject_directory_and_symlink(
    tmp_git_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_git_repo)
    repo = Repo.open(tmp_git_repo)
    cfg_path = Config.path_for(repo)

    # Directory at config.toml is rejected by both init and edit with ConfigError (exit 2).
    cfg_path.mkdir(parents=True)
    with pytest.raises(ConfigError, match="directory"):
        init_config(repo)
    with pytest.raises(ConfigError, match="directory"):
        edit_config(repo)
    assert main(["config", "init"]) == 2
    assert "directory" in capsys.readouterr().err
    assert main(["config", "edit"]) == 2
    assert "directory" in capsys.readouterr().err

    # Symlink at config.toml is rejected by both init and edit with ConfigError (exit 2).
    cfg_path.rmdir()
    target = tmp_git_repo / "target.toml"
    try:
        cfg_path.symlink_to(target)
    except OSError:
        return
    with pytest.raises(ConfigError, match="symlink"):
        init_config(repo)
    with pytest.raises(ConfigError, match="symlink"):
        edit_config(repo)
    assert main(["config", "init"]) == 2
    assert "symlink" in capsys.readouterr().err
    assert main(["config", "edit"]) == 2
    assert "symlink" in capsys.readouterr().err
    assert not target.exists()


def test_find_repo_outside_git_raises_config_error(tmp_path: Path) -> None:
    outside = tmp_path / "not_a_repo"
    outside.mkdir()
    with pytest.raises(ConfigError) as exc_info:
        Repo.open(outside)
    assert exc_info.value.exit_code == 2


def test_docs_config_example_matches_generated_template_and_schema() -> None:
    example_path = Path(__file__).resolve().parents[2] / "docs" / "config.example.toml"
    raw = example_path.read_text(encoding="utf-8")
    expected = annotate_blank_config(Config.blank().to_toml())
    assert raw == expected, (
        "docs/config.example.toml is out of sync with fossils.config; "
        "regenerate with: PYTHONPATH=src python3 -m fossils.config > docs/config.example.toml"
    )
    for section, fields in _SCHEMA.items():
        assert f"[{section}]" in raw
        for _, key, _ in fields:
            assert key in raw, f"missing [{section}].{key} in docs/config.example.toml"
