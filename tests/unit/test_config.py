"""Unit tests for `.git/fossils/config.toml` loading, validation, and `fossils config` CLI."""

from __future__ import annotations

import tomllib
from pathlib import Path

import pytest
from conftest import write_config

from fossils.cli import main
from fossils.config import Config, annotate_blank_config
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


def test_config_display_covers_schema_and_redacts_urls(
    tmp_git_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from fossils.config import _SCHEMA

    monkeypatch.chdir(tmp_git_repo)
    repo = Repo.open(tmp_git_repo)
    cfg_path = Config.path_for(repo)
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    cfg_path.write_text(
        Config(
            signing_key="/keys/fossils_ed25519",
            trusted_fingerprints=("SHA256:aaa", "SHA256:bbb"),
            remote="https://sync-user:sync-secret@vault.example/repo.git",
            publish_remote="https://pub-user:pub-secret@public.example/proofs.git",
            ots_verify_mode="bitcoin_rpc",
            bitcoin_rpc_url="https://rpc-user:rpc-secret@node.example:8332",
        ).to_toml(),
        encoding="utf-8",
    )

    assert main(["config"]) == 0
    out = capsys.readouterr().out

    # Every section and key in _SCHEMA is rendered in order with uniform key alignment.
    lines = out.splitlines()
    assert lines[0].startswith("Config: ")
    rendered_sections: list[str] = []
    rendered_keys: list[tuple[str, str]] = []
    current_section = ""
    eq_positions: set[int] = set()
    for line in lines[1:]:
        if line.startswith("[") and line.endswith("]"):
            current_section = line[1:-1]
            rendered_sections.append(current_section)
        else:
            eq_positions.add(line.index("="))
            key = line.split("=", 1)[0].strip()
            rendered_keys.append((current_section, key))

    assert rendered_sections == list(_SCHEMA)
    assert rendered_keys == [
        (section, key) for section, fields in _SCHEMA.items() for _, key, _ in fields
    ]
    assert len(eq_positions) == 1

    # Values and URL redaction are formatted as expected.
    assert "trusted_fingerprints = SHA256:aaa, SHA256:bbb" in out
    assert "age_identities       = (none)" in out
    assert "work_branch          = (not set)" in out
    assert "sync-secret" not in out
    assert "pub-secret" not in out
    assert "rpc-secret" not in out
    assert "https://***@vault.example/repo.git" in out
    assert "https://***@public.example/proofs.git" in out
    assert "https://***@node.example:8332" in out


def test_config_edit_rejects_directory_without_launching_editor(
    tmp_git_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import sys

    monkeypatch.chdir(tmp_git_repo)
    marker = tmp_git_repo.parent / "editor_ran.txt"
    spy_editor = tmp_git_repo.parent / "spy_editor.py"
    spy_editor.write_text(
        f"import pathlib\npathlib.Path({str(marker)!r}).write_text('ran', encoding='utf-8')\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("VISUAL", f'"{sys.executable}" "{spy_editor}"')

    repo = Repo.open(tmp_git_repo)
    cfg_path = Config.path_for(repo)
    cfg_path.mkdir(parents=True)
    sentinel = cfg_path / "keep.txt"
    sentinel.write_text("keep", encoding="utf-8")

    assert main(["config", "edit"]) == 2
    err = capsys.readouterr().err
    assert "error:" in err
    assert "directory" in err
    assert main(["config", "init"]) == 2
    assert "directory" in capsys.readouterr().err
    assert not marker.exists()
    assert cfg_path.is_dir()
    assert sentinel.read_text(encoding="utf-8") == "keep"


def test_split_editor_command_preserves_windows_backslashes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import fossils.cli as cli_mod

    monkeypatch.setattr(cli_mod.os, "name", "nt")
    assert cli_mod._split_editor_command(r'"C:\Program Files\VS Code\code.exe" --wait') == [
        r"C:\Program Files\VS Code\code.exe",
        "--wait",
    ]
    assert cli_mod._split_editor_command(r"C:\Windows\notepad.exe") == [r"C:\Windows\notepad.exe"]


def test_find_repo_outside_git_raises_config_error(tmp_path: Path) -> None:
    outside = tmp_path / "not_a_repo"
    outside.mkdir()
    with pytest.raises(ConfigError) as exc_info:
        Repo.open(outside)
    assert exc_info.value.exit_code == 2


def test_docs_config_example_matches_generated_template_and_schema() -> None:
    from fossils.config import _SCHEMA, annotate_blank_config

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
