"""Unit tests for `.git/fossils/config.toml` loading, validation, and `fossils config` CLI."""

from __future__ import annotations

import tomllib
from pathlib import Path

import pytest
from conftest import write_config

from fossils.cli import main
from fossils.config import Config, annotate_config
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
    annotated = annotate_config(pure_blank)
    assert {k: v for k, v in tomllib.loads(annotated).items() if v} == tomllib.loads(pure_blank)
    assert tomllib.loads(annotated)["publish"] == {}
    alt_blank = Config(signing_key="", chunk_size_mib=64).to_toml()
    alt_annotated = annotate_config(alt_blank)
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
    assert "~/.config/fossils/age.key" in raw
    parsed = tomllib.loads(raw)
    assert parsed["keys"]["signing_key"] == ""
    assert "work_branch" not in parsed["sync"]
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
    from fossils.config import _SCHEMA

    example_path = Path(__file__).resolve().parents[2] / "docs" / "config.example.toml"
    raw = example_path.read_text(encoding="utf-8")
    expected = annotate_config(Config.blank().to_toml())
    assert raw == expected, (
        "docs/config.example.toml is out of sync with fossils.config; "
        "regenerate with: PYTHONPATH=src python3 -m fossils.config > docs/config.example.toml"
    )
    for section, fields in _SCHEMA.items():
        assert f"[{section}]" in raw
        for _, key, _ in fields:
            assert key in raw, f"missing [{section}].{key} in docs/config.example.toml"


def _patch_tty_inputs(
    monkeypatch: pytest.MonkeyPatch,
    answers: list[str],
) -> None:
    import fossils.init as init_mod

    it = iter(answers)

    class _FakeStdin:
        def isatty(self) -> bool:
            return True

    def _fake_input(prompt: str = "") -> str:
        print(prompt, end="")
        try:
            return next(it)
        except StopIteration as exc:
            raise EOFError from exc

    monkeypatch.setattr(init_mod.sys, "stdin", _FakeStdin())
    monkeypatch.setattr("builtins.input", _fake_input)


def test_fossils_init_reuses_default_key_and_handles_overwrite_and_non_tty(
    tmp_git_repo: Path,
    tmp_path: Path,
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import subprocess

    import fossils.init as init_mod
    from fossils.signing import derive_public_key, public_key_fingerprint

    monkeypatch.chdir(tmp_git_repo)
    repo = Repo.open(tmp_git_repo)
    cfg_path = Config.path_for(repo)

    # Non-interactive stdin fails closed cleanly.
    class _NonTty:
        def isatty(self) -> bool:
            return False

    monkeypatch.setattr(init_mod.sys, "stdin", _NonTty())
    assert main(["init"]) == 2
    assert "interactive terminal" in capsys.readouterr().err
    assert not cfg_path.exists()

    # Generate an existing default Ed25519 key under a fake HOME (keeps proper OS permissions).
    fake_home = tmp_path / "home"
    default_key = fake_home / ".ssh" / "fossils_ed25519"
    default_key.parent.mkdir(parents=True)
    subprocess.run(
        ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(default_key), "-q"],
        check=True,
        capture_output=True,
    )
    fp = public_key_fingerprint(derive_public_key(default_key))
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("USERPROFILE", str(fake_home))

    # Three Enters: reuse existing default signing key, skip sync, skip publish.
    _patch_tty_inputs(monkeypatch, ["", "", ""])
    assert main(["init"]) == 0
    out = capsys.readouterr().out
    assert fp in out
    assert "[1/3] Signing key" in out
    assert "Reuse this signing key?" in out
    cfg = Config.from_repo(repo)
    assert cfg.signing_key == "~/.ssh/fossils_ed25519"
    assert cfg.remote is None
    assert cfg.publish_remote is None

    # Re-running init on a valid existing config loads it for incremental editing:
    # hitting EOF mid-way leaves the original config untouched.
    write_config(
        tmp_git_repo,
        signing_key="~/.ssh/fossils_ed25519",
        trusted_fingerprints=["SHA256:extra-device"],
        chunk_size_mib=64,
    )
    orig_text = cfg_path.read_text(encoding="utf-8")
    _patch_tty_inputs(monkeypatch, [])
    assert main(["init"]) == 1
    assert "init cancelled" in capsys.readouterr().err
    assert cfg_path.read_text(encoding="utf-8") == orig_text

    # Re-running init lets the user switch signing key (declining keep -> declining generate ->
    # rejecting .pub and missing path first) while preserving untouched advanced settings.
    other_pub = ssh_ed25519_key.with_name(f"{ssh_ed25519_key.name}.pub")
    missing_key = tmp_path / "does_not_exist_key"
    _patch_tty_inputs(
        monkeypatch,
        [
            "n",                  # do not keep current signing key
            "",                   # do not generate new (default N when switching)
            str(other_pub),       # rejected (.pub)
            str(missing_key),     # rejected (not found)
            str(ssh_ed25519_key), # accepted existing key
            "",                   # skip sync
            "",                   # skip publish
        ],
    )
    assert main(["init"]) == 0
    out = capsys.readouterr().out
    assert "Updating existing config" in out
    assert "Current signing key: ~/.ssh/fossils_ed25519" in out
    assert "Keep this signing key?" in out
    assert "not the .pub file" in out
    assert f"Key not found at {missing_key}." in out
    updated = Config.from_repo(repo)
    assert updated.signing_key == str(ssh_ed25519_key)
    assert updated.trusted_fingerprints == ("SHA256:extra-device",)
    assert updated.chunk_size_mib == 64

    # If existing config is invalid/incomplete, init warns and asks before starting fresh.
    cfg_path.write_text("not = [valid toml\n", encoding="utf-8")
    _patch_tty_inputs(monkeypatch, ["n"])
    assert main(["init"]) == 0
    assert "Start fresh and overwrite it?" in capsys.readouterr().out
    assert cfg_path.read_text(encoding="utf-8") == "not = [valid toml\n"

    _patch_tty_inputs(monkeypatch, ["y", "", "", ""])
    assert main(["init"]) == 0
    assert Config.from_repo(repo).signing_key == "~/.ssh/fossils_ed25519"


def test_fossils_init_generates_keys_and_configures_sync_and_publish(
    tmp_git_repo: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import subprocess

    import fossils.init as init_mod
    from fossils.signing import derive_public_key

    monkeypatch.chdir(tmp_git_repo)
    fake_home = tmp_path / "fresh_home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("USERPROFILE", str(fake_home))

    # Add two remotes so init shows remote hints and defaults publish remote to `origin`.
    vault_url = str(tmp_path / "vault.git")
    origin_url = str(tmp_path / "origin.git")
    subprocess.run(["git", "remote", "add", "origin", origin_url], cwd=tmp_git_repo, check=True)
    subprocess.run(["git", "remote", "add", "vault", vault_url], cwd=tmp_git_repo, check=True)

    # Stub non-interactive key generation so the test never waits on ssh-keygen/age prompts.
    def _stub_gen_signing(path: Path) -> bytes:
        path.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(path), "-q"],
            check=True,
            capture_output=True,
        )
        return derive_public_key(path)

    def _stub_gen_age(path: Path, **_kw: object) -> tuple[str, ...]:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("# fake age key\nAGE-SECRET-KEY-1FAKE\n", encoding="utf-8")
        return ("age1fakeexamplepublickey000000000000000000000000000000000000000",)

    monkeypatch.setattr(init_mod, "generate_signing_key", _stub_gen_signing)
    monkeypatch.setattr(init_mod, "generate_age_key", _stub_gen_age)

    # Flow:
    # 1. Signing key missing -> confirm generate (Y) -> accept default ~/.ssh/fossils_ed25519
    # 2. Configure sync -> y -> remote "vault" -> age key missing -> confirm generate (Y) ->
    #    accept default ~/.config/fossils/age.key -> work_branch default -> remote_branch default
    # 3. Configure publish -> y -> try colliding vault/main (rejected), then "proofs" accepted!
    _patch_tty_inputs(
        monkeypatch,
        [
            "",
            "",
            "y",
            "vault",
            "",
            "",
            "",
            "",
            "y",
            "vault",
            "main",
            "proofs",
        ],
    )
    assert main(["init"]) == 0
    out = capsys.readouterr().out
    assert "Generate a new Ed25519 key with ssh-keygen (n to use an existing key)?" in out
    assert "Save new signing key to" in out
    assert "Generate a new age key with age-keygen (n to use an existing key)?" in out
    assert "refusing to publish onto encrypted sync branch" in out
    assert (fake_home / ".ssh" / "fossils_ed25519").is_file()
    assert (fake_home / ".config" / "fossils" / "age.key").is_file()

    repo = Repo.open(tmp_git_repo)
    cfg = Config.from_repo(repo)
    assert cfg.signing_key == "~/.ssh/fossils_ed25519"
    assert cfg.age_identities == ("~/.config/fossils/age.key",)
    assert cfg.work_branch is not None
    assert cfg.remote == "vault"
    assert cfg.remote_branch == "main"
    assert cfg.publish_remote == "vault"
    assert cfg.publish_branch == "proofs"

    # Re-running init on the existing config keeps current values as defaults:
    # keep signing key, keep sync (press Enter on every sync default), change publish remote
    # to `origin` while keeping branch `proofs`.
    monkeypatch.setattr(
        init_mod,
        "derive_age_recipients",
        lambda _p, **_kw: ("age1fakeexamplepublickey000000000000000000000000000000000000000",),
    )
    _patch_tty_inputs(
        monkeypatch,
        [
            "",        # keep current signing key
            "",        # keep encrypted sync enabled (default Y!)
            "",        # keep current sync target `vault`
            "",        # keep current age key
            "",        # keep current work branch
            "",        # keep current sync remote branch `main`
            "",        # keep public publish enabled (default Y!)
            "origin",  # update publish remote to `origin`
            "",        # keep current publish branch `proofs`
        ],
    )
    assert main(["init"]) == 0
    out = capsys.readouterr().out
    assert "Current age key: ~/.config/fossils/age.key" in out
    assert "Keep this age key?" in out
    cfg2 = Config.from_repo(repo)
    assert cfg2.remote == "vault"
    assert cfg2.remote_branch == "main"
    assert cfg2.publish_remote == "origin"
    assert cfg2.publish_branch == "proofs"

    # Re-running init and answering `n` to sync disables sync while keeping publish intact.
    _patch_tty_inputs(monkeypatch, ["", "n", "", "", ""])
    assert main(["init"]) == 0
    cfg3 = Config.from_repo(repo)
    assert cfg3.remote is None
    assert cfg3.age_identities == ()
    assert cfg3.publish_remote == "origin"
    assert cfg3.publish_branch == "proofs"


def test_config_rejects_colliding_publish_target_at_construction(
    tmp_git_repo: Path,
    tmp_path: Path,
) -> None:
    """`Config.from_toml` enforces static publish-target safety while tolerating HEAD checkouts."""
    repo = Repo.open(tmp_git_repo)
    vault = tmp_path / "vault.git"
    vault.mkdir()

    # 1. Scheme-equivalent publish remote colliding with encrypted sync branch fails at load time.
    write_config(
        tmp_git_repo,
        work_branch="main",
        remote=vault.as_uri(),
        remote_branch="main",
        publish_remote=str(vault),
        publish_branch="main",
    )
    with pytest.raises(ConfigError, match="encrypted sync branch"):
        Config.from_repo(repo)

    # 2. Publishing onto the local repository's configured work_branch fails at load time.
    write_config(
        tmp_git_repo,
        work_branch="main",
        publish_remote=".",
        publish_branch="main",
    )
    with pytest.raises(ConfigError, match="local work branch"):
        Config.from_repo(repo)

    # 3. Valid distinct publish branch loads cleanly even if HEAD is temporarily checked out there.
    write_config(
        tmp_git_repo,
        work_branch="main",
        remote=str(vault),
        remote_branch="main",
        publish_remote=".",
        publish_branch="proofs",
    )
    cfg = Config.from_repo(repo)
    assert cfg.publish_branch == "proofs"


def test_fossils_init_subdir_age_path_publish_guards_and_key_gen_retry(
    tmp_git_repo: Path,
    tmp_path: Path,
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """`fossils init` supports blank-target skip, local bare init, repo-relative paths, and keygen retry."""
    import subprocess

    import fossils.init as init_mod
    from fossils.signing import derive_public_key

    fake_home = tmp_path / "home"
    (fake_home / ".ssh").mkdir(parents=True)
    # Orphan .pub causes generate_signing_key to fail on the default path.
    (fake_home / ".ssh" / "fossils_ed25519.pub").write_text(
        "ssh-ed25519 AAAA orphan\n", encoding="utf-8"
    )
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("USERPROFILE", str(fake_home))

    rel_age = tmp_git_repo / "keys" / "age.key"
    rel_age.parent.mkdir()
    rel_age.write_text("# fake age key\nAGE-SECRET-KEY-1FAKE\n", encoding="utf-8")
    subdir = tmp_git_repo / "nested" / "dir"
    subdir.mkdir(parents=True)
    monkeypatch.chdir(subdir)

    real_gen_signing = init_mod.generate_signing_key

    def _gen_signing_or_fail(path: Path) -> bytes:
        if path == fake_home / ".ssh" / "fossils_ed25519":
            return real_gen_signing(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(path), "-q"],
            check=True,
            capture_output=True,
        )
        return derive_public_key(path)

    monkeypatch.setattr(init_mod, "generate_signing_key", _gen_signing_or_fail)

    seen_age_paths: list[str] = []
    monkeypatch.setattr(
        init_mod,
        "derive_age_recipients",
        lambda p, **_kw: (
            seen_age_paths.append(p)
            or ("age1fakeexamplepublickey000000000000000000000000000000000000000",)
        ),
    )

    alt_signing = fake_home / ".ssh" / "fossils_ed25519_2"
    # 1. Entering `y` to sync/publish and leaving targets blank skips cleanly without losing signing key.
    _patch_tty_inputs(
        monkeypatch,
        [
            "y",                  # generate new signing key
            "",                   # default ~/.ssh/fossils_ed25519 -> orphan .pub error
            str(ssh_ed25519_key), # existing file rejected in generate mode
            str(alt_signing),     # retry with free path -> succeeds
            "y",                  # enter sync
            "",                   # blank target -> skips sync cleanly
            "y",                  # enter publish
            "",                   # blank target -> skips publish cleanly
        ],
    )
    assert main(["init"]) == 0
    out = capsys.readouterr().out
    assert "Failed to generate signing key:" in out
    assert f"File already exists at {ssh_ed25519_key}" in out
    assert "Skipped encrypted sync" in out
    assert "Skipped public proof publishing" in out
    cfg0 = Config.from_repo(Repo.open(tmp_git_repo))
    assert cfg0.signing_key == str(alt_signing)
    assert cfg0.remote is None
    assert cfg0.publish_remote is None

    # 2. Local bare repo init (declining typo first, then creating real bare repo),
    # repo-relative age path from nested subdir, and publish collision guard.
    typo_path = tmp_path / "typo_remote"
    bare_vault = tmp_path / "local_vault.git"
    _patch_tty_inputs(
        monkeypatch,
        [
            "",                   # keep current signing key
            "y",                  # configure sync
            str(typo_path),       # nonexistent local path (typo)
            "n",                  # decline creating bare repo -> re-prompted
            str(bare_vault),      # intended local bare repo path
            "y",                  # initialize bare Git repo there
            "n",                  # do not generate new age key; use existing
            "keys/age.key",       # repo-relative path entered from nested subdir
            "main",               # work branch
            "main",               # sync remote branch
            "y",                  # configure publish
            bare_vault.as_uri(),  # scheme-equivalent URI for same bare repo
            "main",               # collides with sync (rejected)
            "proofs",             # accepted
        ],
    )
    assert main(["init"]) == 0
    out = capsys.readouterr().out
    assert not typo_path.exists()
    assert (bare_vault / "HEAD").is_file()
    assert f"Initialized bare Git repo: {bare_vault}" in out
    assert "refusing to publish onto encrypted sync branch" in out
    assert seen_age_paths == [str(rel_age)]

    # 3. Disabling sync still guards against publishing onto the local repository's current HEAD branch.
    monkeypatch.chdir(tmp_git_repo)
    _patch_tty_inputs(
        monkeypatch,
        [
            "",                  # keep signing key
            "n",                 # disable sync
            "y",                 # configure publish
            str(tmp_git_repo),   # local repository itself
            "main",              # current HEAD branch (rejected)
            "proofs",            # accepted
        ],
    )
    assert main(["init"]) == 0
    assert "refusing to publish onto local work branch" in capsys.readouterr().out
    cfg = Config.from_repo(Repo.open(tmp_git_repo))
    assert cfg.publish_remote == str(tmp_git_repo)
    assert cfg.publish_branch == "proofs"
