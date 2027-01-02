"""Integration tests for public proof publishing (`publish.py`) and zero-leakage isolation."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
from conftest import (
    FakeOtsBackend,
    admit_commit_for_test as _admit_commit,
    commit_file as _commit_file,
    git as _git,
    init_repo as _init_repo,
    write_config,
)

from fossils.cli import main
from fossils.config import Config
from fossils.git import (
    ConfigError,
    ConflictError,
    FossilsError,
    Repo,
    TreeEntry,
    VerificationError,
)
from fossils.publish import PublishResult, publish_proofs
from fossils.records import RECORDS_REF
from fossils.sync import epush


def _audit_public_branch_zero_leakage(
    bare_dir: Path,
    branch: str,
    private_commits: set[str],
    work_blob_oids: set[str],
) -> None:
    """Walk every reachable commit and blob on the public branch to guarantee zero private leaks."""
    bare_repo = Repo(toplevel=bare_dir, common_dir=bare_dir)
    commits = _git(bare_dir, "rev-list", f"refs/heads/{branch}").splitlines()
    assert commits, "expected at least one commit on public branch"
    for commit in commits:
        assert commit not in private_commits, f"private commit leaked into public history: {commit}"
        entries = bare_repo.ls_tree_recursive(commit)
        for entry in entries:
            path_str = entry.path.decode("utf-8")
            assert "snapshots" not in path_str, f"snapshots leaked: {path_str}"
            assert entry.oid not in work_blob_oids, f"work content blob leaked at {path_str}"


def test_publish_same_repo_branch_and_independent_archive_with_zero_leakage(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recipient, _identity = age_keypair
    backend = FakeOtsBackend(block_height=850000, confirmed=True)

    dev = _init_repo(tmp_path / "dev")
    archive_bare = tmp_path / "archive.git"
    archive_bare.mkdir()
    _git(archive_bare, "init", "--bare")

    _git(dev, "remote", "add", "vault", str(bare_git_repo))
    _git(dev, "remote", "add", "archive", str(archive_bare))
    write_config(
        dev,
        signing_key=ssh_ed25519_key,
        work_branch="main",
        remote="vault",
        remote_branch="main",
        age_recipients=[recipient],
    )

    c1 = _commit_file(dev, "secret_novel.md", b"TOP SECRET CHAPTER ONE\n", "c1")
    c2 = _commit_file(dev, "secret_novel.md", b"TOP SECRET CHAPTER TWO\n", "c2")

    # Admit TWO proofs for c1 (different block heights) and ONE proof for c2.
    h1, pid1_later = _admit_commit(dev, c1, ssh_ed25519_key, backend, block_height=850010)
    _, pid1_early = _admit_commit(dev, c1, ssh_ed25519_key, backend, block_height=850005)
    h2, pid2 = _admit_commit(dev, c2, ssh_ed25519_key, backend, block_height=850020)

    repo = Repo.open(dev)
    cfg = Config.from_repo(repo)
    # Push encrypted backup onto vault's `main` branch first.
    epush(repo, cfg)

    # 1. Single-proof publish by 8-char merkle-v1 hex prefix onto vault's `proofs` branch:
    #    must select ONLY earliest proof for h1 (not pid1_later, not h2) and NEVER touch snapshots/.
    h1_prefix = h1[:8]

    orig_resolve = Repo.resolve_ref
    touched_specs: list[str] = []

    def _spy_resolve(self: Repo, ref: str) -> str | None:
        touched_specs.append(ref)
        return orig_resolve(self, ref)

    monkeypatch.setattr(Repo, "resolve_ref", _spy_resolve)
    res1 = publish_proofs(
        repo,
        cfg,
        version=h1_prefix,
        remote="vault",
        branch="proofs",
        ots_backend=backend,
    )
    monkeypatch.setattr(Repo, "resolve_ref", orig_resolve)

    assert res1.nothing_to_publish is False
    assert res1.published_paths == (f"proofs/merkle-v1/{h1}/{pid1_early}/",)
    assert not any("snapshots" in spec for spec in touched_specs)

    vault_repo = Repo(toplevel=bare_git_repo, common_dir=bare_git_repo)
    vault_paths = {e.path.decode() for e in vault_repo.ls_tree_recursive(res1.commit_oid)}
    assert f"proofs/merkle-v1/{h1}/{pid1_early}/digest.merkle-v1" in vault_paths
    assert not any(pid1_later in p for p in vault_paths)
    assert not any(h2 in p for p in vault_paths)

    # 2. Idempotent repeat publish produces NO empty commit.
    res_repeat = publish_proofs(
        repo,
        cfg,
        version=h1_prefix,
        remote="vault",
        branch="proofs",
        ots_backend=backend,
    )
    assert res_repeat.nothing_to_publish is True
    assert res_repeat.commit_oid == res1.commit_oid
    assert _git(bare_git_repo, "rev-parse", "refs/heads/proofs") == res1.commit_oid

    # 3. Publish onto independent `archive` repo's `main` branch twice (single then --all).
    res_arch1 = publish_proofs(
        repo,
        cfg,
        version=c1,
        remote="archive",
        branch="main",
        ots_backend=backend,
    )
    assert res_arch1.published_paths == (f"proofs/merkle-v1/{h1}/{pid1_early}/",)

    res_arch_all = publish_proofs(
        repo,
        cfg,
        publish_all=True,
        remote="archive",
        branch="main",
        ots_backend=backend,
    )
    assert set(res_arch_all.published_paths) == {
        f"proofs/merkle-v1/{h1}/{pid1_later}/",
        f"proofs/merkle-v1/{h2}/{pid2}/",
    }

    # Verify zero private commit or work blob leakage on BOTH `vault:proofs` and `archive:main`!
    private_commits = set(_git(dev, "rev-list", "refs/heads/main").splitlines()) | set(
        _git(dev, "rev-list", RECORDS_REF).splitlines()
    )
    work_blobs = {
        e.oid for c in (c1, c2) for e in repo.ls_tree_recursive(c) if e.obj_type == "blob"
    }
    _audit_public_branch_zero_leakage(bare_git_repo, "proofs", private_commits, work_blobs)
    _audit_public_branch_zero_leakage(archive_bare, "main", private_commits, work_blobs)


def test_publish_all_preserves_remote_proofs_and_template_updates_and_immutability(
    tmp_path: Path,
    bare_git_repo: Path,
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    backend = FakeOtsBackend(confirmed=True)

    # Device A publishes proof for c1; Device B has only proof for c2 and runs `--all`.
    dev_a = _init_repo(tmp_path / "dev_a")
    write_config(dev_a, signing_key=ssh_ed25519_key)
    c1 = _commit_file(dev_a, "a.md", b"work A\n", "a")
    h1, pid1 = _admit_commit(dev_a, c1, ssh_ed25519_key, backend, block_height=860001)
    repo_a = Repo.open(dev_a)
    res_a = publish_proofs(
        repo_a,
        Config.from_repo(repo_a),
        version=c1,
        remote=str(bare_git_repo),
        branch="proofs",
        ots_backend=backend,
    )

    dev_b = _init_repo(tmp_path / "dev_b")
    write_config(dev_b, signing_key=ssh_ed25519_key)
    c2 = _commit_file(dev_b, "b.md", b"work B\n", "b")
    h2, pid2 = _admit_commit(dev_b, c2, ssh_ed25519_key, backend, block_height=860002)
    repo_b = Repo.open(dev_b)

    # Simulate an older template on remote by overriding PUBLISH_README_MD for Device B.
    from fossils import publish as pub_mod

    monkeypatch.setattr(pub_mod, "PUBLISH_README_MD", "# Updated Fossils README v2\n")
    res_b = publish_proofs(
        repo_b,
        Config.from_repo(repo_b),
        publish_all=True,
        remote=str(bare_git_repo),
        branch="proofs",
        ots_backend=backend,
    )
    assert res_b.published_paths == (f"proofs/merkle-v1/{h2}/{pid2}/",)
    assert res_b.commit_oid != res_a.commit_oid

    # Both Device A's proof and Device B's proof coexist, and root README.md was updated.
    bare_repo = Repo(toplevel=bare_git_repo, common_dir=bare_git_repo)
    paths = {e.path.decode() for e in bare_repo.ls_tree_recursive(res_b.commit_oid)}
    assert f"proofs/merkle-v1/{h1}/{pid1}/digest.merkle-v1" in paths
    assert f"proofs/merkle-v1/{h2}/{pid2}/digest.merkle-v1" in paths
    readme = subprocess.run(
        ["git", "cat-file", "blob", f"{res_b.commit_oid}:README.md"],
        cwd=bare_git_repo,
        capture_output=True,
        check=True,
    ).stdout
    assert readme == b"# Updated Fossils README v2\n"

    # Now tamper 1 byte of remote `proofs/merkle-v1/<h1>/<pid1>/work.sig` -> republishing MUST abort!
    tamper_dir = _init_repo(tmp_path / "tamper")
    _git(tamper_dir, "fetch", str(bare_git_repo), "refs/heads/proofs:refs/heads/proofs")
    _git(tamper_dir, "checkout", "proofs")
    sig_file = tamper_dir / "proofs" / "merkle-v1" / h1 / pid1 / "work.sig"
    orig_sig = sig_file.read_bytes()
    sig_file.write_bytes(orig_sig[:-1] + bytes([orig_sig[-1] ^ 0x01]))
    _git(tamper_dir, "add", "-A")
    _git(tamper_dir, "commit", "-m", "tamper remote proof")
    _git(tamper_dir, "push", str(bare_git_repo), "HEAD:refs/heads/proofs")

    with pytest.raises(
        VerificationError, match="proof-id mismatch|immutable proof path conflict"
    ):
        publish_proofs(
            repo_a,
            Config.from_repo(repo_a),
            version=c1,
            remote=str(bare_git_repo),
            branch="proofs",
            ots_backend=backend,
        )


def test_publish_concurrent_push_retries_and_merges_without_force(
    tmp_path: Path,
    bare_git_repo: Path,
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    backend = FakeOtsBackend(confirmed=True)

    dev_a = _init_repo(tmp_path / "dev_a")
    write_config(dev_a, signing_key=ssh_ed25519_key)
    c1 = _commit_file(dev_a, "c1.md", b"first\n", "c1")
    h1, pid1 = _admit_commit(dev_a, c1, ssh_ed25519_key, backend, block_height=870001)
    repo_a = Repo.open(dev_a)

    dev_b = _init_repo(tmp_path / "dev_b")
    write_config(dev_b, signing_key=ssh_ed25519_key)
    c2 = _commit_file(dev_b, "c2.md", b"second\n", "c2")
    h2, pid2 = _admit_commit(dev_b, c2, ssh_ed25519_key, backend, block_height=870002)
    repo_b = Repo.open(dev_b)

    # Seed public branch with c1 first.
    publish_proofs(
        repo_a,
        Config.from_repo(repo_a),
        version=c1,
        remote=str(bare_git_repo),
        branch="proofs",
        ots_backend=backend,
    )

    # Add c3 on dev_a. Intercept dev_a's FIRST push attempt and race dev_b's publish ahead of it!
    c3 = _commit_file(dev_a, "c3.md", b"third\n", "c3")
    h3, pid3 = _admit_commit(dev_a, c3, ssh_ed25519_key, backend, block_height=870003)

    real_push_ref = Repo.push_ref
    raced = {"done": False}
    push_attempts = {"count": 0}

    def _racy_push_ref(
        self: Repo,
        remote_url: str,
        refspec: str,
        *,
        lease: tuple[str, str | None] | None = None,
        context: str = "remote",
    ):
        push_attempts["count"] += 1
        if not raced["done"]:
            raced["done"] = True
            # Device B pushes c2 to the same branch right before Device A's first push lands!
            monkeypatch.setattr(Repo, "push_ref", real_push_ref)
            publish_proofs(
                repo_b,
                Config.from_repo(repo_b),
                version=c2,
                remote=str(bare_git_repo),
                branch="proofs",
                ots_backend=backend,
            )
            monkeypatch.setattr(Repo, "push_ref", _racy_push_ref)
        return real_push_ref(self, remote_url, refspec, lease=lease, context=context)

    monkeypatch.setattr(Repo, "push_ref", _racy_push_ref)
    with pytest.raises(ConflictError) as exc_conflict:
        publish_proofs(
            repo_a,
            Config.from_repo(repo_a),
            version=c3,
            remote=str(bare_git_repo),
            branch="proofs",
            ots_backend=backend,
        )
    assert exc_conflict.value.exit_code == 4
    assert push_attempts["count"] == 1

    # Rerunning publish cleanly merges all three proofs without force-pushing.
    monkeypatch.setattr(Repo, "push_ref", real_push_ref)
    res_a = publish_proofs(
        repo_a,
        Config.from_repo(repo_a),
        version=c3,
        remote=str(bare_git_repo),
        branch="proofs",
        ots_backend=backend,
    )
    assert res_a.published_paths == (f"proofs/merkle-v1/{h3}/{pid3}/",)

    bare_repo = Repo(toplevel=bare_git_repo, common_dir=bare_git_repo)
    paths = {e.path.decode() for e in bare_repo.ls_tree_recursive(res_a.commit_oid)}
    assert f"proofs/merkle-v1/{h1}/{pid1}/digest.merkle-v1" in paths
    assert f"proofs/merkle-v1/{h2}/{pid2}/digest.merkle-v1" in paths
    assert f"proofs/merkle-v1/{h3}/{pid3}/digest.merkle-v1" in paths


def test_publish_guards_encrypted_alias_code_branch_untrusted_and_no_node(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    recipient, _identity = age_keypair
    backend = FakeOtsBackend(confirmed=True)

    dev = _init_repo(tmp_path / "dev")
    _git(dev, "remote", "add", "vault", str(bare_git_repo))
    # Different alias with file:// URL pointing to the SAME encrypted bare repo!
    _git(dev, "remote", "add", "vault_alias", f"{bare_git_repo.as_uri()}/")
    write_config(
        dev,
        signing_key=ssh_ed25519_key,
        work_branch="main",
        remote="vault",
        remote_branch="main",
        age_recipients=[recipient],
    )

    c1 = _commit_file(dev, "work.md", b"work\n", "c1")
    h1, _pid1 = _admit_commit(dev, c1, ssh_ed25519_key, backend, block_height=880001)
    repo = Repo.open(dev)
    cfg = Config.from_repo(repo)
    epush(repo, cfg)

    # 1. Alias pointing to same encrypted repo + remoteBranch must be blocked with ConfigError(2).
    with pytest.raises(ConfigError) as exc_alias:
        publish_proofs(
            repo, cfg, version=c1, remote="vault_alias", branch="main", ots_backend=backend
        )
    assert exc_alias.value.exit_code == 2

    # 1b. Same HTTPS/SSH remote with differing userinfo credentials must also be blocked!
    from fossils.git import normalize_url_key

    assert normalize_url_key("https://alice:tok@example.com/org/repo.git") == normalize_url_key(
        "https://example.com/org/repo"
    )
    assert normalize_url_key("https://example.com:443/org/repo") == normalize_url_key(
        "https://example.com./org/repo.git"
    )
    assert normalize_url_key("git@example.com.:org/repo.git") == normalize_url_key(
        "ssh://otheruser@example.com:22/org/repo/"
    )
    assert normalize_url_key("https://example.com/org/repo.git") == normalize_url_key(
        "ssh://git@example.com:22/org/repo/"
    )
    assert normalize_url_key(str(bare_git_repo)) == normalize_url_key(bare_git_repo.as_uri())
    assert normalize_url_key(str(bare_git_repo)) == normalize_url_key(bare_git_repo.as_posix())
    if os.name == "nt":
        assert normalize_url_key(str(bare_git_repo)) == normalize_url_key(
            str(bare_git_repo).lower()
        )
        for alt_local in (
            bare_git_repo.as_posix(),
            str(bare_git_repo).lower(),
            bare_git_repo.as_uri(),
        ):
            with pytest.raises(ConfigError, match="encrypted sync branch"):
                cfg.validate_publish_target(repo, alt_local, "main")
    assert not normalize_url_key(r"C:\Users\alice\vault.git").startswith("net://")
    assert normalize_url_key("g:org/repo.git") == normalize_url_key("ssh://g/org/repo")
    with pytest.raises(ConfigError):
        normalize_url_key("file:///%00")
    with pytest.raises(ConfigError):
        normalize_url_key("bad\x00path")
    write_config(
        dev,
        signing_key=ssh_ed25519_key,
        work_branch="main",
        remote="https://alice:tok@example.com/org/repo.git",
        remote_branch="main",
        age_recipients=[recipient],
    )
    for alt_url in (
        "https://example.com/org/repo.git",
        "https://example.com:443/org/repo.git",
        "https://example.com./org/repo.git",
        "https://example.com/org/repo%2Egit",
        "git@example.com:org/repo.git",
    ):
        with pytest.raises(ConfigError, match="encrypted sync branch"):
            Config.from_repo(repo).validate_publish_target(repo, alt_url, "main")

    # IPv6 cross-protocol guard + malformed IPv6 URL error handling.
    write_config(
        dev,
        signing_key=ssh_ed25519_key,
        work_branch="main",
        remote="https://[2001:db8::1]/org/vault.git",
        remote_branch="main",
        age_recipients=[recipient],
    )
    with pytest.raises(ConfigError, match="encrypted sync branch"):
        Config.from_repo(repo).validate_publish_target(
            repo, "ssh://git@[2001:db8::1]/org/vault.git", "main"
        )
    # Different custom ports on the same host must NOT false-positive.
    write_config(
        dev,
        signing_key=ssh_ed25519_key,
        work_branch="main",
        remote="https://example.com:8443/org/vault.git",
        remote_branch="main",
        age_recipients=[recipient],
    )
    Config.from_repo(repo).validate_publish_target(
        repo, "https://example.com:9443/org/vault.git", "main"
    )

    for malformed in ("https://example.com:abc/org/repo.git", "https://[::1/org/repo.git"):
        with pytest.raises(ConfigError, match="invalid URL"):
            normalize_url_key(malformed)
    write_config(
        dev,
        signing_key=ssh_ed25519_key,
        work_branch="main",
        remote="vault",
        remote_branch="main",
        age_recipients=[recipient],
    )

    # 2. Publishing to an encrypted branch on ANOTHER remote (base.age) -> VerificationError.
    other_bare = tmp_path / "other_enc.git"
    other_bare.mkdir()
    _git(other_bare, "init", "--bare")
    _git(bare_git_repo, "push", str(other_bare), "refs/heads/main:refs/heads/enc")
    with pytest.raises(VerificationError, match="public branch layout"):
        publish_proofs(
            repo, cfg, version=c1, remote=str(other_bare), branch="enc", ots_backend=backend
        )

    # 3. Publishing to a normal code branch -> VerificationError.
    code_bare = tmp_path / "code.git"
    code_bare.mkdir()
    _git(code_bare, "init", "--bare")
    _git(dev, "push", str(code_bare), "refs/heads/main:refs/heads/main")
    with pytest.raises(VerificationError, match="public branch layout"):
        publish_proofs(
            repo, cfg, version=c1, remote=str(code_bare), branch="main", ots_backend=backend
        )

    # 4. Publishing without Bitcoin node (strict on-chain verification required!) fails.
    pub_bare = tmp_path / "pub.git"
    pub_bare.mkdir()
    _git(pub_bare, "init", "--bare")
    with pytest.raises(FossilsError):
        publish_proofs(
            repo,
            cfg,
            version=c1,
            remote=str(pub_bare),
            branch="proofs",
            ots_backend=FakeOtsBackend(no_bitcoin_node=True),
        )

    # 5. CLI smoke tests (mutual exclusion -> exit 2, valid publish -> exit 0, alias & redaction).
    assert "remote_display" not in PublishResult.__dataclass_fields__
    monkeypatch.setattr("fossils.publish.build_ots_backend", lambda *_a, **_k: backend)
    monkeypatch.chdir(dev)
    assert main(["publish", "--all", "HEAD", "--remote", str(pub_bare)]) == 2
    capsys.readouterr()
    assert main(["publish", "--remote", str(pub_bare)]) == 2
    capsys.readouterr()

    _git(dev, "remote", "add", "pub_alias", str(pub_bare))
    write_config(
        dev,
        signing_key=ssh_ed25519_key,
        work_branch="main",
        remote="vault",
        remote_branch="main",
        age_recipients=[recipient],
        publish_remote="pub_alias",
        publish_branch="proofs",
    )
    assert main(["publish", h1[:8]]) == 0
    assert "published to pub_alias (proofs @" in capsys.readouterr().out
    assert main(["publish", h1[:8]]) == 0
    assert "up to date: pub_alias (proofs @" in capsys.readouterr().out

    # Credentialed remote URL passed to --remote must be redacted in CLI stdout.
    monkeypatch.setattr(
        "fossils.cli.publish_proofs",
        lambda *_a, **_k: PublishResult(
            remote_url="https://***@example.com/org/proofs.git",
            branch="proofs",
            commit_oid="a" * 40,
            published_paths=(f"proofs/merkle-v1/{h1}/pid/",),
            nothing_to_publish=False,
        ),
    )
    assert main(["publish", h1[:8], "--remote", "https://alice:secret@example.com/org/proofs.git"]) == 0
    redacted_out = capsys.readouterr().out
    assert "published to https://***@example.com/org/proofs.git (proofs @" in redacted_out
    assert "alice" not in redacted_out
    assert "secret" not in redacted_out

    # 6. CLI catches filesystem OSError cleanly with exit code 1 (no raw traceback).
    monkeypatch.setattr(
        "fossils.cli.export_proof",
        lambda *_a, **_k: (_ for _ in ()).throw(PermissionError("permission denied")),
    )
    assert main(["export", c1[:8], "/proc/nope/out"]) == 1
    assert "error:" in capsys.readouterr().err


def test_publish_merges_when_remote_advances_between_ls_remote_and_fetch(
    tmp_path: Path,
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Concurrent push landing between `ls-remote` and shallow `fetch` must merge cleanly."""
    backend = FakeOtsBackend(confirmed=True)
    pub_bare = tmp_path / "public.git"
    pub_bare.mkdir()
    _git(pub_bare, "init", "--bare")

    dev1 = _init_repo(tmp_path / "dev1")
    write_config(dev1, signing_key=ssh_ed25519_key)
    c1 = _commit_file(dev1, "v.md", b"v1\n", "v1")
    h1, pid1 = _admit_commit(dev1, c1, ssh_ed25519_key, backend, block_height=890001)
    c2 = _commit_file(dev1, "v.md", b"v2\n", "v2")
    h2, pid2 = _admit_commit(dev1, c2, ssh_ed25519_key, backend, block_height=890002)
    c3 = _commit_file(dev1, "v.md", b"v3\n", "v3")
    h3, pid3 = _admit_commit(dev1, c3, ssh_ed25519_key, backend, block_height=890003)

    repo1 = Repo.open(dev1)
    cfg1 = Config.from_repo(repo1)

    # Initial publish of c1.
    publish_proofs(
        repo1,
        cfg1,
        version=c1,
        remote=str(pub_bare),
        branch="proofs",
        ots_backend=backend,
    )

    # Intercept `fetch_ref` once: right after `ls_remote_head` returned c1's commit,
    # another device publishes c2 so the shallow fetch retrieves c2's commit instead!
    orig_fetch_ref = Repo.fetch_ref
    raced = {"done": False}

    def _racy_fetch_ref(self: Repo, remote_url: str, refspec: str, **kwargs):
        if not raced["done"]:
            raced["done"] = True
            monkeypatch.setattr(Repo, "fetch_ref", orig_fetch_ref)
            publish_proofs(
                repo1,
                cfg1,
                version=c2,
                remote=str(pub_bare),
                branch="proofs",
                ots_backend=backend,
            )
            monkeypatch.setattr(Repo, "fetch_ref", _racy_fetch_ref)
        return orig_fetch_ref(self, remote_url, refspec, **kwargs)

    monkeypatch.setattr(Repo, "fetch_ref", _racy_fetch_ref)

    res = publish_proofs(
        repo1,
        cfg1,
        version=c3,
        remote=str(pub_bare),
        branch="proofs",
        ots_backend=backend,
    )
    assert raced["done"] is True
    assert res.nothing_to_publish is False

    # All three proofs (c1, c2, c3) must be present at the public branch tip!
    tip_files = set(_git(pub_bare, "ls-tree", "-r", "--name-only", res.commit_oid).splitlines())
    assert f"proofs/merkle-v1/{h1}/{pid1}/digest.merkle-v1" in tip_files
    assert f"proofs/merkle-v1/{h2}/{pid2}/digest.merkle-v1" in tip_files
    assert f"proofs/merkle-v1/{h3}/{pid3}/digest.merkle-v1" in tip_files

    # Tampering one remote proof file (mismatching its <proof-id> folder name) must be
    # rejected even when publishing a DIFFERENT proof with --all!
    tamper_ws = tmp_path / "tamper_ws"
    _git(tmp_path, "clone", "-c", "core.longpaths=true", "--branch", "proofs", str(pub_bare), str(tamper_ws))
    _git(tamper_ws, "config", "user.name", "Attacker")
    _git(tamper_ws, "config", "user.email", "a@example.com")
    target_sig = tamper_ws / "proofs" / "merkle-v1" / h1 / pid1 / "work.sig"
    target_sig.write_bytes(b"corrupted-sig")
    _git(tamper_ws, "add", "-A")
    _git(tamper_ws, "commit", "-m", "corrupt remote proof")
    _git(tamper_ws, "push", "origin", "proofs")

    c4 = _commit_file(dev1, "v.md", b"v4\n", "v4")
    _admit_commit(dev1, c4, ssh_ed25519_key, backend, block_height=890004)
    with pytest.raises(VerificationError, match="proof-id mismatch"):
        publish_proofs(
            repo1,
            cfg1,
            publish_all=True,
            remote=str(pub_bare),
            branch="proofs",
            ots_backend=backend,
        )


def test_single_version_publish_rejects_stray_file_under_proofs_hash_dir(
    tmp_path: Path,
    bare_git_repo: Path,
    ssh_ed25519_key: Path,
) -> None:
    """Stray non-directory entry under local `proofs/merkle-v1/<M>/` must fail single-version publish."""
    backend = FakeOtsBackend(confirmed=True)
    dev = _init_repo(tmp_path / "dev")
    write_config(dev, signing_key=ssh_ed25519_key)
    c1 = _commit_file(dev, "doc.md", b"hello\n", "c1")
    h1, _pid1 = _admit_commit(dev, c1, ssh_ed25519_key, backend, block_height=895000)

    repo = Repo.open(dev)
    rec_oid = repo.resolve_ref(RECORDS_REF)
    assert rec_oid is not None
    h_tree = repo.resolve_ref(f"{rec_oid}:proofs/merkle-v1/{h1}")
    assert h_tree is not None

    # Inject a stray blob next to the valid proof directory under proofs/merkle-v1/<h1>/.
    stray_blob = repo.hash_object_write(b"junk")
    bad_h_tree = repo.mktree(
        [*repo.ls_tree(h_tree), TreeEntry("100644", "blob", stray_blob, b"stray.txt")]
    )
    bad_m1_tree = repo.mktree([TreeEntry("040000", "tree", bad_h_tree, h1.encode("ascii"))])
    bad_proofs_tree = repo.mktree([TreeEntry("040000", "tree", bad_m1_tree, b"merkle-v1")])
    snaps_tree = repo.resolve_ref(f"{rec_oid}:snapshots")
    assert snaps_tree is not None
    bad_root = repo.mktree(
        [
            TreeEntry("040000", "tree", bad_proofs_tree, b"proofs"),
            TreeEntry("040000", "tree", snaps_tree, b"snapshots"),
        ],
    )
    bad_commit = repo.commit_tree(bad_root, [rec_oid], "corrupt local proofs dir")
    repo.update_refs_atomic([(RECORDS_REF, bad_commit, rec_oid)])

    with pytest.raises(VerificationError, match="expected proof directory"):
        publish_proofs(
            repo,
            Config.from_repo(repo),
            version=c1,
            remote=str(bare_git_repo),
            branch="proofs",
            ots_backend=backend,
        )


def test_publish_all_incremental_verifies_only_new_proofs(
    tmp_path: Path,
    bare_git_repo: Path,
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Incremental `publish --all` never touches `snapshots/` and skips crypto for remote proofs."""
    backend = FakeOtsBackend(confirmed=True)
    dev = _init_repo(tmp_path / "dev")
    write_config(dev, signing_key=ssh_ed25519_key)

    for i in range(1, 4):
        c = _commit_file(dev, f"v{i}.md", f"content {i}\n".encode(), f"c{i}")
        _admit_commit(dev, c, ssh_ed25519_key, backend, block_height=896000 + i)

    repo = Repo.open(dev)
    cfg = Config.from_repo(repo)

    # Initial publish verifies all 3 proofs and never touches `snapshots/`.
    orig_resolve = Repo.resolve_ref
    touched_specs: list[str] = []

    def _spy_resolve(self: Repo, ref: str) -> str | None:
        touched_specs.append(ref)
        return orig_resolve(self, ref)

    monkeypatch.setattr(Repo, "resolve_ref", _spy_resolve)
    init_backend = FakeOtsBackend(confirmed=True)
    res_init = publish_proofs(
        repo,
        cfg,
        publish_all=True,
        remote=str(bare_git_repo),
        branch="proofs",
        ots_backend=init_backend,
    )
    monkeypatch.setattr(Repo, "resolve_ref", orig_resolve)
    assert len(res_init.published_paths) == 3
    assert init_backend.verify_strict_calls == 3
    assert not any("snapshots" in spec for spec in touched_specs)

    from fossils.signing import AuthorPublicKey

    real_verify_sig = AuthorPublicKey.verify_signature
    sig_calls = 0

    def _spy_verify_sig(self: AuthorPublicKey, digest_m1: bytes, work_sig: bytes) -> None:
        nonlocal sig_calls
        sig_calls += 1
        real_verify_sig(self, digest_m1, work_sig)

    monkeypatch.setattr(AuthorPublicKey, "verify_signature", _spy_verify_sig)

    # Repeat `publish --all` with no new proofs runs zero OTS or ssh-keygen checks.
    offline_backend = FakeOtsBackend(no_bitcoin_node=True)
    res_repeat = publish_proofs(
        repo,
        cfg,
        publish_all=True,
        remote=str(bare_git_repo),
        branch="proofs",
        ots_backend=offline_backend,
    )
    assert res_repeat.nothing_to_publish is True
    assert offline_backend.verify_strict_calls == 0
    assert sig_calls == 0

    # Adding 1 new proof verifies ONLY that 1 new proof.
    c4 = _commit_file(dev, "v4.md", b"content 4\n", "c4")
    h4, pid4 = _admit_commit(dev, c4, ssh_ed25519_key, backend, block_height=896004)
    sig_calls = 0
    inc_backend = FakeOtsBackend(confirmed=True)
    res_inc = publish_proofs(
        repo,
        cfg,
        publish_all=True,
        remote=str(bare_git_repo),
        branch="proofs",
        ots_backend=inc_backend,
    )
    assert res_inc.nothing_to_publish is False
    assert res_inc.published_paths == (f"proofs/merkle-v1/{h4}/{pid4}/",)
    assert inc_backend.verify_strict_calls == 1
    assert sig_calls == 1

    # A newly added proof still requires a working Bitcoin node for strict OTS verification.
    c5 = _commit_file(dev, "v5.md", b"content 5\n", "c5")
    _admit_commit(dev, c5, ssh_ed25519_key, backend, block_height=896005)
    with pytest.raises(FossilsError):
        publish_proofs(
            repo,
            cfg,
            publish_all=True,
            remote=str(bare_git_repo),
            branch="proofs",
            ots_backend=FakeOtsBackend(no_bitcoin_node=True),
        )


def test_publish_all_rejects_tampered_local_existing_and_new_proof(
    tmp_path: Path,
    bare_git_repo: Path,
    ssh_ed25519_key: Path,
) -> None:
    """Tampering either an already-published or newly added local proof must fail closed."""
    from fossils.records import (
        build_proofs_subtree,
        load_records_map,
        read_proofs_subtree_batch,
        write_proof_tree,
    )

    backend = FakeOtsBackend(confirmed=True)
    dev = _init_repo(tmp_path / "dev")
    write_config(dev, signing_key=ssh_ed25519_key)

    c1 = _commit_file(dev, "doc.md", b"v1\n", "c1")
    h1, pid1 = _admit_commit(dev, c1, ssh_ed25519_key, backend, block_height=897001)
    repo = Repo.open(dev)
    cfg = Config.from_repo(repo)

    publish_proofs(
        repo, cfg, publish_all=True, remote=str(bare_git_repo), branch="proofs", ots_backend=backend
    )

    def _tamper_local_proof_sig(h_hex: str, pid: str) -> str:
        rec_oid = repo.resolve_ref(RECORDS_REF)
        assert rec_oid is not None
        rmap = load_records_map(repo, rec_oid)
        proofs_oid = repo.resolve_ref(f"{rec_oid}:proofs")
        assert proofs_oid is not None
        _, materials = read_proofs_subtree_batch(repo, proofs_oid)
        mat = materials[(h_hex, pid)]
        bad_sig = mat.work_sig[:-1] + bytes([mat.work_sig[-1] ^ 0x01])
        bad_mat = type(mat)(mat.digest_merkle_v1, mat.author_pub, bad_sig, mat.signed_ots)
        proofs = {h: dict(pm) for h, pm in rmap.proofs.items()}
        proofs[h_hex][pid] = write_proof_tree(repo, bad_mat)
        snaps_tree = repo.resolve_ref(f"{rec_oid}:snapshots")
        assert snaps_tree is not None
        bad_root = repo.mktree(
            [
                TreeEntry("040000", "tree", build_proofs_subtree(repo, proofs), b"proofs"),
                TreeEntry("040000", "tree", snaps_tree, b"snapshots"),
            ]
        )
        bad_commit = repo.commit_tree(bad_root, [rec_oid], "tamper local proof")
        repo.update_refs_atomic([(RECORDS_REF, bad_commit, rec_oid)])
        return rec_oid

    # 1. Tampering an already-published local proof triggers an immutable path conflict.
    clean_oid = _tamper_local_proof_sig(h1, pid1)
    with pytest.raises(VerificationError, match="immutable proof path conflict"):
        publish_proofs(
            repo,
            cfg,
            publish_all=True,
            remote=str(bare_git_repo),
            branch="proofs",
            ots_backend=backend,
        )

    # Restore clean records, add a new proof c2, and tamper c2 before publishing.
    tampered_oid = repo.resolve_ref(RECORDS_REF)
    repo.update_refs_atomic([(RECORDS_REF, clean_oid, tampered_oid)])
    c2 = _commit_file(dev, "doc.md", b"v2\n", "c2")
    h2, pid2 = _admit_commit(dev, c2, ssh_ed25519_key, backend, block_height=897002)
    _tamper_local_proof_sig(h2, pid2)

    with pytest.raises(VerificationError):
        publish_proofs(
            repo,
            cfg,
            publish_all=True,
            remote=str(bare_git_repo),
            branch="proofs",
            ots_backend=backend,
        )


def test_epush_and_publish_reject_concurrent_remote_rollback_via_lease(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """If remote rolls back between read and push, both epush and publish fail with ConflictError."""
    _recipient, identity = age_keypair
    backend = FakeOtsBackend(confirmed=True)
    dev = _init_repo(tmp_path / "dev")
    pub_bare = tmp_path / "pub_remote.git"
    pub_bare.mkdir()
    _git(pub_bare, "init", "--bare")

    write_config(
        dev,
        signing_key=ssh_ed25519_key,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
        publish_remote=pub_bare,
        publish_branch="proofs",
    )
    repo = Repo.open(dev)
    cfg = Config.from_repo(repo)

    c1 = _commit_file(dev, "doc.md", b"v1\n", "c1")
    _admit_commit(dev, c1, ssh_ed25519_key, backend, block_height=898001)
    r1 = epush(repo, cfg)
    p1 = publish_proofs(repo, cfg, publish_all=True, ots_backend=backend)
    assert r1.outer_commit is not None

    c2 = _commit_file(dev, "doc.md", b"v2\n", "c2")
    _admit_commit(dev, c2, ssh_ed25519_key, backend, block_height=898002)
    r2 = epush(repo, cfg)
    p2 = publish_proofs(repo, cfg, publish_all=True, ots_backend=backend)
    assert r2.outer_commit is not None

    # Simulate remote rolling back to r1/p1 right after local commit_tree, before push_ref!
    orig_commit_tree = Repo.commit_tree

    def _rewind_on_commit(self: Repo, tree_oid: str, parents: list[str], message: str) -> str:
        oid = orig_commit_tree(self, tree_oid, parents, message)
        if "fossils: sync" in message:
            _git(bare_git_repo, "update-ref", "refs/heads/main", r1.outer_commit, r2.outer_commit)
        elif "fossils: publish" in message:
            _git(pub_bare, "update-ref", "refs/heads/proofs", p1.commit_oid, p2.commit_oid)
        return oid

    c3 = _commit_file(dev, "doc.md", b"v3\n", "c3")
    _admit_commit(dev, c3, ssh_ed25519_key, backend, block_height=898003)
    monkeypatch.setattr(Repo, "commit_tree", _rewind_on_commit)

    with pytest.raises(ConflictError) as exc_sync:
        epush(repo, cfg)
    assert exc_sync.value.exit_code == 4
    assert _git(bare_git_repo, "rev-parse", "refs/heads/main") == r1.outer_commit

    with pytest.raises(ConflictError) as exc_pub:
        publish_proofs(repo, cfg, publish_all=True, ots_backend=backend)
    assert exc_pub.value.exit_code == 4
    assert _git(pub_bare, "rev-parse", "refs/heads/proofs") == p1.commit_oid


def test_publish_gitattributes_preserves_lf_on_autocrlf_clone_and_accepts_legacy_tip(
    tmp_path: Path,
    bare_git_repo: Path,
    ssh_ed25519_key: Path,
) -> None:
    """Published `.gitattributes` keeps LF bytes even under `core.autocrlf=true`, while older tips without it stay valid."""
    from fossils.export import verify_proof_dir
    from fossils.publish import audit_public_branch
    from fossils.signing import derive_public_key, public_key_fingerprint

    dev = _init_repo(tmp_path / "dev")
    write_config(
        dev,
        signing_key=ssh_ed25519_key,
        publish_remote=bare_git_repo,
        publish_branch="proofs",
    )
    c1 = _commit_file(dev, "a.md", b"v1\n", "v1")
    backend = FakeOtsBackend(confirmed=True)
    h1, pid1 = _admit_commit(dev, c1, ssh_ed25519_key, backend, block_height=899100)
    repo = Repo.open(dev)
    cfg = Config.from_repo(repo)
    trusted = frozenset({public_key_fingerprint(derive_public_key(ssh_ed25519_key))})

    res1 = publish_proofs(repo, cfg, version=c1[:8], ots_backend=backend)
    clone_dir = tmp_path / "autocrlf_clone"
    _git(
        tmp_path,
        "clone",
        "-c",
        "core.autocrlf=true",
        "-c",
        "core.longpaths=true",
        "--branch",
        "proofs",
        str(bare_git_repo),
        str(clone_dir),
    )
    assert (clone_dir / ".gitattributes").read_bytes() == b"* -text\n"
    proof_dir = clone_dir / "proofs" / "merkle-v1" / h1 / pid1
    assert b"\r\n" not in (proof_dir / "digest.merkle-v1").read_bytes()
    assert b"\r\n" not in (proof_dir / "author.pub").read_bytes()
    assert b"\r\n" not in (proof_dir / "work.sig").read_bytes()
    vr = verify_proof_dir(proof_dir, trusted_fps=trusted, ots_backend=backend)
    assert vr.digest_hex == h1

    # Strip `.gitattributes` to simulate a legacy pre-0.6 public proofs branch:
    # `audit_public_branch` must accept it and the next `publish_proofs` restores `.gitattributes`.
    bare_repo = Repo(toplevel=bare_git_repo, common_dir=bare_git_repo)
    legacy_entries = [e for e in bare_repo.ls_tree(res1.commit_oid) if e.path != b".gitattributes"]
    legacy_tree = bare_repo.mktree(legacy_entries)
    legacy_commit = bare_repo.commit_tree(legacy_tree, [res1.commit_oid], "legacy without gitattributes")
    bare_repo.update_refs_atomic([("refs/heads/proofs", legacy_commit, res1.commit_oid)])

    audit = audit_public_branch(repo, cfg, strict_ots=False, ots_backend=backend)
    assert audit.proof_count == 1

    # Without `.gitattributes`, cloning under `core.autocrlf=true` corrupts proof files to CRLF:
    # both `verify_proof_dir` and `search_repo` must fail closed with an explicit CRLF hint,
    # while re-cloning with `core.autocrlf=false` recovers cleanly.
    from fossils.search import search_repo

    legacy_crlf_clone = tmp_path / "legacy_autocrlf_true"
    _git(
        tmp_path,
        "clone",
        "-c",
        "core.autocrlf=true",
        "-c",
        "core.longpaths=true",
        "--branch",
        "proofs",
        str(bare_git_repo),
        str(legacy_crlf_clone),
    )
    legacy_proof_dir = legacy_crlf_clone / "proofs" / "merkle-v1" / h1 / pid1
    assert b"\r\n" in (legacy_proof_dir / "digest.merkle-v1").read_bytes()
    with pytest.raises(VerificationError, match="CRLF"):
        verify_proof_dir(legacy_proof_dir, trusted_fps=trusted, ots_backend=backend)
    with pytest.raises(VerificationError, match="CRLF"):
        search_repo(repo, str(legacy_crlf_clone))

    legacy_lf_clone = tmp_path / "legacy_autocrlf_false"
    _git(
        tmp_path,
        "clone",
        "-c",
        "core.autocrlf=false",
        "-c",
        "core.longpaths=true",
        "--branch",
        "proofs",
        str(bare_git_repo),
        str(legacy_lf_clone),
    )
    assert (
        verify_proof_dir(
            legacy_lf_clone / "proofs" / "merkle-v1" / h1 / pid1,
            trusted_fps=trusted,
            ots_backend=backend,
        ).digest_hex
        == h1
    )
    assert search_repo(repo, str(legacy_lf_clone)).entries[0].digest_hex == h1

    c2 = _commit_file(dev, "a.md", b"v2\n", "v2")
    _admit_commit(dev, c2, ssh_ed25519_key, backend, block_height=899101)
    res2 = publish_proofs(repo, cfg, version=c2[:8], ots_backend=backend)
    assert b".gitattributes" in {e.path for e in bare_repo.ls_tree(res2.commit_oid)}


def test_audit_public_branch_rejects_tampered_gitattributes_and_publish_heals_it(
    tmp_path: Path,
    bare_git_repo: Path,
    ssh_ed25519_key: Path,
) -> None:
    """`audit_public_branch` rejects altered `.gitattributes`, while `publish_proofs` restores it."""
    from fossils.git import TreeEntry
    from fossils.publish import audit_public_branch

    dev = _init_repo(tmp_path / "dev")
    write_config(
        dev,
        signing_key=ssh_ed25519_key,
        publish_remote=bare_git_repo,
        publish_branch="proofs",
    )
    c1 = _commit_file(dev, "a.md", b"v1\n", "v1")
    backend = FakeOtsBackend(confirmed=True)
    _admit_commit(dev, c1, ssh_ed25519_key, backend, block_height=899200)
    repo = Repo.open(dev)
    cfg = Config.from_repo(repo)

    res1 = publish_proofs(repo, cfg, version=c1[:8], ots_backend=backend)

    # Tamper `.gitattributes` to force CRLF conversions on Windows clones.
    bare_repo = Repo(toplevel=bare_git_repo, common_dir=bare_git_repo)
    bad_blob = bare_repo.hash_object_write(b"* text eol=crlf\n")
    tampered_entries = [
        TreeEntry("100644", "blob", bad_blob, b".gitattributes")
        if e.path == b".gitattributes"
        else e
        for e in bare_repo.ls_tree(res1.commit_oid)
    ]
    tampered_tree = bare_repo.mktree(tampered_entries)
    tampered_commit = bare_repo.commit_tree(tampered_tree, [res1.commit_oid], "tamper gitattributes")
    bare_repo.update_refs_atomic([("refs/heads/proofs", tampered_commit, res1.commit_oid)])

    with pytest.raises(VerificationError, match=r"\.gitattributes"):
        audit_public_branch(repo, cfg, strict_ots=False, ots_backend=backend)

    # Re-publishing restores canonical `* -text\n` so subsequent audits pass.
    res2 = publish_proofs(repo, cfg, publish_all=True, ots_backend=backend)
    assert not res2.nothing_to_publish
    healed_oid = bare_repo.resolve_ref(f"{res2.commit_oid}:.gitattributes")
    assert healed_oid is not None
    assert bare_repo.read_blobs_batch([healed_oid])[healed_oid] == b"* -text\n"
    audit = audit_public_branch(repo, cfg, strict_ots=False, ots_backend=backend)
    assert audit.proof_count == 1


def test_publish_message_option_default_custom_and_validation(
    tmp_path: Path,
    bare_git_repo: Path,
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """`publish -m/--message` sets an explicit public commit message while keeping default zero-leakage."""
    dev = _init_repo(tmp_path / "dev")
    write_config(
        dev,
        signing_key=ssh_ed25519_key,
        publish_remote=bare_git_repo,
        publish_branch="proofs",
    )
    backend = FakeOtsBackend(confirmed=True)
    c1 = _commit_file(dev, "ch1.md", b"chapter 1\n", "private draft subject")
    _git(dev, "tag", "v0.1")
    _admit_commit(dev, c1, ssh_ed25519_key, backend, block_height=899300)

    c2 = _commit_file(dev, "ch2.md", b"chapter 2\n", "second secret draft")
    _git(dev, "tag", "v0.2")
    _admit_commit(dev, c2, ssh_ed25519_key, backend, block_height=899301)

    monkeypatch.setattr("fossils.publish.build_ots_backend", lambda _cfg=None: backend)
    monkeypatch.chdir(dev)

    # 1. Without -m: commit message stays generic (never leaks private tag/subject).
    assert main(["publish", "v0.1"]) == 0
    capsys.readouterr()
    assert _git(bare_git_repo, "log", "-1", "--format=%B", "refs/heads/proofs").strip() == (
        "fossils: publish proofs"
    )

    # 2. With -m: explicit public message is written verbatim (trimmed).
    custom_msg = f"Release v0.2 ({c2[:7]}) — 第二章"
    assert main(["publish", "v0.2", "-m", f"  {custom_msg}  "]) == 0
    capsys.readouterr()
    assert _git(bare_git_repo, "log", "-1", "--format=%B", "refs/heads/proofs").strip() == custom_msg
    head_before = _git(bare_git_repo, "rev-parse", "refs/heads/proofs")

    # 3. Re-publishing already-present proof with -m is a no-op (no empty commit).
    assert main(["publish", "v0.2", "--message", "ignored noop"]) == 0
    assert "up to date:" in capsys.readouterr().out
    assert _git(bare_git_repo, "rev-parse", "refs/heads/proofs") == head_before

    # 4. Empty/whitespace or NUL-byte messages fail closed with exit 2.
    for bad_msg in ("", "   \n\t ", "bad\x00msg"):
        assert main(["publish", "v0.2", "-m", bad_msg]) == 2
        assert "--message" in capsys.readouterr().err


def test_publish_all_bulk_incremental_and_idempotent_tree_layout(
    tmp_path: Path,
    bare_git_repo: Path,
    ssh_ed25519_key: Path,
) -> None:
    """Bulk `publish --all`, incremental updates, and repeat no-ops produce exact `100644` trees."""
    from fossils.publish import audit_public_branch
    from fossils.templates import PUBLISH_README_MD, VERIFY_MD

    dev = _init_repo(tmp_path / "dev")
    write_config(
        dev,
        signing_key=ssh_ed25519_key,
        publish_remote=bare_git_repo,
        publish_branch="proofs",
    )
    backend = FakeOtsBackend(confirmed=True)

    c1 = _commit_file(dev, "doc.md", b"v1\n", "v1")
    c2 = _commit_file(dev, "doc.md", b"v2\n", "v2")
    c3 = _commit_file(dev, "doc.md", b"v3\n", "v3")
    initial_proofs = [
        _admit_commit(dev, c1, ssh_ed25519_key, backend, block_height=899400),
        _admit_commit(dev, c1, ssh_ed25519_key, backend, block_height=899401),
        _admit_commit(dev, c2, ssh_ed25519_key, backend, block_height=899402),
        _admit_commit(dev, c3, ssh_ed25519_key, backend, block_height=899403),
    ]

    repo = Repo.open(dev)
    cfg = Config.from_repo(repo)
    bare_repo = Repo(toplevel=bare_git_repo, common_dir=bare_git_repo)

    # 1. Bulk publish of 4 new proofs across 3 snapshots.
    res1 = publish_proofs(repo, cfg, publish_all=True, ots_backend=backend)
    assert not res1.nothing_to_publish
    assert len(res1.published_paths) == 4

    entries1 = {e.path.decode(): e for e in bare_repo.ls_tree_recursive(res1.commit_oid)}
    expected_docs = {
        ".gitattributes": b"* -text\n",
        "README.md": PUBLISH_README_MD.encode("utf-8"),
        "VERIFY.md": VERIFY_MD.encode("utf-8"),
    }
    doc_blobs = bare_repo.read_blobs_batch([entries1[name].oid for name in expected_docs])
    for name, expected_bytes in expected_docs.items():
        assert entries1[name].mode == "100644"
        assert doc_blobs[entries1[name].oid] == expected_bytes

    proof_files = ("author.pub", "digest.merkle-v1", "signed.ots", "work.sig")
    initial_tree_oids: dict[tuple[str, str], str] = {}
    for h_hex, pid in initial_proofs:
        prefix = f"proofs/merkle-v1/{h_hex}/{pid}"
        tree_oid = bare_repo.resolve_ref(f"{res1.commit_oid}:{prefix}")
        assert tree_oid is not None
        initial_tree_oids[(h_hex, pid)] = tree_oid
        for fname in proof_files:
            assert entries1[f"{prefix}/{fname}"].mode == "100644"

    audit1 = audit_public_branch(repo, cfg, strict_ots=True, ots_backend=backend)
    assert audit1.snapshot_count == 3
    assert audit1.proof_count == 4

    # 2. Repeat publish is an idempotent no-op.
    res_noop = publish_proofs(repo, cfg, publish_all=True, ots_backend=backend)
    assert res_noop.nothing_to_publish is True
    assert res_noop.commit_oid == res1.commit_oid
    assert res_noop.published_paths == ()

    # 3. Incremental publish reuses existing proof trees and adds only the new proof.
    c4 = _commit_file(dev, "doc.md", b"v4\n", "v4")
    h4, pid4 = _admit_commit(dev, c4, ssh_ed25519_key, backend, block_height=899404)
    res2 = publish_proofs(repo, cfg, publish_all=True, ots_backend=backend)
    assert not res2.nothing_to_publish
    assert res2.published_paths == (f"proofs/merkle-v1/{h4}/{pid4}/",)

    entries2 = {e.path.decode(): e for e in bare_repo.ls_tree_recursive(res2.commit_oid)}
    for (h_hex, pid), prev_tree_oid in initial_tree_oids.items():
        prefix = f"proofs/merkle-v1/{h_hex}/{pid}"
        assert bare_repo.resolve_ref(f"{res2.commit_oid}:{prefix}") == prev_tree_oid
    for fname in proof_files:
        assert entries2[f"proofs/merkle-v1/{h4}/{pid4}/{fname}"].mode == "100644"

    audit2 = audit_public_branch(repo, cfg, strict_ots=True, ots_backend=backend)
    assert audit2.snapshot_count == 4
    assert audit2.proof_count == 5


