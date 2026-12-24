"""Integration tests for public proof publishing (`publish.py`) and zero-leakage isolation."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
from conftest import (
    FakeOtsBackend,
    admit_commit_for_test as _admit_commit,
    commit_file as _commit_file,
    git as _git,
    init_repo as _init_repo,
)

from fossils.cli import main
from fossils.dirhash import format_h1, hash_tree
from fossils.git import (
    ConfigError,
    ConflictError,
    FossilsError,
    Repo,
    VerificationError,
    find_repo,
    load_config,
    ls_tree_recursive,
)
from fossils.publish import publish_proofs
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
        entries = ls_tree_recursive(bare_repo, commit)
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
    _git(dev, "config", "--local", "fossils.remote", "vault")
    _git(dev, "config", "--local", "fossils.ageRecipient", recipient)
    _git(dev, "config", "--local", "fossils.signingKey", str(ssh_ed25519_key))

    c1 = _commit_file(dev, "secret_novel.md", b"TOP SECRET CHAPTER ONE\n", "c1")
    c2 = _commit_file(dev, "secret_novel.md", b"TOP SECRET CHAPTER TWO\n", "c2")

    # Admit TWO proofs for c1 (different block heights) and ONE proof for c2.
    h1, pid1_later = _admit_commit(dev, c1, ssh_ed25519_key, backend, block_height=850010)
    _, pid1_early = _admit_commit(dev, c1, ssh_ed25519_key, backend, block_height=850005)
    h2, pid2 = _admit_commit(dev, c2, ssh_ed25519_key, backend, block_height=850020)

    repo = find_repo(dev)
    cfg = load_config(repo)
    # Push encrypted backup onto vault's `main` branch first.
    epush(repo, cfg)

    # 1. Single-proof publish by `h1:<base64>` onto vault's `proofs` branch:
    #    must select ONLY earliest proof for h1 (not pid1_later, not h2) and NEVER touch snapshots/.
    h1_b64 = format_h1(hash_tree(repo, c1)).decode("ascii").strip()
    from fossils import publish as pub_mod

    orig_resolve = pub_mod.resolve_ref
    touched_specs: list[str] = []

    def _spy_resolve(r: Repo, ref: str) -> str | None:
        touched_specs.append(ref)
        return orig_resolve(r, ref)

    monkeypatch.setattr(pub_mod, "resolve_ref", _spy_resolve)
    res1 = publish_proofs(
        repo,
        cfg,
        version=h1_b64,
        remote="vault",
        branch="proofs",
        ots_backend=backend,
    )
    monkeypatch.setattr(pub_mod, "resolve_ref", orig_resolve)

    assert res1.nothing_to_publish is False
    assert res1.published_paths == (f"proofs/h1/{h1}/{pid1_early}/",)
    assert not any("snapshots" in spec for spec in touched_specs)

    vault_repo = Repo(toplevel=bare_git_repo, common_dir=bare_git_repo)
    vault_paths = {e.path.decode() for e in ls_tree_recursive(vault_repo, res1.commit_oid)}
    assert f"proofs/h1/{h1}/{pid1_early}/digest.h1" in vault_paths
    assert not any(pid1_later in p for p in vault_paths)
    assert not any(h2 in p for p in vault_paths)

    # 2. Idempotent repeat publish produces NO empty commit.
    res_repeat = publish_proofs(
        repo,
        cfg,
        version=h1_b64,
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
    assert res_arch1.published_paths == (f"proofs/h1/{h1}/{pid1_early}/",)

    res_arch_all = publish_proofs(
        repo,
        cfg,
        publish_all=True,
        remote="archive",
        branch="main",
        ots_backend=backend,
    )
    assert set(res_arch_all.published_paths) == {
        f"proofs/h1/{h1}/{pid1_later}/",
        f"proofs/h1/{h2}/{pid2}/",
    }

    # Verify zero private commit or work blob leakage on BOTH `vault:proofs` and `archive:main`!
    private_commits = set(_git(dev, "rev-list", "refs/heads/main").splitlines()) | set(
        _git(dev, "rev-list", RECORDS_REF).splitlines()
    )
    work_blobs = {
        e.oid for c in (c1, c2) for e in ls_tree_recursive(repo, c) if e.obj_type == "blob"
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
    _git(dev_a, "config", "--local", "fossils.signingKey", str(ssh_ed25519_key))
    c1 = _commit_file(dev_a, "a.md", b"work A\n", "a")
    h1, pid1 = _admit_commit(dev_a, c1, ssh_ed25519_key, backend, block_height=860001)
    repo_a = find_repo(dev_a)
    res_a = publish_proofs(
        repo_a,
        load_config(repo_a),
        version=c1,
        remote=str(bare_git_repo),
        branch="proofs",
        ots_backend=backend,
    )

    dev_b = _init_repo(tmp_path / "dev_b")
    _git(dev_b, "config", "--local", "fossils.signingKey", str(ssh_ed25519_key))
    c2 = _commit_file(dev_b, "b.md", b"work B\n", "b")
    h2, pid2 = _admit_commit(dev_b, c2, ssh_ed25519_key, backend, block_height=860002)
    repo_b = find_repo(dev_b)

    # Simulate an older template on remote by overriding PUBLISH_README_MD for Device B.
    from fossils import publish as pub_mod

    monkeypatch.setattr(pub_mod, "PUBLISH_README_MD", "# Updated Fossils README v2\n")
    res_b = publish_proofs(
        repo_b,
        load_config(repo_b),
        publish_all=True,
        remote=str(bare_git_repo),
        branch="proofs",
        ots_backend=backend,
    )
    assert res_b.published_paths == (f"proofs/h1/{h2}/{pid2}/",)
    assert res_b.commit_oid != res_a.commit_oid

    # Both Device A's proof and Device B's proof coexist, and root README.md was updated.
    bare_repo = Repo(toplevel=bare_git_repo, common_dir=bare_git_repo)
    paths = {e.path.decode() for e in ls_tree_recursive(bare_repo, res_b.commit_oid)}
    assert f"proofs/h1/{h1}/{pid1}/digest.h1" in paths
    assert f"proofs/h1/{h2}/{pid2}/digest.h1" in paths
    readme = subprocess.run(
        ["git", "cat-file", "blob", f"{res_b.commit_oid}:README.md"],
        cwd=bare_git_repo,
        capture_output=True,
        check=True,
    ).stdout
    assert readme == b"# Updated Fossils README v2\n"

    # Now tamper 1 byte of remote `proofs/h1/<h1>/<pid1>/work.sig` -> republishing MUST abort!
    tamper_dir = _init_repo(tmp_path / "tamper")
    _git(tamper_dir, "fetch", str(bare_git_repo), "refs/heads/proofs:refs/heads/proofs")
    _git(tamper_dir, "checkout", "proofs")
    sig_file = tamper_dir / "proofs" / "h1" / h1 / pid1 / "work.sig"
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
            load_config(repo_a),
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
    _git(dev_a, "config", "--local", "fossils.signingKey", str(ssh_ed25519_key))
    c1 = _commit_file(dev_a, "c1.md", b"first\n", "c1")
    h1, pid1 = _admit_commit(dev_a, c1, ssh_ed25519_key, backend, block_height=870001)
    repo_a = find_repo(dev_a)

    dev_b = _init_repo(tmp_path / "dev_b")
    _git(dev_b, "config", "--local", "fossils.signingKey", str(ssh_ed25519_key))
    c2 = _commit_file(dev_b, "c2.md", b"second\n", "c2")
    h2, pid2 = _admit_commit(dev_b, c2, ssh_ed25519_key, backend, block_height=870002)
    repo_b = find_repo(dev_b)

    # Seed public branch with c1 first.
    publish_proofs(
        repo_a,
        load_config(repo_a),
        version=c1,
        remote=str(bare_git_repo),
        branch="proofs",
        ots_backend=backend,
    )

    # Add c3 on dev_a. Intercept dev_a's FIRST push attempt and race dev_b's publish ahead of it!
    c3 = _commit_file(dev_a, "c3.md", b"third\n", "c3")
    h3, pid3 = _admit_commit(dev_a, c3, ssh_ed25519_key, backend, block_height=870003)

    from fossils import publish as pub_mod

    real_run_git = pub_mod.run_git
    raced = {"done": False}
    push_attempts = {"count": 0}

    def _racy_run_git(args, **kwargs):
        if args and args[0] == "push":
            push_attempts["count"] += 1
            if not raced["done"]:
                raced["done"] = True
                # Device B pushes c2 to the same branch right before Device A's first push lands!
                monkeypatch.setattr(pub_mod, "run_git", real_run_git)
                publish_proofs(
                    repo_b,
                    load_config(repo_b),
                    version=c2,
                    remote=str(bare_git_repo),
                    branch="proofs",
                    ots_backend=backend,
                )
                monkeypatch.setattr(pub_mod, "run_git", _racy_run_git)
        return real_run_git(args, **kwargs)

    monkeypatch.setattr(pub_mod, "run_git", _racy_run_git)
    with pytest.raises(ConflictError) as exc_conflict:
        publish_proofs(
            repo_a,
            load_config(repo_a),
            version=c3,
            remote=str(bare_git_repo),
            branch="proofs",
            ots_backend=backend,
        )
    assert exc_conflict.value.exit_code == 4
    assert push_attempts["count"] == 1

    # Rerunning publish cleanly merges all three proofs without force-pushing.
    monkeypatch.setattr(pub_mod, "run_git", real_run_git)
    res_a = publish_proofs(
        repo_a,
        load_config(repo_a),
        version=c3,
        remote=str(bare_git_repo),
        branch="proofs",
        ots_backend=backend,
    )
    assert res_a.published_paths == (f"proofs/h1/{h3}/{pid3}/",)

    bare_repo = Repo(toplevel=bare_git_repo, common_dir=bare_git_repo)
    paths = {e.path.decode() for e in ls_tree_recursive(bare_repo, res_a.commit_oid)}
    assert f"proofs/h1/{h1}/{pid1}/digest.h1" in paths
    assert f"proofs/h1/{h2}/{pid2}/digest.h1" in paths
    assert f"proofs/h1/{h3}/{pid3}/digest.h1" in paths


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
    _git(dev, "remote", "add", "vault_alias", f"file://{bare_git_repo}/")
    _git(dev, "config", "--local", "fossils.remote", "vault")
    _git(dev, "config", "--local", "fossils.remoteBranch", "main")
    _git(dev, "config", "--local", "fossils.ageRecipient", recipient)
    _git(dev, "config", "--local", "fossils.signingKey", str(ssh_ed25519_key))

    c1 = _commit_file(dev, "work.md", b"work\n", "c1")
    h1, _pid1 = _admit_commit(dev, c1, ssh_ed25519_key, backend, block_height=880001)
    repo = find_repo(dev)
    cfg = load_config(repo)
    epush(repo, cfg)

    # 1. Alias pointing to same encrypted repo + remoteBranch must be blocked with ConfigError(2).
    with pytest.raises(ConfigError) as exc_alias:
        publish_proofs(
            repo, cfg, version=c1, remote="vault_alias", branch="main", ots_backend=backend
        )
    assert exc_alias.value.exit_code == 2

    # 1b. Same HTTPS/SSH remote with differing userinfo credentials must also be blocked!
    from fossils.publish import _guard_publish_target, _normalize_url_key

    assert _normalize_url_key("https://alice:tok@example.com/org/repo.git") == _normalize_url_key(
        "https://example.com/org/repo"
    )
    assert _normalize_url_key("https://example.com:443/org/repo") == _normalize_url_key(
        "https://example.com./org/repo.git"
    )
    assert _normalize_url_key("git@example.com.:org/repo.git") == _normalize_url_key(
        "ssh://otheruser@example.com:22/org/repo/"
    )
    _git(dev, "config", "--local", "fossils.remote", "https://alice:tok@example.com/org/repo.git")
    for alt_url in (
        "https://example.com/org/repo.git",
        "https://example.com:443/org/repo.git",
        "https://example.com./org/repo.git",
        "https://example.com/org/repo%2Egit",
        "git@example.com:org/repo.git",
    ):
        with pytest.raises(ConfigError, match="encrypted sync branch"):
            _guard_publish_target(repo, load_config(repo), alt_url, "main")

    # IPv6 cross-protocol guard + malformed IPv6 URL error handling.
    _git(dev, "config", "--local", "fossils.remote", "https://[2001:db8::1]/org/vault.git")
    with pytest.raises(ConfigError, match="encrypted sync branch"):
        _guard_publish_target(
            repo, load_config(repo), "ssh://git@[2001:db8::1]/org/vault.git", "main"
        )
    # Different custom ports on the same host must NOT false-positive.
    _git(dev, "config", "--local", "fossils.remote", "https://example.com:8443/org/vault.git")
    _guard_publish_target(repo, load_config(repo), "https://example.com:9443/org/vault.git", "main")

    for malformed in ("https://example.com:abc/org/repo.git", "https://[::1/org/repo.git"):
        with pytest.raises(ConfigError, match="invalid URL"):
            _normalize_url_key(malformed)
    _git(dev, "config", "--local", "fossils.remote", "vault")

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

    # 5. CLI smoke tests (mutual exclusion -> exit 2, valid publish -> exit 0).
    monkeypatch.setattr("fossils.publish.CliOtsBackend", lambda *_a, **_k: backend)
    monkeypatch.chdir(dev)
    assert main(["publish", "--all", "HEAD", "--remote", str(pub_bare)]) == 2
    capsys.readouterr()
    assert main(["publish", "--remote", str(pub_bare)]) == 2
    capsys.readouterr()
    h1_b64 = format_h1(hash_tree(repo, c1)).decode("ascii").strip()
    assert main(["publish", h1_b64, "--remote", str(pub_bare)]) == 0
    assert "published to" in capsys.readouterr().out

    # 6. CLI catches filesystem OSError cleanly with exit code 1 (no raw traceback).
    monkeypatch.setattr(
        "fossils.cli.export_proof",
        lambda *_a, **_k: (_ for _ in ()).throw(PermissionError("permission denied")),
    )
    assert main(["export", "HEAD", "/proc/nope/out"]) == 1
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
    _git(dev1, "config", "--local", "fossils.signingKey", str(ssh_ed25519_key))
    c1 = _commit_file(dev1, "v.md", b"v1\n", "v1")
    h1, pid1 = _admit_commit(dev1, c1, ssh_ed25519_key, backend, block_height=890001)
    c2 = _commit_file(dev1, "v.md", b"v2\n", "v2")
    h2, pid2 = _admit_commit(dev1, c2, ssh_ed25519_key, backend, block_height=890002)
    c3 = _commit_file(dev1, "v.md", b"v3\n", "v3")
    h3, pid3 = _admit_commit(dev1, c3, ssh_ed25519_key, backend, block_height=890003)

    repo1 = find_repo(dev1)
    cfg1 = load_config(repo1)

    # Initial publish of c1.
    publish_proofs(
        repo1,
        cfg1,
        version=c1,
        remote=str(pub_bare),
        branch="proofs",
        ots_backend=backend,
    )

    # Intercept `fetch` once: right after `ls_remote_head` returned c1's commit,
    # another device publishes c2 so the shallow fetch retrieves c2's commit instead!
    from fossils import publish as pub_mod

    orig_run_git = pub_mod.run_git
    raced = {"done": False}

    def _racy_run_git(args, **kwargs):
        if args and args[0] == "fetch" and not raced["done"]:
            raced["done"] = True
            monkeypatch.setattr(pub_mod, "run_git", orig_run_git)
            publish_proofs(
                repo1,
                cfg1,
                version=c2,
                remote=str(pub_bare),
                branch="proofs",
                ots_backend=backend,
            )
            monkeypatch.setattr(pub_mod, "run_git", _racy_run_git)
        return orig_run_git(args, **kwargs)

    monkeypatch.setattr(pub_mod, "run_git", _racy_run_git)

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
    assert f"proofs/h1/{h1}/{pid1}/digest.h1" in tip_files
    assert f"proofs/h1/{h2}/{pid2}/digest.h1" in tip_files
    assert f"proofs/h1/{h3}/{pid3}/digest.h1" in tip_files

    # Tampering one remote proof file (mismatching its <proof-id> folder name) must be
    # rejected even when publishing a DIFFERENT proof with --all!
    tamper_ws = tmp_path / "tamper_ws"
    _git(tmp_path, "clone", "--branch", "proofs", str(pub_bare), str(tamper_ws))
    _git(tamper_ws, "config", "user.name", "Attacker")
    _git(tamper_ws, "config", "user.email", "a@example.com")
    target_sig = tamper_ws / "proofs" / "h1" / h1 / pid1 / "work.sig"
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
    """Stray non-directory entry under local `proofs/h1/<H>/` must fail single-version publish."""
    from fossils.git import (
        TreeEntry,
        commit_tree,
        hash_object_write,
        ls_tree,
        mktree,
        resolve_ref,
        update_refs_atomic,
    )

    backend = FakeOtsBackend(confirmed=True)
    dev = _init_repo(tmp_path / "dev")
    _git(dev, "config", "--local", "fossils.signingKey", str(ssh_ed25519_key))
    c1 = _commit_file(dev, "doc.md", b"hello\n", "c1")
    h1, _pid1 = _admit_commit(dev, c1, ssh_ed25519_key, backend, block_height=895000)

    repo = find_repo(dev)
    rec_oid = resolve_ref(repo, RECORDS_REF)
    assert rec_oid is not None
    h_tree = resolve_ref(repo, f"{rec_oid}:proofs/h1/{h1}")
    assert h_tree is not None

    # Inject a stray blob next to the valid proof directory under proofs/h1/<h1>/.
    stray_blob = hash_object_write(repo, b"junk")
    bad_h_tree = mktree(
        repo, [*ls_tree(repo, h_tree), TreeEntry("100644", "blob", stray_blob, b"stray.txt")]
    )
    bad_h1_tree = mktree(repo, [TreeEntry("040000", "tree", bad_h_tree, h1.encode("ascii"))])
    bad_proofs_tree = mktree(repo, [TreeEntry("040000", "tree", bad_h1_tree, b"h1")])
    snaps_tree = resolve_ref(repo, f"{rec_oid}:snapshots")
    assert snaps_tree is not None
    bad_root = mktree(
        repo,
        [
            TreeEntry("040000", "tree", bad_proofs_tree, b"proofs"),
            TreeEntry("040000", "tree", snaps_tree, b"snapshots"),
        ],
    )
    bad_commit = commit_tree(repo, bad_root, [rec_oid], "corrupt local proofs dir")
    update_refs_atomic(repo, [(RECORDS_REF, bad_commit, rec_oid)])

    with pytest.raises(VerificationError, match="expected proof directory"):
        publish_proofs(
            repo,
            load_config(repo),
            version=c1,
            remote=str(bare_git_repo),
            branch="proofs",
            ots_backend=backend,
        )


def test_publish_after_key_rotation_single_version_and_all_with_skipped_notice(
    tmp_path: Path,
    bare_git_repo: Path,
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from fossils.signing import derive_public_key, public_key_fingerprint

    backend = FakeOtsBackend(confirmed=True)
    key_a = ssh_ed25519_key
    key_b = tmp_path / "key_b_ed25519"
    key_c = tmp_path / "key_c_ed25519"
    for kp in (key_b, key_c):
        subprocess.run(
            ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(kp), "-q"],
            check=True,
            capture_output=True,
        )
    fp_a = public_key_fingerprint(derive_public_key(key_a))

    dev = _init_repo(tmp_path / "dev")
    c1 = _commit_file(dev, "doc.md", b"v1\n", "v1")
    c2 = _commit_file(dev, "doc.md", b"v2\n", "v2")
    c3 = _commit_file(dev, "doc.md", b"v3\n", "v3")

    # c1 has key_a (earlier) + key_b (later); c2 has key_a only; c3 has key_b only.
    h1, pid1_a = _admit_commit(dev, c1, key_a, backend, block_height=860001)
    _, pid1_b = _admit_commit(dev, c1, key_b, backend, block_height=860010)
    h2, pid2_a = _admit_commit(dev, c2, key_a, backend, block_height=860002)
    h3, pid3_b = _admit_commit(dev, c3, key_b, backend, block_height=860020)

    # Rotate trust to key_b only (key_a removed from trust set).
    _git(dev, "config", "--local", "fossils.signingKey", str(key_b))
    repo = find_repo(dev)
    cfg = load_config(repo)

    # 1. Single-version publish for c1 selects key_b's proof.
    res_single = publish_proofs(
        repo,
        cfg,
        version=c1,
        remote=str(bare_git_repo),
        branch="proofs",
        ots_backend=backend,
    )
    assert res_single.published_paths == (f"proofs/h1/{h1}/{pid1_b}/",)
    assert res_single.skipped_untrusted_count == 0

    # 2. Single-version publish for c2 (only untrusted proof) fails with VerificationError.
    with pytest.raises(VerificationError) as exc_c2:
        publish_proofs(
            repo,
            cfg,
            version=c2,
            remote=str(bare_git_repo),
            branch="proofs",
            ots_backend=backend,
        )
    assert fp_a in str(exc_c2.value)

    # 3. publish --all publishes all key_b proofs, skips key_a proofs, and reports count in CLI.
    pub_all_bare = tmp_path / "pub_all.git"
    pub_all_bare.mkdir()
    _git(pub_all_bare, "init", "--bare")

    res_all = publish_proofs(
        repo,
        cfg,
        publish_all=True,
        remote=str(pub_all_bare),
        branch="proofs",
        ots_backend=backend,
    )
    assert set(res_all.published_paths) == {
        f"proofs/h1/{h1}/{pid1_b}/",
        f"proofs/h1/{h3}/{pid3_b}/",
    }
    assert res_all.skipped_untrusted_count == 2
    assert res_all.skipped_untrusted_fingerprints == (fp_a,)

    bare_repo = Repo(toplevel=pub_all_bare, common_dir=pub_all_bare)
    tip_paths = {e.path.decode() for e in ls_tree_recursive(bare_repo, res_all.commit_oid)}
    assert f"proofs/h1/{h1}/{pid1_b}/digest.h1" in tip_paths
    assert f"proofs/h1/{h3}/{pid3_b}/digest.h1" in tip_paths
    assert not any(pid1_a in p or pid2_a in p or h2 in p for p in tip_paths)

    # CLI output reports skipped untrusted proofs clearly (both on publish and up-to-date).
    monkeypatch.setattr("fossils.publish.CliOtsBackend", lambda *_a, **_k: backend)
    monkeypatch.chdir(dev)
    assert main(["publish", "--all", "--remote", str(pub_all_bare)]) == 0
    cli_out = capsys.readouterr().out
    assert "skipped 2 untrusted proof(s)" in cli_out
    assert fp_a in cli_out

    # 4. If zero proofs match trusted_fps, publish --all raises VerificationError (never empty).
    _git(dev, "config", "--local", "fossils.signingKey", str(key_c))
    with pytest.raises(VerificationError, match="no trusted formal proofs"):
        publish_proofs(
            repo,
            load_config(repo),
            publish_all=True,
            remote=str(pub_all_bare),
            branch="proofs",
            ots_backend=backend,
        )
