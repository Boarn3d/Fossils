"""Hardening Matrix Tables G & H — extreme Git topologies and hostile host environments."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import (
    FakeOtsBackend,
    git,
    init_repo,
    run_verify_md_merkle_script,
    write_config,
)
from fossils.cli import main as cli_main
from fossils.config import Config
from fossils.export import export_proof, verify_proof_dir
from fossils.fsck import run_fsck
from fossils.git import FossilsError, VerificationError, WorkRepo
from fossils.merkle import merkle_from_tree
from fossils.publish import publish_proofs
from fossils.search import search_repo
from fossils.signing import derive_public_key, public_key_fingerprint
from fossils.stamp import stamp
from fossils.status import collect_status
from fossils.sync import epull, epush


def _gen_age_keypair(tmp_path: Path, name: str = "age.key") -> tuple[Path, str]:
    key_path = tmp_path / name
    proc = subprocess.run(
        ["age-keygen", "-o", str(key_path)],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=True,
    )
    combined = (proc.stdout + proc.stderr).decode("utf-8", errors="replace")
    match = re.search(r"(age1[0-9a-z]+)", combined)
    assert match is not None
    return key_path, match.group(1)


def _gen_ssh_keypair(tmp_path: Path, name: str = "id_ed25519", *, passphrase: str = "") -> tuple[Path, str]:
    key_path = tmp_path / name
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", passphrase, "-f", str(key_path)],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=True,
    )
    return key_path, public_key_fingerprint(derive_public_key(key_path))


def _init_bare(path: Path, *, object_format: str = "sha1", branch: str = "main") -> Path:
    path.mkdir(parents=True, exist_ok=True)
    cmd = ["init", "--bare", "-b", branch]
    if object_format != "sha1":
        cmd.append(f"--object-format={object_format}")
    git(path, *cmd)
    return path


def test_g01_g02_g03_g04_g05_extreme_git_topologies(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Cover G01 (linked worktree), G02 (bare repo), G03 (detached HEAD), G04 (empty tree), G05 (SHA-256)."""
    ssh_key, fp = _gen_ssh_keypair(tmp_path)
    age_key, age_pub = _gen_age_keypair(tmp_path)
    ots = FakeOtsBackend(confirmed=True)

    # G01: Linked worktree (`.git` is a regular file pointing to common_dir) + cross-worktree epull
    main_r = init_repo(tmp_path / "g01_main")
    rem = _init_bare(tmp_path / "g01_rem.git")
    (main_r / "a.txt").write_text("v1\n", encoding="utf-8")
    git(main_r, "add", "a.txt")
    git(main_r, "commit", "-m", "v1")
    write_config(
        main_r,
        signing_key=ssh_key,
        trusted_fingerprints=(fp,),
        age_identities=(age_key,),
        age_recipients=(age_pub,),
        work_branch="main",
        remote=rem,
        remote_branch="vault",
    )
    epush(WorkRepo.open(main_r), Config.from_repo(WorkRepo.open(main_r)), full=True)

    wt = tmp_path / "g01_wt"
    git(main_r, "worktree", "add", "-b", "side", str(wt))
    assert (wt / ".git").is_file()
    r_wt = WorkRepo.open(wt)
    assert r_wt.common_dir == (main_r / ".git").resolve()
    assert r_wt.is_self_url(str(wt))
    cfg_wt = Config.from_repo(r_wt)
    assert collect_status(wt).in_repo
    stamp(r_wt, cfg_wt, ots_backend=ots)
    assert len(stamp(r_wt, cfg_wt, update_only=True, ots_backend=ots).admitted) == 1
    # Running epull from linked worktree while `main` is checked out in main_r skips cleanly
    dev2 = init_repo(tmp_path / "g01_dev2")
    write_config(
        dev2,
        trusted_fingerprints=(fp,),
        age_identities=(age_key,),
        age_recipients=(age_pub,),
        work_branch="main",
        remote=rem,
        remote_branch="vault",
    )
    epull(WorkRepo.open(dev2), Config.from_repo(WorkRepo.open(dev2)), strict=True, ots_backend=ots)
    (dev2 / "a.txt").write_text("v2\n", encoding="utf-8")
    git(dev2, "add", "a.txt")
    git(dev2, "commit", "-m", "v2")
    epush(WorkRepo.open(dev2), Config.from_repo(WorkRepo.open(dev2)))
    res_wt = epull(r_wt, cfg_wt, strict=False, ots_backend=ots)
    assert res_wt.work_status == "branch_not_checked_out"

    # G02: Bare repository fails cleanly with ConfigError (exit 2) for mutating commands; status reports in_repo=False
    bare = _init_bare(tmp_path / "g02_bare.git")
    assert collect_status(bare).in_repo is False
    monkeypatch.chdir(bare)
    assert cli_main(["stamp", "--json"]) == 2
    err_payload = json.loads(capsys.readouterr().out)
    assert err_payload["ok"] is False and err_payload["error"]["type"] == "config_error"

    # G03: Detached HEAD can stamp/export/sync without creating bogus `refs/heads/HEAD`
    r_det = init_repo(tmp_path / "g03_det")
    rem_det = _init_bare(tmp_path / "g03_rem.git")
    (r_det / "f.txt").write_text("one\n", encoding="utf-8")
    git(r_det, "add", "f.txt")
    git(r_det, "commit", "-m", "one")
    c1 = git(r_det, "rev-parse", "HEAD")
    (r_det / "f.txt").write_text("two\n", encoding="utf-8")
    git(r_det, "add", "f.txt")
    git(r_det, "commit", "-m", "two")
    git(r_det, "checkout", "--detach", c1)
    write_config(
        r_det,
        signing_key=ssh_key,
        trusted_fingerprints=(fp,),
        age_identities=(age_key,),
        age_recipients=(age_pub,),
        work_branch="main",
        remote=rem_det,
        remote_branch="vault",
    )
    repo_det = WorkRepo.open(r_det)
    cfg_det = Config.from_repo(repo_det)
    stamp(repo_det, cfg_det, ots_backend=ots)
    upd_det = stamp(repo_det, cfg_det, update_only=True, ots_backend=ots)
    assert upd_det.admitted[0].commit_oid == c1
    epush(repo_det, cfg_det, full=True)
    assert epull(repo_det, cfg_det, strict=False, ots_backend=ots).work_status == "synced"
    assert repo_det.resolve_ref("refs/heads/HEAD") is None

    # G04: Empty-tree commit (0 files) full round-trip + standalone VERIFY.md parity
    r_empty = init_repo(tmp_path / "g04_empty")
    empty_tree = git(r_empty, "mktree", input_bytes=b"")
    c_empty = git(r_empty, "commit-tree", empty_tree, "-m", "empty root")
    git(r_empty, "update-ref", "refs/heads/main", c_empty)
    git(r_empty, "checkout", "-f", "main")
    write_config(r_empty, signing_key=ssh_key, trusted_fingerprints=(fp,))
    repo_e = WorkRepo.open(r_empty)
    cfg_e = Config.from_repo(repo_e)
    stamp(repo_e, cfg_e, ots_backend=ots)
    stamp(repo_e, cfg_e, update_only=True, ots_backend=ots)
    exp_e = tmp_path / "g04_exp"
    export_proof(repo_e, cfg_e, version=c_empty, dest=exp_e, ots_backend=ots)
    vr_e = verify_proof_dir(exp_e / "proof", work_dir=exp_e / "work", ots_backend=ots)
    assert vr_e.work_verified and vr_e.verified_files == 0
    assert run_verify_md_merkle_script(exp_e).returncode == 0

    # G05: SHA-256 repository full non-sync pipeline (stamp/status/search/publish/export/verify/fsck)
    r_256 = init_repo(tmp_path / "g05_sha256", object_format="sha256")
    pub_256 = _init_bare(tmp_path / "g05_pub.git", object_format="sha256", branch="proofs")
    (r_256 / "note.md").write_text("sha256 content\n", encoding="utf-8")
    git(r_256, "add", "note.md")
    git(r_256, "commit", "-m", "sha256 init")
    c256 = git(r_256, "rev-parse", "HEAD")
    assert len(c256) == 64
    write_config(
        r_256,
        signing_key=ssh_key,
        trusted_fingerprints=(fp,),
        publish_remote=pub_256,
        publish_branch="proofs",
    )
    repo_256 = WorkRepo.open(r_256)
    cfg_256 = Config.from_repo(repo_256)
    stamp(repo_256, cfg_256, ots_backend=ots)
    assert len(stamp(repo_256, cfg_256, update_only=True, ots_backend=ots).admitted) == 1
    assert len(collect_status(r_256).confirmed_items) == 1
    assert len(search_repo(repo_256, c256).entries) == 1
    publish_proofs(repo_256, cfg_256, publish_all=True, ots_backend=ots)
    exp_256 = tmp_path / "g05_exp"
    export_proof(repo_256, cfg_256, version=c256, dest=exp_256, ots_backend=ots)
    assert verify_proof_dir(exp_256 / "proof", work_dir=exp_256 / "work", ots_backend=ots).work_verified
    fsck_256 = run_fsck(repo_256, cfg_256, check_local=True, check_publish=True, offline=True)
    assert fsck_256.local is not None and fsck_256.local.object_format == "sha256"
    assert fsck_256.publish is not None and fsck_256.publish.proof_count == 1


def test_g06_g08_g10_g11_g13_tree_and_worktree_boundaries(tmp_path: Path) -> None:
    """Cover G06 (symlink/submodule), G08 (case collision), G10 (weird/invalid names), G11 (MERGE_HEAD), G13 (partial clone)."""
    ssh_key, fp = _gen_ssh_keypair(tmp_path)
    ots = FakeOtsBackend(confirmed=True)

    # G06: Symlink (120000) and submodule (160000) in Git trees are rejected fail-closed (via mktree for Windows parity)
    r_spec = init_repo(tmp_path / "g06_spec")
    blob_oid = git(r_spec, "hash-object", "-w", "--stdin", input_bytes=b"/etc/passwd")
    t_sym = git(r_spec, "mktree", "-z", input_bytes=f"120000 blob {blob_oid}\tlink.txt\x00".encode())
    with pytest.raises(VerificationError, match="symlink"):
        merkle_from_tree(WorkRepo.open(r_spec), t_sym)

    sub_commit = git(r_spec, "commit-tree", git(r_spec, "mktree", input_bytes=b""), "-m", "sub")
    t_sub = git(r_spec, "mktree", "-z", input_bytes=f"160000 commit {sub_commit}\tsubmod\x00".encode())
    with pytest.raises(VerificationError, match="submodule"):
        merkle_from_tree(WorkRepo.open(r_spec), t_sub)

    # G08: Case-folding path collision (`Notes.md` vs `notes.md`) rejected fail-closed
    b1 = git(r_spec, "hash-object", "-w", "--stdin", input_bytes=b"upper\n")
    b2 = git(r_spec, "hash-object", "-w", "--stdin", input_bytes=b"lower\n")
    t_case = git(
        r_spec,
        "mktree",
        "-z",
        input_bytes=f"100644 blob {b1}\tNotes.md\x00100644 blob {b2}\tnotes.md\x00".encode(),
    )
    with pytest.raises(VerificationError, match="case-folding"):
        merkle_from_tree(WorkRepo.open(r_spec), t_case)

    # G10: Cross-platform valid weird filenames succeed through export/verify/VERIFY.md; disallowed/non-UTF-8 fail closed
    t_bad_quote = git(r_spec, "mktree", "-z", input_bytes=f'100644 blob {b1}\tbad_"quote".txt\x00'.encode())
    with pytest.raises(VerificationError, match="disallowed"):
        merkle_from_tree(WorkRepo.open(r_spec), t_bad_quote)

    t_non_utf8 = git(r_spec, "mktree", "-z", input_bytes=f"100644 blob {b1}\t".encode() + b"bad_\xff.txt\x00")
    with pytest.raises(VerificationError, match="UTF-8"):
        merkle_from_tree(WorkRepo.open(r_spec), t_non_utf8)

    r_weird = init_repo(tmp_path / "g10_weird")
    for rel in ("folder with spaces/file 'single' (1) [a+b].txt", "emoji_note/café_测试.md"):
        p = r_weird / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(f"body {rel}\n", encoding="utf-8")
    git(r_weird, "add", "-A")
    git(r_weird, "commit", "-m", "weird names")
    c_weird = git(r_weird, "rev-parse", "HEAD")
    write_config(r_weird, signing_key=ssh_key, trusted_fingerprints=(fp,))
    repo_w = WorkRepo.open(r_weird)
    cfg_w = Config.from_repo(repo_w)
    stamp(repo_w, cfg_w, ots_backend=ots)
    stamp(repo_w, cfg_w, update_only=True, ots_backend=ots)
    exp_w = tmp_path / "g10_exp"
    export_proof(repo_w, cfg_w, version=c_weird, dest=exp_w, ots_backend=ots)
    vr_w = verify_proof_dir(exp_w / "proof", work_dir=exp_w / "work", ots_backend=ots)
    assert vr_w.work_verified and vr_w.verified_files == 2
    assert run_verify_md_merkle_script(exp_w).returncode == 0

    # G11: Active merge conflict (`MERGE_HEAD`) is treated as dirty worktree
    r_merge = init_repo(tmp_path / "g11_merge")
    (r_merge / "f.txt").write_text("base\n", encoding="utf-8")
    git(r_merge, "add", "f.txt")
    git(r_merge, "commit", "-m", "base")
    git(r_merge, "checkout", "-b", "side")
    (r_merge / "f.txt").write_text("side\n", encoding="utf-8")
    git(r_merge, "add", "f.txt")
    git(r_merge, "commit", "-m", "side")
    git(r_merge, "checkout", "main")
    (r_merge / "f.txt").write_text("main\n", encoding="utf-8")
    git(r_merge, "add", "f.txt")
    git(r_merge, "commit", "-m", "main")
    subprocess.run(["git", "merge", "side"], cwd=r_merge, capture_output=True, check=False)
    assert (r_merge / ".git" / "MERGE_HEAD").exists()
    assert WorkRepo.open(r_merge).is_worktree_clean() is False

    # G13: Partial clone missing local blobs fails closed without silently fetching
    src = init_repo(tmp_path / "g13_src")
    (src / "a.txt").write_text("partial\n", encoding="utf-8")
    git(src, "add", "a.txt")
    git(src, "commit", "-m", "init")
    git(src, "config", "uploadpack.allowFilter", "true")
    partial = tmp_path / "g13_partial"
    git(tmp_path, "clone", "--filter=blob:none", "--no-checkout", src.as_uri(), str(partial))
    git(partial, "remote", "set-url", "origin", str(tmp_path / "missing_remote.git"))
    with pytest.raises(FossilsError):
        merkle_from_tree(WorkRepo.open(partial), "HEAD^{tree}")


def test_h01_h02_hostile_global_gitconfig_and_signed_commits(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regression for H01/H02: hostile GIT_CONFIG_GLOBAL (showSignature, color, GBK, gpgSign, excludes, ff=false)."""
    ssh_key, fp = _gen_ssh_keypair(tmp_path)
    age_key, age_pub = _gen_age_keypair(tmp_path)
    ots = FakeOtsBackend(confirmed=True)

    rdir = init_repo(tmp_path / "h01_repo")
    rem = _init_bare(tmp_path / "h01_rem.git")
    pub = _init_bare(tmp_path / "h01_pub.git", branch="proofs")
    (rdir / "笔记.md").write_bytes(b"line1\nline2\n")
    git(rdir, "add", "笔记.md")
    # Create a genuinely SSH-signed Git commit so `log.showSignature=true` actually emits signature banners!
    git(
        rdir,
        "-c",
        "gpg.format=ssh",
        "-c",
        f"user.signingkey={ssh_key.as_posix()}",
        "commit",
        "-S",
        "-m",
        "中文主题 café",
    )
    git(rdir, "tag", "v1.0")
    c1 = git(rdir, "rev-parse", "HEAD")

    allowed = tmp_path / "allowed_signers"
    pub_line = ssh_key.with_suffix(".pub").read_text(encoding="utf-8").strip()
    allowed.write_text(f"author@example.com {pub_line}\n", encoding="utf-8")
    hostile_ignore = tmp_path / "hostile_gitignore"
    hostile_ignore.write_text("*.md\n*\n", encoding="utf-8")

    hostile_cfg = tmp_path / "hostile_gitconfig"
    hostile_cfg.write_text(
        "\n".join(
            [
                "[color]",
                "    ui = always",
                "    diff = always",
                "    status = always",
                "    decorate = always",
                "[core]",
                "    quotePath = true",
                "    autocrlf = true",
                "    eol = crlf",
                "    abbrev = 4",
                f"    excludesFile = {hostile_ignore.as_posix()}",
                "[log]",
                "    showSignature = true",
                "    decorate = full",
                "    date = relative",
                "[format]",
                "    pretty = oneline",
                "[diff]",
                "    noprefix = true",
                "[commit]",
                "    gpgSign = true",
                "[tag]",
                "    gpgSign = true",
                "[i18n]",
                "    logOutputEncoding = gbk",
                '[gpg "ssh"]',
                f"    allowedSignersFile = {allowed.as_posix()}",
                "[status]",
                "    showUntrackedFiles = no",
                "[merge]",
                "    ff = false",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    write_config(
        rdir,
        signing_key=ssh_key,
        trusted_fingerprints=(fp,),
        age_identities=(age_key,),
        age_recipients=(age_pub,),
        work_branch="main",
        remote=rem,
        remote_branch="vault",
        publish_remote=pub,
        publish_branch="proofs",
    )

    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(hostile_cfg))

    repo = WorkRepo.open(rdir)
    cfg = Config.from_repo(repo)

    # Signed commit metadata must be completely free of ANSI escapes, signature banners, and GBK corruption
    commits = repo.list_work_commits()
    assert len(commits) == 1
    assert commits[0].oid == c1
    assert commits[0].subject == "中文主题 café"
    assert "v1.0" in commits[0].tags
    assert "\x1b" not in commits[0].date_iso
    summaries = repo.commit_summaries([c1])
    assert c1 in summaries and summaries[c1].subject == "中文主题 café"
    iso = repo.commit_committer_iso(c1)
    assert re.match(r"\A\d{4}-\d{2}-\d{2}T", iso) and "\n" not in iso and "\x1b" not in iso

    # Full end-to-end lifecycle under hostile global config
    stamp(repo, cfg, ots_backend=ots)
    assert len(stamp(repo, cfg, update_only=True, ots_backend=ots).admitted) == 1
    epush(repo, cfg, full=True)
    publish_proofs(repo, cfg, publish_all=True, ots_backend=ots)
    exp_dir = tmp_path / "h01_exp"
    export_proof(repo, cfg, version=c1, dest=exp_dir, ots_backend=ots)
    assert verify_proof_dir(exp_dir / "proof", work_dir=exp_dir / "work", ots_backend=ots).work_verified
    assert collect_status(rdir).confirmed_items[0].commit is not None
    assert len(search_repo(repo, c1).entries) == 1
    fsck = run_fsck(repo, cfg, check_local=True, check_remote=True, check_publish=True, offline=True)
    assert fsck.local and fsck.remote and fsck.publish

    dev_b = init_repo(tmp_path / "h01_dev_b")
    write_config(
        dev_b,
        trusted_fingerprints=(fp,),
        age_identities=(age_key,),
        age_recipients=(age_pub,),
        work_branch="main",
        remote=rem,
        remote_branch="vault",
    )
    res_b = epull(WorkRepo.open(dev_b), Config.from_repo(WorkRepo.open(dev_b)), strict=True, ots_backend=ots)
    assert res_b.work_status == "checked_out" and res_b.records_status == "initialized"


def test_h03_hostile_git_hooks_do_not_break_epush_or_epull(tmp_path: Path) -> None:
    """Regression for H03: failing/noisy Git hooks never break sync or atomic ref updates."""
    age_key, age_pub = _gen_age_keypair(tmp_path)
    dev_a = init_repo(tmp_path / "h03_a")
    dev_b = init_repo(tmp_path / "h03_b")
    rem = _init_bare(tmp_path / "h03_rem.git")

    (dev_a / "x.txt").write_text("v1\n", encoding="utf-8")
    git(dev_a, "add", "x.txt")
    git(dev_a, "commit", "-m", "v1")
    write_config(dev_a, age_identities=(age_key,), age_recipients=(age_pub,), work_branch="main", remote=rem, remote_branch="vault")
    write_config(dev_b, age_identities=(age_key,), age_recipients=(age_pub,), work_branch="main", remote=rem, remote_branch="vault")

    for repo_path, hooks in (
        (dev_a, ("pre-push", "reference-transaction")),
        (dev_b, ("post-checkout", "post-merge", "reference-transaction")),
    ):
        git(repo_path, "config", "core.hooksPath", ".git/hooks")
        for hook_name in hooks:
            hp = repo_path / ".git" / "hooks" / hook_name
            hp.write_text("#!/bin/sh\necho 'HOOK GARBAGE'\nexit 1\n", encoding="utf-8")
            hp.chmod(0o755)

    ra = WorkRepo.open(dev_a)
    epush(ra, Config.from_repo(ra), full=True)
    rb = WorkRepo.open(dev_b)
    assert epull(rb, Config.from_repo(rb), strict=True).work_status == "checked_out"

    (dev_a / "x.txt").write_text("v2\n", encoding="utf-8")
    git(dev_a, "add", "x.txt")
    git(dev_a, "-c", f"core.hooksPath={os.devnull}", "commit", "--no-verify", "-m", "v2")
    epush(ra, Config.from_repo(ra))
    assert epull(rb, Config.from_repo(rb), strict=True).work_status == "fast_forwarded"
    assert (dev_b / "x.txt").read_text(encoding="utf-8") == "v2\n"


def test_h05_h06_harsh_locale_and_headless_passphrase_key(tmp_path: Path) -> None:
    """Cover H05 (LANG=C with non-ASCII output) and H06 (passphrase SSH key fails fast without TTY)."""
    rdir = init_repo(tmp_path / "h05_h06")
    (rdir / "笔记.md").write_text("中文内容\n", encoding="utf-8")
    git(rdir, "add", "笔记.md")
    git(rdir, "commit", "-m", "中文主题 café")
    enc_key, enc_fp = _gen_ssh_keypair(tmp_path, name="id_ed25519_enc", passphrase="secret-passphrase")
    write_config(rdir, signing_key=enc_key, trusted_fingerprints=(enc_fp,))

    env = dict(os.environ)
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[2] / "src")
    env["LANG"] = "C"
    env["LC_ALL"] = "C"

    # H05: status (text & JSON) survives LANG=C / LC_ALL=C without UnicodeEncodeError
    p_status = subprocess.run(
        [sys.executable, "-m", "fossils", "status", "--json"],
        cwd=rdir,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=15,
        check=False,
    )
    assert p_status.returncode == 0
    assert json.loads(p_status.stdout.decode("utf-8"))["ok"] is True

    # H06: Headless `stamp --json` with passphrase-protected key fails fast (never hangs) with valid JSON error
    p_stamp = subprocess.run(
        [sys.executable, "-m", "fossils", "stamp", "--json"],
        cwd=rdir,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=15,
        check=False,
    )
    assert p_stamp.returncode != 0
    payload = json.loads(p_stamp.stdout.decode("utf-8"))
    assert payload["ok"] is False and payload["error"]["message"]


def test_h05_non_ascii_repo_key_and_branch_paths_roundtrip(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cover non-ASCII repo dirs, key dirs, remote dirs, branch names, and work files under GBK log config."""
    key_dir = tmp_path / "张三的密钥 目录"
    key_dir.mkdir()
    ssh_key, fp = _gen_ssh_keypair(key_dir, name="签名 私钥")
    age_key, age_pub = _gen_age_keypair(key_dir, name="加密 密钥.age")
    ots = FakeOtsBackend(confirmed=True)

    dev_a = tmp_path / "我的小说 仓库A"
    dev_a.mkdir()
    git(dev_a, "init", "-b", "主线-创作")
    git(dev_a, "config", "core.autocrlf", "false")
    git(dev_a, "config", "user.name", "张三")
    git(dev_a, "config", "user.email", "zhangsan@example.com")

    dev_b = tmp_path / "我的小说 仓库B"
    dev_b.mkdir()
    git(dev_b, "init", "-b", "主线-创作")
    git(dev_b, "config", "core.autocrlf", "false")
    git(dev_b, "config", "user.name", "李四")
    git(dev_b, "config", "user.email", "lisi@example.com")

    rem = _init_bare(tmp_path / "加密 远端.git", branch="加密-同步")
    pub = _init_bare(tmp_path / "公开 证明.git", branch="公开-存证")

    (dev_a / "卷一").mkdir()
    (dev_a / "卷一" / "第一章 café.md").write_text("第一版正文\n", encoding="utf-8")
    git(dev_a, "add", "-A")
    git(dev_a, "commit", "-m", "初稿：第一章 café")
    c1 = git(dev_a, "rev-parse", "HEAD")

    write_config(
        dev_a,
        signing_key=ssh_key,
        trusted_fingerprints=(fp,),
        age_identities=(age_key,),
        age_recipients=(age_pub,),
        work_branch="主线-创作",
        remote=rem,
        remote_branch="加密-同步",
        publish_remote=pub,
        publish_branch="公开-存证",
    )
    write_config(
        dev_b,
        trusted_fingerprints=(fp,),
        age_identities=(age_key,),
        age_recipients=(age_pub,),
        work_branch="主线-创作",
        remote=rem,
        remote_branch="加密-同步",
    )

    gbk_cfg = tmp_path / "gbk_gitconfig"
    gbk_cfg.write_text("[i18n]\n    logOutputEncoding = gbk\n[core]\n    quotePath = true\n", encoding="utf-8")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(gbk_cfg))

    ra = WorkRepo.open(dev_a)
    ca = Config.from_repo(ra)
    stamp(ra, ca, ots_backend=ots)
    assert len(stamp(ra, ca, update_only=True, ots_backend=ots).admitted) == 1
    assert epush(ra, ca, full=True).mode == "full"

    (dev_a / "卷一" / "第一章 café.md").write_text("第二版正文\n", encoding="utf-8")
    git(dev_a, "add", "-A")
    git(dev_a, "commit", "-m", "修订：第二版")
    assert epush(ra, ca).mode == "delta"

    rb = WorkRepo.open(dev_b)
    res_b = epull(rb, Config.from_repo(rb), strict=True, ots_backend=ots)
    assert res_b.work_status == "checked_out" and res_b.records_status == "initialized"
    assert (dev_b / "卷一" / "第一章 café.md").read_text(encoding="utf-8") == "第二版正文\n"

    publish_proofs(ra, ca, publish_all=True, ots_backend=ots)
    exp_dir = tmp_path / "导出 证据包"
    export_proof(ra, ca, version=c1, dest=exp_dir, ots_backend=ots)
    assert verify_proof_dir(exp_dir / "proof", work_dir=exp_dir / "work", ots_backend=ots).work_verified
    assert run_verify_md_merkle_script(exp_dir).returncode == 0
    assert collect_status(dev_a).confirmed_items[0].commit is not None
    assert collect_status(dev_a).confirmed_items[0].commit.subject == "初稿：第一章 café"
    assert run_fsck(ra, ca, check_local=True, check_remote=True, check_publish=True, offline=True).remote is not None

