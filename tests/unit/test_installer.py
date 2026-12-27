"""Offline behavioral regression tests for `install/install.sh` and `install/install.ps1`."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[2]
_INSTALL_SH = _REPO_ROOT / "install" / "install.sh"
_INSTALL_PS1 = _REPO_ROOT / "install" / "install.ps1"


def _mk_posix_bin(directory: Path, name: str, body: str) -> Path:
    path = directory / name
    path.write_text("#!/bin/sh\n" + body, encoding="utf-8")
    path.chmod(0o755)
    return path


def _posix_env(bin_dir: Path, home: Path, extra_tmp: Path | None = None) -> dict[str, str]:
    sysbin = home / "sysbin"
    sysbin.mkdir(parents=True, exist_ok=True)
    for util in ("awk", "sed", "dirname", "basename", "cat", "sh", "chmod", "mktemp", "rm"):
        src = shutil.which(util)
        if src and not (sysbin / util).exists():
            os.symlink(src, sysbin / util)
    env = {"PATH": f"{bin_dir}:{sysbin}", "HOME": str(home)}
    if extra_tmp is not None:
        env["TMPDIR"] = str(extra_tmp)
    return env


def _run_install_sh(env: dict[str, str], *, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    shell = shutil.which("dash") or shutil.which("sh")
    assert shell is not None
    return subprocess.run(
        [shell, str(_INSTALL_SH)],
        env=env,
        cwd=cwd,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        start_new_session=True,
        check=False,
    )


def _add_ok_git_and_ssh(bin_dir: Path) -> None:
    _mk_posix_bin(bin_dir, "git", 'echo "git version 2.43.0"\n')
    _mk_posix_bin(
        bin_dir,
        "ssh-keygen",
        'if [ "$1" != "-?" ]; then echo "unexpected arg: $1"; exit 1; fi\n'
        'echo "ssh-keygen -Y sign"\necho "ssh-keygen -Y verify"\nexit 1\n',
    )


@pytest.mark.skipif(os.name != "posix", reason="POSIX shell installer tests")
def test_install_sh_syntax_prereqs_glob_and_download_guards(tmp_path: Path) -> None:
    import fcntl
    import pty
    import select
    import termios

    shell = shutil.which("dash") or shutil.which("sh")
    assert shell is not None
    assert subprocess.run([shell, "-n", str(_INSTALL_SH)], check=False).returncode == 0

    # 1. Missing git fails closed.
    b1, h1 = tmp_path / "b1", tmp_path / "h1"
    b1.mkdir()
    h1.mkdir()
    _mk_posix_bin(b1, "ssh-keygen", 'echo "ssh-keygen -Y sign"; echo "ssh-keygen -Y verify"; exit 1\n')
    r = _run_install_sh(_posix_env(b1, h1))
    assert r.returncode == 1 and "[!!] Git not found" in r.stdout

    # 2. Old ssh-keygen (<8.1) fails closed.
    b2, h2 = tmp_path / "b2", tmp_path / "h2"
    b2.mkdir()
    h2.mkdir()
    _mk_posix_bin(b2, "git", 'echo "git version 2.43.0"\n')
    _mk_posix_bin(b2, "ssh-keygen", 'echo "usage: ssh-keygen [-q]"; exit 1\n')
    r = _run_install_sh(_posix_env(b2, h2))
    assert r.returncode == 1 and "OpenSSH too old" in r.stdout

    # 3. Broken existing uv fails closed instead of matching non-empty error output.
    b3, h3 = tmp_path / "b3", tmp_path / "h3"
    b3.mkdir()
    h3.mkdir()
    _add_ok_git_and_ssh(b3)
    _mk_posix_bin(b3, "uv", 'echo "uv crashed" >&2; exit 1\n')
    r = _run_install_sh(_posix_env(b3, h3))
    assert r.returncode == 1 and "failed to run `--version`" in r.stdout

    # 4. Non-interactive shell without uv refuses to download.
    b4, h4 = tmp_path / "b4", tmp_path / "h4"
    b4.mkdir()
    h4.mkdir()
    _add_ok_git_and_ssh(b4)
    r = _run_install_sh(_posix_env(b4, h4))
    assert r.returncode == 1 and "Non-interactive shell detected" in r.stderr

    # 5. Interrupted curl download does not execute partial script and cleans temp file.
    tmp_dl = tmp_path / "tmp_dl"
    tmp_dl.mkdir()
    pwned = tmp_path / "pwned"
    _mk_posix_bin(
        b4,
        "curl",
        f'out=""\nwhile [ $# -gt 0 ]; do\n'
        f'  if [ "$1" = "--output" ]; then out="$2"; shift 2; continue; fi\n'
        f'  shift\ndone\n'
        f'printf \'echo PWNED > "%s"\\n\' "{pwned}" > "$out"\nexit 18\n',
    )
    master, slave = pty.openpty()
    script_bytes = _INSTALL_SH.read_bytes()

    def _attach() -> None:
        os.setsid()
        fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

    proc = subprocess.Popen(
        [shell],
        env=_posix_env(b4, h4, extra_tmp=tmp_dl),
        stdin=subprocess.PIPE,
        stdout=slave,
        stderr=slave,
        preexec_fn=_attach,
    )
    os.close(slave)
    assert proc.stdin is not None
    proc.stdin.write(script_bytes)
    proc.stdin.close()
    chunks: list[str] = []
    sent = False
    while True:
        rlist, _, _ = select.select([master], [], [], 2.0)
        if rlist:
            try:
                data = os.read(master, 4096)
            except OSError:
                break
            if not data:
                break
            chunks.append(data.decode("utf-8", errors="replace"))
            if not sent and "[y/N]" in "".join(chunks):
                os.write(master, b"y\n")
                sent = True
        elif proc.poll() is not None:
            break
    os.close(master)
    assert proc.wait(timeout=5) == 1
    assert "failed to download" in "".join(chunks)
    assert not pwned.exists()
    assert list(tmp_dl.iterdir()) == []


@pytest.mark.skipif(os.name != "posix", reason="POSIX shell installer tests")
def test_install_sh_idempotency_conflicts_symlinks_and_fresh_install(tmp_path: Path) -> None:
    # 1. `uv tool list --show-paths` failure fails closed (never treated as uninstalled).
    b1, h1, tb1 = tmp_path / "b1", tmp_path / "h1", tmp_path / "tb1"
    for d in (b1, h1, tb1):
        d.mkdir()
    _add_ok_git_and_ssh(b1)
    _mk_posix_bin(
        b1,
        "uv",
        f'case "$*" in\n'
        f'  "--version") echo "uv 0.13.15" ;;\n'
        f'  "tool dir --bin --color never") echo "{tb1}" ;;\n'
        f'  "tool list --show-paths --color never") echo "corrupt state" >&2; exit 2 ;;\n'
        f'  *) exit 9 ;;\nesac\n',
    )
    r = _run_install_sh(_posix_env(b1, h1))
    assert r.returncode == 1 and "failed to query installed uv tools" in r.stderr

    # 2. External conflicting `fossils` is reported and NEVER executed.
    b2, h2, tb2 = tmp_path / "b2", tmp_path / "h2", tmp_path / "tb2"
    for d in (b2, h2, tb2):
        d.mkdir()
    _add_ok_git_and_ssh(b2)
    conflict_ran = tmp_path / "conflict_ran"
    _mk_posix_bin(b2, "fossils", f'echo RAN > "{conflict_ran}"; echo "fossils 0.6.4"\n')
    _mk_posix_bin(
        b2,
        "uv",
        f'case "$*" in\n'
        f'  "--version") echo "uv 0.13.15" ;;\n'
        f'  "tool dir --bin --color never") echo "{tb2}" ;;\n'
        f'  "tool list --show-paths --color never") exit 0 ;;\n'
        f'  *) exit 9 ;;\nesac\n',
    )
    r = _run_install_sh(_posix_env(b2, h2))
    assert r.returncode == 1 and "not managed by this uv installation" in r.stderr
    assert not conflict_ran.exists()

    # 3. UV_TOOL_BIN_DIR drift: uv recorded /old/fossils while tool dir --bin points to /other/fossils
    #    holding an unrelated executable -> MUST fail closed and NEVER execute /other/fossils!
    b3, h3, old_bin, other_bin = (
        tmp_path / "b3",
        tmp_path / "h3",
        tmp_path / "old bin",
        tmp_path / "other bin",
    )
    for d in (b3, h3, old_bin, other_bin):
        d.mkdir()
    _add_ok_git_and_ssh(b3)
    other_ran = tmp_path / "other_ran"
    _mk_posix_bin(other_bin, "fossils", f'echo RAN > "{other_ran}"; echo "other 1.2"\n')
    _mk_posix_bin(
        b3,
        "uv",
        f'case "$*" in\n'
        f'  "--version") echo "uv 0.13.15" ;;\n'
        f'  "tool dir --bin --color never") echo "{other_bin}" ;;\n'
        f'  "tool list --show-paths --color never") printf "fossils v0.6.5 (/tools/fossils)\\n- fossils ({old_bin}/fossils)\\n" ;;\n'
        f'  *) exit 9 ;;\nesac\n',
    )
    r = _run_install_sh(_posix_env(b3, h3))
    assert r.returncode == 1 and "different location than `uv tool dir --bin`" in r.stderr
    assert not other_ran.exists()

    # 4. Existing uv install: missing entrypoint -> fail with reinstall hint;
    #    shadowing executable -> fail without running it;
    #    symlink to the real entrypoint -> accepted as the same file!
    b4, h4, tb4, alias_dir, shadow_dir, cwd_glob = (
        tmp_path / "b4",
        tmp_path / "home with spaces",
        tmp_path / "tool bin with spaces",
        tmp_path / "alias_dir",
        tmp_path / "shadow_dir",
        tmp_path / "cwd_glob",
    )
    for d in (b4, h4, tb4, alias_dir, shadow_dir, cwd_glob):
        d.mkdir()
    (cwd_glob / "-l").write_text("glob trap", encoding="utf-8")
    _add_ok_git_and_ssh(b4)
    _mk_posix_bin(
        b4,
        "uv",
        f'case "$*" in\n'
        f'  "--version") echo "uv 0.13.15" ;;\n'
        f'  "tool dir --bin --color never") echo "{tb4}" ;;\n'
        f'  "tool list --show-paths --color never") printf "fossils v0.6.5 (/tools/fossils)\\n- fossils ({tb4}/fossils)\\n" ;;\n'
        f'  *) exit 9 ;;\nesac\n',
    )
    r_missing = _run_install_sh(_posix_env(b4, h4), cwd=cwd_glob)
    assert r_missing.returncode == 1 and "--reinstall" in r_missing.stderr

    real_fossils = _mk_posix_bin(tb4, "fossils", 'echo "fossils 0.6.5"\n')
    shadow_ran = tmp_path / "shadow_ran"
    _mk_posix_bin(shadow_dir, "fossils", f'echo RAN > "{shadow_ran}"\n')
    env_shadow = _posix_env(b4, h4)
    env_shadow["PATH"] = f"{shadow_dir}:{tb4}:{env_shadow['PATH']}"
    r_shadow = _run_install_sh(env_shadow, cwd=cwd_glob)
    assert r_shadow.returncode == 1 and "resolves to a different location" in r_shadow.stderr
    assert not shadow_ran.exists()

    os.symlink(real_fossils, alias_dir / "fossils")
    env_symlink = _posix_env(b4, h4)
    env_symlink["PATH"] = f"{alias_dir}:{env_symlink['PATH']}"
    r_symlink = _run_install_sh(env_symlink, cwd=cwd_glob)
    assert r_symlink.returncode == 0, (r_symlink.stdout, r_symlink.stderr)
    assert "already installed via uv" in r_symlink.stdout

    # 5. Fresh install with spaces in HOME & toolbin (not yet in PATH -> asks to reopen terminal).
    b5, h5, tb5 = tmp_path / "b5", tmp_path / "fresh home", tmp_path / "fresh tool bin"
    for d in (b5, h5, tb5):
        d.mkdir()
    _add_ok_git_and_ssh(b5)
    _mk_posix_bin(
        b5,
        "uv",
        f'case "$*" in\n'
        f'  "--version") echo "uv 0.13.15" ;;\n'
        f'  "tool dir --bin --color never") echo "{tb5}" ;;\n'
        f'  "tool list --show-paths --color never") exit 0 ;;\n'
        f'  "tool install --python 3.12 --managed-python fossils")\n'
        f'    printf \'#!/bin/sh\\necho "fossils 0.6.5"\\n\' > "{tb5}/fossils"\n'
        f'    chmod +x "{tb5}/fossils" ;;\n'
        f'  "tool update-shell") exit 0 ;;\n'
        f'  *) exit 9 ;;\nesac\n',
    )
    r_fresh = _run_install_sh(_posix_env(b5, h5))
    assert r_fresh.returncode == 0, (r_fresh.stdout, r_fresh.stderr)
    assert "[OK] fossils 0.6.5" in r_fresh.stdout
    assert "Open a new terminal and run:" in r_fresh.stdout

    # 6. SIGTERM during execution exits 143 immediately and does NOT proceed to install.
    import signal

    b6, h6, tb6 = tmp_path / "b6", tmp_path / "h6", tmp_path / "tb6"
    for d in (b6, h6, tb6):
        d.mkdir()
    _add_ok_git_and_ssh(b6)
    install_called = tmp_path / "sigterm_installed"
    pid_file = tmp_path / "installer.pid"
    _mk_posix_bin(
        b6,
        "uv",
        f'case "$*" in\n'
        f'  "--version")\n'
        f'    kill -TERM "$(cat "{pid_file}")"\n'
        f'    echo "uv 0.13.15" ;;\n'
        f'  "tool dir --bin --color never") echo "{tb6}" ;;\n'
        f'  "tool list --show-paths --color never") exit 0 ;;\n'
        f'  "tool install"*)\n'
        f'    echo INSTALLED > "{install_called}"\n'
        f'    exit 0 ;;\n'
        f'  *) exit 9 ;;\nesac\n',
    )
    shell = shutil.which("dash") or shutil.which("sh")
    assert shell is not None
    r_term = subprocess.run(
        [shell, "-c", f'echo $$ > "{pid_file}"; exec "{shell}" "{_INSTALL_SH}"'],
        env=_posix_env(b6, h6),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        start_new_session=True,
        check=False,
    )
    assert r_term.returncode == 128 + signal.SIGTERM, (r_term.returncode, r_term.stdout, r_term.stderr)
    assert not install_called.exists()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows PowerShell installer tests")
def test_install_ps1_ast_and_core_paths(tmp_path: Path) -> None:
    ps = shutil.which("powershell.exe") or shutil.which("pwsh")
    if ps is None:
        pytest.skip("PowerShell not available")

    # 1. Official PowerShell AST syntax check.
    ast_cmd = (
        f'$e=$null; [void][System.Management.Automation.Language.Parser]::ParseFile('
        f'"{_INSTALL_PS1}", [ref]$null, [ref]$e); '
        f'if ($e.Count -gt 0) {{ $e | Out-String; exit 1 }}'
    )
    ast_res = subprocess.run(
        [ps, "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ast_cmd],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
    )
    assert ast_res.returncode == 0, ast_res.stdout + ast_res.stderr

    # 2. `irm | iex` simulation on missing git must NOT kill host PowerShell process.
    empty_bin = tmp_path / "empty_bin"
    empty_bin.mkdir()
    env_missing = os.environ.copy()
    env_missing["PATH"] = str(empty_bin)
    iex_res = subprocess.run(
        [
            ps,
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            f'$code = Get-Content -Raw -LiteralPath "{_INSTALL_PS1}"; '
            f"Invoke-Expression $code; "
            f'Write-Host "HOST_SURVIVED:$LASTEXITCODE"',
        ],
        env=env_missing,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
    )
    assert "HOST_SURVIVED:1" in iex_res.stdout, iex_res.stdout + iex_res.stderr

    # 3. `UV_TOOL_BIN_DIR` drift and `uv tool list --show-paths` failure fail closed.
    bin_dir = tmp_path / "bin"
    old_bin = tmp_path / "old bin"
    other_bin = tmp_path / "other bin"
    for d in (bin_dir, old_bin, other_bin):
        d.mkdir()

    (bin_dir / "git.cmd").write_text("@echo off\necho git version 2.43.0\n", encoding="utf-8")
    (bin_dir / "ssh-keygen.cmd").write_text(
        "@echo off\necho ssh-keygen -Y sign\necho ssh-keygen -Y verify\nexit /b 1\n",
        encoding="utf-8",
    )
    (other_bin / "fossils.exe").write_text("not-a-real-pe", encoding="utf-8")
    (bin_dir / "uv.cmd").write_text(
        "@echo off\n"
        'if "%1"=="--version" goto ver\n'
        'if "%1 %2 %3 %4 %5"=="tool dir --bin --color never" goto bindir\n'
        'if "%1 %2 %3 %4 %5"=="tool list --show-paths --color never" goto list\n'
        "exit /b 9\n"
        ":ver\n"
        "echo warning on stderr >&2\n"
        "echo uv 0.13.15\n"
        "exit /b 0\n"
        ":bindir\n"
        "echo warning on stderr >&2\n"
        f"echo {other_bin}\n"
        "exit /b 0\n"
        ":list\n"
        "echo warning on stderr >&2\n"
        "echo fossils v0.6.5 (C:\\tools\\fossils)\n"
        f"echo - fossils.exe ({old_bin}\\fossils.exe)\n"
        "exit /b 0\n",
        encoding="utf-8",
    )
    env_drift = os.environ.copy()
    env_drift["PATH"] = str(bin_dir)
    drift_res = subprocess.run(
        [ps, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(_INSTALL_PS1)],
        env=env_drift,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
    )
    assert drift_res.returncode == 1
    assert "different location" in drift_res.stdout

    (bin_dir / "uv.cmd").write_text(
        "@echo off\n"
        'if "%1"=="--version" (echo uv 0.13.15 & exit /b 0)\n'
        f'if "%1 %2 %3 %4 %5"=="tool dir --bin --color never" (echo {other_bin} & exit /b 0)\n'
        'if "%1 %2 %3 %4 %5"=="tool list --show-paths --color never" (echo broken >&2 & exit /b 2)\n'
        "exit /b 9\n",
        encoding="utf-8",
    )
    list_fail = subprocess.run(
        [ps, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(_INSTALL_PS1)],
        env=env_drift,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
    )
    assert list_fail.returncode == 1
    assert "failed to query installed uv tools" in list_fail.stdout
