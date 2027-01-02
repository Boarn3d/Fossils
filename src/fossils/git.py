"""Git repository capability hierarchy (`Repo` / `WorkRepo`), Git plumbing, and errors."""

from __future__ import annotations

import contextlib
import contextvars
import errno
import hashlib
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO
from urllib.parse import unquote, urlsplit
from urllib.request import url2pathname

try:
    import fcntl

    def _lock_file(handle: IO[bytes]) -> None:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)

    def _unlock_file(handle: IO[bytes]) -> None:
        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
except ImportError:
    import msvcrt

    def _lock_file(handle: IO[bytes]) -> None:
        while True:
            handle.seek(0)
            try:
                msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
                return
            except OSError as exc:
                if exc.errno != errno.EDEADLK:
                    raise

    def _unlock_file(handle: IO[bytes]) -> None:
        handle.seek(0)
        msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)


def _remove_readonly(func: Callable[[str], object], path: str, exc: BaseException) -> None:
    if isinstance(exc, PermissionError):
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
        func(path)
        return
    raise exc


def rmtree_force(path: Path, *, ignore_errors: bool = False) -> None:
    """Remove a directory tree, clearing read-only attributes (e.g. Git packfiles on Windows)."""
    if not path.exists() and not path.is_symlink():
        return
    try:
        if sys.version_info >= (3, 12):
            shutil.rmtree(path, onexc=_remove_readonly)
        else:
            shutil.rmtree(
                path,
                onerror=lambda func, target, exc_info: _remove_readonly(
                    func, target, exc_info[1]
                ),
            )
    except OSError:
        if not ignore_errors:
            raise


@contextlib.contextmanager
def temp_dir(*, prefix: str = "tmp", dir: Path | None = None) -> Iterator[Path]:
    """Create a temporary directory and remove it cleanly even with read-only files inside."""
    created = Path(tempfile.mkdtemp(prefix=prefix, dir=dir))
    try:
        yield created
    finally:
        rmtree_force(created, ignore_errors=True)


def non_interactive_popen_kwargs() -> dict[str, object]:
    """Return `subprocess` kwargs that detach a child process from the controlling terminal."""
    if hasattr(subprocess, "CREATE_NO_WINDOW"):
        return {
            "creationflags": subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW,
        }
    return {"start_new_session": True}

_CHUNK_SIZE = 65536
_HASH_OBJECT_BATCH_SIZE = 256
_OID_RE = re.compile(r"\A(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\Z")
_URL_CRED_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)[^\s/]*@")
_ISOLATED_GIT_ENV_KEYS = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_NAMESPACE",
)
_PUSH_CONFLICT_TOKENS = ("[rejected]", "non-fast-forward", "fetch first", "stale info")
_NO_AUTO_MAINTENANCE_ARGS = ("-c", "gc.auto=0", "-c", "maintenance.auto=false")
_ISOLATED_GIT_CONFIG_ARGS = (
    "-c",
    "color.ui=never",
    "-c",
    "log.showSignature=false",
    "-c",
    "i18n.logOutputEncoding=utf-8",
    "-c",
    "core.quotePath=false",
    "-c",
    "commit.gpgSign=false",
    "-c",
    "tag.gpgSign=false",
    "-c",
    "push.gpgSign=false",
    "-c",
    f"core.hooksPath={os.devnull}",
)
_DEFAULT_PORTS = {"http": 80, "https": 443, "ssh": 22, "git": 9418}
_SSH_KEY: contextvars.ContextVar[Path | None] = contextvars.ContextVar(
    "fossils_ssh_key", default=None
)


class FossilsError(Exception):
    """Base error with stable CLI exit code."""

    exit_code: int = 1


class ConfigError(FossilsError):
    """Invalid repository configuration or CLI usage."""

    exit_code: int = 2


class VerificationError(FossilsError):
    """Cryptographic, digest, format, or trust verification failure."""

    exit_code: int = 3


class ConflictError(FossilsError):
    """Divergence, concurrent ref/remote update, or dirty worktree conflict."""

    exit_code: int = 4


@dataclass(frozen=True)
class TreeEntry:
    """Single entry parsed from `git ls-tree`."""

    mode: str
    obj_type: str
    oid: str
    path: bytes


@dataclass(frozen=True)
class CommitSummary:
    """Read-only summary of a Git commit for status alignment and offline search."""

    oid: str
    tree_oid: str
    date_iso: str
    tags: tuple[str, ...]
    subject: str

    @property
    def short_oid(self) -> str:
        return self.oid[:8]


_COMMIT_LOG_FORMAT = "%H%x1f%T%x1f%cI%x1f%D%x1f%s"


def _sanitize_subject(text: str) -> str:
    return "".join(" " if ord(ch) < 32 or ord(ch) == 127 else ch for ch in text).strip()


def _parse_commit_summaries(data: bytes) -> list[CommitSummary]:
    entries: list[CommitSummary] = []
    for record in data.split(b"\x00"):
        if not record:
            continue
        parts = record.split(b"\x1f", 4)
        if len(parts) != 5:
            continue
        oid = parts[0].decode("ascii", errors="replace").strip()
        tree_oid = parts[1].decode("ascii", errors="replace").strip()
        date_iso = parts[2].decode("ascii", errors="replace").strip()
        deco = parts[3].decode("utf-8", errors="replace").strip()
        subject = _sanitize_subject(parts[4].decode("utf-8", errors="replace"))
        tags: list[str] = []
        if deco:
            for item in deco.split(", "):
                if item.startswith("tag: "):
                    tags.append(item[5:])
        entries.append(
            CommitSummary(
                oid=oid,
                tree_oid=tree_oid,
                date_iso=date_iso,
                tags=tuple(tags),
                subject=subject,
            )
        )
    return entries


def redact_url(text: str) -> str:
    """Mask embedded credentials (`scheme://userinfo@`) in URLs or error messages."""
    return _URL_CRED_RE.sub(r"\1***@", text)


def _git_env(env: dict[str, str] | None) -> dict[str, str]:
    child_env = os.environ.copy() if env is None else env.copy()
    for key in _ISOLATED_GIT_ENV_KEYS:
        child_env.pop(key, None)
    if "LC_ALL" in child_env:
        child_env.setdefault("LC_CTYPE", child_env["LC_ALL"])
        child_env.pop("LC_ALL", None)
    child_env["LC_MESSAGES"] = "C"
    child_env["LANGUAGE"] = "C"
    child_env["GIT_TERMINAL_PROMPT"] = "0"
    child_env["GIT_NO_REPLACE_OBJECTS"] = "1"
    ssh_key = _SSH_KEY.get()
    if ssh_key is not None:
        child_env["GIT_SSH_VARIANT"] = "ssh"
        child_env["GIT_SSH_COMMAND"] = (
            f"ssh -i {shlex.quote(ssh_key.as_posix())} -o IdentitiesOnly=yes -o BatchMode=yes"
        )
    return child_env


def _run_git(
    args: Sequence[str],
    *,
    cwd: Path | None = None,
    input_bytes: bytes | None = None,
    env: dict[str, str] | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[bytes]:
    """Execute a git command with isolated env, non-interactive stdin, and raw byte output."""
    try:
        proc = subprocess.run(
            ["git", *_ISOLATED_GIT_CONFIG_ARGS, *args],
            cwd=cwd,
            input=input_bytes,
            stdin=None if input_bytes is not None else subprocess.DEVNULL,
            env=_git_env(env),
            capture_output=True,
            check=False,
        )
    except FileNotFoundError as exc:
        raise FossilsError("git executable not found in PATH") from exc

    if check and proc.returncode != 0:
        stderr = proc.stderr.decode("utf-8", errors="replace").strip()
        raise FossilsError(
            redact_url(f"git {' '.join(args)} failed (exit {proc.returncode}): {stderr}")
        )
    return proc


def _validate_oid(oid: str, label: str) -> bytes:
    if not _OID_RE.fullmatch(oid):
        raise FossilsError(f"invalid {label} OID: {oid!r}")
    return oid.encode("ascii")


def _require_safe_arg(
    value: str,
    label: str,
    *,
    allow_dash: bool = False,
    forbid_colon: bool = False,
    error_cls: type[FossilsError] = FossilsError,
    redact: bool = False,
) -> str:
    bad = ("\x00", "\n", "\r", ":") if forbid_colon else ("\x00", "\n", "\r")
    if not value or (not allow_dash and value.startswith("-")) or any(ch in value for ch in bad):
        shown = redact_url(value) if redact else value
        raise error_cls(f"invalid {label}: {shown!r}")
    return value


def _validate_remote_url(url: str) -> str:
    return _require_safe_arg(url, "remote URL", error_cls=ConfigError, redact=True)


def is_local_path(target: str) -> bool:
    """Return True if a Git target string is a local filesystem path rather than a URL or SCP spec."""
    if "://" in target:
        return False
    if (
        len(target) >= 2
        and target[0].isalpha()
        and target[1] == ":"
        and (len(target) == 2 or target[2] in "/\\")
    ) or target.startswith("\\\\"):
        return True
    return ":" not in target.split("/", 1)[0]


def _strip_git_suffix(path: str) -> str:
    path = path.rstrip("/\\")
    if path.endswith(("/.git", "\\.git")):
        return path[: -len("/.git")]
    if path.endswith(".git"):
        return path[: -len(".git")]
    return path


def _parse_network_url(url: str) -> tuple[str, int | None, str]:
    """Parse network URL (`scheme://...` or SCP `host:path`) into `(host, port, path)`."""
    text = url.strip()
    if "://" not in text:
        head = text.split("/", 1)[0]
        after_user = head.rsplit("@", 1)[-1]
        if after_user.startswith("["):
            if "]:" not in head:
                raise ConfigError(f"invalid URL: {redact_url(url)!r}")
            text = "ssh://" + text.replace("]:", "]/", 1)
        else:
            text = "ssh://" + text.replace(":", "/", 1)
    try:
        parsed = urlsplit(text)
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").lower().rstrip(".")
        raw_port = parsed.port
    except ValueError as exc:
        raise ConfigError(f"invalid URL: {redact_url(url)!r}") from exc
    if not host:
        raise ConfigError(f"missing host in URL: {redact_url(url)!r}")
    port = None if raw_port == _DEFAULT_PORTS.get(scheme) else raw_port
    path = _strip_git_suffix(unquote(parsed.path)).lstrip("/")
    return host, port, path


def normalize_url_key(url: str) -> str:
    """Normalize local, `file://`, HTTP(S), and SSH URLs into a scheme-independent key."""
    text = url.strip()
    if text.lower().startswith("file://"):
        try:
            parsed = urlsplit(text)
            raw_path = (
                f"//{parsed.netloc}{parsed.path}"
                if parsed.netloc and parsed.netloc.lower() != "localhost"
                else parsed.path
            )
            local_path = url2pathname(raw_path)
            return _strip_git_suffix(os.path.normcase(str(Path(local_path).resolve())))
        except (ValueError, OSError) as exc:
            raise ConfigError(f"invalid URL: {redact_url(url)!r}") from exc
    if not is_local_path(text):
        host, port, path = _parse_network_url(text)
        host_fmt = f"[{host}]" if ":" in host else host
        netloc = f"{host_fmt}:{port}" if port is not None else host_fmt
        return f"net://{netloc}/{path}"
    try:
        return _strip_git_suffix(os.path.normcase(str(Path(text).expanduser().resolve())))
    except (ValueError, OSError) as exc:
        raise ConfigError(f"invalid path: {redact_url(url)!r}") from exc


def _parse_ls_tree_output(data: bytes) -> list[TreeEntry]:
    entries: list[TreeEntry] = []
    for record in data.split(b"\x00"):
        if not record:
            continue
        meta, path = record.split(b"\t", 1)
        mode_b, obj_type_b, oid_b = meta.split(b" ")
        entries.append(
            TreeEntry(
                mode=mode_b.decode("ascii"),
                obj_type=obj_type_b.decode("ascii"),
                oid=oid_b.decode("ascii"),
                path=path,
            )
        )
    return entries


def hash_tree_entries(entries: Sequence[TreeEntry], oid_len: int) -> str:
    """Compute the Git tree OID for direct `entries` without invoking Git."""
    body = b"".join(
        f"{entry.mode.lstrip('0')} ".encode("ascii")
        + entry.path
        + b"\x00"
        + bytes.fromhex(entry.oid)
        for entry in entries
    )
    if oid_len == 20:
        hasher = hashlib.sha1()
    elif oid_len == 32:
        hasher = hashlib.sha256()
    else:
        raise FossilsError(f"unsupported Git OID byte length: {oid_len}")
    hasher.update(f"tree {len(body)}\x00".encode("ascii"))
    hasher.update(body)
    return hasher.hexdigest()


def _parse_raw_tree_object(data: bytes, oid_len: int) -> list[TreeEntry]:
    entries: list[TreeEntry] = []
    pos = 0
    end = len(data)
    while pos < end:
        sp = data.index(b" ", pos)
        nul = data.index(b"\x00", sp + 1)
        mode = data[pos:sp].decode("ascii").zfill(6)
        name = data[sp + 1 : nul]
        oid_end = nul + 1 + oid_len
        if oid_end > end:
            raise FossilsError("truncated Git tree object")
        oid_hex = data[nul + 1 : oid_end].hex()
        obj_type = "tree" if mode == "040000" else ("commit" if mode == "160000" else "blob")
        entries.append(TreeEntry(mode=mode, obj_type=obj_type, oid=oid_hex, path=name))
        pos = oid_end
    return entries


def _parse_raw_log_output(data: bytes) -> list[tuple[str, str, str, bytes]]:
    if not data:
        return []
    if not data.endswith(b"\x00"):
        raise VerificationError("malformed git log --raw -z output: missing trailing NUL")
    tokens = data[:-1].split(b"\x00")
    if len(tokens) % 2 != 0:
        raise VerificationError(
            f"malformed git log --raw -z output: odd token count ({len(tokens)})"
        )
    records: list[tuple[str, str, str, bytes]] = []
    for idx in range(0, len(tokens), 2):
        header_b = tokens[idx]
        path_b = tokens[idx + 1]
        if not header_b.startswith(b":") or not path_b:
            raise VerificationError(f"malformed git log --raw entry: {header_b!r} {path_b!r}")
        try:
            header = header_b[1:].decode("ascii")
        except UnicodeDecodeError as exc:
            raise VerificationError(f"non-ASCII git log --raw header: {header_b!r}") from exc
        parts = header.split(" ")
        if len(parts) != 5:
            raise VerificationError(f"malformed git log --raw header: {header_b!r}")
        src_mode, dst_mode, src_oid, dst_oid, status = parts
        if not (
            src_mode
            and dst_mode
            and _OID_RE.fullmatch(src_oid)
            and _OID_RE.fullmatch(dst_oid)
            and status
        ):
            raise VerificationError(f"malformed git log --raw header: {header_b!r}")
        records.append((src_mode, dst_mode, status, path_b))
    return records


def iter_blob_chunks(stream: IO[bytes], size: int, oid: str) -> Iterator[bytes]:
    """Yield exact `size` bytes from a `git cat-file --batch` blob stream in chunks."""
    remaining = size
    while remaining > 0:
        chunk = stream.read(min(_CHUNK_SIZE, remaining))
        if not chunk:
            raise FossilsError(f"truncated blob stream for {oid}")
        remaining -= len(chunk)
        yield chunk


def _request_cat_file_object(
    stdin: IO[bytes],
    stdout: IO[bytes],
    oid: str,
    expected_type: bytes,
) -> int:
    stdin.write(oid.encode("ascii") + b"\n")
    stdin.flush()
    header = stdout.readline()
    if not header:
        raise FossilsError(f"unexpected EOF from git cat-file --batch for {oid}")
    parts = header.rstrip(b"\r\n").split(b" ")
    if len(parts) < 2 or parts[1] == b"missing":
        raise FossilsError(f"missing Git object: {oid}")
    if len(parts) != 3 or parts[1] != expected_type:
        raise FossilsError(
            f"expected {expected_type.decode('ascii')} object for {oid}, got header: {header!r}"
        )
    return int(parts[2])


def ls_remote_head(remote_url: str, branch: str) -> str | None:
    """Query `refs/heads/<branch>` OID on `remote_url`, or return None if absent."""
    _validate_remote_url(remote_url)
    _require_safe_arg(branch, "remote branch name")
    ref = f"refs/heads/{branch}"
    ref_bytes = ref.encode("utf-8")
    proc = _run_git(["ls-remote", "--heads", "--", remote_url, ref])
    for line in proc.stdout.splitlines():
        if not line:
            continue
        oid_b, ref_b = line.split(b"\t", 1)
        if ref_b == ref_bytes:
            return oid_b.decode("ascii")
    return None


def detect_remote_object_format(remote_url: str, known_oid: str | None = None) -> str:
    """Detect whether `remote_url` uses `sha1` or `sha256` without downloading repository data."""
    if known_oid is not None:
        return "sha256" if len(known_oid) == 64 else "sha1"
    _validate_remote_url(remote_url)
    proc = _run_git(["ls-remote", "--", remote_url])
    for line in proc.stdout.splitlines():
        if line and b"\t" in line:
            oid_b = line.split(b"\t", 1)[0]
            return "sha256" if len(oid_b) == 64 else "sha1"
    # Completely empty remote (0 objects): bare clone negotiates object-format with zero payload.
    with temp_dir(prefix="fossils-probe-") as tmpdir:
        probe_dir = tmpdir / "probe.git"
        _run_git(["clone", "--bare", "--template=", "--", remote_url, str(probe_dir)])
        fmt = _run_git(["rev-parse", "--show-object-format"], cwd=probe_dir)
        return fmt.stdout.decode("ascii", errors="replace").strip() or "sha1"


@dataclass(frozen=True)
class Repo:
    """Base Git repository capability: isolated object store, refs/graph, and remote transport."""

    toplevel: Path
    common_dir: Path
    _object_format: str | None = field(default=None, repr=False, compare=False)

    def resolve_path(self, raw: str) -> Path:
        """Expand `~` and resolve a relative path against the repository root."""
        candidate = Path(raw).expanduser()
        return candidate if candidate.is_absolute() else (self.toplevel / candidate)

    @contextlib.contextmanager
    def ssh_key_context(self, raw: str | None, label: str) -> Iterator[None]:
        """Scope `GIT_SSH_COMMAND` to `raw` (or default SSH if None) for nested Git ops."""
        resolved: Path | None = None
        if raw is not None:
            # OpenSSH expands tokens in identity paths even after shell quoting.
            forbidden = ("\x00", "\n", "\r", "%", "${")
            if any(token in raw for token in forbidden):
                raise ConfigError(f"{label} path must not contain NUL, line breaks, '%' or '${{'")
            resolved = self.resolve_path(raw).resolve()
            if any(token in str(resolved) for token in forbidden):
                raise ConfigError(f"{label} resolves to a path containing NUL, a line break, '%' or '${{'")
            if not resolved.is_file():
                raise ConfigError(f"{label} not found: {resolved}")
        token = _SSH_KEY.set(resolved)
        try:
            yield
        finally:
            _SSH_KEY.reset(token)

    def is_self_url(self, url: str) -> bool:
        """Return True if `url` resolves to this repository's worktree or common Git dir."""
        return normalize_url_key(url) in {
            normalize_url_key(str(self.toplevel)),
            normalize_url_key(str(self.common_dir)),
        }

    @classmethod
    def open(cls, cwd: Path | None = None) -> WorkRepo:
        """Open the enclosing user working repository."""
        proc = _run_git(
            [
                "rev-parse",
                "--path-format=absolute",
                "--show-toplevel",
                "--git-common-dir",
                "--show-object-format",
            ],
            cwd=cwd,
            check=False,
        )
        if proc.returncode != 0:
            raise ConfigError("not inside a Git repository")

        lines = proc.stdout.splitlines()
        if len(lines) != 3:
            raise ConfigError("failed to resolve Git repository paths")

        fmt = lines[2].decode("ascii", errors="replace").strip() or None
        return WorkRepo(
            toplevel=Path(os.fsdecode(lines[0])),
            common_dir=Path(os.fsdecode(lines[1])),
            _object_format=fmt,
        )

    @classmethod
    def open_bare(
        cls,
        path: Path,
        *,
        object_format: str | None = None,
    ) -> Repo:
        """Open an existing bare Git repository at `path` non-destructively."""
        if not (path / "HEAD").is_file():
            raise ConfigError(f"not a valid bare Git repository: {path}")
        probe = _run_git(
            ["rev-parse", "--is-bare-repository", "--show-object-format"],
            cwd=path,
            check=False,
        )
        lines = probe.stdout.splitlines()
        if probe.returncode != 0 or len(lines) != 2 or lines[0].strip() != b"true":
            raise ConfigError(f"not a valid bare Git repository: {path}")
        actual_fmt = lines[1].decode("ascii", errors="replace").strip()
        if object_format is not None and actual_fmt != object_format:
            raise ConfigError(
                f"bare Git repository object format mismatch at {path}: "
                f"expected {object_format}, found {actual_fmt}"
            )
        return cls(
            toplevel=path,
            common_dir=path,
            _object_format=actual_fmt or None,
        )

    @classmethod
    def init_bare(
        cls,
        path: Path,
        *,
        object_format: str | None = None,
        git_config: Mapping[str, str] | None = None,
    ) -> Repo:
        """Initialize a new isolated bare Git repository at `path` (fails if `path` exists)."""
        if path.exists() or path.is_symlink():
            raise ConfigError(f"refusing to initialize bare Git repository over existing path: {path}")
        path.mkdir(parents=True, exist_ok=True)
        cmd = ["init", "--template=", "--bare"]
        if object_format is not None:
            cmd.append(f"--object-format={object_format}")
        _run_git(cmd, cwd=path)
        if git_config:
            for key, val in git_config.items():
                _run_git(["config", "--local", key, val], cwd=path)
        return cls(toplevel=path, common_dir=path, _object_format=object_format)

    @classmethod
    @contextlib.contextmanager
    def temporary(
        cls,
        *,
        object_format: str | None = None,
    ) -> Iterator[Repo]:
        """Yield an ephemeral isolated bare `Repo` that is cleaned up automatically on exit."""
        with temp_dir(prefix="fossils-repo-") as tmpdir:
            yield cls.init_bare(
                tmpdir / "repo.git",
                object_format=object_format,
                git_config={"gc.auto": "0", "maintenance.auto": "false"},
            )

    def _git(
        self,
        args: Sequence[str],
        *,
        input_bytes: bytes | None = None,
        env: dict[str, str] | None = None,
        check: bool = True,
    ) -> subprocess.CompletedProcess[bytes]:
        return _run_git(args, cwd=self.toplevel, input_bytes=input_bytes, env=env, check=check)

    # -- Refs & history graph --

    def resolve_ref(self, ref: str) -> str | None:
        """Resolve a ref or revision to its full OID, or return None if absent."""
        proc = self._git(
            ["rev-parse", "--verify", "--quiet", "--end-of-options", ref],
            check=False,
        )
        if proc.returncode != 0:
            return None
        return proc.stdout.strip().decode("ascii") or None

    def resolve_commit(self, rev: str) -> str | None:
        """Resolve a revision to a commit OID, or return None if absent or not a commit."""
        if not rev or any(ch in rev for ch in ("\x00", "\n", "\r")):
            return None
        return self.resolve_ref(f"{rev}^{{commit}}")

    def _for_each_ref(self, prefix: str, fmt: str) -> list[list[bytes]]:
        if not prefix or any(ch in prefix for ch in ("\x00", "\n", "\r")):
            return []
        proc = self._git(["for-each-ref", f"--format={fmt}", "--", prefix], check=False)
        if proc.returncode != 0:
            return []
        return [line.split(b"\x00") for line in proc.stdout.split(b"\n") if line]

    def list_refs(self, prefix: str) -> dict[str, str]:
        """List `{refname: object_oid}` under `prefix` (any object type) in one `for-each-ref`."""
        refs: dict[str, str] = {}
        for parts in self._for_each_ref(prefix, "%(refname)%00%(objectname)"):
            if len(parts) != 2 or not parts[1]:
                continue
            with contextlib.suppress(UnicodeDecodeError):
                refs[parts[0].decode("utf-8")] = parts[1].decode("ascii")
        return refs

    def list_commit_refs(self, prefix: str) -> dict[str, str]:
        """List `{refname: commit_oid}` under `prefix` in one `git for-each-ref` call."""
        fmt = "%(refname)%00%(objecttype)%00%(objectname)%00%(*objecttype)%00%(*objectname)"
        refs: dict[str, str] = {}
        for parts in self._for_each_ref(prefix, fmt):
            if len(parts) != 5:
                continue
            raw_ref, obj_type, obj_oid, peeled_type, peeled_oid = parts
            if obj_type == b"commit" and obj_oid:
                commit_oid = obj_oid.decode("ascii")
            elif obj_type == b"tag" and peeled_type == b"commit" and peeled_oid:
                commit_oid = peeled_oid.decode("ascii")
            else:
                continue
            with contextlib.suppress(UnicodeDecodeError):
                refs[raw_ref.decode("utf-8")] = commit_oid
        return refs

    def _filter_existing_commits(self, candidates: Sequence[str]) -> list[str]:
        if not candidates:
            return []
        payload = ("\n".join(candidates) + "\n").encode("ascii")
        chk = self._git(["cat-file", "--batch-check"], input_bytes=payload, check=False)
        if chk.returncode != 0:
            return []
        return [
            parts[0].decode("ascii")
            for line in chk.stdout.splitlines()
            if len(parts := line.split(b" ")) == 3 and parts[1] == b"commit"
        ]

    def resolve_tag_commit(self, tag: str) -> str | None:
        """Resolve an exact Git tag (`<tag>` or `refs/tags/<tag>`) to its commit OID, or None."""
        if not tag or any(ch in tag for ch in ("\x00", "\n", "\r")):
            return None
        full_ref = tag if tag.startswith("refs/tags/") else f"refs/tags/{tag}"
        if full_ref == "refs/tags/":
            return None
        if self._git(["show-ref", "--verify", "--quiet", full_ref], check=False).returncode != 0:
            return None
        return self.resolve_commit(full_ref)

    def resolve_commit_prefix(self, hex_prefix: str) -> str | None:
        """Resolve a 4..64-char hex OID prefix strictly against Git commits (never branch names)."""
        low = hex_prefix.lower()
        if len(low) == (64 if self.object_format() == "sha256" else 40):
            candidates = [low]
        else:
            proc = self._git(["rev-parse", f"--disambiguate={low}"], check=False)
            if proc.returncode != 0:
                return None
            candidates = [
                line.decode("ascii", errors="replace").strip()
                for line in proc.stdout.splitlines()
                if line.strip()
            ]
        commits = self._filter_existing_commits(candidates)
        if len(commits) > 1:
            raise ConfigError(f"ambiguous Git commit prefix: {hex_prefix!r}")
        return commits[0] if commits else None

    def commit_summaries(self, oids: Sequence[str]) -> dict[str, CommitSummary]:
        """Fetch tag/subject/date summaries for existing commit OIDs in one batched Git call."""
        existing = self._filter_existing_commits(
            [oid for oid in dict.fromkeys(oids) if _OID_RE.fullmatch(oid)]
        )
        if not existing:
            return {}
        proc = self._git(
            [
                "log",
                "--no-walk=unsorted",
                "-z",
                "--decorate=short",
                "--decorate-refs=refs/tags/*",
                f"--format={_COMMIT_LOG_FORMAT}",
                "--stdin",
            ],
            input_bytes=("\n".join(existing) + "\n").encode("ascii"),
            check=False,
        )
        if proc.returncode != 0:
            return {}
        return {summary.oid: summary for summary in _parse_commit_summaries(proc.stdout)}

    def list_work_commits(self) -> list[CommitSummary]:
        """List all reachable non-Fossils commits (newest first) in one Git call."""
        args = [
            "log",
            "-z",
            "--decorate=short",
            "--decorate-refs=refs/tags/*",
            f"--format={_COMMIT_LOG_FORMAT}",
            "--exclude=refs/fossils/*",
            "--all",
        ]
        head_oid = self.resolve_commit("HEAD")
        if head_oid is not None:
            args.append(head_oid)
        proc = self._git(args, check=False)
        if proc.returncode != 0:
            return []
        return _parse_commit_summaries(proc.stdout)

    def is_ancestor(self, ancestor: str, descendant: str) -> bool:
        """Return True if `ancestor` is an ancestor of `descendant`."""
        _require_safe_arg(ancestor, "ancestor revision")
        _require_safe_arg(descendant, "descendant revision")
        if ancestor == descendant and _OID_RE.fullmatch(ancestor):
            return True
        proc = self._git(["merge-base", "--is-ancestor", ancestor, descendant], check=False)
        if proc.returncode == 0:
            return True
        if proc.returncode == 1:
            return False
        stderr = proc.stderr.decode("utf-8", errors="replace").strip()
        raise FossilsError(
            f"git merge-base --is-ancestor failed (exit {proc.returncode}): {stderr}"
        )

    def ahead_behind(self, local_ref: str, remote_ref: str) -> tuple[int, int]:
        """Return `(ahead, behind)` commit counts comparing `local_ref` vs `remote_ref`."""
        proc = self._git(["rev-list", "--left-right", "--count", f"{local_ref}...{remote_ref}"])
        parts = proc.stdout.strip().decode("ascii").split()
        if len(parts) != 2:
            raise FossilsError(f"unexpected rev-list output: {proc.stdout!r}")
        return int(parts[0]), int(parts[1])

    def log_raw_non_additions(
        self,
        rev_args: Sequence[str],
    ) -> list[tuple[str, str, str, bytes]]:
        """Return `(src_mode, dst_mode, status, path)` for non-addition changes in `rev_args`."""
        if not rev_args:
            return []
        for rev in rev_args:
            _require_safe_arg(rev, "revision argument")
        proc = self._git(
            [
                "log",
                "--diff-merges=separate",
                "-t",
                "--raw",
                "--no-renames",
                "--no-abbrev",
                "--no-relative",
                "--ignore-submodules=none",
                "--diff-filter=a",
                "-z",
                "--format=tformat:",
                "--end-of-options",
                *rev_args,
                "--",
            ]
        )
        return _parse_raw_log_output(proc.stdout)

    def update_refs_atomic(
        self,
        updates: Sequence[tuple[str, str | None, str | None]],
    ) -> None:
        """Atomically create, update, or delete refs using `git update-ref --stdin -z`."""
        if not updates:
            return

        chunks: list[bytes] = []
        for ref, new_oid, old_oid in updates:
            _require_safe_arg(ref, "ref name", allow_dash=True)
            ref_b = ref.encode("utf-8")
            if new_oid is None:
                old_b = b"" if not old_oid else _validate_oid(old_oid, "old")
                chunks.append(b"delete " + ref_b + b"\x00" + old_b + b"\x00")
            elif old_oid is None:
                new_b = _validate_oid(new_oid, "new")
                chunks.append(b"create " + ref_b + b"\x00" + new_b + b"\x00")
            else:
                new_b = _validate_oid(new_oid, "new")
                old_b = b"" if old_oid == "" else _validate_oid(old_oid, "old")
                chunks.append(b"update " + ref_b + b"\x00" + new_b + b"\x00" + old_b + b"\x00")

        proc = self._git(["update-ref", "--stdin", "-z"], input_bytes=b"".join(chunks), check=False)
        if proc.returncode != 0:
            stderr = proc.stderr.decode("utf-8", errors="replace").strip()
            raise ConflictError(f"atomic ref update rejected: {stderr}")

    def validate_branch_name(self, branch: str, label: str) -> str:
        """Validate a Git branch name via `git check-ref-format --branch`."""
        if not branch.strip():
            raise ConfigError(f"{label} must not be empty")
        _require_safe_arg(
            branch, f"branch name for {label}", forbid_colon=True, error_cls=ConfigError
        )
        if self._git(["check-ref-format", "--branch", branch], check=False).returncode != 0:
            raise ConfigError(f"invalid branch name for {label}: {branch!r}")
        return branch

    # -- Object store plumbing --

    def ls_tree(self, treeish: str) -> list[TreeEntry]:
        """List direct (non-recursive) entries of a Git tree with raw byte paths."""
        proc = self._git(["ls-tree", "-z", "--", treeish])
        return _parse_ls_tree_output(proc.stdout)

    def ls_tree_recursive(self, treeish: str) -> list[TreeEntry]:
        """List all leaf entries in a Git tree recursively with raw byte paths."""
        proc = self._git(["ls-tree", "-r", "-z", "--", treeish])
        return _parse_ls_tree_output(proc.stdout)

    def ls_tree_recursive_with_trees(self, treeish: str) -> list[TreeEntry]:
        """List all tree and leaf entries in a Git tree in one subprocess (`ls-tree -r -t -z`)."""
        proc = self._git(["ls-tree", "-r", "-t", "-z", "--", treeish])
        return _parse_ls_tree_output(proc.stdout)

    @contextlib.contextmanager
    def _cat_file_batch(self) -> Iterator[tuple[IO[bytes], IO[bytes]]]:
        """Run a streaming `git cat-file --batch` process, yielding `(stdin, stdout)`."""
        try:
            proc = subprocess.Popen(
                ["git", "cat-file", "--batch"],
                cwd=self.toplevel,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=_git_env(None),
            )
        except FileNotFoundError as exc:
            raise FossilsError("git executable not found in PATH") from exc

        assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
        try:
            yield proc.stdin, proc.stdout
            proc.stdin.close()
            stderr_bytes = proc.stderr.read()
            rc = proc.wait()
            if rc != 0:
                stderr = redact_url(stderr_bytes.decode("utf-8", errors="replace").strip())
                raise FossilsError(f"git cat-file --batch failed (exit {rc}): {stderr}")
        except BaseException:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            raise
        finally:
            if not proc.stdin.closed:
                proc.stdin.close()
            proc.stdout.close()
            proc.stderr.close()

    def read_tree_dag(self, tree_oids: Sequence[str]) -> dict[str, list[TreeEntry]]:
        """Load deduplicated raw Git tree objects for `tree_oids` in one `cat-file --batch` process."""
        unique = list(dict.fromkeys(tree_oids))
        if not unique:
            return {}
        for oid in unique:
            _validate_oid(oid, "tree")
        oid_len = len(unique[0]) // 2

        direct: dict[str, list[TreeEntry]] = {}
        with self._cat_file_batch() as (stdin, stdout):
            pending = list(unique)
            while pending:
                tid = pending.pop()
                if tid in direct:
                    continue
                size = _request_cat_file_object(stdin, stdout, tid, b"tree")
                raw = stdout.read(size)
                if len(raw) != size or stdout.read(1) != b"\n":
                    raise FossilsError(f"truncated tree object stream for {tid}")
                children = _parse_raw_tree_object(raw, oid_len)
                direct[tid] = children
                for child in children:
                    if child.obj_type == "tree" and child.oid not in direct:
                        pending.append(child.oid)

        return direct

    def mktree(self, entries: Sequence[TreeEntry]) -> str:
        """Create a Git tree object from direct entries via `git mktree -z`."""
        chunks: list[bytes] = []
        for entry in entries:
            _validate_oid(entry.oid, "tree entry")
            if not entry.path or any(b in entry.path for b in (b"\x00", b"\n", b"/")):
                raise FossilsError(f"invalid tree entry name: {entry.path!r}")
            header = f"{entry.mode} {entry.obj_type} {entry.oid}\t".encode("ascii")
            chunks.append(header + entry.path + b"\x00")
        proc = self._git(["mktree", "-z"], input_bytes=b"".join(chunks))
        return proc.stdout.strip().decode("ascii")

    def empty_tree_oid(self) -> str:
        """Return the read-only empty tree OID for this repo's object format (no ODB write)."""
        return hash_tree_entries((), 32 if self.object_format() == "sha256" else 20)

    def hash_object_write(self, data: bytes) -> str:
        """Store raw bytes as a Git blob object and return its OID."""
        proc = self._git(["hash-object", "-w", "--stdin"], input_bytes=data)
        return proc.stdout.strip().decode("ascii")

    def hash_files_write(self, file_paths: Sequence[Path]) -> list[str]:
        """Stream raw files into Git's object store (`--no-filters`) in batches and return OIDs."""
        if not file_paths:
            return []
        oids: list[str] = []
        for start in range(0, len(file_paths), _HASH_OBJECT_BATCH_SIZE):
            batch = file_paths[start : start + _HASH_OBJECT_BATCH_SIZE]
            proc = self._git(["hash-object", "-w", "--no-filters", "--", *(str(p) for p in batch)])
            chunk_oids = [line.decode("ascii") for line in proc.stdout.splitlines() if line]
            if len(chunk_oids) != len(batch):
                raise FossilsError(
                    f"git hash-object returned {len(chunk_oids)} OIDs for {len(batch)} files"
                )
            oids.extend(chunk_oids)
        return oids

    def commit_committer_iso(self, rev: str) -> str:
        """Return the strict ISO-8601 committer timestamp of commit `rev`."""
        proc = self._git(["show", "-s", "--format=%cI", "--end-of-options", rev, "--"])
        return proc.stdout.strip().decode("ascii")

    def commit_tree(
        self,
        tree_oid: str,
        parents: Sequence[str],
        message: str,
    ) -> str:
        """Create a Git commit object pointing to `tree_oid` with dedicated non-PII identity."""
        _validate_oid(tree_oid, "tree")
        args = ["commit-tree", tree_oid]
        for parent in parents:
            _validate_oid(parent, "parent")
            args.extend(["-p", parent])
        env = os.environ.copy()
        env["GIT_AUTHOR_NAME"] = "Fossils"
        env["GIT_AUTHOR_EMAIL"] = "fossils@local"
        env["GIT_COMMITTER_NAME"] = "Fossils"
        env["GIT_COMMITTER_EMAIL"] = "fossils@local"
        proc = self._git(args, input_bytes=message.encode("utf-8"), env=env)
        return proc.stdout.strip().decode("ascii")

    def objects_exist(self, oids: Sequence[str]) -> bool:
        """Return True iff every OID in `oids` exists in this repository's object database."""
        if not oids:
            return True
        unique = list(dict.fromkeys(oids))
        for oid in unique:
            _validate_oid(oid, "object")
        payload = ("\n".join(unique) + "\n").encode("ascii")
        proc = self._git(["cat-file", "--batch-check"], input_bytes=payload, check=False)
        return proc.returncode == 0 and not any(
            line.endswith(b" missing") for line in proc.stdout.splitlines()
        )

    def list_small_blobs(
        self,
        rev_args: Sequence[str],
        *,
        max_bytes: int,
    ) -> list[tuple[str, bytes]]:
        """Return `(blob_oid, path_bytes)` for reachable blobs `<= max_bytes` in `rev_args`."""
        if not rev_args:
            return []
        proc = self._git(["rev-list", "--objects", *rev_args])
        oid_to_path: dict[str, bytes] = {}
        for line in proc.stdout.split(b"\n"):
            if not line:
                continue
            oid_b, _, path_b = line.partition(b" ")
            oid = oid_b.decode("ascii")
            if oid not in oid_to_path:
                oid_to_path[oid] = path_b
        if not oid_to_path:
            return []

        payload = ("\n".join(oid_to_path) + "\n").encode("ascii")
        check_proc = self._git(["cat-file", "--batch-check"], input_bytes=payload)
        small: list[tuple[str, bytes]] = []
        for line in check_proc.stdout.splitlines():
            parts = line.split(b" ")
            if len(parts) == 3 and parts[1] == b"blob" and int(parts[2]) <= max_bytes:
                oid = parts[0].decode("ascii")
                small.append((oid, oid_to_path[oid]))
        return small

    def stream_blobs_batch(
        self,
        oids: Sequence[str],
        on_blob: Callable[[int, str, int, IO[bytes]], None],
    ) -> None:
        """Single-process `git cat-file --batch` reader shared by hashing, export, proof & age."""
        if not oids:
            return
        for oid in oids:
            _validate_oid(oid, "blob")

        with self._cat_file_batch() as (stdin, stdout):
            for idx, oid in enumerate(oids):
                size = _request_cat_file_object(stdin, stdout, oid, b"blob")
                on_blob(idx, oid, size, stdout)

                trailing = stdout.read(1)
                if trailing != b"\n":
                    raise FossilsError(
                        f"malformed trailing delimiter after blob {oid}: {trailing!r}"
                    )

    def read_blobs_batch(
        self,
        oids: Sequence[str],
        *,
        max_sizes: dict[str, int] | None = None,
    ) -> dict[str, bytes]:
        """Read raw bytes of multiple Git blobs via one `git cat-file --batch`, enforcing caps."""
        unique_oids = list(dict.fromkeys(oids))
        blobs: dict[str, bytes] = {}

        def _read_one(_idx: int, oid: str, size: int, stream: IO[bytes]) -> None:
            if max_sizes is not None and oid in max_sizes and size > max_sizes[oid]:
                raise VerificationError(
                    f"Git blob {oid} size {size} exceeds maximum allowed {max_sizes[oid]} bytes"
                )
            blobs[oid] = b"".join(iter_blob_chunks(stream, size, oid))

        self.stream_blobs_batch(unique_oids, _read_one)
        return blobs

    def extract_blobs_batch(self, items: Sequence[tuple[str, Path]]) -> None:
        """Stream multiple Git blobs to regular files (respecting umask) in one batch process."""
        if not items:
            return
        written: list[Path] = []

        def _write_one(idx: int, oid: str, size: int, stream: IO[bytes]) -> None:
            dest = items[idx][1]
            dest.parent.mkdir(parents=True, exist_ok=True)
            with dest.open("xb") as handle:
                written.append(dest)
                for chunk in iter_blob_chunks(stream, size, oid):
                    handle.write(chunk)

        try:
            self.stream_blobs_batch([oid for oid, _ in items], _write_one)
        except BaseException:
            for path in written:
                path.unlink(missing_ok=True)
            raise

    # -- Remote transport & maintenance --

    def fetch_ref(
        self,
        remote_url: str,
        refspec: str,
        *,
        depth: int = 1,
        check: bool = True,
    ) -> bool:
        """Fetch a single refspec from `remote_url` without importing tags."""
        _validate_remote_url(remote_url)
        args = [
            *_NO_AUTO_MAINTENANCE_ARGS,
            "fetch",
            f"--depth={depth}",
            "--no-tags",
            "--",
            remote_url,
            refspec,
        ]
        proc = self._git(args, check=check)
        return proc.returncode == 0

    def push_ref(
        self,
        remote_url: str,
        refspec: str,
        *,
        lease: tuple[str, str | None] | None = None,
        context: str = "remote",
    ) -> None:
        """Push a single refspec to `remote_url` with `--no-verify` and optional CAS lease."""
        _validate_remote_url(remote_url)
        args = ["push", "--no-verify"]
        if lease is not None:
            lease_ref, expected_oid = lease
            _require_safe_arg(lease_ref, "lease ref name", allow_dash=True, forbid_colon=True)
            expect_str = (
                ""
                if expected_oid is None
                else _validate_oid(expected_oid, "lease").decode("ascii")
            )
            args.append(f"--force-with-lease={lease_ref}:{expect_str}")
        args.extend(["--", remote_url, refspec])
        proc = self._git(args, check=False)
        if proc.returncode == 0:
            return
        stderr = redact_url(proc.stderr.decode("utf-8", errors="replace").strip())
        stderr_low = stderr.lower()
        if any(tok in stderr_low for tok in _PUSH_CONFLICT_TOKENS):
            raise ConflictError(f"{context} push rejected (concurrent update): {stderr}")
        if "[remote rejected]" in stderr_low:
            raise FossilsError(
                f"{context} push rejected by remote (hook, branch rule, or server error): {stderr}"
            )
        raise FossilsError(f"git push to {context} failed: {stderr}")

    def is_shallow(self) -> bool:
        """Return True if this repository is a shallow clone."""
        return self._git(["rev-parse", "--is-shallow-repository"]).stdout.strip() == b"true"

    def object_format(self) -> str:
        """Return this repository's Git object format (`sha1` or `sha256`)."""
        if self._object_format is None:
            fmt = self._git(["rev-parse", "--show-object-format"]).stdout.decode("ascii").strip()
            object.__setattr__(self, "_object_format", fmt)
        return self._object_format

    def fsck_full(self) -> None:
        """Run `git fsck --full`, raising VerificationError on any missing or corrupt object."""
        proc = self._git(["fsck", "--full"], check=False)
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout).decode("utf-8", errors="replace").strip()
            raise VerificationError(f"git fsck --full failed: {detail}")

    def bundle_verify(self, bundle_path: Path) -> None:
        """Verify a Git bundle's format and prerequisites against this repo."""
        proc = self._git(["bundle", "verify", str(bundle_path.resolve())], check=False)
        if proc.returncode != 0:
            stderr = proc.stderr.decode("utf-8", errors="replace").strip()
            raise VerificationError(f"git bundle verify failed: {stderr}")

    def bundle_list_heads(self, bundle_path: Path) -> list[tuple[str, str]]:
        """Return `(oid, refname)` pairs advertised by a Git bundle."""
        proc = self._git(["bundle", "list-heads", str(bundle_path.resolve())])
        heads: list[tuple[str, str]] = []
        for line in proc.stdout.splitlines():
            if not line:
                continue
            try:
                raw_oid, raw_ref = line.split(b" ", 1)
            except ValueError as exc:
                raise VerificationError(f"malformed bundle head line: {line!r}") from exc
            try:
                oid = raw_oid.decode("ascii")
                refname = raw_ref.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise VerificationError(f"non-UTF-8 bundle head line: {line!r}") from exc
            if not _OID_RE.fullmatch(oid):
                raise VerificationError(f"invalid bundle head OID: {oid!r}")
            if not refname:
                raise VerificationError(f"empty bundle head refname in line: {line!r}")
            heads.append((oid, refname))
        return heads

    def bundle_fetch(self, bundle_path: Path, refspecs: Sequence[str]) -> None:
        """Import bundle refs without importing tags or changing FETCH_HEAD."""
        if refspecs:
            self._git(
                [
                    *_NO_AUTO_MAINTENANCE_ARGS,
                    "fetch",
                    "--no-tags",
                    "--no-write-fetch-head",
                    "--",
                    str(bundle_path.resolve()),
                    *refspecs,
                ]
            )

    def prune_now(self) -> None:
        """Best-effort immediate prune of unreachable loose objects (for rebuildable caches)."""
        self._git(["prune", "--expire=now"], check=False)


@dataclass(frozen=True)
class WorkRepo(Repo):
    """User working Git repository: adds worktree ops, local config, locks, bundles & remotes."""

    @contextlib.contextmanager
    def lock(self, filename: str) -> Iterator[None]:
        """Acquire an exclusive advisory lock file under `<common_dir>/fossils/<filename>`."""
        lock_path = self.common_dir / "fossils" / filename
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        with lock_path.open("a+b") as handle:
            _lock_file(handle)
            try:
                yield
            finally:
                _unlock_file(handle)

    # -- Worktree operations --

    def is_worktree_clean(self) -> bool:
        """Return True if the working tree and index have no uncommitted changes."""
        return (
            self._git(["status", "--porcelain", "-z", "--untracked-files=normal"]).stdout == b""
        )

    def current_branch_ref(self) -> str | None:
        """Return the full symbolic ref of `HEAD` (e.g. `refs/heads/main`), or None if detached."""
        proc = self._git(["symbolic-ref", "--quiet", "HEAD"], check=False)
        if proc.returncode != 0:
            return None
        return proc.stdout.decode("utf-8", errors="replace").strip() or None

    def checkout_branch(self, branch: str, target_oid: str) -> None:
        """Create and check out a new branch without overwriting ignored files."""
        _validate_oid(target_oid, "checkout target")
        proc = self._git(
            [
                "checkout",
                "--no-overwrite-ignore",
                "-b",
                branch,
                target_oid,
            ],
            check=False,
        )
        if proc.returncode != 0:
            stderr = redact_url(proc.stderr.decode("utf-8", errors="replace").strip())
            raise ConflictError(f"failed to check out {branch!r}: {stderr}")
        expected_ref = f"refs/heads/{branch}"
        if (
            self.current_branch_ref() != expected_ref
            or self.resolve_commit("HEAD") != target_oid
            or self.resolve_commit(expected_ref) != target_oid
        ):
            raise ConflictError(
                f"checkout of {branch!r} did not land cleanly on target commit {target_oid}"
            )

    def merge_ff_only(self, target_oid: str) -> None:
        """Fast-forward the current checked-out branch without overwriting ignored files."""
        _validate_oid(target_oid, "merge target")
        proc = self._git(
            [
                "-c",
                "merge.ff=only",
                "merge",
                "--ff-only",
                "--no-squash",
                "--commit",
                "--no-verify-signatures",
                "--no-overwrite-ignore",
                target_oid,
            ],
            check=False,
        )
        if proc.returncode != 0:
            stderr = proc.stderr.decode("utf-8", errors="replace").strip()
            raise ConflictError(f"fast-forward merge failed: {redact_url(stderr)}")
        head_ref = self.current_branch_ref()
        if (
            self.resolve_commit("HEAD") != target_oid
            or (head_ref is not None and self.resolve_commit(head_ref) != target_oid)
            or not self.is_worktree_clean()
        ):
            raise ConflictError(
                f"fast-forward merge did not cleanly advance HEAD to {target_oid}"
            )

    # -- Bundle operations --

    def bundle_create(self, bundle_path: Path, args: Sequence[str]) -> None:
        """Create a Git bundle at `bundle_path` from revision/ref arguments."""
        self._git(["bundle", "create", str(bundle_path), *args])

    # -- Remote alias resolution --

    def list_remotes(self) -> tuple[str, ...]:
        """Return configured Git remote names for this repository."""
        proc = self._git(["remote"], check=False)
        if proc.returncode != 0:
            return ()
        return tuple(
            line.strip()
            for line in proc.stdout.decode("utf-8", errors="surrogateescape").splitlines()
            if line.strip()
        )

    def resolve_remote_url(self, remote_or_url: str, *, push: bool = False) -> str:
        """Resolve a Git remote alias (fetch or push URL) or raw URL into a validated target."""
        _require_safe_arg(
            remote_or_url,
            "remote target",
            allow_dash=True,
            error_cls=ConfigError,
            redact=True,
        )
        cmd = (
            ["remote", "get-url", "--push", "--", remote_or_url]
            if push
            else ["remote", "get-url", "--", remote_or_url]
        )
        proc = self._git(cmd, check=False)
        target = _validate_remote_url(
            proc.stdout.decode("utf-8", errors="surrogateescape").strip()
            if proc.returncode == 0
            else remote_or_url
        )
        return str(self.resolve_path(target).resolve()) if is_local_path(target) else target

    def resolve_sync_remote_url(self, remote_or_url: str) -> str:
        """Resolve a sync remote URL, rejecting remotes with split fetch/push URLs."""
        fetch_url = self.resolve_remote_url(remote_or_url, push=False)
        push_url = self.resolve_remote_url(remote_or_url, push=True)
        if push_url != fetch_url:
            raise ConfigError(
                f"encrypted sync remote {remote_or_url!r} has separate fetch and push URLs; "
                "use a single URL for both"
            )
        return fetch_url
