"""Git plumbing wrappers, local `fossils.*` config loader, and Fossils error types."""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

_CHUNK_SIZE = 65536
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
class Repo:
    """Resolved Git repository paths."""

    toplevel: Path
    common_dir: Path


@dataclass(frozen=True)
class TreeEntry:
    """Single entry parsed from `git ls-tree`."""

    mode: str
    obj_type: str
    oid: str
    path: bytes


@dataclass(frozen=True)
class Config:
    """Fossils local repository configuration (`git config --local fossils.*`)."""

    work_branch: str = "main"
    signing_key: str | None = None
    trusted_fingerprints: tuple[str, ...] = ()
    remote: str | None = None
    remote_branch: str = "main"
    age_recipients: tuple[str, ...] = ()
    age_identities: tuple[str, ...] = ()
    chunk_size_mib: int = 32
    publish_remote: str | None = None
    publish_branch: str = "proofs"
    ots_bin: str = "ots"
    age_bin: str = "age"


def redact_url(text: str) -> str:
    """Mask embedded credentials (`scheme://userinfo@`) in URLs or error messages."""
    return _URL_CRED_RE.sub(r"\1***@", text)


def _git_env(env: dict[str, str] | None) -> dict[str, str]:
    child_env = os.environ.copy() if env is None else env.copy()
    for key in _ISOLATED_GIT_ENV_KEYS:
        child_env.pop(key, None)
    child_env["GIT_TERMINAL_PROMPT"] = "0"
    child_env["GIT_NO_REPLACE_OBJECTS"] = "1"
    return child_env


def run_git(
    args: Sequence[str],
    *,
    cwd: Path | None = None,
    input_bytes: bytes | None = None,
    env: dict[str, str] | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[bytes]:
    """Execute a git command with list arguments, non-interactive stdin, and raw byte output."""
    try:
        proc = subprocess.run(
            ["git", *args],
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


def init_isolated_repo(
    path: Path,
    *,
    bare: bool = True,
    object_format: str | None = None,
) -> Repo:
    """Initialize an isolated Git repo immune to host templates and `GIT_*` overrides."""
    path.mkdir(parents=True, exist_ok=True)
    cmd = ["init", "--template="]
    if bare:
        cmd.append("--bare")
    if object_format is not None:
        cmd.append(f"--object-format={object_format}")
    run_git(cmd, cwd=path)
    common_dir = path if bare else path / ".git"
    return Repo(toplevel=path, common_dir=common_dir)


def find_repo(cwd: Path | None = None) -> Repo:
    """Locate the enclosing Git working tree and absolute common dir."""
    top_proc = run_git(["rev-parse", "--show-toplevel"], cwd=cwd, check=False)
    if top_proc.returncode != 0:
        raise ConfigError("not inside a Git repository")

    common_proc = run_git(
        ["rev-parse", "--path-format=absolute", "--git-common-dir"],
        cwd=cwd,
        check=False,
    )
    if common_proc.returncode != 0:
        raise ConfigError("failed to resolve Git common directory")

    return Repo(
        toplevel=Path(os.fsdecode(top_proc.stdout.rstrip(b"\r\n"))),
        common_dir=Path(os.fsdecode(common_proc.stdout.rstrip(b"\r\n"))),
    )


def _parse_positive_int(raw: str, key: str) -> int:
    text = raw.strip()
    if not text or not (text.isascii() and text.isdigit()) or int(text) <= 0:
        raise ConfigError(f"{key} must be a positive integer, got {raw!r}")
    return int(text)


def _require_non_empty(raw: str, key: str) -> str:
    if not raw.strip():
        raise ConfigError(f"{key} must not be empty")
    return raw


def _validate_branch_name(repo: Repo, branch: str, key: str) -> str:
    _require_non_empty(branch, key)
    if branch.startswith("-") or any(c in branch for c in ("\x00", "\n", "\r", ":")):
        raise ConfigError(f"invalid branch name for {key}: {branch!r}")
    chk = run_git(
        ["check-ref-format", "--branch", branch],
        cwd=repo.toplevel,
        check=False,
    )
    if chk.returncode != 0:
        raise ConfigError(f"invalid branch name for {key}: {branch!r}")
    return branch


def load_config(repo: Repo) -> Config:
    """Load and validate all `fossils.*` settings from local Git config."""
    proc = run_git(["config", "--local", "--list", "-z"], cwd=repo.toplevel)

    work_branch = "main"
    signing_key: str | None = None
    trusted_fingerprints: list[str] = []
    remote: str | None = None
    remote_branch = "main"
    age_recipients: list[str] = []
    age_identities: list[str] = []
    chunk_size_mib = 32
    publish_remote: str | None = None
    publish_branch = "proofs"
    ots_bin = "ots"
    age_bin = "age"

    for record in proc.stdout.split(b"\x00"):
        if not record:
            continue
        raw_key, _, raw_val = record.partition(b"\n")
        key = raw_key.decode("utf-8", errors="surrogateescape").lower()
        if not key.startswith("fossils."):
            continue
        value = raw_val.decode("utf-8", errors="surrogateescape")

        match key:
            case "fossils.workbranch":
                work_branch = _validate_branch_name(repo, value, "fossils.workBranch")
            case "fossils.signingkey":
                signing_key = value or None
            case "fossils.trustedfingerprint":
                if value:
                    trusted_fingerprints.append(value)
            case "fossils.remote":
                remote = value or None
            case "fossils.remotebranch":
                remote_branch = _validate_branch_name(repo, value, "fossils.remoteBranch")
            case "fossils.agerecipient":
                if value:
                    age_recipients.append(value)
            case "fossils.ageidentity":
                if value:
                    age_identities.append(value)
            case "fossils.chunksizemib":
                chunk_size_mib = _parse_positive_int(value, "fossils.chunkSizeMiB")
            case "fossils.publishremote":
                publish_remote = value or None
            case "fossils.publishbranch":
                publish_branch = _validate_branch_name(repo, value, "fossils.publishBranch")
            case "fossils.otsbin":
                ots_bin = _require_non_empty(value, "fossils.otsBin")
            case "fossils.agebin":
                age_bin = _require_non_empty(value, "fossils.ageBin")

    return Config(
        work_branch=work_branch,
        signing_key=signing_key,
        trusted_fingerprints=tuple(trusted_fingerprints),
        remote=remote,
        remote_branch=remote_branch,
        age_recipients=tuple(age_recipients),
        age_identities=tuple(age_identities),
        chunk_size_mib=chunk_size_mib,
        publish_remote=publish_remote,
        publish_branch=publish_branch,
        ots_bin=ots_bin,
        age_bin=age_bin,
    )


def resolve_ref(repo: Repo, ref: str) -> str | None:
    """Resolve a ref or revision to its full OID, or return None if absent."""
    proc = run_git(
        ["rev-parse", "--verify", "--quiet", "--end-of-options", ref],
        cwd=repo.toplevel,
        check=False,
    )
    if proc.returncode != 0:
        return None
    return proc.stdout.strip().decode("ascii") or None


def resolve_commit(repo: Repo, rev: str) -> str | None:
    """Resolve a revision to a commit OID, or return None if absent or not a commit."""
    if not rev or any(ch in rev for ch in ("\x00", "\n", "\r")):
        return None
    return resolve_ref(repo, f"{rev}^{{commit}}")


def is_ancestor(repo: Repo, ancestor: str, descendant: str) -> bool:
    """Return True if `ancestor` is an ancestor of `descendant`."""
    for label, val in (("ancestor", ancestor), ("descendant", descendant)):
        if not val or val.startswith("-") or any(ch in val for ch in ("\x00", "\n", "\r")):
            raise FossilsError(f"invalid {label} revision: {val!r}")
    proc = run_git(
        ["merge-base", "--is-ancestor", ancestor, descendant],
        cwd=repo.toplevel,
        check=False,
    )
    if proc.returncode == 0:
        return True
    if proc.returncode == 1:
        return False
    stderr = proc.stderr.decode("utf-8", errors="replace").strip()
    raise FossilsError(f"git merge-base --is-ancestor failed (exit {proc.returncode}): {stderr}")


def ahead_behind(repo: Repo, local_ref: str, remote_ref: str) -> tuple[int, int]:
    """Return `(ahead, behind)` commit counts comparing `local_ref` vs `remote_ref`."""
    proc = run_git(
        ["rev-list", "--left-right", "--count", f"{local_ref}...{remote_ref}"],
        cwd=repo.toplevel,
    )
    parts = proc.stdout.strip().decode("ascii").split()
    if len(parts) != 2:
        raise FossilsError(f"unexpected rev-list output: {proc.stdout!r}")
    return int(parts[0]), int(parts[1])


def _validate_oid(oid: str, label: str) -> bytes:
    if not _OID_RE.fullmatch(oid):
        raise FossilsError(f"invalid {label} OID: {oid!r}")
    return oid.encode("ascii")


def update_refs_atomic(
    repo: Repo,
    updates: Sequence[tuple[str, str | None, str | None]],
) -> None:
    """Atomically create, update, or delete refs using `git update-ref --stdin -z`."""
    if not updates:
        return

    chunks: list[bytes] = []
    for ref, new_oid, old_oid in updates:
        if not ref or any(ch in ref for ch in ("\x00", "\n", "\r")):
            raise FossilsError(f"invalid ref name: {ref!r}")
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

    proc = run_git(
        ["update-ref", "--stdin", "-z"],
        cwd=repo.toplevel,
        input_bytes=b"".join(chunks),
        check=False,
    )
    if proc.returncode != 0:
        stderr = proc.stderr.decode("utf-8", errors="replace").strip()
        raise ConflictError(f"atomic ref update rejected: {stderr}")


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


def ls_tree(repo: Repo, treeish: str) -> list[TreeEntry]:
    """List direct (non-recursive) entries of a Git tree with raw byte paths."""
    proc = run_git(["ls-tree", "-z", "--", treeish], cwd=repo.toplevel)
    return _parse_ls_tree_output(proc.stdout)


def ls_tree_recursive(repo: Repo, treeish: str) -> list[TreeEntry]:
    """List all leaf entries in a Git tree recursively with raw byte paths."""
    proc = run_git(["ls-tree", "-r", "-z", "--", treeish], cwd=repo.toplevel)
    return _parse_ls_tree_output(proc.stdout)


def ls_tree_recursive_with_trees(repo: Repo, treeish: str) -> list[TreeEntry]:
    """List all tree and leaf entries in a Git tree in one subprocess (`ls-tree -r -t -z`)."""
    proc = run_git(["ls-tree", "-r", "-t", "-z", "--", treeish], cwd=repo.toplevel)
    return _parse_ls_tree_output(proc.stdout)


def mktree(repo: Repo, entries: Sequence[TreeEntry]) -> str:
    """Create a Git tree object from direct entries via `git mktree -z`."""
    chunks: list[bytes] = []
    for entry in entries:
        _validate_oid(entry.oid, "tree entry")
        if not entry.path or any(b in entry.path for b in (b"\x00", b"\n", b"/")):
            raise FossilsError(f"invalid tree entry name: {entry.path!r}")
        header = f"{entry.mode} {entry.obj_type} {entry.oid}\t".encode("ascii")
        chunks.append(header + entry.path + b"\x00")
    proc = run_git(["mktree", "-z"], cwd=repo.toplevel, input_bytes=b"".join(chunks))
    return proc.stdout.strip().decode("ascii")


def empty_tree_oid(repo: Repo) -> str:
    """Return the canonical empty tree OID for `repo` (SHA-1 and SHA-256 compatible)."""
    return mktree(repo, [])


def hash_object_write(repo: Repo, data: bytes) -> str:
    """Store raw bytes as a Git blob object and return its OID."""
    proc = run_git(["hash-object", "-w", "--stdin"], cwd=repo.toplevel, input_bytes=data)
    return proc.stdout.strip().decode("ascii")


def hash_file_write(repo: Repo, file_path: Path) -> str:
    """Stream a raw file directly into Git's object store (`--no-filters`) and return its OID."""
    proc = run_git(
        ["hash-object", "-w", "--no-filters", "--", str(file_path)],
        cwd=repo.toplevel,
    )
    return proc.stdout.strip().decode("ascii")


def commit_tree(
    repo: Repo,
    tree_oid: str,
    parents: Sequence[str],
    message: str,
    *,
    author_name: str = "Fossils",
    author_email: str = "fossils@local",
) -> str:
    """Create a Git commit object pointing to `tree_oid` with dedicated non-PII identity."""
    _validate_oid(tree_oid, "tree")
    args = ["commit-tree", tree_oid]
    for parent in parents:
        _validate_oid(parent, "parent")
        args.extend(["-p", parent])
    env = os.environ.copy()
    env["GIT_AUTHOR_NAME"] = author_name
    env["GIT_AUTHOR_EMAIL"] = author_email
    env["GIT_COMMITTER_NAME"] = author_name
    env["GIT_COMMITTER_EMAIL"] = author_email
    proc = run_git(args, cwd=repo.toplevel, input_bytes=message.encode("utf-8"), env=env)
    return proc.stdout.strip().decode("ascii")


def stream_blobs_batch(
    repo: Repo,
    oids: Sequence[str],
    on_blob: Callable[[int, str, int, BinaryIO], None],
) -> None:
    """Single-process `git cat-file --batch` reader shared by hashing, export, proof read & age."""
    if not oids:
        return
    for oid in oids:
        _validate_oid(oid, "blob")

    try:
        proc = subprocess.Popen(
            ["git", "cat-file", "--batch"],
            cwd=repo.toplevel,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=_git_env(None),
        )
    except FileNotFoundError as exc:
        raise FossilsError("git executable not found in PATH") from exc

    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
    try:
        for idx, oid in enumerate(oids):
            proc.stdin.write(oid.encode("ascii") + b"\n")
            proc.stdin.flush()

            header = proc.stdout.readline()
            if not header:
                raise FossilsError(f"unexpected EOF from git cat-file --batch for {oid}")
            parts = header.rstrip(b"\r\n").split(b" ")
            if len(parts) < 2 or parts[1] == b"missing":
                raise FossilsError(f"missing Git object: {oid}")
            if len(parts) != 3 or parts[1] != b"blob":
                raise FossilsError(f"expected blob object for {oid}, got header: {header!r}")

            on_blob(idx, oid, int(parts[2]), proc.stdout)

            trailing = proc.stdout.read(1)
            if trailing != b"\n":
                raise FossilsError(f"malformed trailing delimiter after blob {oid}: {trailing!r}")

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


def read_blobs_batch(
    repo: Repo,
    oids: Sequence[str],
    *,
    max_sizes: dict[str, int] | None = None,
) -> dict[str, bytes]:
    """Read raw bytes of multiple Git blobs via one `git cat-file --batch`, enforcing size caps."""
    unique_oids = list(dict.fromkeys(oids))
    blobs: dict[str, bytes] = {}

    def _read_one(_idx: int, oid: str, size: int, stream: BinaryIO) -> None:
        if max_sizes is not None and oid in max_sizes and size > max_sizes[oid]:
            raise VerificationError(
                f"Git blob {oid} size {size} exceeds maximum allowed {max_sizes[oid]} bytes"
            )
        chunks: list[bytes] = []
        remaining = size
        while remaining > 0:
            chunk = stream.read(min(_CHUNK_SIZE, remaining))
            if not chunk:
                raise FossilsError(f"truncated blob stream for {oid}")
            chunks.append(chunk)
            remaining -= len(chunk)
        blobs[oid] = b"".join(chunks)

    stream_blobs_batch(repo, unique_oids, _read_one)
    return blobs


def hash_blobs_batch(repo: Repo, oids: Sequence[str]) -> dict[str, str]:
    """Stream raw blobs via one `git cat-file --batch` and return SHA-256 hex digests."""
    unique_oids = list(dict.fromkeys(oids))
    digests: dict[str, str] = {}

    def _hash_one(_idx: int, oid: str, size: int, stream: BinaryIO) -> None:
        hasher = hashlib.sha256()
        remaining = size
        while remaining > 0:
            chunk = stream.read(min(_CHUNK_SIZE, remaining))
            if not chunk:
                raise FossilsError(f"truncated blob stream for {oid}")
            hasher.update(chunk)
            remaining -= len(chunk)
        digests[oid] = hasher.hexdigest()

    stream_blobs_batch(repo, unique_oids, _hash_one)
    return digests


def extract_blobs_batch(repo: Repo, items: Sequence[tuple[str, Path]]) -> None:
    """Stream multiple Git blobs to regular files (respecting umask) via `git cat-file --batch`."""
    if not items:
        return
    written: list[Path] = []

    def _write_one(idx: int, oid: str, size: int, stream: BinaryIO) -> None:
        dest = items[idx][1]
        dest.parent.mkdir(parents=True, exist_ok=True)
        written.append(dest)
        remaining = size
        with dest.open("wb") as handle:
            while remaining > 0:
                chunk = stream.read(min(_CHUNK_SIZE, remaining))
                if not chunk:
                    raise FossilsError(f"truncated blob stream for {oid}")
                handle.write(chunk)
                remaining -= len(chunk)

    try:
        stream_blobs_batch(repo, [oid for oid, _ in items], _write_one)
    except BaseException:
        for path in written:
            path.unlink(missing_ok=True)
        raise


def bundle_verify(repo: Repo, bundle_path: Path) -> None:
    """Verify a Git bundle's format and prerequisites against `repo`."""
    proc = run_git(
        ["bundle", "verify", str(bundle_path.resolve())],
        cwd=repo.toplevel,
        check=False,
    )
    if proc.returncode != 0:
        stderr = proc.stderr.decode("utf-8", errors="replace").strip()
        raise VerificationError(f"git bundle verify failed: {stderr}")


def bundle_list_heads(repo: Repo, bundle_path: Path) -> list[tuple[str, str]]:
    """Return `(oid, refname)` pairs advertised by a Git bundle."""
    proc = run_git(
        ["bundle", "list-heads", str(bundle_path.resolve())],
        cwd=repo.toplevel,
    )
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


def bundle_fetch(repo: Repo, bundle_path: Path, refspecs: Sequence[str]) -> None:
    """Fetch selected refspecs from a Git bundle without importing tags."""
    if refspecs:
        run_git(
            ["fetch", "--no-tags", "--", str(bundle_path.resolve()), *refspecs],
            cwd=repo.toplevel,
        )


def is_worktree_clean(repo: Repo) -> bool:
    """Return True if the working tree and index have no uncommitted changes."""
    return run_git(["status", "--porcelain", "-z"], cwd=repo.toplevel).stdout == b""


def merge_ff_only(repo: Repo, target_oid: str) -> None:
    """Fast-forward the current checked-out branch without overwriting ignored files."""
    _validate_oid(target_oid, "merge target")
    proc = run_git(
        ["merge", "--ff-only", "--no-overwrite-ignore", target_oid],
        cwd=repo.toplevel,
        check=False,
    )
    if proc.returncode != 0:
        stderr = proc.stderr.decode("utf-8", errors="replace").strip()
        raise ConflictError(f"fast-forward merge failed: {redact_url(stderr)}")


def _validate_remote_url(url: str) -> str:
    if not url or url.startswith("-") or any(ch in url for ch in ("\x00", "\n", "\r")):
        raise ConfigError(f"invalid remote URL: {redact_url(url)!r}")
    return url


def _normalize_local_target(repo: Repo, target: str) -> str:
    _validate_remote_url(target)
    if "://" not in target and ":" not in target.split("/", 1)[0]:
        candidate = Path(target).expanduser()
        if not candidate.is_absolute():
            candidate = (repo.toplevel / candidate).resolve()
        return _validate_remote_url(str(candidate))
    return target


def resolve_remote_url(repo: Repo, remote_or_url: str, *, push: bool = False) -> str:
    """Resolve a Git remote alias (fetch or push URL) or raw URL into a validated target."""
    if not remote_or_url or any(ch in remote_or_url for ch in ("\x00", "\n", "\r")):
        raise ConfigError(f"invalid remote target: {redact_url(remote_or_url)!r}")
    cmd = (
        ["remote", "get-url", "--push", "--", remote_or_url]
        if push
        else ["remote", "get-url", "--", remote_or_url]
    )
    proc = run_git(cmd, cwd=repo.toplevel, check=False)
    target = (
        proc.stdout.decode("utf-8", errors="surrogateescape").strip()
        if proc.returncode == 0
        else remote_or_url
    )
    return _normalize_local_target(repo, target)


def resolve_sync_remote_url(repo: Repo, remote_or_url: str) -> str:
    """Resolve a sync remote URL, rejecting remotes with split fetch/push URLs."""
    if not remote_or_url or any(ch in remote_or_url for ch in ("\x00", "\n", "\r")):
        raise ConfigError(f"invalid remote target: {redact_url(remote_or_url)!r}")
    fetch_proc = run_git(["remote", "get-url", "--", remote_or_url], cwd=repo.toplevel, check=False)
    if fetch_proc.returncode != 0:
        return _normalize_local_target(repo, remote_or_url)

    fetch_url = _normalize_local_target(
        repo, fetch_proc.stdout.decode("utf-8", errors="surrogateescape").strip()
    )
    push_proc = run_git(
        ["remote", "get-url", "--push", "--", remote_or_url],
        cwd=repo.toplevel,
        check=False,
    )
    if push_proc.returncode == 0:
        push_url = _normalize_local_target(
            repo, push_proc.stdout.decode("utf-8", errors="surrogateescape").strip()
        )
        if push_url != fetch_url:
            raise ConfigError(
                f"encrypted sync remote {remote_or_url!r} has separate fetch and push URLs; "
                "use a single URL for both"
            )
    return fetch_url


def ls_remote_head(remote_url: str, branch: str) -> str | None:
    """Query `refs/heads/<branch>` OID on `remote_url`, or return None if absent."""
    _validate_remote_url(remote_url)
    if not branch or branch.startswith("-") or any(ch in branch for ch in ("\x00", "\n", "\r")):
        raise FossilsError(f"invalid remote branch name: {branch!r}")
    ref = f"refs/heads/{branch}"
    proc = run_git(["ls-remote", "--heads", "--", remote_url, ref])
    for line in proc.stdout.splitlines():
        if not line:
            continue
        oid_b, ref_b = line.split(b"\t", 1)
        if ref_b.decode("utf-8") == ref:
            return oid_b.decode("ascii")
    return None


def push_branch(
    repo: Repo,
    remote_url: str,
    commit_oid: str,
    branch: str,
    *,
    conflict_prefix: str,
    error_prefix: str,
) -> None:
    """Push `commit_oid` to `refs/heads/<branch>` on `remote_url`, classifying conflicts."""
    _validate_remote_url(remote_url)
    _validate_oid(commit_oid, "commit")
    if not branch or branch.startswith("-") or any(ch in branch for ch in ("\x00", "\n", "\r")):
        raise FossilsError(f"invalid remote branch name: {branch!r}")
    proc = run_git(
        ["push", "--no-verify", "--", remote_url, f"{commit_oid}:refs/heads/{branch}"],
        cwd=repo.toplevel,
        check=False,
    )
    if proc.returncode == 0:
        return
    stderr = redact_url(proc.stderr.decode("utf-8", errors="replace").strip())
    if any(tok in stderr.lower() for tok in ("rejected", "non-fast-forward", "fetch first")):
        raise ConflictError(f"{conflict_prefix}: {stderr}")
    raise FossilsError(f"{error_prefix}: {stderr}")


def detect_remote_object_format(remote_url: str, known_oid: str | None = None) -> str:
    """Detect whether `remote_url` uses `sha1` or `sha256` without downloading repository data."""
    if known_oid is not None:
        return "sha256" if len(known_oid) == 64 else "sha1"
    _validate_remote_url(remote_url)
    proc = run_git(["ls-remote", "--", remote_url])
    for line in proc.stdout.splitlines():
        if line and b"\t" in line:
            oid_b = line.split(b"\t", 1)[0]
            return "sha256" if len(oid_b) == 64 else "sha1"
    # Completely empty remote (0 objects): bare clone negotiates object-format with zero payload.
    import tempfile

    with tempfile.TemporaryDirectory(prefix="fossils-probe-") as tmpdir:
        probe_dir = Path(tmpdir) / "probe.git"
        run_git(["clone", "--bare", "--template=", "--", remote_url, str(probe_dir)])
        fmt = run_git(["rev-parse", "--show-object-format"], cwd=probe_dir)
        return fmt.stdout.decode("ascii", errors="replace").strip() or "sha1"
