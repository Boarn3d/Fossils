"""Encrypted Git-bundle sync (`epush` / `epull`) over a rebuildable bare outer object cache.

Architectural boundary: this module MUST NEVER import `fossils.ots` or `fossils.stamp`,
or read local `pending/`.
"""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import io
import json
import os
import re
import shutil
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from fossils.age import decrypt_git_blobs_to_file, encrypt_stream_to_tree, ordered_part_items
from fossils.git import (
    Config,
    ConfigError,
    ConflictError,
    FossilsError,
    Repo,
    TreeEntry,
    VerificationError,
    bundle_fetch,
    bundle_list_heads,
    bundle_verify,
    commit_tree,
    detect_remote_object_format,
    hash_file_write,
    init_isolated_repo,
    is_ancestor,
    is_worktree_clean,
    ls_remote_head,
    ls_tree,
    ls_tree_recursive,
    merge_ff_only,
    mktree,
    redact_url,
    resolve_commit,
    resolve_ref,
    resolve_sync_remote_url,
    run_git,
    update_refs_atomic,
)
from fossils.records import (
    RECORDS_REF,
    collect_records_fingerprints,
    ensure_records_root,
    load_records_map,
    merge_records_commits,
    validate_records_tree,
)
from fossils.signing import (
    derive_public_key,
    public_key_fingerprint,
    resolve_signing_key_path,
    sign_sync_manifest,
    trusted_fingerprint_set,
    verify_sync_signature,
)

REMOTE_WORK_REF = "refs/fossils/remote/work"
REMOTE_RECORDS_REF = "refs/fossils/remote/records"
SYNCED_HEAD_REF = "refs/fossils/synced/head"
_TMP_WORK_REF = "refs/fossils/tmp/work"
_TMP_RECORDS_REF = "refs/fossils/tmp/records"
_DELTA_NAME_RE = re.compile(r"\A(\d{6})\.age\Z")
_VALID_BLOB_MODES = frozenset({"100644", "100755"})
_SYNC_ENVELOPE_MAGIC = b"FOSSILS-SYNC-V1\n"
_MAX_SYNC_HEADER_BYTES = 65536
_IO_CHUNK = 65536
_SYNC_VERIFIED_FILE = "fossils_sync_verified.json"


@dataclass(frozen=True)
class PushResult:
    """Summary returned by `epush()`."""

    mode: str
    outer_commit: str | None
    package_name: str | None
    work_oid: str
    records_oid: str
    nothing_to_push: bool = False
    records_untouched: bool = False


@dataclass(frozen=True)
class PullResult:
    """Summary returned by `epull()`."""

    outer_commit: str
    skipped_download: bool
    records_status: str
    work_status: str
    untrusted_fingerprints: tuple[str, ...] = ()
    deferred_reason: str | None = None


@dataclass(frozen=True)
class _OuterLayout:
    """Validated outer encrypted tree (`base.age` + consecutive `delta/000001.age`..)."""

    base: TreeEntry
    deltas: tuple[TreeEntry, ...]


@dataclass(frozen=True)
class _SyncVerifiedState:
    """Local cache of verified sync-package signature state for `SYNCED_HEAD_REF`."""

    outer_head: str
    all_signed: bool
    any_signed: bool
    signer_fps: tuple[str, ...]


class _ChainedStream:
    """Minimal read-only binary stream concatenating a prefix buffer and a file stream."""

    def __init__(self, prefix: bytes, body: BinaryIO) -> None:
        self._prefix = io.BytesIO(prefix)
        self._body = body

    def read(self, size: int = -1) -> bytes:
        chunk = self._prefix.read(size)
        if chunk:
            return chunk
        return self._body.read(size)


def format_sync_manifest(
    *,
    mode: str,
    package: str,
    base_oid: str,
    prev_delta_oid: str,
    bundle_sha256: str,
) -> bytes:
    """Build the canonical manifest signed under OpenSSH namespace `fossils-sync-v1`."""
    return (
        "fossils-sync-v1\n"
        f"mode={mode}\n"
        f"package={package}\n"
        f"base_oid={base_oid}\n"
        f"prev_delta_oid={prev_delta_oid}\n"
        f"bundle_sha256={bundle_sha256}\n"
    ).encode("ascii")


def _hash_file_sha256(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(_IO_CHUNK):
            hasher.update(chunk)
    return hasher.hexdigest()


def _build_signed_envelope_prefix(
    bundle_path: Path,
    *,
    signing_key: Path,
    mode: str,
    package: str,
    base_oid: str,
    prev_delta_oid: str,
) -> bytes:
    bundle_sha256 = _hash_file_sha256(bundle_path)
    manifest = format_sync_manifest(
        mode=mode,
        package=package,
        base_oid=base_oid,
        prev_delta_oid=prev_delta_oid,
        bundle_sha256=bundle_sha256,
    )
    author_pub = derive_public_key(signing_key)
    signature = sign_sync_manifest(manifest, signing_key)
    header_json = json.dumps(
        {
            "version": 1,
            "author_pub": author_pub.decode("ascii"),
            "signature": signature.decode("ascii"),
        },
        separators=(",", ":"),
        sort_keys=True,
    ).encode("ascii")
    return _SYNC_ENVELOPE_MAGIC + f"{len(header_json)}\n".encode("ascii") + header_json


def _unwrap_and_verify_package(
    decrypted_path: Path,
    bundle_path: Path,
    *,
    mode: str,
    label: str,
    base_oid: str,
    prev_delta_oid: str,
) -> str | None:
    """Unwrap an optional `FOSSILS-SYNC-V1` envelope, verify its signature, and extract bundle."""
    with decrypted_path.open("rb") as src:
        magic = src.read(len(_SYNC_ENVELOPE_MAGIC))
        if magic != _SYNC_ENVELOPE_MAGIC:
            src.close()
            os.replace(decrypted_path, bundle_path)
            return None

        len_line = src.readline(32)
        if not len_line.endswith(b"\n"):
            raise VerificationError(f"malformed sync signature header length in {label}")
        len_raw = len_line[:-1]
        if not len_raw or not len_raw.isascii() or not len_raw.isdigit():
            raise VerificationError(f"invalid sync signature header length in {label}")
        header_len = int(len_raw.decode("ascii"))
        if header_len <= 0 or header_len > _MAX_SYNC_HEADER_BYTES:
            raise VerificationError(f"sync signature header size out of range in {label}")

        header_bytes = src.read(header_len)
        if len(header_bytes) != header_len:
            raise VerificationError(f"truncated sync signature header in {label}")

        try:
            header = json.loads(header_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise VerificationError(f"corrupt sync signature header JSON in {label}") from exc

        if (
            not isinstance(header, dict)
            or set(header) != {"version", "author_pub", "signature"}
            or type(header["version"]) is not int
            or header["version"] != 1
            or not isinstance(header["author_pub"], str)
            or not isinstance(header["signature"], str)
        ):
            raise VerificationError(f"invalid sync signature header fields in {label}")

        try:
            author_pub_bytes = header["author_pub"].encode("ascii")
            sig_bytes = header["signature"].encode("ascii")
        except UnicodeEncodeError as exc:
            raise VerificationError(f"non-ASCII sync signature metadata in {label}") from exc

        hasher = hashlib.sha256()
        with bundle_path.open("wb") as dst:
            while chunk := src.read(_IO_CHUNK):
                hasher.update(chunk)
                dst.write(chunk)

    decrypted_path.unlink(missing_ok=True)
    manifest = format_sync_manifest(
        mode=mode,
        package=label,
        base_oid=base_oid,
        prev_delta_oid=prev_delta_oid,
        bundle_sha256=hasher.hexdigest(),
    )
    verify_sync_signature(manifest, author_pub_bytes, sig_bytes)
    return public_key_fingerprint(author_pub_bytes)


def _load_sync_verified(outer_repo: Repo, expected_head: str) -> _SyncVerifiedState | None:
    meta_path = outer_repo.toplevel / _SYNC_VERIFIED_FILE
    if not meta_path.is_file():
        return None
    try:
        raw = json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    if (
        not isinstance(raw, dict)
        or raw.get("outer_head") != expected_head
        or not isinstance(raw.get("all_signed"), bool)
        or not isinstance(raw.get("any_signed"), bool)
        or not isinstance(raw.get("signer_fps"), list)
        or not all(isinstance(fp, str) for fp in raw["signer_fps"])
    ):
        return None
    return _SyncVerifiedState(
        outer_head=expected_head,
        all_signed=raw["all_signed"],
        any_signed=raw["any_signed"],
        signer_fps=tuple(raw["signer_fps"]),
    )


def _save_sync_verified(outer_repo: Repo, state: _SyncVerifiedState) -> None:
    meta_path = outer_repo.toplevel / _SYNC_VERIFIED_FILE
    tmp_path = outer_repo.toplevel / f".{_SYNC_VERIFIED_FILE}.tmp.{os.getpid()}"
    payload = json.dumps(
        {
            "outer_head": state.outer_head,
            "all_signed": state.all_signed,
            "any_signed": state.any_signed,
            "signer_fps": list(state.signer_fps),
        },
        separators=(",", ":"),
        sort_keys=True,
    )
    try:
        tmp_path.write_text(payload, encoding="utf-8")
        os.replace(tmp_path, meta_path)
    except OSError:
        tmp_path.unlink(missing_ok=True)


def _outer_cache_dir(repo: Repo) -> Path:
    return repo.common_dir / "fossils" / "outer_cache.git"


@contextlib.contextmanager
def _sync_lock(repo: Repo) -> Iterator[None]:
    """Serialize concurrent `epush`/`epull` processes sharing one repository's outer cache."""
    lock_path = repo.common_dir / "fossils" / "sync.lock"
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+", encoding="utf-8") as handle:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def _oid_object_format(oid: str | None) -> str | None:
    if oid is None:
        return None
    return "sha256" if len(oid) == 64 else "sha1"


def _rebuild_outer_cache(repo: Repo, *, object_format: str | None = None) -> Repo:
    cache_dir = _outer_cache_dir(repo)
    shutil.rmtree(cache_dir, ignore_errors=True)
    outer = init_isolated_repo(cache_dir, bare=True, object_format=object_format)
    # High-entropy `age` ciphertext is incompressible; skip pointless zlib deflate & delta search.
    for key, val in (
        ("core.compression", "0"),
        ("core.looseCompression", "0"),
        ("pack.compression", "0"),
        ("pack.window", "0"),
    ):
        run_git(["config", "--local", key, val], cwd=outer.toplevel)
    return outer


def _open_outer_cache(
    repo: Repo,
    *,
    create: bool = True,
    object_format: str | None = None,
) -> Repo | None:
    cache_dir = _outer_cache_dir(repo)
    if (cache_dir / "HEAD").is_file():
        probe = run_git(["rev-parse", "--is-bare-repository"], cwd=cache_dir, check=False)
        if probe.returncode == 0 and probe.stdout.strip() == b"true":
            if object_format is not None:
                fmt_proc = run_git(
                    ["rev-parse", "--show-object-format"], cwd=cache_dir, check=False
                )
                actual_fmt = fmt_proc.stdout.decode("ascii", errors="replace").strip()
                if fmt_proc.returncode != 0 or actual_fmt != object_format:
                    return (
                        _rebuild_outer_cache(repo, object_format=object_format) if create else None
                    )
            return Repo(toplevel=cache_dir, common_dir=cache_dir)
    return _rebuild_outer_cache(repo, object_format=object_format) if create else None


def _has_readable_head(outer_repo: Repo, commit_oid: str) -> bool:
    if resolve_commit(outer_repo, commit_oid) is None:
        return False
    try:
        entries = ls_tree_recursive(outer_repo, commit_oid)
    except FossilsError:
        return False
    if not entries:
        return False
    oids = "\n".join(dict.fromkeys(e.oid for e in entries)) + "\n"
    proc = run_git(
        ["cat-file", "--batch-check"],
        cwd=outer_repo.toplevel,
        input_bytes=oids.encode("ascii"),
        check=False,
    )
    return proc.returncode == 0 and not any(
        line.endswith(b" missing") for line in proc.stdout.splitlines()
    )


def _fetch_outer_head(
    repo: Repo,
    outer_repo: Repo,
    remote_url: str,
    branch: str,
    outer_head: str,
) -> Repo:
    """Fetch outer tip into bare cache repo, self-healing if any cached object is missing."""
    if _has_readable_head(outer_repo, outer_head):
        return outer_repo

    outer_ref = f"refs/fossils/outer/{branch}"
    fetch_args = [
        "fetch",
        "--depth=1",
        "--no-tags",
        "--",
        remote_url,
        f"+refs/heads/{branch}:{outer_ref}",
    ]
    proc = run_git(fetch_args, cwd=outer_repo.toplevel, check=False)
    if proc.returncode == 0:
        fetched = resolve_ref(outer_repo, outer_ref)
        if fetched != outer_head:
            raise ConflictError("remote encrypted branch moved during fetch; retry sync")
        if _has_readable_head(outer_repo, outer_head):
            return outer_repo

    rebuilt = _rebuild_outer_cache(repo, object_format=_oid_object_format(outer_head))
    run_git(fetch_args, cwd=rebuilt.toplevel)
    if resolve_ref(rebuilt, outer_ref) != outer_head:
        raise ConflictError("remote encrypted branch moved during fetch; retry sync")
    if not _has_readable_head(rebuilt, outer_head):
        raise VerificationError(
            "invalid outer encrypted branch layout: remote commit has empty or unreadable tree"
        )
    return rebuilt


def _is_valid_pkg_entry(entry: TreeEntry) -> bool:
    return (entry.obj_type == "blob" and entry.mode in _VALID_BLOB_MODES) or (
        entry.obj_type == "tree" and entry.mode == "040000"
    )


def _parse_outer_layout(outer_repo: Repo, treeish: str) -> _OuterLayout:
    """Validate outer encrypted tree layout once and return `base.age` + ordered `delta/`."""
    root = {e.path: e for e in ls_tree(outer_repo, treeish)}
    if set(root) - {b"base.age", b"delta"} or b"base.age" not in root:
        raise VerificationError(f"invalid outer encrypted branch layout: {sorted(root)!r}")

    base = root[b"base.age"]
    if not _is_valid_pkg_entry(base):
        raise VerificationError(f"invalid base.age entry ({base.mode} {base.obj_type})")

    deltas: list[TreeEntry] = []
    if b"delta" in root:
        delta_dir = root[b"delta"]
        if delta_dir.mode != "040000" or delta_dir.obj_type != "tree":
            raise VerificationError("outer branch delta entry must be a directory")
        indexed: list[tuple[int, TreeEntry]] = []
        for entry in ls_tree(outer_repo, delta_dir.oid):
            if not _is_valid_pkg_entry(entry):
                raise VerificationError(
                    f"invalid entry ({entry.mode} {entry.obj_type}) in outer delta/: {entry.path!r}"
                )
            name = entry.path.decode("utf-8", errors="replace")
            match = _DELTA_NAME_RE.fullmatch(name)
            if match is None:
                raise VerificationError(f"unexpected file in outer delta/: {name!r}")
            indexed.append((int(match.group(1)), entry))
        indexed.sort(key=lambda item: item[0])
        if [num for num, _ in indexed] != list(range(1, len(indexed) + 1)):
            raise VerificationError("outer delta/ packages must be numbered consecutively from 1")
        deltas = [entry for _, entry in indexed]

    return _OuterLayout(base=base, deltas=tuple(deltas))


def _entry_blob_oids(outer_repo: Repo, entry: TreeEntry, label: str) -> list[str]:
    """Return ordered ciphertext blob OIDs for a single-blob or `.part`-tree outer entry."""
    if entry.obj_type == "blob" and entry.mode in _VALID_BLOB_MODES:
        return [entry.oid]
    if entry.obj_type != "tree" or entry.mode != "040000":
        raise VerificationError(f"unsupported outer ciphertext entry {label}: {entry.mode}")
    parts: list[tuple[str, str]] = []
    for part in ls_tree(outer_repo, entry.oid):
        if part.obj_type != "blob" or part.mode not in _VALID_BLOB_MODES:
            raise VerificationError(f"invalid part object in {label}: {part.path!r}")
        parts.append((part.path.decode("utf-8", errors="replace"), part.oid))
    return ordered_part_items(parts, label)


def _store_encrypted_entry(outer_repo: Repo, pkg_path: Path) -> TreeEntry:
    """Write a generated ciphertext file or `.part` directory into bare `outer_repo`."""
    name_b = pkg_path.name.encode("ascii")
    if pkg_path.is_file() and not pkg_path.is_symlink():
        return TreeEntry("100644", "blob", hash_file_write(outer_repo, pkg_path), name_b)
    if pkg_path.is_dir() and not pkg_path.is_symlink():
        items: list[tuple[str, Path]] = []
        for child in pkg_path.iterdir():
            if child.is_symlink() or not child.is_file():
                raise FossilsError(f"unexpected entry in generated ciphertext dir: {child}")
            items.append((child.name, child))
        part_entries = [
            TreeEntry("100644", "blob", hash_file_write(outer_repo, part), part.name.encode("ascii"))
            for part in ordered_part_items(items, str(pkg_path))
        ]
        return TreeEntry("040000", "tree", mktree(outer_repo, part_entries), name_b)
    raise FossilsError(f"missing generated ciphertext output: {pkg_path}")


def _create_verified_encrypted_bundle(
    repo: Repo,
    bundle_args: list[str],
    expected_heads: set[tuple[str, str]],
    dest_dir: Path,
    pkg_name: str,
    *,
    recipients: tuple[str, ...],
    chunk_size_bytes: int,
    age_bin: str,
    signing_key: Path | None = None,
    sync_mode: str = "full",
    pkg_label: str | None = None,
    base_oid: str = "",
    prev_delta_oid: str = "",
) -> Path:
    """Build bundle, verify advertised heads match pinned OIDs, optionally sign, and encrypt."""
    tmp_bundle = dest_dir / f".plain-{pkg_name}.bundle"
    try:
        run_git(["bundle", "create", str(tmp_bundle), *bundle_args], cwd=repo.toplevel)
        if set(bundle_list_heads(repo, tmp_bundle)) != expected_heads:
            raise ConflictError("repository refs changed while creating bundle; retry epush")
        prefix = b""
        if signing_key is not None:
            prefix = _build_signed_envelope_prefix(
                tmp_bundle,
                signing_key=signing_key,
                mode=sync_mode,
                package=pkg_label if pkg_label is not None else pkg_name,
                base_oid=base_oid,
                prev_delta_oid=prev_delta_oid,
            )
        with tmp_bundle.open("rb") as bundle_stream:
            src_stream: BinaryIO = (
                _ChainedStream(prefix, bundle_stream)  # type: ignore[assignment]
                if prefix
                else bundle_stream
            )
            encrypt_stream_to_tree(
                src_stream,
                dest_dir,
                pkg_name,
                recipients=recipients,
                chunk_size_bytes=chunk_size_bytes,
                age_bin=age_bin,
            )
    finally:
        tmp_bundle.unlink(missing_ok=True)
    return dest_dir / pkg_name


def _resolve_identity_paths(repo: Repo, identities: tuple[str, ...]) -> list[str]:
    if not identities:
        raise ConfigError("fossils.ageIdentity is not configured")
    resolved: list[str] = []
    for raw in identities:
        path = Path(raw).expanduser()
        if not path.is_absolute():
            path = repo.toplevel / path
        if not path.is_file():
            raise ConfigError(f"age identity file not found: {path}")
        resolved.append(str(path))
    return resolved


def _cleanup_tmp_refs(repo: Repo) -> None:
    updates = [
        (ref, None, oid)
        for ref in (_TMP_WORK_REF, _TMP_RECORDS_REF)
        if (oid := resolve_ref(repo, ref)) is not None
    ]
    if updates:
        with contextlib.suppress(FossilsError):
            update_refs_atomic(repo, updates)


def epush(
    repo: Repo,
    config: Config,
    *,
    full: bool = False,
    delta: bool = False,
    force: bool = False,
    chunk_size_bytes: int | None = None,
) -> PushResult:
    """Encrypt work + formal records Git bundles and push to the remote encrypted branch."""
    if full and delta:
        raise ConfigError("--full and --delta are mutually exclusive")
    if force and not full:
        raise ConfigError("--force requires --full")
    if not config.remote:
        raise ConfigError("fossils.remote is not configured")
    if not config.age_recipients:
        raise ConfigError("fossils.ageRecipient is not configured")

    with _sync_lock(repo):
        return _epush_locked(
            repo,
            config,
            full=full,
            delta=delta,
            force=force,
            chunk_size_bytes=chunk_size_bytes,
        )


def _epush_locked(
    repo: Repo,
    config: Config,
    *,
    full: bool,
    delta: bool,
    force: bool,
    chunk_size_bytes: int | None,
) -> PushResult:
    work_ref = f"refs/heads/{config.work_branch}"
    local_work = resolve_commit(repo, work_ref)
    if local_work is None:
        raise ConfigError(f"work branch {config.work_branch!r} has no commits")

    remote_work = resolve_ref(repo, REMOTE_WORK_REF)
    remote_records = resolve_ref(repo, REMOTE_RECORDS_REF)
    remote_url = resolve_sync_remote_url(repo, config.remote or "")
    remote_branch = config.remote_branch
    outer_head = ls_remote_head(remote_url, remote_branch)
    remote_fmt = detect_remote_object_format(remote_url, outer_head)

    cached_repo = _open_outer_cache(repo, create=False, object_format=remote_fmt)
    synced_oid = resolve_ref(cached_repo, SYNCED_HEAD_REF) if cached_repo is not None else None

    records_untouched = False
    if outer_head is None:
        if delta:
            raise ConfigError("cannot run --delta on an empty remote branch; run epush --full")
        local_records = ensure_records_root(repo)
        mode = "full"
    else:
        if remote_work is None or remote_records is None or synced_oid != outer_head:
            raise ConflictError(
                "remote encrypted branch does not match local tracking state/cache; "
                "run epull first"
            )
        local_records = resolve_ref(repo, RECORDS_REF)
        records_contains_remote = local_records is not None and is_ancestor(
            repo, remote_records, local_records
        )
        mode = "full" if full else "delta"
        if mode == "full":
            if not records_contains_remote:
                raise ConflictError(
                    "local records does not contain remote/records; "
                    "run epull and verify remote proofs before --full"
                )
            if not force and not is_ancestor(repo, remote_work, local_work):
                raise ConflictError(
                    "work branch diverged from remote/work; run epull to merge, "
                    "or pass --full --force to replace rewritten work history"
                )
        elif not records_contains_remote:
            # Allow work-only delta push when this device has NO new local proofs of its own
            # (e.g. a travel laptop without a Bitcoin node); reject true local/remote divergence.
            if local_records is not None and not is_ancestor(repo, local_records, remote_records):
                raise ConflictError(
                    "local records diverged from remote/records; "
                    "verify and merge remote proofs via epull first"
                )
            records_untouched = True

    push_work = True
    push_records = not records_untouched
    if mode == "delta":
        assert remote_work is not None and remote_records is not None
        if not is_ancestor(repo, remote_work, local_work):
            raise ConflictError(
                "work branch diverged from remote/work; run epull or reconcile history first"
            )
        push_work = local_work != remote_work
        push_records = (not records_untouched) and (local_records != remote_records)
        if not push_work and not push_records:
            return PushResult(
                mode="delta",
                outer_commit=None,
                package_name=None,
                work_oid=local_work,
                records_oid=(
                    remote_records if records_untouched else (local_records or remote_records)
                ),
                nothing_to_push=True,
                records_untouched=records_untouched,
            )

    eff_chunk_bytes = (
        chunk_size_bytes if chunk_size_bytes is not None else config.chunk_size_mib * 1024 * 1024
    )
    outer_repo = _open_outer_cache(repo, create=True, object_format=remote_fmt)
    assert outer_repo is not None
    prev_layout: _OuterLayout | None = None
    if outer_head is not None:
        outer_repo = _fetch_outer_head(repo, outer_repo, remote_url, remote_branch, outer_head)
        prev_layout = _parse_outer_layout(outer_repo, outer_head)

    signing_key_path: Path | None = None
    signing_fp: str | None = None
    if config.signing_key is not None:
        signing_key_path = resolve_signing_key_path(repo, config.signing_key)
        signing_fp = public_key_fingerprint(derive_public_key(signing_key_path))

    prev_verified = (
        _load_sync_verified(outer_repo, outer_head) if outer_head is not None else None
    )

    stage_parent = repo.common_dir / "fossils"
    stage_parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".tmp-epush-", dir=stage_parent) as tmpdir:
        if mode == "full":
            assert local_records is not None
            pkg_name = "base.age"
            pkg_display = "base.age"
            bundle_args = [work_ref, RECORDS_REF]
            expected_heads = {(local_work, work_ref), (local_records, RECORDS_REF)}
            manifest_base_oid = ""
            manifest_prev_delta_oid = ""
        else:
            assert prev_layout is not None and remote_work is not None and remote_records is not None
            pkg_name = f"{len(prev_layout.deltas) + 1:06d}.age"
            pkg_display = f"delta/{pkg_name}"
            manifest_base_oid = prev_layout.base.oid
            manifest_prev_delta_oid = prev_layout.deltas[-1].oid if prev_layout.deltas else ""
            bundle_args = []
            expected_heads = set()
            if push_work:
                bundle_args.extend([work_ref, f"^{remote_work}"])
                expected_heads.add((local_work, work_ref))
            if push_records:
                assert local_records is not None
                bundle_args.extend([RECORDS_REF, f"^{remote_records}"])
                expected_heads.add((local_records, RECORDS_REF))

        pkg_path = _create_verified_encrypted_bundle(
            repo,
            bundle_args,
            expected_heads,
            Path(tmpdir),
            pkg_name,
            recipients=config.age_recipients,
            chunk_size_bytes=eff_chunk_bytes,
            age_bin=config.age_bin,
            signing_key=signing_key_path,
            sync_mode=mode,
            pkg_label=pkg_display,
            base_oid=manifest_base_oid,
            prev_delta_oid=manifest_prev_delta_oid,
        )
        new_entry = _store_encrypted_entry(outer_repo, pkg_path)

    if mode == "full":
        new_outer_tree = mktree(outer_repo, [new_entry])
    else:
        assert prev_layout is not None
        new_delta_tree = mktree(outer_repo, [*prev_layout.deltas, new_entry])
        new_outer_tree = mktree(
            outer_repo,
            [prev_layout.base, TreeEntry("040000", "tree", new_delta_tree, b"delta")],
        )

    checked = _parse_outer_layout(outer_repo, new_outer_tree)
    if mode == "full":
        if checked.base.oid != new_entry.oid:
            raise FossilsError("generated outer tree missing expected base.age object")
    elif not checked.deltas or checked.deltas[-1] != new_entry:
        raise FossilsError(f"generated outer tree missing expected {pkg_display} object")

    parents = [outer_head] if outer_head is not None else []
    new_outer_oid = commit_tree(
        outer_repo, new_outer_tree, parents, f"fossils: sync ({mode}) {pkg_display}"
    )

    push_proc = run_git(
        ["push", "--no-verify", "--", remote_url, f"{new_outer_oid}:refs/heads/{remote_branch}"],
        cwd=outer_repo.toplevel,
        check=False,
    )
    if push_proc.returncode != 0:
        stderr = redact_url(push_proc.stderr.decode("utf-8", errors="replace").strip())
        if any(tok in stderr.lower() for tok in ("rejected", "non-fast-forward", "fetch first")):
            raise ConflictError(f"remote push rejected (concurrent update): {stderr}")
        raise FossilsError(f"git push to encrypted remote failed: {stderr}")

    new_remote_records = local_records if push_records else remote_records
    assert new_remote_records is not None

    # Update main repo tracking refs BEFORE cache synced ref (matches epull crash safety).
    update_refs_atomic(
        repo,
        [
            (REMOTE_WORK_REF, local_work, remote_work),
            (REMOTE_RECORDS_REF, new_remote_records, remote_records),
        ],
    )
    update_refs_atomic(
        outer_repo,
        [
            (f"refs/fossils/outer/{remote_branch}", new_outer_oid, ""),
            (SYNCED_HEAD_REF, new_outer_oid, ""),
        ],
    )
    if mode == "full":
        _save_sync_verified(
            outer_repo,
            _SyncVerifiedState(
                outer_head=new_outer_oid,
                all_signed=signing_fp is not None,
                any_signed=signing_fp is not None,
                signer_fps=(signing_fp,) if signing_fp is not None else (),
            ),
        )
    elif prev_verified is not None:
        combined_fps = set(prev_verified.signer_fps)
        if signing_fp is not None:
            combined_fps.add(signing_fp)
        _save_sync_verified(
            outer_repo,
            _SyncVerifiedState(
                outer_head=new_outer_oid,
                all_signed=prev_verified.all_signed and (signing_fp is not None),
                any_signed=prev_verified.any_signed or (signing_fp is not None),
                signer_fps=tuple(sorted(combined_fps)),
            ),
        )
    if mode == "full":
        run_git(["prune", "--expire=now"], cwd=outer_repo.toplevel, check=False)

    return PushResult(
        mode=mode,
        outer_commit=new_outer_oid,
        package_name=pkg_display,
        work_oid=local_work,
        records_oid=new_remote_records,
        records_untouched=records_untouched,
    )


def _merge_pulled_records(
    repo: Repo,
    config: Config,
    remote_records: str,
    *,
    ots_backend: object | None,
) -> tuple[str, tuple[str, ...], str | None]:
    local_records = resolve_ref(repo, RECORDS_REF)

    try:
        remote_rmap = load_records_map(repo, remote_records)
        local_rmap = load_records_map(repo, local_records) if local_records is not None else None
    except (VerificationError, FossilsError) as exc:
        return "deferred", (), str(exc)

    if local_records is None and not remote_rmap.proofs:
        update_refs_atomic(repo, [(RECORDS_REF, remote_records, None)])
        return "initialized", (), None

    has_new_proofs = any(
        pid not in (local_rmap.proofs.get(h, {}) if local_rmap is not None else {})
        for h, pid_map in remote_rmap.proofs.items()
        for pid in pid_map
    )

    trusted_fps: frozenset[str] = frozenset()
    if has_new_proofs:
        try:
            trusted_fps = trusted_fingerprint_set(repo, config)
        except (ConfigError, VerificationError, FossilsError) as exc:
            return "deferred", (), str(exc)
        if not trusted_fps:
            try:
                return "untrusted_pending", collect_records_fingerprints(repo, remote_records), None
            except (VerificationError, FossilsError) as exc:
                return "deferred", (), str(exc)

    try:
        if local_records is None:
            validate_records_tree(
                repo,
                remote_records,
                trusted_fps=trusted_fps,
                ots_backend=ots_backend,  # type: ignore[arg-type]
                ots_bin=config.ots_bin,
                strict_ots=True,
            )
            update_refs_atomic(repo, [(RECORDS_REF, remote_records, None)])
            return "initialized", (), None

        merged_oid = merge_records_commits(
            repo,
            local_records,
            remote_records,
            trusted_fps=trusted_fps,
            ots_backend=ots_backend,  # type: ignore[arg-type]
            ots_bin=config.ots_bin,
            strict_ots=True,
            local_map=local_rmap,
            remote_map=remote_rmap,
        )
        if merged_oid == local_records:
            return ("synced" if local_records == remote_records else "ahead"), (), None
        update_refs_atomic(repo, [(RECORDS_REF, merged_oid, local_records)])
        return ("fast_forwarded" if merged_oid == remote_records else "merged"), (), None
    except ConflictError:
        raise
    except (VerificationError, FossilsError) as exc:
        return "deferred", (), str(exc)


def _update_pulled_work(repo: Repo, config: Config, remote_work: str) -> str:
    work_ref = f"refs/heads/{config.work_branch}"
    local_work = resolve_commit(repo, work_ref)
    head_proc = run_git(["symbolic-ref", "--quiet", "HEAD"], cwd=repo.toplevel, check=False)
    current_ref = head_proc.stdout.decode("utf-8", errors="replace").strip()

    if local_work is None:
        # Allow initial checkout on ANY clean unborn repository (e.g. `git init -b master`
        # with default `workBranch=main`), while never yanking HEAD off an active branch
        # that already has commits.
        if resolve_commit(repo, "HEAD") is not None:
            return "branch_not_checked_out"
        if not is_worktree_clean(repo):
            return "dirty_skipped"
        proc = run_git(
            ["checkout", "--no-overwrite-ignore", "-B", config.work_branch, remote_work],
            cwd=repo.toplevel,
            check=False,
        )
        if proc.returncode != 0:
            stderr = redact_url(proc.stderr.decode("utf-8", errors="replace").strip())
            raise ConflictError(f"failed to check out {config.work_branch!r}: {stderr}")
        return "checked_out"
    if local_work == remote_work:
        return "synced"
    if is_ancestor(repo, local_work, remote_work):
        if current_ref != work_ref:
            return "branch_not_checked_out"
        if not is_worktree_clean(repo):
            return "dirty_skipped"
        merge_ff_only(repo, remote_work)
        return "fast_forwarded"
    return "ahead" if is_ancestor(repo, remote_work, local_work) else "diverged"


def epull(
    repo: Repo,
    config: Config,
    *,
    remote: str | None = None,
    ots_backend: object | None = None,
    allow_untrusted: bool = False,
) -> PullResult:
    """Download, decrypt, verify, and merge encrypted work + formal records from remote."""
    target_remote = remote if remote is not None else config.remote
    if not target_remote:
        raise ConfigError("no remote specified and fossils.remote is not configured")
    identity_paths = _resolve_identity_paths(repo, config.age_identities)

    with _sync_lock(repo):
        return _epull_locked(
            repo,
            config,
            target_remote=target_remote,
            identity_paths=identity_paths,
            ots_backend=ots_backend,
            allow_untrusted=allow_untrusted,
        )


def _epull_locked(
    repo: Repo,
    config: Config,
    *,
    target_remote: str,
    identity_paths: list[str],
    ots_backend: object | None,
    allow_untrusted: bool = False,
) -> PullResult:
    remote_url = resolve_sync_remote_url(repo, target_remote)
    remote_branch = config.remote_branch
    work_ref = f"refs/heads/{config.work_branch}"
    allowed_refs = {work_ref, RECORDS_REF}

    trust_configured = (config.signing_key is not None) or bool(config.trusted_fingerprints)
    trusted_fps: frozenset[str] = frozenset()
    try:
        trusted_fps = trusted_fingerprint_set(repo, config)
    except ConfigError:
        if config.trusted_fingerprints:
            trusted_fps = frozenset(config.trusted_fingerprints)

    outer_head = ls_remote_head(remote_url, remote_branch)
    if outer_head is None:
        raise FossilsError(
            f"remote branch {remote_branch!r} not found at {redact_url(target_remote)}"
        )

    remote_fmt = _oid_object_format(outer_head)
    cur_remote_work = resolve_ref(repo, REMOTE_WORK_REF)
    cur_remote_records = resolve_ref(repo, REMOTE_RECORDS_REF)
    cached_repo = _open_outer_cache(repo, create=False, object_format=remote_fmt)
    synced_oid = resolve_ref(cached_repo, SYNCED_HEAD_REF) if cached_repo is not None else None

    skipped_download = False
    sync_state: _SyncVerifiedState | None = None
    if (
        synced_oid == outer_head
        and cur_remote_work is not None
        and cur_remote_records is not None
        and cached_repo is not None
    ):
        cached_state = _load_sync_verified(cached_repo, outer_head)
        if cached_state is not None:
            if trusted_fps:
                if not cached_state.all_signed:
                    raise VerificationError(
                        "remote encrypted sync bundle is unsigned; trusted signature required"
                    )
                untrusted = sorted(set(cached_state.signer_fps) - trusted_fps)
                if untrusted:
                    raise VerificationError(
                        f"remote encrypted sync bundle signed by untrusted key(s): "
                        f"{', '.join(untrusted)}"
                    )
            skipped_download = True
            sync_state = cached_state

    if not skipped_download:
        outer_repo = _open_outer_cache(repo, create=True, object_format=remote_fmt)
        assert outer_repo is not None
        outer_repo = _fetch_outer_head(repo, outer_repo, remote_url, remote_branch, outer_head)
        new_layout = _parse_outer_layout(outer_repo, outer_head)

        # Replay only tail deltas when `synced_oid` shares the exact same base and delta prefix
        # AND was already verified under the current trust policy.
        replay_specs: list[tuple[str, str, str, str, TreeEntry]] | None = None
        base_verified: _SyncVerifiedState | None = None
        if (
            synced_oid is not None
            and cur_remote_work is not None
            and cur_remote_records is not None
            and resolve_commit(outer_repo, synced_oid) is not None
        ):
            prev_state = _load_sync_verified(outer_repo, synced_oid)
            prev_trusted_ok = prev_state is not None and (
                not trusted_fps
                or (prev_state.all_signed and set(prev_state.signer_fps) <= trusted_fps)
            )
            if prev_trusted_ok:
                with contextlib.suppress(FossilsError):
                    old_layout = _parse_outer_layout(outer_repo, synced_oid)
                    n_old = len(old_layout.deltas)
                    if (
                        old_layout.base == new_layout.base
                        and n_old <= len(new_layout.deltas)
                        and new_layout.deltas[:n_old] == old_layout.deltas
                    ):
                        replay_specs = [
                            (
                                "delta",
                                f"delta/{new_layout.deltas[i].path.decode('ascii')}",
                                new_layout.base.oid,
                                new_layout.deltas[i - 1].oid if i > 0 else "",
                                new_layout.deltas[i],
                            )
                            for i in range(n_old, len(new_layout.deltas))
                        ]
                        base_verified = prev_state

        if replay_specs is not None:
            assert base_verified is not None
            tmp_work: str | None = cur_remote_work
            tmp_records: str | None = cur_remote_records
            all_signed = base_verified.all_signed
            any_signed = base_verified.any_signed
            observed_fps: set[str] = set(base_verified.signer_fps)
        else:
            replay_specs = [
                ("full", "base.age", "", "", new_layout.base),
                *(
                    (
                        "delta",
                        f"delta/{new_layout.deltas[i].path.decode('ascii')}",
                        new_layout.base.oid,
                        new_layout.deltas[i - 1].oid if i > 0 else "",
                        new_layout.deltas[i],
                    )
                    for i in range(len(new_layout.deltas))
                ),
            ]
            tmp_work = None
            tmp_records = None
            all_signed = True
            any_signed = False
            observed_fps = set()

        stage_parent = repo.common_dir / "fossils"
        stage_parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix=".tmp-epull-", dir=stage_parent) as tmpdir:
            tmp_root = Path(tmpdir)
            try:
                for idx, (pkg_mode, label, exp_base_oid, exp_prev_delta_oid, entry) in enumerate(
                    replay_specs
                ):
                    decrypted_path = tmp_root / f"pkg-{idx}.decrypted"
                    bundle_path = tmp_root / f"pkg-{idx}.bundle"
                    decrypt_git_blobs_to_file(
                        outer_repo,
                        _entry_blob_oids(outer_repo, entry, label),
                        decrypted_path,
                        identities=identity_paths,
                        age_bin=config.age_bin,
                    )
                    signer_fp = _unwrap_and_verify_package(
                        decrypted_path,
                        bundle_path,
                        mode=pkg_mode,
                        label=label,
                        base_oid=exp_base_oid,
                        prev_delta_oid=exp_prev_delta_oid,
                    )
                    if signer_fp is None:
                        all_signed = False
                        if trusted_fps:
                            raise VerificationError(
                                f"unsigned encrypted sync bundle {label!r}: "
                                "trusted signature required"
                            )
                    else:
                        any_signed = True
                        observed_fps.add(signer_fp)
                        if trusted_fps and signer_fp not in trusted_fps:
                            raise VerificationError(
                                f"encrypted sync bundle {label!r} signed by untrusted key "
                                f"{signer_fp}"
                            )

                    bundle_verify(repo, bundle_path)
                    heads = bundle_list_heads(repo, bundle_path)
                    if not heads:
                        raise VerificationError(f"empty bundle head list in {label}")

                    seen_refs: set[str] = set()
                    refspecs: list[str] = []
                    for oid, refname in heads:
                        if refname not in allowed_refs or refname in seen_refs:
                            raise VerificationError(
                                f"unexpected or duplicate ref in bundle {label}: {refname!r}"
                            )
                        seen_refs.add(refname)
                        if refname == work_ref:
                            refspecs.append(f"+{work_ref}:{_TMP_WORK_REF}")
                            tmp_work = oid
                        else:
                            refspecs.append(f"+{RECORDS_REF}:{_TMP_RECORDS_REF}")
                            tmp_records = oid
                    bundle_fetch(repo, bundle_path, refspecs)
                    bundle_path.unlink(missing_ok=True)

                if tmp_work is None or tmp_records is None:
                    raise VerificationError("replayed bundles did not yield both work and records")
                if (
                    resolve_commit(repo, tmp_work) != tmp_work
                    or resolve_commit(repo, tmp_records) != tmp_records
                ):
                    raise VerificationError("replayed OIDs are not direct commit objects")

                atomic_updates: list[tuple[str, str | None, str | None]] = [
                    (REMOTE_WORK_REF, tmp_work, cur_remote_work),
                    (REMOTE_RECORDS_REF, tmp_records, cur_remote_records),
                ]
                for tmp_ref in (_TMP_WORK_REF, _TMP_RECORDS_REF):
                    if (tmp_oid := resolve_ref(repo, tmp_ref)) is not None:
                        atomic_updates.append((tmp_ref, None, tmp_oid))
                update_refs_atomic(repo, atomic_updates)
            except BaseException:
                _cleanup_tmp_refs(repo)
                raise

        sync_state = _SyncVerifiedState(
            outer_head=outer_head,
            all_signed=all_signed,
            any_signed=any_signed,
            signer_fps=tuple(sorted(observed_fps)),
        )
        update_refs_atomic(outer_repo, [(SYNCED_HEAD_REF, outer_head, "")])
        _save_sync_verified(outer_repo, sync_state)
        cur_remote_work = tmp_work
        cur_remote_records = tmp_records

    assert cur_remote_work is not None and cur_remote_records is not None
    assert sync_state is not None

    untrusted_work_gate = (
        not trusted_fps and (sync_state.any_signed or trust_configured) and not allow_untrusted
    )
    records_status, untrusted_record_fps, deferred_reason = _merge_pulled_records(
        repo, config, cur_remote_records, ots_backend=ots_backend
    )
    if untrusted_work_gate:
        work_status = "untrusted_pending"
        combined_untrusted = tuple(sorted(set(sync_state.signer_fps) | set(untrusted_record_fps)))
    else:
        work_status = _update_pulled_work(repo, config, cur_remote_work)
        combined_untrusted = untrusted_record_fps

    return PullResult(
        outer_commit=outer_head,
        skipped_download=skipped_download,
        records_status=records_status,
        work_status=work_status,
        untrusted_fingerprints=combined_untrusted,
        deferred_reason=deferred_reason,
    )
