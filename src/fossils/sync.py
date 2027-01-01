"""Encrypted Git-bundle sync (`epush` / `epull`) over a rebuildable bare outer object cache.

Architectural boundary: this module MUST NEVER import `fossils.ots` or `fossils.stamp`,
or read local `pending/`.
"""

from __future__ import annotations

import contextlib
import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

from fossils.age import (
    age_recipient_targets_digest,
    decrypt_git_blobs_to_file,
    encrypt_stream_to_tree,
    ordered_part_items,
)
from fossils.config import Config
from fossils.merkle import reject_git_lfs_pointers, validate_tree_paths
from fossils.git import (
    ConfigError,
    ConflictError,
    FossilsError,
    Repo,
    TreeEntry,
    VerificationError,
    WorkRepo,
    detect_remote_object_format,
    ls_remote_head,
    redact_url,
    temp_dir,
)
from fossils.records import (
    RECORDS_REF,
    ProofVerifier,
    RecordsCommit,
    create_records_root,
    prepare_pulled_records,
)

REMOTE_WORK_REF = "refs/fossils/remote/work"
REMOTE_RECORDS_REF = "refs/fossils/remote/records"
REMOTE_RECIPIENTS_REF = "refs/fossils/remote/recipients"
BUNDLE_RECIPIENTS_REF = "refs/fossils/recipients"
SYNCED_HEAD_REF = "refs/fossils/synced/head"
SYNCED_WORK_BRANCH_REF = "refs/fossils/synced/work-branch"
_TMP_REF_PREFIX = "refs/fossils/tmp"
_RECIPIENTS_FILENAME = b"recipients.sha256"
_DELTA_NAME_RE = re.compile(r"\A([0-9]{6})\.age\Z")
_OID_HEX_RE = re.compile(r"\A[0-9a-f]{40}(?:[0-9a-f]{24})?\Z")
_SHA256_HEX_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_VALID_BLOB_MODES = frozenset({"100644", "100755"})
# High-entropy `age` ciphertext is incompressible; skip pointless zlib deflate & delta search.
_OUTER_CACHE_CONFIG: dict[str, str] = {
    "core.compression": "0",
    "core.looseCompression": "0",
    "pack.compression": "0",
    "pack.window": "0",
}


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
    recipients_mismatch: bool = False


@dataclass(frozen=True)
class RemoteReplaySummary:
    """Summary of a zero-trust isolated replay of the encrypted sync remote."""

    remote_url: str
    remote_branch: str
    outer_commit: str
    delta_count: int
    inner_object_format: str
    work_oid: str
    records_oid: str
    work_commit_date: str


@dataclass(frozen=True)
class _OuterPackage:
    """Validated encrypted outer package (`base.age` or `delta/NNNNNN.age`) with ordered blob OIDs."""

    name: str
    entry: TreeEntry
    blob_oids: tuple[str, ...]


@dataclass(frozen=True)
class _OuterCommit:
    """Deeply immutable, validated outer encrypted commit (`base.age` + ordered `delta/`)."""

    commit_oid: str
    base: _OuterPackage
    deltas: tuple[_OuterPackage, ...]

    @classmethod
    def load(cls, outer_repo: Repo, commit_oid: str) -> _OuterCommit:
        """Validate the full outer encrypted tree (including `.part` chunks) in one Git call."""
        entries = outer_repo.ls_tree_recursive_with_trees(commit_oid)
        root: dict[bytes, TreeEntry] = {}
        base_parts: list[tuple[str, str]] = []
        delta_indexed: dict[int, tuple[str, TreeEntry]] = {}
        delta_parts: dict[str, list[tuple[str, str]]] = {}

        for entry in entries:
            parts = entry.path.split(b"/")
            depth = len(parts)
            if depth == 1:
                root[parts[0]] = entry
            elif depth == 2 and parts[0] == b"base.age":
                if entry.obj_type != "blob" or entry.mode not in _VALID_BLOB_MODES:
                    raise VerificationError(f"invalid part object in base.age: {entry.path!r}")
                base_parts.append((parts[1].decode("utf-8", errors="replace"), entry.oid))
            elif depth == 2 and parts[0] == b"delta":
                if not _is_valid_pkg_entry(entry):
                    raise VerificationError(
                        f"invalid entry ({entry.mode} {entry.obj_type}) in outer delta/: {entry.path!r}"
                    )
                name = parts[1].decode("utf-8", errors="replace")
                match = _DELTA_NAME_RE.fullmatch(name)
                if match is None:
                    raise VerificationError(f"unexpected file in outer delta/: {name!r}")
                delta_indexed[int(match.group(1))] = (
                    name,
                    TreeEntry(entry.mode, entry.obj_type, entry.oid, parts[1]),
                )
            elif depth == 3 and parts[0] == b"delta":
                name = parts[1].decode("utf-8", errors="replace")
                if _DELTA_NAME_RE.fullmatch(name) is None:
                    raise VerificationError(f"unexpected file in outer delta/: {name!r}")
                if entry.obj_type != "blob" or entry.mode not in _VALID_BLOB_MODES:
                    raise VerificationError(
                        f"invalid part object in delta/{name}: {entry.path!r}"
                    )
                delta_parts.setdefault(name, []).append(
                    (parts[2].decode("utf-8", errors="replace"), entry.oid)
                )
            else:
                raise VerificationError(f"unexpected nested entry in outer tree: {entry.path!r}")

        if set(root) - {b"base.age", b"delta"} or b"base.age" not in root:
            raise VerificationError(f"invalid outer encrypted branch layout: {sorted(root)!r}")

        base_entry = root[b"base.age"]
        if not _is_valid_pkg_entry(base_entry):
            raise VerificationError(
                f"invalid base.age entry ({base_entry.mode} {base_entry.obj_type})"
            )
        base_blobs = (
            (base_entry.oid,)
            if base_entry.obj_type == "blob"
            else tuple(ordered_part_items(base_parts, "base.age"))
        )
        base_pkg = _OuterPackage(name="base.age", entry=base_entry, blob_oids=base_blobs)

        deltas: list[_OuterPackage] = []
        if b"delta" in root:
            delta_dir = root[b"delta"]
            if delta_dir.mode != "040000" or delta_dir.obj_type != "tree":
                raise VerificationError("outer branch delta entry must be a directory")
            ordered_nums = sorted(delta_indexed)
            if ordered_nums != list(range(1, len(ordered_nums) + 1)):
                raise VerificationError("outer delta/ packages must be numbered consecutively from 1")
            for num in ordered_nums:
                name, d_entry = delta_indexed[num]
                label = f"delta/{name}"
                d_blobs = (
                    (d_entry.oid,)
                    if d_entry.obj_type == "blob"
                    else tuple(ordered_part_items(delta_parts.get(name, ()), label))
                )
                deltas.append(_OuterPackage(name=label, entry=d_entry, blob_oids=d_blobs))

        return cls(commit_oid=commit_oid, base=base_pkg, deltas=tuple(deltas))


@dataclass(frozen=True)
class _TrackingState:
    """Lock-scoped snapshot of durable `refs/fossils/remote/*` tracking refs."""

    work: str | None
    records: str | None
    recipients_ref: str | None
    recipient_baseline: tuple[str, str] | None


def _oid_object_format(oid: str | None) -> str | None:
    if oid is None:
        return None
    return "sha256" if len(oid) == 64 else "sha1"


def _has_readable_outer_head(outer: Repo, commit_oid: str) -> bool:
    if outer.resolve_commit(commit_oid) is None:
        return False
    try:
        entries = outer.ls_tree_recursive(commit_oid)
    except FossilsError:
        return False
    if not entries:
        return False
    return outer.objects_exist([e.oid for e in entries])


def _fetch_checked_outer_head(
    outer: Repo,
    remote_url: str,
    remote_branch: str,
    outer_head: str,
    *,
    moved_message: str = "remote encrypted branch moved during fetch; retry sync",
) -> None:
    outer_ref = f"refs/fossils/outer/{remote_branch}"
    outer.fetch_ref(remote_url, f"+refs/heads/{remote_branch}:{outer_ref}", depth=1)
    if outer.resolve_ref(outer_ref) != outer_head:
        raise ConflictError(moved_message)
    if not _has_readable_outer_head(outer, outer_head):
        raise VerificationError(
            "invalid outer encrypted branch layout: remote commit has empty or unreadable tree"
        )


class _SyncSession:
    """Exclusive `sync.lock` session owning local tracking state, `outer_cache.git`, and temp refs."""

    def __init__(
        self,
        repo: WorkRepo,
        config: Config,
        *,
        work_branch: str,
        remote_branch: str,
        identity_paths: Sequence[str],
    ) -> None:
        self.repo = repo
        self.config = config
        self.work_branch = work_branch
        self.work_ref = f"refs/heads/{work_branch}"
        self.remote_branch = remote_branch
        self.identity_paths = tuple(identity_paths)
        self.fossils_dir = repo.common_dir / "fossils"
        self.cache_path = self.fossils_dir / "outer_cache.git"
        self._outer: Repo | None = None
        self._touched_tmp_refs = False
        self.tracking = self._load_tracking_state()

    @contextlib.contextmanager
    def temp_stage(self, prefix: str) -> Iterator[Path]:
        """Yield an auto-cleaned staging temp directory under `.git/fossils/`."""
        self.fossils_dir.mkdir(parents=True, exist_ok=True)
        with temp_dir(prefix=prefix, dir=self.fossils_dir) as tmpdir:
            yield tmpdir

    @classmethod
    @contextlib.contextmanager
    def open(
        cls,
        repo: WorkRepo,
        config: Config,
        *,
        work_branch: str,
        remote_branch: str,
        identity_paths: Sequence[str] = (),
    ) -> Iterator[_SyncSession]:
        """Acquire `sync.lock`, load tracking state, manage cache lifetime, and clean up temp refs."""
        with (
            repo.lock("sync.lock"),
            repo.ssh_key_context(config.sync_ssh_key, "[sync].ssh_key"),
        ):
            session = cls(
                repo,
                config,
                work_branch=work_branch,
                remote_branch=remote_branch,
                identity_paths=identity_paths,
            )
            try:
                yield session
            except BaseException:
                if session._touched_tmp_refs:
                    session._cleanup_tmp_refs()
                raise
            finally:
                session._outer = None

    def _load_tracking_state(self) -> _TrackingState:
        remote_refs = self.repo.list_refs("refs/fossils/remote/")
        rec_ref = remote_refs.get(REMOTE_RECIPIENTS_REF)
        return _TrackingState(
            work=remote_refs.get(REMOTE_WORK_REF),
            records=remote_refs.get(REMOTE_RECORDS_REF),
            recipients_ref=rec_ref,
            recipient_baseline=(
                _read_recipient_baseline(self.repo, oid=rec_ref) if rec_ref is not None else None
            ),
        )

    def outer_repo(self, *, object_format: str | None = None) -> Repo:
        """Open (or reuse within this locked session) the existing bare `outer_cache.git`."""
        if self._outer is not None and (
            object_format is None or self._outer.object_format() == object_format
        ):
            return self._outer
        self._outer = Repo.open_bare(self.cache_path, object_format=object_format)
        return self._outer

    def read_synced_state(
        self,
        *,
        object_format: str | None = None,
    ) -> tuple[str | None, str | None]:
        """Read `(synced_head, synced_work_branch)` from `outer_cache.git` in one ref listing."""
        try:
            outer = self.outer_repo(object_format=object_format)
            synced_refs = outer.list_refs("refs/fossils/synced/")
        except FossilsError:
            return None, None
        synced_head = synced_refs.get(SYNCED_HEAD_REF)
        wb_oid = synced_refs.get(SYNCED_WORK_BRANCH_REF)
        synced_work_branch: str | None = None
        if wb_oid is not None:
            try:
                data = outer.read_blobs_batch([wb_oid], max_sizes={wb_oid: 4096})[wb_oid]
                synced_work_branch = data.decode("utf-8").strip() or None
            except (FossilsError, UnicodeDecodeError):
                synced_work_branch = None
        return synced_head, synced_work_branch

    def _swap_outer_cache(self, staged_path: Path, tmp_root: Path) -> None:
        """Atomically swap a verified staged bare cache into `self.cache_path`."""
        backup_path = tmp_root / "prev_cache.git"
        moved_old = False
        if self.cache_path.exists() or self.cache_path.is_symlink():
            self.cache_path.replace(backup_path)
            moved_old = True
        try:
            staged_path.replace(self.cache_path)
        except BaseException:
            if (
                moved_old
                and (backup_path.exists() or backup_path.is_symlink())
                and not (self.cache_path.exists() or self.cache_path.is_symlink())
            ):
                backup_path.replace(self.cache_path)
            raise
        self._outer = None

    @contextlib.contextmanager
    def staged_outer_cache(self, *, object_format: str | None) -> Iterator[Repo]:
        """Stage a fresh bare `outer_cache.git` and atomically swap it into place on clean exit."""
        with self.temp_stage(".tmp-cache-") as tmp_root:
            staged_path = tmp_root / "outer_cache.git"
            staged = Repo.init_bare(
                staged_path,
                object_format=object_format,
                git_config=_OUTER_CACHE_CONFIG,
            )
            yield staged
            self._swap_outer_cache(staged_path, tmp_root)

    def fetch_outer_head(self, remote_url: str, outer_head: str) -> Repo:
        """Fetch outer tip into bare cache repo, self-healing non-destructively on failure."""
        fmt = _oid_object_format(outer_head)
        outer: Repo | None = None
        with contextlib.suppress(FossilsError):
            outer = self.outer_repo(object_format=fmt)
        if outer is not None:
            if _has_readable_outer_head(outer, outer_head):
                return outer

            outer_ref = f"refs/fossils/outer/{self.remote_branch}"
            refspec = f"+refs/heads/{self.remote_branch}:{outer_ref}"
            if outer.fetch_ref(remote_url, refspec, depth=1, check=False):
                if outer.resolve_ref(outer_ref) != outer_head:
                    raise ConflictError("remote encrypted branch moved during fetch; retry sync")
                if _has_readable_outer_head(outer, outer_head):
                    return outer

        prev_synced: str | None = None
        prev_wb: str | None = None
        if outer is not None:
            prev_synced, prev_wb = self.read_synced_state(object_format=fmt)

        with self.staged_outer_cache(object_format=fmt) as staged:
            _fetch_checked_outer_head(staged, remote_url, self.remote_branch, outer_head)
            if prev_synced == outer_head:
                if prev_wb is not None:
                    self.record_synced(staged, outer_head, work_branch=prev_wb)
                else:
                    staged.update_refs_atomic([(SYNCED_HEAD_REF, outer_head, "")])
        return self.outer_repo(object_format=fmt)

    @contextlib.contextmanager
    def stage_ref(self, ref: str, new_oid: str) -> Iterator[None]:
        """Temporarily point `ref` to `new_oid` and restore its previous value on exit."""
        prev_oid = self.repo.resolve_ref(ref)
        self.repo.update_refs_atomic([(ref, new_oid, prev_oid)])
        try:
            yield
        finally:
            with contextlib.suppress(FossilsError):
                self.repo.update_refs_atomic([(ref, prev_oid, new_oid)])

    @contextlib.contextmanager
    def records_for_full_push(self, current: str | None) -> Iterator[str]:
        """Roll back only the empty root created by this push, and only while unchanged."""
        if current is not None:
            yield current
            return

        root = create_records_root(self.repo)
        try:
            yield root
        except BaseException:
            with contextlib.suppress(FossilsError):
                self.repo.update_refs_atomic([(RECORDS_REF, None, root)])
            raise

    def mark_tmp_refs_touched(self) -> None:
        self._touched_tmp_refs = True

    def _tmp_ref_deletes(self) -> list[tuple[str, str | None, str | None]]:
        """Return atomic delete operations for any existing `refs/fossils/tmp/*` staging refs."""
        return [
            (ref, None, oid)
            for ref, oid in self.repo.list_refs("refs/fossils/tmp/").items()
        ]

    def _cleanup_tmp_refs(self) -> None:
        updates = self._tmp_ref_deletes()
        if updates:
            with contextlib.suppress(FossilsError):
                self.repo.update_refs_atomic(updates)

    def record_synced(
        self,
        outer_repo: Repo,
        outer_oid: str,
        *,
        work_branch: str | None = None,
    ) -> None:
        """Record the synced outer commit and work branch inside `outer_cache.git`."""
        wb = self.work_branch if work_branch is None else work_branch
        wb_blob = outer_repo.hash_object_write(wb.encode("utf-8"))
        outer_repo.update_refs_atomic(
            [
                (f"refs/fossils/outer/{self.remote_branch}", outer_oid, ""),
                (SYNCED_HEAD_REF, outer_oid, ""),
                (SYNCED_WORK_BRANCH_REF, wb_blob, ""),
            ]
        )

    def commit_pulled_tracking(
        self,
        outer_repo: Repo,
        *,
        outer_head: str,
        remote_work: str,
        remote_records: str,
        recipient_baseline: tuple[str, str] | None = None,
    ) -> None:
        """Atomically advance pulled tracking refs, delete staging tmp refs, and update cache."""
        atomic_updates: list[tuple[str, str | None, str | None]] = [
            (REMOTE_WORK_REF, remote_work, self.tracking.work),
            (REMOTE_RECORDS_REF, remote_records, self.tracking.records),
        ]
        if recipient_baseline is not None:
            base_oid, targets_digest = recipient_baseline
            rec_baseline_blob = _write_recipient_baseline_blob(self.repo, base_oid, targets_digest)
            atomic_updates.append(
                (REMOTE_RECIPIENTS_REF, rec_baseline_blob, self.tracking.recipients_ref)
            )
        atomic_updates.extend(self._tmp_ref_deletes())
        self.repo.update_refs_atomic(atomic_updates)
        self._touched_tmp_refs = False
        self.record_synced(outer_repo, outer_head)

    def advance_tracking(
        self,
        outer_repo: Repo,
        *,
        new_outer_oid: str,
        new_base_oid: str,
        local_work: str,
        new_remote_records: str,
        targets_digest: str,
    ) -> None:
        """Update durable main-repo tracking refs BEFORE cache synced refs (crash-safe order)."""
        rec_baseline_blob = _write_recipient_baseline_blob(
            self.repo, new_base_oid, targets_digest
        )
        self.repo.update_refs_atomic(
            [
                (REMOTE_WORK_REF, local_work, self.tracking.work),
                (REMOTE_RECORDS_REF, new_remote_records, self.tracking.records),
                (REMOTE_RECIPIENTS_REF, rec_baseline_blob, self.tracking.recipients_ref),
            ]
        )
        self.record_synced(outer_repo, new_outer_oid)


def _is_valid_pkg_entry(entry: TreeEntry) -> bool:
    return (entry.obj_type == "blob" and entry.mode in _VALID_BLOB_MODES) or (
        entry.obj_type == "tree" and entry.mode == "040000"
    )


def _store_encrypted_entry(
    outer_repo: Repo,
    name: str,
    part_paths: tuple[Path, ...],
) -> TreeEntry:
    """Write generated ciphertext file or ordered `.part` files into bare `outer_repo`."""
    name_b = name.encode("ascii")
    oids = outer_repo.hash_files_write(part_paths)
    if len(part_paths) == 1:
        return TreeEntry("100644", "blob", oids[0], name_b)
    part_entries = [
        TreeEntry("100644", "blob", oid, part.name.encode("ascii"))
        for part, oid in zip(part_paths, oids, strict=True)
    ]
    return TreeEntry("040000", "tree", outer_repo.mktree(part_entries), name_b)


def _create_verified_encrypted_bundle(
    repo: WorkRepo,
    bundle_args: list[str],
    expected_heads: set[tuple[str, str]],
    dest_dir: Path,
    pkg_name: str,
    *,
    recipients: tuple[str, ...],
    identities: Sequence[str],
    chunk_size_bytes: int,
    age_bin: str,
    verify_standalone: bool = False,
) -> tuple[Path, ...]:
    """Build bundle, verify heads (and standalone importability for full), and encrypt."""
    tmp_bundle = dest_dir / f".plain-{pkg_name}.bundle"
    try:
        repo.bundle_create(tmp_bundle, bundle_args)
        if set(repo.bundle_list_heads(tmp_bundle)) != expected_heads:
            raise ConflictError("repository refs changed while creating bundle; retry epush")
        if verify_standalone:
            with Repo.temporary(object_format=repo.object_format()) as verify_repo:
                ordered_heads = sorted(expected_heads)
                refspecs = [
                    f"+{refname}:refs/fossils/verify/{idx}"
                    for idx, (_oid, refname) in enumerate(ordered_heads)
                ]
                try:
                    verify_repo.bundle_fetch(tmp_bundle, refspecs)
                except FossilsError as exc:
                    raise VerificationError(
                        f"full bundle failed standalone import verification: {exc}"
                    ) from exc
                for idx, (oid, refname) in enumerate(ordered_heads):
                    if verify_repo.resolve_commit(f"refs/fossils/verify/{idx}") != oid:
                        raise VerificationError(
                            f"full bundle standalone verification mismatch for {refname}"
                        )
                verify_repo.fsck_full()
        with tmp_bundle.open("rb") as bundle_stream:
            return encrypt_stream_to_tree(
                bundle_stream,
                dest_dir,
                pkg_name,
                recipients=recipients,
                identities=identities,
                chunk_size_bytes=chunk_size_bytes,
                age_bin=age_bin,
            )
    finally:
        tmp_bundle.unlink(missing_ok=True)


def _create_recipients_commit(repo: Repo, targets_digest: str) -> str:
    """Build a minimal root commit sealing `targets_digest` inside an encrypted `base.age` bundle."""
    blob_oid = repo.hash_object_write(f"{targets_digest}\n".encode("ascii"))
    tree_oid = repo.mktree([TreeEntry("100644", "blob", blob_oid, _RECIPIENTS_FILENAME)])
    return repo.commit_tree(tree_oid, [], "fossils: encrypted bundle recipients")


def _read_sealed_recipients_digest(repo: Repo, commit_oid: str, label: str) -> str:
    """Validate and extract the 64-hex recipients digest from a sealed `base.age` commit."""
    entries = repo.ls_tree(commit_oid)
    if (
        len(entries) != 1
        or entries[0].path != _RECIPIENTS_FILENAME
        or entries[0].obj_type != "blob"
        or entries[0].mode != "100644"
    ):
        raise VerificationError(f"invalid {BUNDLE_RECIPIENTS_REF} tree layout in {label}")
    try:
        raw = repo.read_blobs_batch([entries[0].oid], max_sizes={entries[0].oid: 128})[
            entries[0].oid
        ]
        text = raw.decode("ascii").strip()
    except (FossilsError, UnicodeDecodeError) as exc:
        raise VerificationError(f"unreadable {BUNDLE_RECIPIENTS_REF} blob in {label}") from exc
    if _SHA256_HEX_RE.fullmatch(text) is None:
        raise VerificationError(f"malformed {BUNDLE_RECIPIENTS_REF} digest in {label}")
    return text


def _read_recipient_baseline(
    repo: WorkRepo,
    *,
    oid: str | None = None,
) -> tuple[str, str] | None:
    """Read durable `(base_oid, targets_digest)` from `REMOTE_RECIPIENTS_REF`, or None if unknown."""
    blob_oid = oid if oid is not None else repo.resolve_ref(REMOTE_RECIPIENTS_REF)
    if blob_oid is None:
        return None
    try:
        data = repo.read_blobs_batch([blob_oid], max_sizes={blob_oid: 512})[blob_oid]
        text = data.decode("ascii").strip()
    except (FossilsError, UnicodeDecodeError):
        return None
    parts = text.split()
    if (
        len(parts) != 2
        or _OID_HEX_RE.fullmatch(parts[0]) is None
        or _SHA256_HEX_RE.fullmatch(parts[1]) is None
    ):
        return None
    return parts[0], parts[1]


def _write_recipient_baseline_blob(repo: WorkRepo, base_oid: str, targets_digest: str) -> str:
    return repo.hash_object_write(f"{base_oid} {targets_digest}\n".encode("ascii"))


def _resolve_identity_paths(
    repo: WorkRepo,
    identities: tuple[str, ...],
    *,
    require_non_empty: bool = True,
) -> list[str]:
    if not identities:
        if require_non_empty:
            raise ConfigError(
                "[keys].age_identities is not configured (edit .git/fossils/config.toml)"
            )
        return []
    resolved: list[str] = []
    for raw in identities:
        path = repo.resolve_path(raw)
        if not path.is_file():
            raise ConfigError(f"age identity file not found: {path}")
        resolved.append(str(path))
    return resolved


def _resolve_sync_branches(
    config: Config,
    *,
    remote_override: str | None = None,
) -> tuple[str, str, str]:
    """Validate and return `(work_branch, target_remote, remote_branch)` from `[sync]` config."""
    if not config.work_branch:
        raise ConfigError("[sync].work_branch is not configured (edit .git/fossils/config.toml)")
    target_remote = remote_override if remote_override is not None else config.sync_remote
    if not target_remote:
        msg = (
            "no remote specified and [sync].remote is not configured"
            if remote_override is None
            else "[sync].remote is not configured (edit .git/fossils/config.toml)"
        )
        raise ConfigError(msg)
    if not config.sync_remote_branch:
        raise ConfigError("[sync].remote_branch is not configured (edit .git/fossils/config.toml)")
    return config.work_branch, target_remote, config.sync_remote_branch


def _push_outer_commit(
    outer_repo: Repo,
    *,
    remote_url: str,
    remote_branch: str,
    outer_head: str | None,
    new_outer_tree: str,
    commit_message: str,
) -> str:
    """Create the outer sync commit and push it with `--force-with-lease`."""
    parents = [outer_head] if outer_head is not None else []
    new_outer_oid = outer_repo.commit_tree(new_outer_tree, parents, commit_message)
    outer_repo.push_ref(
        remote_url,
        f"{new_outer_oid}:refs/heads/{remote_branch}",
        lease=(f"refs/heads/{remote_branch}", outer_head),
        context="encrypted remote",
    )
    return new_outer_oid


def _build_base_entry(
    session: _SyncSession,
    outer_repo: Repo,
    *,
    local_work: str,
    records_oid: str,
    targets_digest: str,
    chunk_size_bytes: int,
) -> TreeEntry:
    """Build and store a standalone encrypted base.age in the outer object store."""
    repo = session.repo
    config = session.config
    with session.temp_stage(".tmp-epush-") as tmpdir:
        recipients_oid = _create_recipients_commit(repo, targets_digest)
        with session.stage_ref(BUNDLE_RECIPIENTS_REF, recipients_oid):
            part_paths = _create_verified_encrypted_bundle(
                repo,
                [session.work_ref, RECORDS_REF, BUNDLE_RECIPIENTS_REF],
                {
                    (local_work, session.work_ref),
                    (records_oid, RECORDS_REF),
                    (recipients_oid, BUNDLE_RECIPIENTS_REF),
                },
                tmpdir,
                "base.age",
                recipients=config.age_recipients,
                identities=session.identity_paths,
                chunk_size_bytes=chunk_size_bytes,
                age_bin=config.age_bin,
                verify_standalone=True,
            )
        return _store_encrypted_entry(outer_repo, "base.age", part_paths)


def _epush_full(
    session: _SyncSession,
    outer_repo: Repo,
    *,
    local_work: str,
    local_records: str | None,
    remote_url: str,
    outer_head: str | None,
    targets_digest: str,
    eff_chunk_bytes: int,
) -> PushResult:
    """Execute the full-push lifecycle: build standalone `base.age`, push, and prune outer cache."""
    repo = session.repo
    reject_git_lfs_pointers(repo, [session.work_ref])
    validate_tree_paths(repo, session.work_ref)

    with session.records_for_full_push(local_records) as records_oid:
        RecordsCommit.load(repo, records_oid).validate_history()
        new_entry = _build_base_entry(
            session,
            outer_repo,
            local_work=local_work,
            records_oid=records_oid,
            targets_digest=targets_digest,
            chunk_size_bytes=eff_chunk_bytes,
        )
        new_outer_tree = outer_repo.mktree([new_entry])
        new_outer_oid = _push_outer_commit(
            outer_repo,
            remote_url=remote_url,
            remote_branch=session.remote_branch,
            outer_head=outer_head,
            new_outer_tree=new_outer_tree,
            commit_message="fossils: sync (full) base.age",
        )

    session.advance_tracking(
        outer_repo,
        new_outer_oid=new_outer_oid,
        new_base_oid=new_entry.oid,
        local_work=local_work,
        new_remote_records=records_oid,
        targets_digest=targets_digest,
    )
    outer_repo.prune_now()
    return PushResult(
        mode="full",
        outer_commit=new_outer_oid,
        package_name="base.age",
        work_oid=local_work,
        records_oid=records_oid,
    )


def _epush_delta(
    session: _SyncSession,
    outer_repo: Repo,
    *,
    local_work: str,
    remote_url: str,
    prev_outer: _OuterCommit,
    synced_work_branch: str | None,
    targets_digest: str,
    eff_chunk_bytes: int,
) -> PushResult:
    """Execute the delta-push lifecycle: validate baseline/ancestry, append `delta/NNNNNN.age`."""
    repo = session.repo
    config = session.config
    remote_work = session.tracking.work
    remote_records = session.tracking.records
    assert remote_work is not None and remote_records is not None

    if synced_work_branch != session.work_branch:
        raise ConflictError(
            f"work_branch changed ({synced_work_branch!r} -> {session.work_branch!r}); "
            "run epush --full to rebuild base.age for the new branch"
        )
    recipient_baseline = session.tracking.recipient_baseline
    if recipient_baseline is None:
        raise ConflictError(
            "cannot verify age encryption recipient baseline for current remote base.age; "
            "run epush --full so every current device can decrypt the full backup chain "
            "from scratch"
        )
    baseline_base_oid, baseline_digest = recipient_baseline
    if baseline_base_oid != prev_outer.base.entry.oid:
        raise ConflictError(
            "local age encryption recipient baseline does not match current remote "
            "base.age; run epush --full so every current device can decrypt the full "
            "backup chain from scratch"
        )
    if baseline_digest != targets_digest:
        raise ConflictError(
            "local age encryption recipients do not match the current remote base.age "
            "recipient set; align [keys].age_recipients with all devices or run "
            "epush --full so every current device can decrypt the full backup chain "
            "from scratch"
        )

    local_records = repo.resolve_ref(RECORDS_REF)
    records_contains_remote = local_records is not None and repo.is_ancestor(
        remote_records, local_records
    )
    records_untouched = False
    if not records_contains_remote:
        # Allow work-only delta push when this device has NO new local proofs of its own
        # (e.g. a travel laptop without a Bitcoin node); reject true local/remote divergence.
        if local_records is not None and not repo.is_ancestor(local_records, remote_records):
            raise ConflictError(
                "local records diverged from remote/records; "
                "verify and merge remote proofs via epull first"
            )
        records_untouched = True

    if not repo.is_ancestor(remote_work, local_work):
        raise ConflictError(
            "work branch diverged from remote/work; run epull or reconcile history first"
        )

    push_work = local_work != remote_work
    new_records_to_push = (
        local_records
        if (not records_untouched and local_records is not None and local_records != remote_records)
        else None
    )
    if not push_work and new_records_to_push is None:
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

    pkg_name = f"{len(prev_outer.deltas) + 1:06d}.age"
    pkg_display = f"delta/{pkg_name}"

    with session.temp_stage(".tmp-epush-") as tmpdir:
        bundle_args: list[str] = []
        expected_heads: set[tuple[str, str]] = set()
        if push_work:
            reject_git_lfs_pointers(repo, [session.work_ref, f"^{remote_work}"])
            validate_tree_paths(repo, session.work_ref)
            bundle_args.extend([session.work_ref, f"^{remote_work}"])
            expected_heads.add((local_work, session.work_ref))
        if new_records_to_push is not None:
            RecordsCommit.load(repo, new_records_to_push).validate_history(
                since=remote_records
            )
            bundle_args.extend([RECORDS_REF, f"^{remote_records}"])
            expected_heads.add((new_records_to_push, RECORDS_REF))

        part_paths = _create_verified_encrypted_bundle(
            repo,
            bundle_args,
            expected_heads,
            tmpdir,
            pkg_name,
            recipients=config.age_recipients,
            identities=session.identity_paths,
            chunk_size_bytes=eff_chunk_bytes,
            age_bin=config.age_bin,
            verify_standalone=False,
        )
        new_entry = _store_encrypted_entry(outer_repo, pkg_name, part_paths)

    new_delta_tree = outer_repo.mktree([*(pkg.entry for pkg in prev_outer.deltas), new_entry])
    new_outer_tree = outer_repo.mktree(
        [prev_outer.base.entry, TreeEntry("040000", "tree", new_delta_tree, b"delta")]
    )
    new_outer_oid = _push_outer_commit(
        outer_repo,
        remote_url=remote_url,
        remote_branch=session.remote_branch,
        outer_head=prev_outer.commit_oid,
        new_outer_tree=new_outer_tree,
        commit_message=f"fossils: sync (delta) {pkg_display}",
    )
    new_remote_records = new_records_to_push or remote_records
    session.advance_tracking(
        outer_repo,
        new_outer_oid=new_outer_oid,
        new_base_oid=prev_outer.base.entry.oid,
        local_work=local_work,
        new_remote_records=new_remote_records,
        targets_digest=targets_digest,
    )
    return PushResult(
        mode="delta",
        outer_commit=new_outer_oid,
        package_name=pkg_display,
        work_oid=local_work,
        records_oid=new_remote_records,
        records_untouched=records_untouched,
    )


def epush(
    repo: WorkRepo,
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
    work_branch, remote, remote_branch = _resolve_sync_branches(config)
    identity_paths = _resolve_identity_paths(repo, config.age_identities, require_non_empty=False)
    if not identity_paths and not config.age_recipients:
        raise ConfigError(
            "configure [keys].age_identities or [keys].age_recipients in .git/fossils/config.toml"
        )

    with _SyncSession.open(
        repo,
        config,
        work_branch=work_branch,
        remote_branch=remote_branch,
        identity_paths=identity_paths,
    ) as session:
        local_work = repo.resolve_commit(session.work_ref)
        if local_work is None:
            raise ConfigError(f"work branch {work_branch!r} has no commits")
        if repo.is_shallow():
            raise ConfigError(
                "cannot run epush from a shallow Git repository; "
                "run `git fetch --unshallow` first so encrypted bundles contain complete history"
            )

        remote_url = repo.resolve_sync_remote_url(remote)
        outer_head = ls_remote_head(remote_url, remote_branch)
        eff_chunk_bytes = (
            chunk_size_bytes if chunk_size_bytes is not None else config.chunk_size_mib * 1024 * 1024
        )

        if outer_head is None:
            if delta:
                raise ConfigError("cannot run --delta on an empty remote branch; run epush --full")
            remote_fmt = detect_remote_object_format(remote_url, None)
            targets_digest = age_recipient_targets_digest(
                config.age_recipients, session.identity_paths, age_bin=config.age_bin
            )
            with session.staged_outer_cache(object_format=remote_fmt) as staged_outer:
                return _epush_full(
                    session,
                    staged_outer,
                    local_work=local_work,
                    local_records=repo.resolve_ref(RECORDS_REF),
                    remote_url=remote_url,
                    outer_head=None,
                    targets_digest=targets_digest,
                    eff_chunk_bytes=eff_chunk_bytes,
                )

        remote_fmt = _oid_object_format(outer_head)
        synced_oid, synced_work_branch = session.read_synced_state(object_format=remote_fmt)
        targets_digest = age_recipient_targets_digest(
            config.age_recipients, session.identity_paths, age_bin=config.age_bin
        )

        remote_work = session.tracking.work
        remote_records = session.tracking.records
        if remote_work is None or remote_records is None or synced_oid != outer_head:
            raise ConflictError(
                "remote encrypted branch does not match local tracking state/cache; "
                "run epull first"
            )
        outer_repo = session.fetch_outer_head(remote_url, outer_head)
        prev_outer = _OuterCommit.load(outer_repo, outer_head)

        if full:
            local_records = repo.resolve_ref(RECORDS_REF)
            if local_records is None or not repo.is_ancestor(remote_records, local_records):
                raise ConflictError(
                    "local records does not contain remote/records; "
                    "run epull and verify remote proofs before --full"
                )
            if not force and not repo.is_ancestor(remote_work, local_work):
                raise ConflictError(
                    "work branch diverged from remote/work; run epull to merge, "
                    "or pass --full --force to replace rewritten work history"
                )
            return _epush_full(
                session,
                outer_repo,
                local_work=local_work,
                local_records=local_records,
                remote_url=remote_url,
                outer_head=prev_outer.commit_oid,
                targets_digest=targets_digest,
                eff_chunk_bytes=eff_chunk_bytes,
            )

        return _epush_delta(
            session,
            outer_repo,
            local_work=local_work,
            remote_url=remote_url,
            prev_outer=prev_outer,
            synced_work_branch=synced_work_branch,
            targets_digest=targets_digest,
            eff_chunk_bytes=eff_chunk_bytes,
        )


def _update_pulled_work(
    repo: WorkRepo,
    work_branch: str,
    remote_work: str,
    *,
    strict: bool = False,
) -> str:
    work_ref = f"refs/heads/{work_branch}"
    local_work = repo.resolve_commit(work_ref)
    current_ref = repo.current_branch_ref()

    if local_work is None:
        # Allow initial checkout on ANY clean unborn repository while never yanking HEAD
        # off an active branch that already has commits.
        if repo.resolve_commit("HEAD") is not None:
            status = "branch_not_checked_out"
        elif not repo.is_worktree_clean():
            status = "dirty_skipped"
        else:
            repo.checkout_branch(work_branch, remote_work)
            return "checked_out"
    elif local_work == remote_work:
        return "synced"
    elif repo.is_ancestor(local_work, remote_work):
        if current_ref != work_ref:
            status = "branch_not_checked_out"
        elif not repo.is_worktree_clean():
            status = "dirty_skipped"
        else:
            repo.merge_ff_only(remote_work)
            return "fast_forwarded"
    elif repo.is_ancestor(remote_work, local_work):
        return "ahead"
    else:
        status = "diverged"

    if strict:
        raise ConflictError(f"strict epull failed: working branch was not updated ({status})")
    return status


def _select_replay_packages(
    outer_repo: Repo,
    new_outer: _OuterCommit,
    *,
    synced_oid: str | None,
    synced_work_branch: str | None,
    work_branch: str,
    cur_remote_work: str | None,
    cur_remote_records: str | None,
    expected_base_oid: str | None = None,
) -> tuple[list[_OuterPackage], str | None, str | None]:
    """Choose incremental tail-delta replay when base/branch/baseline/prefix match, else full replay."""
    if (
        synced_oid is not None
        and synced_work_branch == work_branch
        and cur_remote_work is not None
        and cur_remote_records is not None
        and (expected_base_oid is None or expected_base_oid == new_outer.base.entry.oid)
        and outer_repo.resolve_commit(synced_oid) is not None
    ):
        with contextlib.suppress(FossilsError):
            old_outer = _OuterCommit.load(outer_repo, synced_oid)
            n_old = len(old_outer.deltas)
            if (
                old_outer.base == new_outer.base
                and n_old <= len(new_outer.deltas)
                and new_outer.deltas[:n_old] == old_outer.deltas
            ):
                return list(new_outer.deltas[n_old:]), cur_remote_work, cur_remote_records

    return [new_outer.base, *new_outer.deltas], None, None


def _apply_pulled_strict(
    repo: WorkRepo,
    config: Config,
    *,
    work_branch: str,
    remote_work: str,
    remote_records: str,
    ots_backend: ProofVerifier | None,
) -> tuple[str, str]:
    """Apply pulled records + work under `--strict` verify-before-apply semantics."""
    plan = prepare_pulled_records(repo, config, remote_records, ots_backend=ots_backend)
    if plan.status == "untrusted_pending":
        fps = ", ".join(plan.untrusted_fingerprints)
        raise VerificationError(
            f"strict epull failed: remote records contain untrusted signing key(s) ({fps})"
        )

    work_status = _update_pulled_work(repo, work_branch, remote_work, strict=True)
    if plan.target_oid is not None:
        try:
            repo.update_refs_atomic([(RECORDS_REF, plan.target_oid, plan.expected_local_oid)])
        except ConflictError as exc:
            work_desc = (
                f"was updated ({work_status})"
                if work_status in ("checked_out", "fast_forwarded")
                else f"remained {work_status}"
            )
            raise ConflictError(
                f"strict epull did not finish updating {RECORDS_REF} due to a concurrent "
                f"ref conflict/lock ({exc}); work branch {work_branch!r} {work_desc} — "
                "re-run `fossils epull --strict` to safely complete"
            ) from exc
    return plan.status, work_status


def epull(
    repo: WorkRepo,
    config: Config,
    *,
    remote: str | None = None,
    strict: bool = False,
    ots_backend: ProofVerifier | None = None,
) -> PullResult:
    """Download, decrypt, verify, and merge encrypted work + formal records from remote."""
    work_branch, target_remote, remote_branch = _resolve_sync_branches(
        config, remote_override=remote
    )
    identity_paths = _resolve_identity_paths(repo, config.age_identities)

    with _SyncSession.open(
        repo,
        config,
        work_branch=work_branch,
        remote_branch=remote_branch,
        identity_paths=identity_paths,
    ) as session:
        remote_url = repo.resolve_sync_remote_url(target_remote)
        outer_head = ls_remote_head(remote_url, remote_branch)
        if outer_head is None:
            raise FossilsError(
                f"remote branch {remote_branch!r} not found at {redact_url(target_remote)}"
            )

        remote_fmt = _oid_object_format(outer_head)
        cur_remote_work = session.tracking.work
        cur_remote_records = session.tracking.records
        cur_remote_recipients = session.tracking.recipients_ref
        existing_baseline = session.tracking.recipient_baseline
        local_targets_digest = age_recipient_targets_digest(
            config.age_recipients, session.identity_paths, age_bin=config.age_bin
        )
        sealed_targets_digest: str | None = None
        effective_baseline = existing_baseline
        synced_oid, synced_work_branch = session.read_synced_state(object_format=remote_fmt)

        if (
            synced_oid == outer_head
            and synced_work_branch is not None
            and synced_work_branch != work_branch
        ):
            raise ConflictError(
                f"work_branch changed ({synced_work_branch!r} -> {work_branch!r}); "
                "run epush --full to rebuild base.age for the new branch"
            )

        skipped_download = False
        if (
            synced_oid == outer_head
            and synced_work_branch == work_branch
            and cur_remote_work is not None
            and cur_remote_records is not None
        ):
            skipped_download = True
        else:
            outer_repo = session.fetch_outer_head(remote_url, outer_head)
            new_outer = _OuterCommit.load(outer_repo, outer_head)
            is_fresh_sync = (
                cur_remote_work is None
                and cur_remote_records is None
                and cur_remote_recipients is None
            )
            is_new_remote_base = (
                existing_baseline is not None
                and existing_baseline[0] != new_outer.base.entry.oid
            )
            replay_packages, tmp_work, tmp_records = _select_replay_packages(
                outer_repo,
                new_outer,
                synced_oid=synced_oid,
                synced_work_branch=synced_work_branch,
                work_branch=work_branch,
                cur_remote_work=cur_remote_work,
                cur_remote_records=cur_remote_records,
                expected_base_oid=existing_baseline[0] if existing_baseline is not None else None,
            )

            with session.temp_stage(".tmp-epull-") as tmp_root:
                session.mark_tmp_refs_touched()
                tmp_work, tmp_records, sealed_targets_digest = _replay_encrypted_bundles(
                    outer_repo,
                    repo,
                    replay_packages,
                    tmp_root=tmp_root,
                    work_ref=session.work_ref,
                    stage_prefix=_TMP_REF_PREFIX,
                    identity_paths=session.identity_paths,
                    age_bin=config.age_bin,
                    initial_work_oid=tmp_work,
                    initial_records_oid=tmp_records,
                )

                # Initialize durable recipient baseline on a fresh device pull, or advance it
                # when the remote switched to a brand-new `base.age`, using the authoritative
                # digest sealed inside encrypted `base.age` (never guessing from local config).
                # Never overwrite a stored baseline for the same `base.age` (e.g. after cache
                # deletion/rebuild), and never silently heal a missing/corrupted baseline on an
                # already-synced repo.
                new_baseline: tuple[str, str] | None = None
                if is_fresh_sync or is_new_remote_base:
                    assert sealed_targets_digest is not None
                    new_baseline = (new_outer.base.entry.oid, sealed_targets_digest)
                    effective_baseline = new_baseline
                session.commit_pulled_tracking(
                    outer_repo,
                    outer_head=outer_head,
                    remote_work=tmp_work,
                    remote_records=tmp_records,
                    recipient_baseline=new_baseline,
                )

            cur_remote_work = tmp_work
            cur_remote_records = tmp_records

        assert cur_remote_work is not None and cur_remote_records is not None
        if strict:
            records_status, work_status = _apply_pulled_strict(
                repo,
                config,
                work_branch=work_branch,
                remote_work=cur_remote_work,
                remote_records=cur_remote_records,
                ots_backend=ots_backend,
            )
            untrusted_fps: tuple[str, ...] = ()
            deferred_reason: str | None = None
        else:
            untrusted_fps = ()
            deferred_reason = None
            try:
                plan = prepare_pulled_records(
                    repo, config, cur_remote_records, ots_backend=ots_backend
                )
                if plan.target_oid is not None:
                    repo.update_refs_atomic(
                        [(RECORDS_REF, plan.target_oid, plan.expected_local_oid)]
                    )
                records_status = plan.status
                untrusted_fps = plan.untrusted_fingerprints
            except ConflictError:
                raise
            except FossilsError as exc:
                records_status = "deferred"
                deferred_reason = str(exc)
            work_status = _update_pulled_work(repo, work_branch, cur_remote_work)

        authoritative_digest = (
            sealed_targets_digest
            if sealed_targets_digest is not None
            else (effective_baseline[1] if effective_baseline is not None else None)
        )
        recipients_mismatch = (
            authoritative_digest is not None and local_targets_digest != authoritative_digest
        )

        return PullResult(
            outer_commit=outer_head,
            skipped_download=skipped_download,
            records_status=records_status,
            work_status=work_status,
            untrusted_fingerprints=untrusted_fps,
            deferred_reason=deferred_reason,
            recipients_mismatch=recipients_mismatch,
        )


def _replay_encrypted_bundles(
    outer_repo: Repo,
    target_repo: Repo,
    packages: Sequence[_OuterPackage],
    *,
    tmp_root: Path,
    work_ref: str,
    stage_prefix: str,
    identity_paths: Sequence[str],
    age_bin: str,
    predecrypted_base: Path | None = None,
    initial_work_oid: str | None = None,
    initial_records_oid: str | None = None,
) -> tuple[str, str, str | None]:
    """Decrypt, verify, allowlist-check, and fetch encrypted bundles into staging refs."""
    stage_work_ref = f"{stage_prefix}/work"
    stage_records_ref = f"{stage_prefix}/records"
    stage_recipients_ref = f"{stage_prefix}/recipients"
    work_oid = initial_work_oid
    records_oid = initial_records_oid
    sealed_targets_digest: str | None = None
    updated_work = False
    updated_records = False

    for idx, pkg in enumerate(packages):
        label = pkg.name
        if predecrypted_base is not None and label == "base.age":
            bundle_path = predecrypted_base
        else:
            bundle_path = tmp_root / f"pkg-{idx}.bundle"
            decrypt_git_blobs_to_file(
                outer_repo,
                pkg.blob_oids,
                bundle_path,
                identities=identity_paths,
                age_bin=age_bin,
            )
        target_repo.bundle_verify(bundle_path)
        heads = target_repo.bundle_list_heads(bundle_path)
        if not heads:
            raise VerificationError(f"empty bundle head list in {label}")

        is_base = label == "base.age"
        allowed_refs = (
            {work_ref, RECORDS_REF, BUNDLE_RECIPIENTS_REF}
            if is_base
            else {work_ref, RECORDS_REF}
        )
        seen_refs: set[str] = set()
        refspecs: list[str] = []
        sealed_rec_oid: str | None = None
        for oid, refname in heads:
            if refname not in allowed_refs or refname in seen_refs:
                raise VerificationError(
                    f"unexpected or duplicate ref in bundle {label}: {refname!r}"
                )
            seen_refs.add(refname)
            if refname == work_ref:
                refspecs.append(f"+{work_ref}:{stage_work_ref}")
                work_oid = oid
                updated_work = True
            elif refname == RECORDS_REF:
                refspecs.append(f"+{RECORDS_REF}:{stage_records_ref}")
                records_oid = oid
                updated_records = True
            else:
                refspecs.append(f"+{BUNDLE_RECIPIENTS_REF}:{stage_recipients_ref}")
                sealed_rec_oid = oid
        if is_base and seen_refs != allowed_refs:
            missing = sorted(allowed_refs - seen_refs)
            raise VerificationError(f"base.age bundle missing required ref(s): {missing!r}")
        target_repo.bundle_fetch(bundle_path, refspecs)
        bundle_path.unlink(missing_ok=True)
        if is_base:
            assert sealed_rec_oid is not None
            if target_repo.resolve_commit(stage_recipients_ref) != sealed_rec_oid:
                raise VerificationError(
                    f"replayed {BUNDLE_RECIPIENTS_REF} OID is not a direct commit object"
                )
            sealed_targets_digest = _read_sealed_recipients_digest(
                target_repo, sealed_rec_oid, label
            )

    if work_oid is None or records_oid is None:
        raise VerificationError("replayed bundles did not yield both work and records")
    work_rev = stage_work_ref if updated_work else work_oid
    records_rev = stage_records_ref if updated_records else records_oid
    if (
        target_repo.resolve_commit(work_rev) != work_oid
        or target_repo.resolve_commit(records_rev) != records_oid
    ):
        raise VerificationError("replayed OIDs are not direct commit objects")
    return work_oid, records_oid, sealed_targets_digest


def _detect_bundle_object_format(bundle_path: Path) -> str:
    """Inspect a Git bundle's ASCII header to detect `sha256` vs `sha1` object format."""
    with bundle_path.open("rb") as handle:
        for _ in range(32):
            line = handle.readline(256)
            if not line:
                break
            stripped = line.rstrip(b"\r\n")
            if not stripped:
                break
            if stripped == b"@object-format=sha256":
                return "sha256"
    return "sha1"


@contextlib.contextmanager
def open_replayed_remote(
    repo: WorkRepo,
    config: Config,
    *,
    remote: str | None = None,
) -> Iterator[tuple[Repo, RemoteReplaySummary]]:
    """Replay the encrypted remote from scratch inside isolated temp repos (zero local cache)."""
    work_branch, target_remote, remote_branch = _resolve_sync_branches(
        config, remote_override=remote
    )
    identity_paths = _resolve_identity_paths(repo, config.age_identities)
    remote_url = repo.resolve_sync_remote_url(target_remote)
    work_ref = f"refs/heads/{work_branch}"

    with repo.ssh_key_context(config.sync_ssh_key, "[sync].ssh_key"):
        outer_head = ls_remote_head(remote_url, remote_branch)
        if outer_head is None:
            raise VerificationError(
                f"encrypted remote branch {remote_branch!r} not found at "
                f"{redact_url(target_remote)}"
            )
        outer_fmt = _oid_object_format(outer_head)

        with (
            Repo.temporary(object_format=outer_fmt) as outer_repo,
            temp_dir(prefix="fossils-fsck-remote-") as tmp_root,
        ):
            _fetch_checked_outer_head(
                outer_repo,
                remote_url,
                remote_branch,
                outer_head,
                moved_message="remote encrypted branch moved during fsck fetch; retry",
            )
            outer_commit = _OuterCommit.load(outer_repo, outer_head)

            base_bundle = tmp_root / "pkg-0.bundle"
            decrypt_git_blobs_to_file(
                outer_repo,
                outer_commit.base.blob_oids,
                base_bundle,
                identities=identity_paths,
                age_bin=config.age_bin,
            )
            inner_fmt = _detect_bundle_object_format(base_bundle)

            with Repo.temporary(object_format=inner_fmt) as restored_repo:
                work_oid, records_oid, _sealed_digest = _replay_encrypted_bundles(
                    outer_repo,
                    restored_repo,
                    [outer_commit.base, *outer_commit.deltas],
                    tmp_root=tmp_root,
                    work_ref=work_ref,
                    stage_prefix="refs/fossils/drill",
                    identity_paths=identity_paths,
                    age_bin=config.age_bin,
                    predecrypted_base=base_bundle,
                )

                restored_repo.fsck_full()
                reject_git_lfs_pointers(restored_repo, [work_oid])

                yield (
                    restored_repo,
                    RemoteReplaySummary(
                        remote_url=redact_url(remote_url),
                        remote_branch=remote_branch,
                        outer_commit=outer_commit.commit_oid,
                        delta_count=len(outer_commit.deltas),
                        inner_object_format=inner_fmt,
                        work_oid=work_oid,
                        records_oid=records_oid,
                        work_commit_date=restored_repo.commit_committer_iso(work_oid),
                    ),
                )
