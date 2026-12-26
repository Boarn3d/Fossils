"""Publish verified proofs to an independent public Git branch without touching `snapshots/`."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from urllib.parse import unquote, urlsplit
from urllib.request import url2pathname

from fossils.config import Config
from fossils.git import (
    ConfigError,
    ConflictError,
    Repo,
    TreeEntry,
    VerificationError,
    WorkRepo,
    detect_remote_object_format,
    is_local_path,
    ls_remote_head,
    redact_url,
)
from fossils.merkle import DIGEST_SCHEME
from fossils.ots import OtsBackend, build_ots_backend
from fossils.records import (
    RECORDS_REF,
    ProofMaterials,
    build_proofs_subtree,
    compute_proof_id,
    parse_version_selector,
    read_proofs_subtree_batch,
    select_earliest_proof,
    validate_digest_merkle_v1,
    verify_proof_materials,
    write_proof_tree,
)
from fossils.signing import trusted_fingerprint_set
from fossils.templates import PUBLISH_README_MD, VERIFY_MD

_DEFAULT_PORTS = {"http": 80, "https": 443, "ssh": 22, "git": 9418}
_PUBLIC_REQUIRED_ROOT = frozenset({b"README.md", b"VERIFY.md", b"proofs"})
_PUBLIC_ALLOWED_ROOT = _PUBLIC_REQUIRED_ROOT | {b".gitattributes"}
_PUBLISH_GITATTRIBUTES = b"* -text\n"


@dataclass(frozen=True)
class PublishResult:
    """Summary returned by `publish_proofs()`."""

    remote_url: str
    branch: str
    commit_oid: str
    published_paths: tuple[str, ...]
    nothing_to_publish: bool = False


@dataclass(frozen=True)
class PublicAuditResult:
    """Summary of a read-only isolated audit of the public proofs branch."""

    remote_url: str
    branch: str
    commit_oid: str
    snapshot_count: int
    proof_count: int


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
    if "://" in text:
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

    host_part, path_part = text.split(":", 1)
    host = host_part.rsplit("@", 1)[-1].lower().rstrip(".")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1].rstrip(".")
    if not host:
        raise ConfigError(f"missing host in URL: {redact_url(url)!r}")
    path = _strip_git_suffix(unquote(path_part)).lstrip("/")
    return host, None, path


def _normalize_url_key(url: str) -> str:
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


def _resolve_publish_target(
    repo: WorkRepo,
    config: Config,
    *,
    remote: str | None,
    branch: str | None,
    push: bool,
) -> tuple[str, str]:
    target_remote = remote if remote is not None else config.publish_remote
    if not target_remote:
        raise ConfigError(
            "no publish remote specified and [publish].remote is not configured"
        )
    target_branch = branch if branch is not None else config.publish_branch
    if not target_branch:
        raise ConfigError(
            "no publish branch specified and [publish].branch is not configured"
        )
    repo.validate_branch_name(target_branch, "publish branch")
    return repo.resolve_remote_url(target_remote, push=push), target_branch


def _guard_publish_target(repo: WorkRepo, config: Config, target_url: str, branch: str) -> None:
    target_key = _normalize_url_key(target_url)

    if (
        config.remote is not None
        and config.remote_branch is not None
        and branch == config.remote_branch
    ):
        enc_urls = (
            repo.resolve_remote_url(config.remote, push=False),
            repo.resolve_remote_url(config.remote, push=True),
        )
        enc_keys = {_normalize_url_key(u) for u in enc_urls}
        if target_key in enc_keys:
            raise ConfigError(
                f"refusing to publish onto encrypted sync branch {branch!r} of "
                f"{redact_url(target_url)}"
            )

    local_keys = {
        _normalize_url_key(str(repo.toplevel)),
        _normalize_url_key(str(repo.common_dir)),
    }
    if target_key in local_keys and (
        branch == config.work_branch or repo.current_branch_ref() == f"refs/heads/{branch}"
    ):
        raise ConfigError(f"refusing to publish onto local work branch {branch!r}")


def _select_all_proofs(
    repo: Repo,
    records_oid: str,
    *,
    trusted_fps: frozenset[str],
    backend: OtsBackend,
    remote_proofs: Mapping[tuple[str, str], ProofMaterials],
) -> dict[tuple[str, str], ProofMaterials]:
    """Read ONLY `proofs/` from `records_oid` (never `snapshots/`) and strictly verify new proofs."""
    proofs_tree = repo.resolve_ref(f"{records_oid}:proofs")
    if proofs_tree is None:
        raise VerificationError("no formal proofs found in refs/fossils/records")
    _, local_proofs = read_proofs_subtree_batch(repo, proofs_tree)
    if not local_proofs:
        raise VerificationError("no formal proofs found in refs/fossils/records")
    for (m_hex, pid), materials in sorted(local_proofs.items()):
        if (m_hex, pid) in remote_proofs:
            if remote_proofs[(m_hex, pid)] != materials:
                raise VerificationError(
                    f"immutable proof path conflict at proofs/{DIGEST_SCHEME}/{m_hex}/{pid}/"
                )
            continue
        verify_proof_materials(
            materials,
            trusted_fps=trusted_fps,
            ots_backend=backend,
            strict_ots=True,
            expected_m=m_hex,
            expected_pid=pid,
        )
    return local_proofs


def _select_single_proof(
    repo: Repo,
    records_oid: str,
    version: str,
    *,
    trusted_fps: frozenset[str],
    backend: OtsBackend,
) -> dict[tuple[str, str], ProofMaterials]:
    """Read and strictly verify the earliest proof for one `version` from `records_oid:proofs/`."""
    m_hex = parse_version_selector(repo, version)
    m_tree = repo.resolve_ref(f"{records_oid}:proofs/{DIGEST_SCHEME}/{m_hex}")
    if m_tree is None:
        raise VerificationError(f"no formal proof found for {DIGEST_SCHEME}/{m_hex}")

    chosen_pid, chosen_materials, _ = select_earliest_proof(
        repo,
        m_tree,
        m_hex,
        trusted_fps=trusted_fps,
        ots_backend=backend,
        strict_ots=True,
    )
    return {(m_hex, chosen_pid): chosen_materials}


@dataclass(frozen=True)
class _PublicTip:
    """Deeply immutable, validated snapshot of a fetched public proof branch tip commit."""

    commit_oid: str
    root_tree: str
    gitattributes_oid: str | None
    tree_oids: Mapping[tuple[str, str], str]
    proofs: Mapping[tuple[str, str], ProofMaterials]

    def __post_init__(self) -> None:
        object.__setattr__(self, "tree_oids", MappingProxyType(dict(self.tree_oids)))
        object.__setattr__(self, "proofs", MappingProxyType(dict(self.proofs)))

    @classmethod
    def load(cls, pub_repo: Repo, commit_oid: str) -> _PublicTip:
        """Validate ONLY the tip tree of a public proof branch in batched Git calls."""
        root_tree = pub_repo.resolve_ref(f"{commit_oid}^{{tree}}")
        if root_tree is None:
            raise VerificationError(f"cannot resolve public branch tip tree: {commit_oid}")

        root = {e.path: e for e in pub_repo.ls_tree(root_tree)}
        if not (_PUBLIC_REQUIRED_ROOT <= set(root) <= _PUBLIC_ALLOWED_ROOT):
            raise VerificationError(
                "target branch tip does not match Fossils public branch layout "
                "(expected README.md, VERIFY.md, proofs/ and optional .gitattributes; "
                f"got {sorted(root)!r})"
            )
        for doc_name in (b".gitattributes", b"README.md", b"VERIFY.md"):
            doc = root.get(doc_name)
            if doc is not None and (doc.obj_type != "blob" or doc.mode not in {"100644", "100755"}):
                raise VerificationError(f"expected regular file {doc_name!r} in public branch root")
        if root[b"proofs"].mode != "040000" or root[b"proofs"].obj_type != "tree":
            raise VerificationError("expected proofs/ directory in public branch root")

        tree_oids, remote_proofs = read_proofs_subtree_batch(pub_repo, root[b"proofs"].oid)
        for (m_hex, pid), materials in remote_proofs.items():
            actual_m = validate_digest_merkle_v1(materials.digest_merkle_v1)
            if actual_m != m_hex:
                raise VerificationError(
                    f"remote public proof digest mismatch at proofs/{DIGEST_SCHEME}/{m_hex}/{pid}/"
                )
            if compute_proof_id(materials) != pid:
                raise VerificationError(
                    f"remote public proof-id mismatch at proofs/{DIGEST_SCHEME}/{m_hex}/{pid}/"
                )
        gitattributes = root.get(b".gitattributes")
        return cls(
            commit_oid=commit_oid,
            root_tree=root_tree,
            gitattributes_oid=gitattributes.oid if gitattributes is not None else None,
            tree_oids=tree_oids,
            proofs=remote_proofs,
        )


def _build_public_root_tree(
    pub_repo: Repo,
    merged_proofs: Mapping[tuple[str, str], ProofMaterials],
    existing_tree_oids: Mapping[tuple[str, str], str],
) -> str:
    by_hash: dict[str, dict[str, str]] = {}
    for key, mat in merged_proofs.items():
        h_hex, pid = key
        # Reuse existing remote proof tree OIDs directly; only hash-object newly added proofs.
        ptree_oid = existing_tree_oids.get(key) or write_proof_tree(pub_repo, mat)
        by_hash.setdefault(h_hex, {})[pid] = ptree_oid

    proofs_tree = build_proofs_subtree(pub_repo, by_hash)
    gitattributes_oid = pub_repo.hash_object_write(_PUBLISH_GITATTRIBUTES)
    readme_oid = pub_repo.hash_object_write(PUBLISH_README_MD.encode("utf-8"))
    verify_oid = pub_repo.hash_object_write(VERIFY_MD.encode("utf-8"))
    return pub_repo.mktree(
        [
            TreeEntry("100644", "blob", gitattributes_oid, b".gitattributes"),
            TreeEntry("100644", "blob", readme_oid, b"README.md"),
            TreeEntry("100644", "blob", verify_oid, b"VERIFY.md"),
            TreeEntry("040000", "tree", proofs_tree, b"proofs"),
        ]
    )


def publish_proofs(
    repo: WorkRepo,
    config: Config,
    *,
    version: str | None = None,
    publish_all: bool = False,
    remote: str | None = None,
    branch: str | None = None,
    ots_backend: OtsBackend | None = None,
) -> PublishResult:
    """Strictly verify local proofs and publish them onto an independent public Git branch."""
    if publish_all and version is not None:
        raise ConfigError("--all cannot be combined with a version")
    if not publish_all and version is None:
        raise ConfigError("specify a <version> to publish or pass --all")

    target_url, target_branch = _resolve_publish_target(
        repo, config, remote=remote, branch=branch, push=True
    )
    _guard_publish_target(repo, config, target_url, target_branch)

    trusted_fps = trusted_fingerprint_set(repo, config, require_non_empty=True)

    records_oid = repo.resolve_ref(RECORDS_REF)
    if records_oid is None:
        raise VerificationError("no formal records found in refs/fossils/records")

    backend: OtsBackend = ots_backend if ots_backend is not None else build_ots_backend(config)

    remote_head = ls_remote_head(target_url, target_branch)
    remote_fmt = detect_remote_object_format(target_url, remote_head)

    with Repo.temporary(object_format=remote_fmt) as pub_repo:
        remote_tip: _PublicTip | None = None
        if remote_head is not None:
            fetched_ref = f"refs/remotes/pub/{target_branch}"
            pub_repo.fetch_ref(target_url, f"refs/heads/{target_branch}:{fetched_ref}", depth=1)
            fetched_head = pub_repo.resolve_ref(fetched_ref)
            if fetched_head is None:
                raise ConflictError(
                    f"remote public branch {target_branch!r} vanished during fetch"
                )
            remote_tip = _PublicTip.load(pub_repo, fetched_head)

        remote_proofs = remote_tip.proofs if remote_tip is not None else {}
        remote_tree_oids = remote_tip.tree_oids if remote_tip is not None else {}

        if version is not None:
            selected = _select_single_proof(
                repo,
                records_oid,
                version,
                trusted_fps=trusted_fps,
                backend=backend,
            )
        else:
            selected = _select_all_proofs(
                repo,
                records_oid,
                trusted_fps=trusted_fps,
                backend=backend,
                remote_proofs=remote_proofs,
            )

        merged_proofs = dict(remote_proofs)
        newly_added: list[str] = []
        for key, mat in sorted(selected.items()):
            m_hex, pid = key
            if key in merged_proofs:
                if merged_proofs[key] != mat:
                    raise VerificationError(
                        f"immutable proof path conflict at proofs/{DIGEST_SCHEME}/{m_hex}/{pid}/"
                    )
            else:
                merged_proofs[key] = mat
                newly_added.append(f"proofs/{DIGEST_SCHEME}/{m_hex}/{pid}/")

        new_root_tree = _build_public_root_tree(pub_repo, merged_proofs, remote_tree_oids)
        if remote_tip is not None and new_root_tree == remote_tip.root_tree:
            return PublishResult(
                remote_url=redact_url(target_url),
                branch=target_branch,
                commit_oid=remote_tip.commit_oid,
                published_paths=(),
                nothing_to_publish=True,
            )

        parent_oid = remote_tip.commit_oid if remote_tip is not None else None
        parents = [parent_oid] if parent_oid is not None else []
        new_commit = pub_repo.commit_tree(new_root_tree, parents, "fossils: publish proofs")
        pub_repo.push_ref(
            target_url,
            f"{new_commit}:refs/heads/{target_branch}",
            lease=(f"refs/heads/{target_branch}", parent_oid),
            context="public branch",
        )
        return PublishResult(
            remote_url=redact_url(target_url),
            branch=target_branch,
            commit_oid=new_commit,
            published_paths=tuple(newly_added),
            nothing_to_publish=False,
        )


def audit_public_branch(
    repo: WorkRepo,
    config: Config,
    *,
    remote: str | None = None,
    branch: str | None = None,
    strict_ots: bool = True,
    ots_backend: OtsBackend | None = None,
) -> PublicAuditResult:
    """Fetch the public proofs branch into an isolated temp repo and verify layout & every proof."""
    target_url, target_branch = _resolve_publish_target(
        repo, config, remote=remote, branch=branch, push=False
    )

    remote_head = ls_remote_head(target_url, target_branch)
    if remote_head is None:
        raise VerificationError(
            f"public branch {target_branch!r} not found at {redact_url(target_url)}"
        )
    remote_fmt = detect_remote_object_format(target_url, remote_head)
    backend: OtsBackend = ots_backend if ots_backend is not None else build_ots_backend(config)

    with Repo.temporary(object_format=remote_fmt) as pub_repo:
        fetched_ref = f"refs/remotes/pub/{target_branch}"
        pub_repo.fetch_ref(target_url, f"refs/heads/{target_branch}:{fetched_ref}", depth=1)
        fetched_head = pub_repo.resolve_ref(fetched_ref)
        if fetched_head is None:
            raise ConflictError(f"remote public branch {target_branch!r} vanished during fetch")
        pub_repo.fsck_full()
        tip = _PublicTip.load(pub_repo, fetched_head)
        if tip.gitattributes_oid is not None:
            actual_attrs = pub_repo.read_blobs_batch(
                [tip.gitattributes_oid],
                max_sizes={tip.gitattributes_oid: 1024},
            )[tip.gitattributes_oid]
            if actual_attrs != _PUBLISH_GITATTRIBUTES:
                raise VerificationError(
                    "unexpected .gitattributes content in public branch root "
                    f"(expected {_PUBLISH_GITATTRIBUTES!r})"
                )
        if tip.proofs:
            trusted_fps = trusted_fingerprint_set(repo, config, require_non_empty=True)
            for (m_hex, pid), materials in sorted(tip.proofs.items()):
                verify_proof_materials(
                    materials,
                    trusted_fps=trusted_fps,
                    ots_backend=backend,
                    strict_ots=strict_ots,
                    expected_m=m_hex,
                    expected_pid=pid,
                )
        return PublicAuditResult(
            remote_url=redact_url(target_url),
            branch=target_branch,
            commit_oid=tip.commit_oid,
            snapshot_count=len({h for h, _ in tip.proofs}),
            proof_count=len(tip.proofs),
        )
