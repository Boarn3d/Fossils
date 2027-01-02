"""Publish verified proofs to an independent public Git branch without touching `snapshots/`."""

from __future__ import annotations

import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType

from fossils.config import Config
from fossils.git import (
    ConfigError,
    ConflictError,
    Repo,
    TreeEntry,
    VerificationError,
    WorkRepo,
    detect_remote_object_format,
    ls_remote_head,
    redact_url,
)
from fossils.merkle import DIGEST_FILENAME, DIGEST_SCHEME
from fossils.ots import OtsBackend, build_ots_backend
from fossils.progress import report_progress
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
)
from fossils.signing import trusted_fingerprint_set
from fossils.templates import PUBLISH_README_MD, VERIFY_MD

_PUBLIC_REQUIRED_ROOT = frozenset({b"README.md", b"VERIFY.md", b"proofs"})
_PUBLIC_ALLOWED_ROOT = _PUBLIC_REQUIRED_ROOT | {b".gitattributes"}
_PUBLISH_GITATTRIBUTES = b"* -text\n"
_DIGEST_FILENAME_BYTES = DIGEST_FILENAME.encode("ascii")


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
    if branch is not None:
        repo.validate_branch_name(target_branch, "publish branch")
    return repo.resolve_remote_url(target_remote, push=push), target_branch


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
    to_verify: list[tuple[tuple[str, str], ProofMaterials]] = []
    for key, materials in sorted(local_proofs.items()):
        m_hex, pid = key
        if key in remote_proofs:
            if remote_proofs[key] != materials:
                raise VerificationError(
                    f"immutable proof path conflict at proofs/{DIGEST_SCHEME}/{m_hex}/{pid}/"
                )
            continue
        to_verify.append((key, materials))
    if to_verify:
        total = len(to_verify)
        try:
            for idx, ((m_hex, pid), materials) in enumerate(to_verify, 1):
                report_progress(f"verifying proofs {idx}/{total}...")
                verify_proof_materials(
                    materials,
                    trusted_fps=trusted_fps,
                    ots_backend=backend,
                    strict_ots=True,
                    expected_m=m_hex,
                    expected_pid=pid,
                )
        finally:
            report_progress("")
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
    new_proofs: list[tuple[str, str, ProofMaterials]] = []
    for key, mat in merged_proofs.items():
        h_hex, pid = key
        # Reuse existing remote proof tree OIDs directly; only hash-object newly added proofs.
        ptree_oid = existing_tree_oids.get(key)
        if ptree_oid is not None:
            by_hash.setdefault(h_hex, {})[pid] = ptree_oid
        else:
            new_proofs.append((h_hex, pid, mat))

    root_docs = (
        _PUBLISH_GITATTRIBUTES,
        PUBLISH_README_MD.encode("utf-8"),
        VERIFY_MD.encode("utf-8"),
    )
    with tempfile.TemporaryDirectory(prefix="fossils-publish-blobs-") as tmp_str:
        tmp_dir = Path(tmp_str)
        staged_paths: list[Path] = []
        for idx, data in enumerate(root_docs):
            path = tmp_dir / f"doc-{idx}"
            path.write_bytes(data)
            staged_paths.append(path)
        for idx, (_, _, mat) in enumerate(new_proofs):
            for part_idx, data in enumerate(
                (mat.author_pub, mat.digest_merkle_v1, mat.signed_ots, mat.work_sig)
            ):
                path = tmp_dir / f"proof-{idx}-{part_idx}"
                path.write_bytes(data)
                staged_paths.append(path)
        oids = pub_repo.hash_files_write(staged_paths)

    gitattributes_oid, readme_oid, verify_oid = oids[:3]
    for idx, (h_hex, pid, _) in enumerate(new_proofs):
        author_oid, digest_oid, ots_oid, sig_oid = oids[3 + idx * 4 : 3 + (idx + 1) * 4]
        by_hash.setdefault(h_hex, {})[pid] = pub_repo.mktree(
            [
                TreeEntry("100644", "blob", author_oid, b"author.pub"),
                TreeEntry("100644", "blob", digest_oid, _DIGEST_FILENAME_BYTES),
                TreeEntry("100644", "blob", ots_oid, b"signed.ots"),
                TreeEntry("100644", "blob", sig_oid, b"work.sig"),
            ]
        )

    proofs_tree = build_proofs_subtree(pub_repo, by_hash)
    return pub_repo.mktree(
        [
            TreeEntry("100644", "blob", gitattributes_oid, b".gitattributes"),
            TreeEntry("100644", "blob", readme_oid, b"README.md"),
            TreeEntry("100644", "blob", verify_oid, b"VERIFY.md"),
            TreeEntry("040000", "tree", proofs_tree, b"proofs"),
        ]
    )


def _fetch_public_head(pub_repo: Repo, target_url: str, branch: str) -> str:
    fetched_ref = f"refs/remotes/pub/{branch}"
    pub_repo.fetch_ref(target_url, f"refs/heads/{branch}:{fetched_ref}", depth=1)
    fetched_head = pub_repo.resolve_ref(fetched_ref)
    if fetched_head is None:
        raise ConflictError(f"remote public branch {branch!r} vanished during fetch")
    return fetched_head


def publish_proofs(
    repo: WorkRepo,
    config: Config,
    *,
    version: str | None = None,
    publish_all: bool = False,
    remote: str | None = None,
    branch: str | None = None,
    message: str | None = None,
    ots_backend: OtsBackend | None = None,
) -> PublishResult:
    """Strictly verify local proofs and publish them onto an independent public Git branch."""
    if publish_all and version is not None:
        raise ConfigError("--all cannot be combined with a version")
    if not publish_all and version is None:
        raise ConfigError("specify a <version> to publish or pass --all")

    commit_message = "fossils: publish proofs"
    if message is not None:
        if "\x00" in message or not message.strip():
            raise ConfigError("--message must be a non-empty string without NUL bytes")
        commit_message = message.strip()

    target_url, target_branch = _resolve_publish_target(
        repo, config, remote=remote, branch=branch, push=True
    )
    config.validate_publish_target(repo, target_url, target_branch)
    if repo.is_self_url(target_url) and repo.current_branch_ref() == f"refs/heads/{target_branch}":
        raise ConfigError(f"refusing to publish onto local work branch {target_branch!r}")

    trusted_fps = trusted_fingerprint_set(repo, config, require_non_empty=True)

    records_oid = repo.resolve_ref(RECORDS_REF)
    if records_oid is None:
        raise VerificationError("no formal records found in refs/fossils/records")

    backend: OtsBackend = ots_backend if ots_backend is not None else build_ots_backend(config)

    with repo.ssh_key_context(config.publish_ssh_key, "[publish].ssh_key"):
        remote_head = ls_remote_head(target_url, target_branch)
        remote_fmt = detect_remote_object_format(target_url, remote_head)

        with Repo.temporary(object_format=remote_fmt) as pub_repo:
            remote_tip = (
                _PublicTip.load(pub_repo, _fetch_public_head(pub_repo, target_url, target_branch))
                if remote_head is not None
                else None
            )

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
            new_commit = pub_repo.commit_tree(new_root_tree, parents, commit_message)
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

    with repo.ssh_key_context(config.publish_ssh_key, "[publish].ssh_key"):
        remote_head = ls_remote_head(target_url, target_branch)
        if remote_head is None:
            raise VerificationError(
                f"public branch {target_branch!r} not found at {redact_url(target_url)}"
            )
        remote_fmt = detect_remote_object_format(target_url, remote_head)
        backend: OtsBackend = ots_backend if ots_backend is not None else build_ots_backend(config)

        with Repo.temporary(object_format=remote_fmt) as pub_repo:
            fetched_head = _fetch_public_head(pub_repo, target_url, target_branch)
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
                items = sorted(tip.proofs.items())
                total = len(items)
                try:
                    for idx, ((m_hex, pid), materials) in enumerate(items, 1):
                        report_progress(f"verifying proofs {idx}/{total}...")
                        verify_proof_materials(
                            materials,
                            trusted_fps=trusted_fps,
                            ots_backend=backend,
                            strict_ots=strict_ots,
                            expected_m=m_hex,
                            expected_pid=pid,
                        )
                finally:
                    report_progress("")
            return PublicAuditResult(
                remote_url=redact_url(target_url),
                branch=target_branch,
                commit_oid=tip.commit_oid,
                snapshot_count=len({h for h, _ in tip.proofs}),
                proof_count=len(tip.proofs),
            )
