"""Publish verified proofs to an independent public Git branch without touching `snapshots/`."""

from __future__ import annotations

import tempfile
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote, urlsplit

from fossils.git import (
    Config,
    ConfigError,
    ConflictError,
    FossilsError,
    Repo,
    TreeEntry,
    UntrustedKeyError,
    VerificationError,
    commit_tree,
    detect_remote_object_format,
    hash_object_write,
    init_isolated_repo,
    ls_remote_head,
    ls_tree,
    mktree,
    redact_url,
    resolve_ref,
    resolve_remote_url,
    run_git,
)
from fossils.ots import CliOtsBackend, OtsBackend
from fossils.records import (
    RECORDS_REF,
    ProofMaterials,
    build_proofs_subtree,
    compute_proof_id,
    load_hash_proofs,
    load_proofs_subtree,
    parse_version_selector,
    read_proofs_subtree_batch,
    select_earliest_proof,
    validate_digest_h1,
    verify_proof_tree_entry,
    write_proof_tree,
)
from fossils.signing import trusted_fingerprint_set
from fossils.templates import PUBLISH_README_MD, VERIFY_MD

_DEFAULT_PORTS = {"http": 80, "https": 443, "ssh": 22, "git": 9418}


@dataclass(frozen=True)
class PublishResult:
    """Summary returned by `publish_proofs()`."""

    remote_url: str
    branch: str
    commit_oid: str
    published_paths: tuple[str, ...]
    nothing_to_publish: bool = False
    remote_display: str = ""
    skipped_untrusted_count: int = 0
    skipped_untrusted_fingerprints: tuple[str, ...] = ()


def _strip_git_suffix(path: str) -> str:
    path = path.rstrip("/")
    if path.endswith("/.git"):
        return path[: -len("/.git")]
    if path.endswith(".git"):
        return path[: -len(".git")]
    return path


def _parse_network_url(url: str) -> tuple[str, str, int | None, str]:
    """Parse network URL (`scheme://...` or SCP `host:path`) into `(scheme, host, port, path)`."""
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
        path = _strip_git_suffix(unquote(parsed.path))
        return scheme, host, port, path

    host_part, path_part = text.split(":", 1)
    host = host_part.rsplit("@", 1)[-1].lower().rstrip(".")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1].rstrip(".")
    if not host:
        raise ConfigError(f"missing host in URL: {redact_url(url)!r}")
    path = "/" + _strip_git_suffix(unquote(path_part)).lstrip("/")
    return "ssh", host, None, path


def _normalize_url_key(url: str) -> str:
    """Normalize local, `file://`, HTTP(S), and SSH URLs (dropping userinfo/default port)."""
    text = url.strip()
    if text.startswith("file://"):
        try:
            parsed = urlsplit(text)
        except ValueError as exc:
            raise ConfigError(f"invalid URL: {redact_url(url)!r}") from exc
        return _strip_git_suffix(str(Path(unquote(parsed.path)).resolve()))
    if "://" in text or ":" in text.split("/", 1)[0]:
        scheme, host, port, path = _parse_network_url(text)
        host_fmt = f"[{host}]" if ":" in host else host
        netloc = f"{host_fmt}:{port}" if port is not None else host_fmt
        return f"{scheme}://{netloc}{path}"
    return _strip_git_suffix(str(Path(text).expanduser().resolve()))


def _url_host_path(url: str) -> tuple[str, int | None, str] | None:
    """Extract scheme-independent `(host, custom_port, normalized_path)` for network URLs."""
    text = url.strip()
    if text.startswith("file://") or ("://" not in text and ":" not in text.split("/", 1)[0]):
        return None
    _scheme, host, port, path = _parse_network_url(text)
    return host, port, path.lstrip("/")


def _guard_publish_target(repo: Repo, config: Config, target_url: str, branch: str) -> None:
    if not branch or branch.startswith("-") or any(c in branch for c in ("\x00", "\n", "\r")):
        raise ConfigError(f"invalid publish branch name: {branch!r}")
    if run_git(["check-ref-format", "--branch", branch], cwd=repo.toplevel, check=False).returncode:
        raise ConfigError(f"invalid publish branch name: {branch!r}")

    target_key = _normalize_url_key(target_url)
    target_hp = _url_host_path(target_url)

    if config.remote is not None:
        enc_urls = (
            resolve_remote_url(repo, config.remote, push=False),
            resolve_remote_url(repo, config.remote, push=True),
        )
        enc_keys = {_normalize_url_key(u) for u in enc_urls}
        enc_hps = {hp for u in enc_urls if (hp := _url_host_path(u)) is not None}
        same_remote = (target_key in enc_keys) or (target_hp is not None and target_hp in enc_hps)
        if same_remote and branch == config.remote_branch:
            raise ConfigError(
                f"refusing to publish onto encrypted sync branch {branch!r} of "
                f"{redact_url(target_url)}"
            )

    local_keys = {
        _normalize_url_key(str(repo.toplevel)),
        _normalize_url_key(str(repo.common_dir)),
    }
    if target_key in local_keys and branch == config.work_branch:
        raise ConfigError(f"refusing to publish onto local work branch {branch!r}")


def _select_and_verify_proofs(
    repo: Repo,
    records_oid: str,
    *,
    version: str | None,
    publish_all: bool,
    trusted_fps: frozenset[str],
    backend: OtsBackend,
) -> tuple[dict[tuple[str, str], ProofMaterials], int, tuple[str, ...]]:
    """Read ONLY `proofs/` from `records_oid` (never touching `snapshots/`) and strictly verify."""
    if publish_all:
        proofs_tree = resolve_ref(repo, f"{records_oid}:proofs")
        if proofs_tree is None:
            raise VerificationError("no formal proofs found in refs/fossils/records")
        all_proofs = load_proofs_subtree(repo, proofs_tree)
        if not all_proofs:
            raise VerificationError("no formal proofs found in refs/fossils/records")
        selected: dict[tuple[str, str], ProofMaterials] = {}
        skipped_count = 0
        skipped_fps: list[str] = []
        for h_hex, pid_map in sorted(all_proofs.items()):
            for pid, ptree_oid in sorted(pid_map.items()):
                try:
                    materials, _ = verify_proof_tree_entry(
                        repo,
                        ptree_oid,
                        h_hex,
                        pid,
                        trusted_fps=trusted_fps,
                        ots_backend=backend,
                        strict_ots=True,
                    )
                except UntrustedKeyError as exc:
                    skipped_count += 1
                    if exc.fingerprint not in skipped_fps:
                        skipped_fps.append(exc.fingerprint)
                    continue
                selected[(h_hex, pid)] = materials
        if not selected:
            fps_str = ", ".join(skipped_fps)
            raise VerificationError(
                "no trusted formal proofs found in refs/fossils/records; "
                f"found untrusted author fingerprint(s): {fps_str}"
            )
        return selected, skipped_count, tuple(skipped_fps)

    assert version is not None
    _, h_hex = parse_version_selector(repo, version)
    h_tree = resolve_ref(repo, f"{records_oid}:proofs/h1/{h_hex}")
    if h_tree is None:
        raise VerificationError(f"no formal proof found for h1/{h_hex}")
    pid_map = load_hash_proofs(repo, h_tree, h_hex)

    chosen_pid, chosen_materials, _ = select_earliest_proof(
        repo,
        pid_map,
        h_hex,
        trusted_fps=trusted_fps,
        ots_backend=backend,
        strict_ots=True,
    )
    return {(h_hex, chosen_pid): chosen_materials}, 0, ()


def _parse_public_tip(
    pub_repo: Repo,
    commit_oid: str,
) -> tuple[str, dict[tuple[str, str], str], dict[tuple[str, str], ProofMaterials]]:
    """Validate ONLY the tip tree of a public proof branch in batched Git calls."""
    root_tree = resolve_ref(pub_repo, f"{commit_oid}^{{tree}}")
    if root_tree is None:
        raise VerificationError(f"cannot resolve public branch tip tree: {commit_oid}")

    root = {e.path: e for e in ls_tree(pub_repo, root_tree)}
    if set(root) != {b"README.md", b"VERIFY.md", b"proofs"}:
        raise VerificationError(
            "target branch tip does not match Fossils public branch layout "
            f"(expected README.md, VERIFY.md, proofs/; got {sorted(root)!r})"
        )
    for doc_name in (b"README.md", b"VERIFY.md"):
        doc = root[doc_name]
        if doc.obj_type != "blob" or doc.mode not in {"100644", "100755"}:
            raise VerificationError(f"expected regular file {doc_name!r} in public branch root")
    if root[b"proofs"].mode != "040000" or root[b"proofs"].obj_type != "tree":
        raise VerificationError("expected proofs/ directory in public branch root")

    tree_oids, remote_proofs = read_proofs_subtree_batch(pub_repo, root[b"proofs"].oid)
    for (h_hex, pid), materials in remote_proofs.items():
        _, actual_h = validate_digest_h1(materials.digest_h1)
        if actual_h != h_hex:
            raise VerificationError(
                f"remote public proof digest mismatch at proofs/h1/{h_hex}/{pid}/"
            )
        if compute_proof_id(materials) != pid:
            raise VerificationError(
                f"remote public proof-id mismatch at proofs/h1/{h_hex}/{pid}/"
            )
    return root_tree, tree_oids, remote_proofs


def _build_public_root_tree(
    pub_repo: Repo,
    merged_proofs: dict[tuple[str, str], ProofMaterials],
    existing_tree_oids: dict[tuple[str, str], str],
) -> str:
    by_hash: dict[str, dict[str, str]] = {}
    for key, mat in merged_proofs.items():
        h_hex, pid = key
        # Reuse existing remote proof tree OIDs directly; only hash-object newly added proofs.
        ptree_oid = existing_tree_oids.get(key) or write_proof_tree(pub_repo, mat)
        by_hash.setdefault(h_hex, {})[pid] = ptree_oid

    proofs_tree = build_proofs_subtree(pub_repo, by_hash)
    readme_oid = hash_object_write(pub_repo, PUBLISH_README_MD.encode("utf-8"))
    verify_oid = hash_object_write(pub_repo, VERIFY_MD.encode("utf-8"))
    return mktree(
        pub_repo,
        [
            TreeEntry("100644", "blob", readme_oid, b"README.md"),
            TreeEntry("100644", "blob", verify_oid, b"VERIFY.md"),
            TreeEntry("040000", "tree", proofs_tree, b"proofs"),
        ],
    )


def publish_proofs(
    repo: Repo,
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

    target_remote = remote if remote is not None else config.publish_remote
    if not target_remote:
        raise ConfigError("no publish remote specified and fossils.publishRemote is not configured")
    target_branch = branch if branch is not None else config.publish_branch
    target_url = resolve_remote_url(repo, target_remote, push=True)
    remote_display = redact_url(target_remote)
    _guard_publish_target(repo, config, target_url, target_branch)

    trusted_fps = trusted_fingerprint_set(repo, config)
    if not trusted_fps:
        raise ConfigError(
            "no trusted fingerprints configured (set fossils.signingKey or "
            "fossils.trustedFingerprint)"
        )

    records_oid = resolve_ref(repo, RECORDS_REF)
    if records_oid is None:
        raise VerificationError("no formal records found in refs/fossils/records")

    backend: OtsBackend = ots_backend if ots_backend is not None else CliOtsBackend(config.ots_bin)
    selected, skipped_count, skipped_fps = _select_and_verify_proofs(
        repo,
        records_oid,
        version=version,
        publish_all=publish_all,
        trusted_fps=trusted_fps,
        backend=backend,
    )

    with tempfile.TemporaryDirectory(prefix="fossils-publish-") as tmpdir:
        remote_head = ls_remote_head(target_url, target_branch)
        remote_fmt = detect_remote_object_format(target_url, remote_head)
        pub_repo = init_isolated_repo(Path(tmpdir) / "pub.git", bare=True, object_format=remote_fmt)

        remote_root_tree: str | None = None
        remote_tree_oids: dict[tuple[str, str], str] = {}
        remote_proofs: dict[tuple[str, str], ProofMaterials] = {}
        if remote_head is not None:
            fetched_ref = f"refs/remotes/pub/{target_branch}"
            run_git(
                [
                    "fetch",
                    "--depth=1",
                    "--no-tags",
                    "--",
                    target_url,
                    f"refs/heads/{target_branch}:{fetched_ref}",
                ],
                cwd=pub_repo.toplevel,
            )
            fetched_head = resolve_ref(pub_repo, fetched_ref)
            if fetched_head is None:
                raise ConflictError(
                    f"remote public branch {target_branch!r} vanished during fetch"
                )
            remote_head = fetched_head
            remote_root_tree, remote_tree_oids, remote_proofs = _parse_public_tip(
                pub_repo, remote_head
            )

        merged_proofs = dict(remote_proofs)
        newly_added: list[str] = []
        for key, mat in sorted(selected.items()):
            h_hex, pid = key
            if key in merged_proofs:
                if merged_proofs[key] != mat:
                    raise VerificationError(
                        f"immutable proof path conflict at proofs/h1/{h_hex}/{pid}/"
                    )
            else:
                merged_proofs[key] = mat
                newly_added.append(f"proofs/h1/{h_hex}/{pid}/")

        new_root_tree = _build_public_root_tree(pub_repo, merged_proofs, remote_tree_oids)
        if remote_head is not None and new_root_tree == remote_root_tree:
            return PublishResult(
                remote_url=redact_url(target_url),
                branch=target_branch,
                commit_oid=remote_head,
                published_paths=(),
                nothing_to_publish=True,
                remote_display=remote_display,
                skipped_untrusted_count=skipped_count,
                skipped_untrusted_fingerprints=skipped_fps,
            )

        parents = [remote_head] if remote_head is not None else []
        new_commit = commit_tree(pub_repo, new_root_tree, parents, "fossils: publish proofs")
        push_proc = run_git(
            ["push", "--no-verify", "--", target_url, f"{new_commit}:refs/heads/{target_branch}"],
            cwd=pub_repo.toplevel,
            check=False,
        )
        if push_proc.returncode == 0:
            return PublishResult(
                remote_url=redact_url(target_url),
                branch=target_branch,
                commit_oid=new_commit,
                published_paths=tuple(newly_added),
                nothing_to_publish=False,
                remote_display=remote_display,
                skipped_untrusted_count=skipped_count,
                skipped_untrusted_fingerprints=skipped_fps,
            )

        stderr = redact_url(push_proc.stderr.decode("utf-8", errors="replace").strip())
        if any(tok in stderr.lower() for tok in ("rejected", "non-fast-forward", "fetch first")):
            raise ConflictError(f"public branch push rejected (concurrent update): {stderr}")
        raise FossilsError(f"git push to public branch failed: {stderr}")
