"""Unit tests for fossils.records (admission rules, normalization, G-Set merge, pending)."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from pathlib import Path

import pytest
from conftest import (
    FakeOtsBackend,
    admit_proof_for_test,
    commit_files,
    git,
    init_repo,
    make_fake_ots_proof,
    write_config,
)

from fossils import records as records_mod
from fossils.config import Config
from fossils.merkle import MerkleTree, digest_hex, format_merkle_v1, merkle_from_tree
from fossils.git import (
    ConfigError,
    FossilsError,
    Repo,
    TreeEntry,
    VerificationError,
    rmtree_force,
)
from fossils.records import (
    PROOF_MAX_SIZES,
    RECORDS_REF,
    AlignedDigest,
    ProofMaterials,
    PulledRecordsPlan,
    RecordsCommit,
    align_digests_to_commits,
    build_proofs_subtree,
    commit_admitted_proof,
    compute_proof_id,
    ensure_records_root,
    load_records_map,
    normalize_snapshot_tree,
    parse_version_selector,
    prepare_pulled_records,
    read_digest_proofs,
    read_proofs_subtree_batch,
    select_earliest_proof,
    validate_digest_merkle_v1,
    validate_normalized_snapshot,
    write_proof_tree,
)
from fossils.signing import (
    derive_public_key,
    public_key_fingerprint,
    sign_digest,
)
from fossils.stamp import PENDING_REF_PREFIX, PendingSummary, stamp, update_pending


def _make_materials(
    repo_dir: Path,
    commit_oid: str,
    key_path: Path,
    *,
    block_height: int = 800000,
) -> ProofMaterials:
    repo = Repo.open(repo_dir)
    d = format_merkle_v1(merkle_from_tree(repo, commit_oid).root)
    pub = derive_public_key(key_path)
    sig = sign_digest(d, key_path)
    ots = make_fake_ots_proof(d + sig, block_height=block_height)
    return ProofMaterials(digest_merkle_v1=d, author_pub=pub, work_sig=sig, signed_ots=ots)


def test_validate_digest_merkle_v1_and_proof_id_framing() -> None:
    d = b"merkle-v1:vUmipNhRdKHF9gLh9fGUYjyugK3rN/m52ELluN2Pdu0=\n"
    m_hex = validate_digest_merkle_v1(d)
    assert m_hex == "bd49a2a4d85174a1c5f602e1f5f194623cae80adeb37f9b9d842e5b8dd8f76ed"

    for bad in (d[:-1], b"merkle-v1:short=\n", b"h1:" + d[10:], b"m1:" + d[10:], d + b"x"):
        with pytest.raises(VerificationError):
            validate_digest_merkle_v1(bad)

    m = ProofMaterials(digest_merkle_v1=d, author_pub=b"pub", work_sig=b"sig", signed_ots=b"ots")
    expected_payload = (
        b"fossils-proof-v2\n"
        + f"{len(d)}\x00".encode("ascii")
        + d
        + b"3\x00pub"
        + b"3\x00sig"
        + b"3\x00ots"
    )
    assert compute_proof_id(m) == hashlib.sha256(expected_payload).hexdigest()

    # 1-byte change changes proof-id.
    m2 = ProofMaterials(digest_merkle_v1=d, author_pub=b"pub", work_sig=b"sig", signed_ots=b"otS")
    assert compute_proof_id(m2) != compute_proof_id(m)


def test_parse_version_selector_all_forms(tmp_git_repo: Path) -> None:
    c1 = commit_files(tmp_git_repo, {"a.md": b"A\n", "b.md": b"B"})
    git(tmp_git_repo, "tag", "v0.1.0", c1)
    repo = Repo.open(tmp_git_repo)
    expected_m = "bd49a2a4d85174a1c5f602e1f5f194623cae80adeb37f9b9d842e5b8dd8f76ed"

    # Accepts exact Git tags (bare or `refs/tags/<tag>`) and >=8-char commit OID prefixes.
    assert parse_version_selector(repo, "v0.1.0") == expected_m
    assert parse_version_selector(repo, "refs/tags/v0.1.0") == expected_m
    assert parse_version_selector(repo, c1[:8]) == expected_m
    assert parse_version_selector(repo, c1) == expected_m

    # Accepts >=8-char merkle-v1 digest hex prefixes when present in refs/fossils/records
    # (even if no commit matches, e.g., after history rewrites).
    blob_oid = repo.hash_object_write(b"stub")
    leaf = repo.mktree([TreeEntry("100644", "blob", blob_oid, b"digest.merkle-v1")])
    m_dir = repo.mktree([TreeEntry("040000", "tree", leaf, ("p" * 64).encode("ascii"))])
    scheme = repo.mktree([TreeEntry("040000", "tree", m_dir, expected_m.encode("ascii"))])
    proofs = repo.mktree([TreeEntry("040000", "tree", scheme, b"merkle-v1")])
    rec_root = repo.mktree([TreeEntry("040000", "tree", proofs, b"proofs")])
    rec_commit = repo.commit_tree(rec_root, [], "records")
    repo.update_refs_atomic([("refs/fossils/records", rec_commit, None)])
    assert parse_version_selector(repo, expected_m[:8]) == expected_m
    assert parse_version_selector(repo, expected_m) == expected_m

    # Rejects moving refs (HEAD/main/HEAD~1), merkle-v1:<base64>, <8-char prefixes, branches, and missing refs/tags/.
    git(tmp_git_repo, "branch", "deadbeef", c1)
    for bad in (
        "",
        "HEAD",
        "HEAD~0",
        "main",
        "deadbeef",
        "refs/tags/",
        "refs/tags/nonexistent",
        "refs/tags/../heads/main",
        c1[:7],
        expected_m[:7],
        "merkle-v1:vUmipNhRdKHF9gLh9fGUYjyugK3rN/m52ELluN2Pdu0=",
        "merkle-v1:invalid",
        f"merkle-v1-hex:{expected_m}",
        "h1:d1qlo+v86jD69+vuMm3hwQ7M7YeHOQXvrFBgf8uzytM=",
        "nonexistent-ref",
    ):
        with pytest.raises(ConfigError):
            parse_version_selector(repo, bad)

    # Explicit `digest_candidates` scopes lookup to the caller's pool, filters non-64-hex, and rejects ambiguity.
    extra_m = "b" * 64
    ambig_m = "b" * 8 + "c" * 56
    assert parse_version_selector(repo, extra_m[:8], digest_candidates=[extra_m]) == extra_m
    with pytest.raises(ConfigError):
        parse_version_selector(repo, expected_m[:8], digest_candidates=[extra_m])
    with pytest.raises(ConfigError):
        parse_version_selector(repo, "deadbeef", digest_candidates=["deadbeef", "deadbeefzz"])
    with pytest.raises(ConfigError, match="ambiguous"):
        parse_version_selector(repo, extra_m[:8], digest_candidates=[extra_m, ambig_m])

    # Hex-like tags colliding with a different commit OID or proof digest fail closed,
    # while `refs/tags/<tag>` and longer hex prefixes disambiguate cleanly.
    c2 = commit_files(tmp_git_repo, {"a.md": b"A2\n"})
    m2 = digest_hex(merkle_from_tree(repo, c2).root)
    git(tmp_git_repo, "tag", c1[:8], c2)
    with pytest.raises(ConfigError, match="ambiguous"):
        parse_version_selector(repo, c1[:8])
    assert parse_version_selector(repo, f"refs/tags/{c1[:8]}") == m2
    assert parse_version_selector(repo, c1[:12]) == expected_m

    git(tmp_git_repo, "tag", extra_m[:8], c1)
    with pytest.raises(ConfigError, match="ambiguous"):
        parse_version_selector(repo, extra_m[:8], digest_candidates=[extra_m])
    assert parse_version_selector(repo, f"refs/tags/{extra_m[:8]}", digest_candidates=[extra_m]) == expected_m
    assert parse_version_selector(repo, extra_m[:12], digest_candidates=[extra_m]) == extra_m


def test_parse_version_selector_devious_tags(tmp_git_repo: Path) -> None:
    """Exercise weird tag forms, non-commit tags, ref-syntax smuggling, and multi-way collisions."""
    c1 = commit_files(tmp_git_repo, {"a.md": b"v1\n"}, "c1")
    c2 = commit_files(tmp_git_repo, {"a.md": b"v2\n"}, "c2")
    repo = Repo.open(tmp_git_repo)
    m1 = digest_hex(merkle_from_tree(repo, c1).root)
    m2 = digest_hex(merkle_from_tree(repo, c2).root)

    # 1. Annotated tag (including tag-of-tag), leading-dash tags, hierarchical + Unicode tag, and `main`/`HEAD`.
    git(tmp_git_repo, "tag", "-a", "v-ann", "-m", "annotated release", c1)
    git(tmp_git_repo, "tag", "-a", "v-ann-nested", "-m", "tag pointing to annotated tag", "v-ann")
    git(tmp_git_repo, "update-ref", "refs/tags/--all", c1)
    git(tmp_git_repo, "update-ref", "refs/tags/-v1", c1)
    git(tmp_git_repo, "tag", "release/初稿-v1", c1)
    git(tmp_git_repo, "tag", "main", c2)
    git(tmp_git_repo, "update-ref", "refs/tags/HEAD", c2)
    for tag_name, expected in (
        ("v-ann", m1),
        ("v-ann-nested", m1),
        ("--all", m1),
        ("-v1", m1),
        ("release/初稿-v1", m1),
        ("main", m2),
        ("HEAD", m2),
    ):
        assert parse_version_selector(repo, tag_name) == expected
        assert parse_version_selector(repo, f"refs/tags/{tag_name}") == expected

    # 2. Tags pointing to non-commit objects (blob / tree) and ref-syntax smuggling fail closed.
    blob_oid = repo.hash_object_write(b"raw blob\n")
    tree_oid = repo.resolve_ref(f"{c1}^{{tree}}")
    assert tree_oid is not None
    git(tmp_git_repo, "tag", "blob-tag", blob_oid)
    git(tmp_git_repo, "tag", "tree-tag", tree_oid)
    for bad in (
        "blob-tag",
        "refs/tags/blob-tag",
        "tree-tag",
        "refs/tags/tree-tag",
        "refs/tags/v-ann^{commit}",
        "refs/tags/v-ann~0",
        "refs/heads/main",
        "v-ann\n",
        "v-ann\x00",
        " v-ann",
        "v-ann ",
    ):
        with pytest.raises(ConfigError):
            parse_version_selector(repo, bad)

    # 3. Uppercase hex tag colliding with lowercase digest candidate, and full 40-char commit SHA tag.
    upper_digest = "a1b2c3d4" + "9" * 56
    git(tmp_git_repo, "tag", "A1B2C3D4", c1)
    with pytest.raises(ConfigError, match="ambiguous"):
        parse_version_selector(repo, "A1B2C3D4", digest_candidates=[upper_digest])
    assert parse_version_selector(repo, "refs/tags/A1B2C3D4", digest_candidates=[upper_digest]) == m1
    assert parse_version_selector(repo, upper_digest[:12], digest_candidates=[upper_digest]) == upper_digest

    git(tmp_git_repo, "tag", c1, c2)
    with pytest.raises(ConfigError, match="ambiguous"):
        parse_version_selector(repo, c1)
    assert parse_version_selector(repo, f"refs/tags/{c1}") == m2

    # 4. Same-digest hex tag (no conflict) vs 3-way collision (tag + commit agree, digest disagrees).
    git(tmp_git_repo, "tag", c2[:8], c2)
    assert parse_version_selector(repo, c2[:8]) == m2
    conflicting_digest = c2[:8] + ("0" if m2[8] != "0" else "1") + "f" * 55
    with pytest.raises(ConfigError, match="ambiguous"):
        parse_version_selector(repo, c2[:8], digest_candidates=[conflicting_digest])
    assert parse_version_selector(repo, f"refs/tags/{c2[:8]}", digest_candidates=[conflicting_digest]) == m2
    assert parse_version_selector(repo, conflicting_digest[:12], digest_candidates=[conflicting_digest]) == conflicting_digest


def test_stamp_rejects_ambiguous_tag_collisions_fail_closed(
    tmp_git_repo: Path,
    ssh_ed25519_key: Path,
) -> None:
    write_config(tmp_git_repo, signing_key=ssh_ed25519_key)
    c1 = commit_files(tmp_git_repo, {"a.md": b"v1\n"}, "c1")
    # c1_same has identical tree content as c1 (same Merkle root) but a distinct commit OID.
    git(tmp_git_repo, "commit", "--allow-empty", "-m", "c1 empty follow-up")
    c1_same = git(tmp_git_repo, "rev-parse", "HEAD")
    c2 = commit_files(tmp_git_repo, {"a.md": b"v2\n"}, "c2")

    git(tmp_git_repo, "branch", "release", c1)
    git(tmp_git_repo, "tag", "release", c2)
    git(tmp_git_repo, "branch", "same-tree", c1)
    git(tmp_git_repo, "tag", "same-tree", c1_same)
    git(tmp_git_repo, "branch", "same-commit", c2)
    git(tmp_git_repo, "tag", "same-commit", c2)
    git(tmp_git_repo, "branch", "rel/v1", c1)
    git(tmp_git_repo, "tag", "-a", "rel/v1", "-m", "ann", c2)
    git(tmp_git_repo, "tag", c1[:7], c2)
    git(tmp_git_repo, "tag", c1[:8].upper(), c2)
    git(tmp_git_repo, "tag", c1, c2)
    git(tmp_git_repo, "tag", c2[:8], c2)
    git(tmp_git_repo, "update-ref", "refs/remotes/origin/main", c1)
    git(tmp_git_repo, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
    git(tmp_git_repo, "tag", "origin/main", c2)
    git(tmp_git_repo, "branch", "origin", c2)
    git(tmp_git_repo, "branch", "upstream/feature", c2)
    git(tmp_git_repo, "update-ref", "refs/remotes/upstream/feature", c1)
    git(tmp_git_repo, "update-ref", "refs/remotes/same-commit", c2)
    git(tmp_git_repo, "update-ref", "refs/tags/--update", c1)
    git(tmp_git_repo, "update-ref", "refs/tags/HEAD", c1)

    repo = Repo.open(tmp_git_repo)
    cfg = Config.from_repo(repo)
    backend = FakeOtsBackend(confirmed=False)

    # A bare name must identify one commit across tags, branches and remote-tracking refs.
    for ambig in ("release", "same-tree", "rel/v1", "origin/main", "origin", "upstream/feature"):
        with pytest.raises(ConfigError, match="ambiguous"):
            stamp(repo, cfg, target=ambig, ots_backend=backend)
    assert stamp(repo, cfg, target="refs/tags/release", ots_backend=backend).commit_oid == c2
    assert stamp(repo, cfg, target="refs/heads/release", ots_backend=backend).commit_oid == c1
    assert stamp(repo, cfg, target="refs/tags/rel/v1", ots_backend=backend).commit_oid == c2
    assert stamp(repo, cfg, target="refs/tags/origin/main", ots_backend=backend).commit_oid == c2
    assert stamp(repo, cfg, target="refs/remotes/origin/main", ots_backend=backend).commit_oid == c1

    # Non-conflicting collisions (tag + branch or hex tag pointing to the SAME commit) succeed.
    assert stamp(repo, cfg, target="same-commit", ots_backend=backend).commit_oid == c2
    assert stamp(repo, cfg, target=c2[:8], ots_backend=backend).commit_oid == c2

    # Short, uppercase and full-length hex tags colliding with c1 fail closed.
    for ambig_hex in (c1[:7], c1[:8].upper(), c1):
        with pytest.raises(ConfigError, match="ambiguous"):
            stamp(repo, cfg, target=ambig_hex, ots_backend=backend)
        assert stamp(repo, cfg, target=f"refs/tags/{ambig_hex}", ots_backend=backend).commit_oid == c2
    assert stamp(repo, cfg, target=c1[:12], ots_backend=backend).commit_oid == c1

    # Leading-dash tag works; non-commit blob tag fails closed (even when a same-named branch exists).
    assert stamp(repo, cfg, target="--update", ots_backend=backend).commit_oid == c1
    blob_oid = repo.hash_object_write(b"not a commit\n")
    git(tmp_git_repo, "tag", "blob-only", blob_oid)
    # Use c1[:12] because raw `git branch` resolves full `c1` to the colliding tag `refs/tags/<c1>` above.
    git(tmp_git_repo, "branch", "blob-only", c1[:12])
    with pytest.raises(ConfigError, match="cannot resolve commit or tag"):
        stamp(repo, cfg, target="blob-only", ots_backend=backend)
    assert stamp(repo, cfg, target="refs/heads/blob-only", ots_backend=backend).commit_oid == c1

    # Default HEAD / explicit "HEAD" still target real HEAD (c2), while `refs/tags/HEAD` targets tag (c1).
    assert stamp(repo, cfg, ots_backend=backend).commit_oid == c2
    assert stamp(repo, cfg, target="HEAD", ots_backend=backend).commit_oid == c2
    assert stamp(repo, cfg, target="refs/tags/HEAD", ots_backend=backend).commit_oid == c1


@pytest.mark.parametrize("object_format", ["sha1", "sha256"])
def test_stamp_hex_branch_and_commit_prefix(
    tmp_path: Path, ssh_ed25519_key: Path, object_format: str,
) -> None:
    path = init_repo(tmp_path / "repo", object_format=object_format)
    write_config(path, signing_key=ssh_ed25519_key)
    first = commit_files(path, {"a.md": b"first"})
    second = commit_files(path, {"a.md": b"second"})
    repo = Repo.open(path)
    cfg = Config.from_repo(repo)
    backend = FakeOtsBackend()
    first_digest = digest_hex(merkle_from_tree(repo, first).root)

    # A 40-digit name is still a prefix in a SHA-256 repository.
    for name in (first[:8], first[:10].upper(), first[:40]):
        git(path, "update-ref", f"refs/heads/{name}", second)
        with pytest.raises(ConfigError, match="ambiguous.*branch.*commit"):
            stamp(repo, cfg, target=name, ots_backend=backend)
        assert parse_version_selector(repo, name) == first_digest
    assert not repo.list_refs(PENDING_REF_PREFIX)

    assert stamp(repo, cfg, target=f"refs/heads/{first[:8]}", ots_backend=backend).commit_oid == second
    assert stamp(repo, cfg, target=first[:12], ots_backend=backend).commit_oid == first
    git(path, "branch", second[:8], second)
    git(path, "branch", "deadbeef01234567", second)
    for name in (second[:8], "deadbeef01234567"):
        assert stamp(repo, cfg, target=name, ots_backend=backend).commit_oid == second


def test_normalize_snapshot_tree_reuses_unchanged_and_rebuilds_only_affected(
    tmp_git_repo: Path,
) -> None:
    repo = Repo.open(tmp_git_repo)
    blob_doc = repo.hash_object_write(b"doc")
    blob_sh = repo.hash_object_write(b"#!/bin/sh\n")

    # Pure 100644 tree -> O(1) reuse of original tree OID.
    other_tree = repo.mktree([TreeEntry("100644", "blob", blob_doc, b"note.md")])
    pure_root = repo.mktree([TreeEntry("040000", "tree", other_tree, b"other")])
    assert normalize_snapshot_tree(repo, pure_root) == pure_root

    # Tree with 100755 in `scripts/` and untouched `other/`:
    scripts_755 = repo.mktree([TreeEntry("100755", "blob", blob_sh, b"run.sh")])
    mixed_root = repo.mktree(
        [
            TreeEntry("040000", "tree", other_tree, b"other"),
            TreeEntry("040000", "tree", scripts_755, b"scripts"),
        ],
    )
    norm_root = normalize_snapshot_tree(repo, mixed_root)
    assert norm_root != mixed_root

    top_entries = {e.path: e for e in repo.ls_tree(norm_root)}
    # Untouched `other/` subtree is reused verbatim!
    assert top_entries[b"other"].oid == other_tree
    # `scripts/run.sh` is now 100644 reusing the exact same blob OID!
    script_entries = repo.ls_tree(top_entries[b"scripts"].oid)
    assert script_entries == [TreeEntry("100644", "blob", blob_sh, b"run.sh")]

    # Symlink (120000) and submodule (160000) are rejected.
    c1 = commit_files(tmp_git_repo, {"f.txt": b"x"})
    sym_tree = repo.mktree([TreeEntry("120000", "blob", blob_doc, b"link")])
    sub_tree = repo.mktree([TreeEntry("160000", "commit", c1, b"sub")])
    with pytest.raises(VerificationError):
        normalize_snapshot_tree(repo, sym_tree)
    with pytest.raises(VerificationError):
        normalize_snapshot_tree(repo, sub_tree)


def test_validate_normalized_snapshot_rejects_empty_subtrees(tmp_git_repo: Path) -> None:
    repo = Repo.open(tmp_git_repo)
    empty_oid = repo.mktree([])
    blob_oid = repo.hash_object_write(b"hello\n")

    # Valid empty root snapshot tree (0 files) is accepted and returns an empty MerkleTree.
    empty_hex = digest_hex(merkle_from_tree(repo, empty_oid).root)
    empty_tree = validate_normalized_snapshot(repo, empty_oid, empty_hex)
    assert isinstance(empty_tree, MerkleTree)
    assert digest_hex(empty_tree.root) == empty_hex
    assert empty_tree.leaves == ()

    # Valid canonical snapshot tree with non-empty subtree is accepted and returns its MerkleTree.
    sub_tree = repo.mktree([TreeEntry("100644", "blob", blob_oid, b"doc.md")])
    canon_root = repo.mktree([TreeEntry("040000", "tree", sub_tree, b"docs")])
    canon_hex = digest_hex(merkle_from_tree(repo, canon_root).root)
    canon_tree = validate_normalized_snapshot(repo, canon_root, canon_hex)
    assert isinstance(canon_tree, MerkleTree)
    assert digest_hex(canon_tree.root) == canon_hex
    assert [leaf.path for leaf in canon_tree.leaves] == [b"docs/doc.md"]

    # Direct empty subtree is rejected even though Merkle root matches.
    direct_empty = repo.mktree(
        [
            TreeEntry("040000", "tree", sub_tree, b"docs"),
            TreeEntry("040000", "tree", empty_oid, b"empty_dir"),
        ]
    )
    assert digest_hex(merkle_from_tree(repo, direct_empty).root) == canon_hex
    with pytest.raises(VerificationError, match="empty subtree"):
        validate_normalized_snapshot(repo, direct_empty, canon_hex)

    # Nested chain of empty subtrees (a/b where b is empty) is also rejected.
    nested_a = repo.mktree([TreeEntry("040000", "tree", empty_oid, b"b")])
    nested_empty = repo.mktree(
        [
            TreeEntry("040000", "tree", sub_tree, b"docs"),
            TreeEntry("040000", "tree", nested_a, b"a"),
        ]
    )
    assert digest_hex(merkle_from_tree(repo, nested_empty).root) == canon_hex
    with pytest.raises(VerificationError, match="empty subtree"):
        validate_normalized_snapshot(repo, nested_empty, canon_hex)


def test_admission_four_rules_and_trust_enforcement(
    tmp_git_repo: Path,
    tmp_path: Path,
    ssh_ed25519_key: Path,
) -> None:
    c1 = commit_files(tmp_git_repo, {"a.md": b"A\n", "b.md": b"B"})
    repo = Repo.open(tmp_git_repo)
    backend = FakeOtsBackend(block_height=800001)

    trusted_pub = derive_public_key(ssh_ed25519_key)
    trusted_fp = public_key_fingerprint(trusted_pub)
    trusted_set = frozenset({trusted_fp})

    # 1. Valid manually constructed proof signed by trusted key (no signingKey configured) passes.
    mat = _make_materials(tmp_git_repo, c1, ssh_ed25519_key, block_height=800001)
    h_hex, pid, height = admit_proof_for_test(
        repo,
        commit_oid=c1,
        materials=mat,
        trusted_fps=trusted_set,
        ots_backend=backend,
    )
    assert height == 800001
    records_oid = repo.resolve_ref(RECORDS_REF)
    assert records_oid is not None
    records = RecordsCommit.load(repo, records_oid)
    records.validate_proofs(trusted_fps=trusted_set, ots_backend=backend)
    with pytest.raises(TypeError):
        records.snapshots["mutated"] = "0" * 40  # type: ignore[index]
    with pytest.raises(TypeError):
        records.proofs[h_hex]["mutated"] = "0" * 40  # type: ignore[index]

    # 2. Valid proof signed by an UNTRUSTED stranger key is rejected.
    stranger_key = tmp_path / "stranger_ed25519"
    subprocess.run(
        ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(stranger_key), "-q"],
        check=True,
        capture_output=True,
    )
    stranger_mat = _make_materials(tmp_git_repo, c1, stranger_key, block_height=800002)
    with pytest.raises(VerificationError, match="untrusted"):
        admit_proof_for_test(
            repo,
            commit_oid=c1,
            materials=stranger_mat,
            trusted_fps=trusted_set,
            ots_backend=backend,
        )

    # 3. Synthetic broken trees fail validate_records_tree (missing snapshot, wrong H, wrong pid).
    rmap = load_records_map(repo, records_oid)
    snap_oid = rmap.snapshots[h_hex]
    proof_dir_oid = rmap.proofs[h_hex][pid]

    # Missing snapshots/ side.
    h_proof_tree = repo.mktree([TreeEntry("040000", "tree", proof_dir_oid, pid.encode("ascii"))])
    proofs_m1 = repo.mktree([TreeEntry("040000", "tree", h_proof_tree, h_hex.encode("ascii"))])
    proofs_only = repo.mktree([TreeEntry("040000", "tree", proofs_m1, b"merkle-v1")])
    broken_no_snap = repo.commit_tree(
        repo.mktree([TreeEntry("040000", "tree", proofs_only, b"proofs")]),
        [],
        "broken no snap",
    )
    with pytest.raises(VerificationError):
        RecordsCommit.load(repo, broken_no_snap)

    # Wrong proof-id directory name.
    wrong_pid = "0" * 64
    bad_pid_tree = repo.mktree(
        [TreeEntry("040000", "tree", proof_dir_oid, wrong_pid.encode("ascii"))]
    )
    bad_proofs_m1 = repo.mktree(
        [TreeEntry("040000", "tree", bad_pid_tree, h_hex.encode("ascii"))]
    )
    bad_proofs = repo.mktree([TreeEntry("040000", "tree", bad_proofs_m1, b"merkle-v1")])
    snaps_m1 = repo.mktree([TreeEntry("040000", "tree", snap_oid, h_hex.encode("ascii"))])
    snaps_tree = repo.mktree([TreeEntry("040000", "tree", snaps_m1, b"merkle-v1")])
    broken_pid_root = repo.commit_tree(
        repo.mktree(
            [
                TreeEntry("040000", "tree", bad_proofs, b"proofs"),
                TreeEntry("040000", "tree", snaps_tree, b"snapshots"),
            ]
        ),
        [],
        "broken pid",
    )
    with pytest.raises(VerificationError, match="proof-id"):
        RecordsCommit.load(repo, broken_pid_root).validate_proofs(
            trusted_fps=trusted_set, ots_backend=backend
        )

    # Snapshot content does not match M.
    c2 = commit_files(tmp_git_repo, {"a.md": b"CHANGED\n"})
    wrong_snap = normalize_snapshot_tree(repo, c2)
    bad_snaps_m1 = repo.mktree([TreeEntry("040000", "tree", wrong_snap, h_hex.encode("ascii"))])
    bad_snaps = repo.mktree([TreeEntry("040000", "tree", bad_snaps_m1, b"merkle-v1")])
    broken_snap_root = repo.commit_tree(
        repo.mktree(
            [
                TreeEntry("040000", "tree", proofs_only, b"proofs"),
                TreeEntry("040000", "tree", bad_snaps, b"snapshots"),
            ]
        ),
        [],
        "broken snap",
    )
    with pytest.raises(VerificationError, match="snapshot digest mismatch"):
        RecordsCommit.load(repo, broken_snap_root).validate_proofs(
            trusted_fps=trusted_set, ots_backend=backend
        )


def test_commit_admitted_proof_returns_none_and_is_idempotent(
    tmp_git_repo: Path,
    ssh_ed25519_key: Path,
) -> None:
    c1 = commit_files(tmp_git_repo, {"a.md": b"A\n"})
    repo = Repo.open(tmp_git_repo)
    mat = _make_materials(tmp_git_repo, c1, ssh_ed25519_key, block_height=800001)
    m_hex = validate_digest_merkle_v1(mat.digest_merkle_v1)
    pid = compute_proof_id(mat)

    assert (
        commit_admitted_proof(repo, commit_oid=c1, materials=mat, m_hex=m_hex, proof_id=pid)
        is None
    )
    records_oid = repo.resolve_ref(RECORDS_REF)
    assert records_oid is not None

    assert (
        commit_admitted_proof(repo, commit_oid=c1, materials=mat, m_hex=m_hex, proof_id=pid)
        is None
    )
    assert repo.resolve_ref(RECORDS_REF) == records_oid


def test_gset_merge_reuses_snapshot_and_creates_two_parent_commit_when_trees_equal(
    tmp_git_repo: Path,
    ssh_ed25519_key: Path,
) -> None:
    c1 = commit_files(tmp_git_repo, {"doc.md": b"chapter 1\n"})
    repo = Repo.open(tmp_git_repo)
    backend = FakeOtsBackend()
    trusted = frozenset({public_key_fingerprint(derive_public_key(ssh_ed25519_key))})

    base_oid = ensure_records_root(repo)

    # Admit proof A on local branch, then build diverged remote commit with proof B for SAME H.
    mat_a = _make_materials(tmp_git_repo, c1, ssh_ed25519_key, block_height=800010)
    h_hex, pid_a, _ = admit_proof_for_test(
        repo, commit_oid=c1, materials=mat_a, trusted_fps=trusted, ots_backend=backend
    )
    local_oid = repo.resolve_ref(RECORDS_REF)
    assert local_oid is not None

    # Build a diverged commit directly from base_oid containing proof B (same H, different block).
    git(repo.toplevel, "update-ref", RECORDS_REF, base_oid)
    mat_b = _make_materials(tmp_git_repo, c1, ssh_ed25519_key, block_height=800005)
    _, pid_b, _ = admit_proof_for_test(
        repo, commit_oid=c1, materials=mat_b, trusted_fps=trusted, ots_backend=backend
    )
    remote_oid = repo.resolve_ref(RECORDS_REF)
    assert remote_oid is not None
    assert pid_a != pid_b

    merged_oid = RecordsCommit.load(repo, local_oid).merge_from(
        RecordsCommit.load(repo, remote_oid), trusted_fps=trusted, ots_backend=backend
    )
    rmap = load_records_map(repo, merged_oid)
    assert set(rmap.snapshots.keys()) == {h_hex}
    assert set(rmap.proofs[h_hex].keys()) == {pid_a, pid_b}

    parents = git(repo.toplevel, "rev-list", "--parents", "-n", "1", merged_oid).split()[1:]
    assert parents == [local_oid, remote_oid]

    # Two diverged commits with identical root trees must still create a 2-parent merge commit.
    same_tree = repo.resolve_ref(f"{local_oid}^{{tree}}")
    assert same_tree is not None
    side1 = repo.commit_tree(same_tree, [base_oid], "device A admitted same proof")
    side2 = repo.commit_tree(same_tree, [base_oid], "device B admitted same proof")
    assert side1 != side2

    merged_same_tree = RecordsCommit.load(repo, side1).merge_from(
        RecordsCommit.load(repo, side2), trusted_fps=trusted, ots_backend=backend
    )
    parents_same = git(
        repo.toplevel, "rev-list", "--parents", "-n", "1", merged_same_tree
    ).split()[1:]
    assert parents_same == [side1, side2]


def test_stamp_pending_lifecycle_rollback_reuse_and_amend(
    tmp_git_repo: Path,
    ssh_ed25519_key: Path,
) -> None:
    write_config(tmp_git_repo, signing_key=ssh_ed25519_key)
    c1 = commit_files(tmp_git_repo, {"novel.md": b"original draft\n"})
    repo = Repo.open(tmp_git_repo)
    cfg = Config.from_repo(repo)
    expected_h = digest_hex(merkle_from_tree(repo, c1).root)

    # 1. Calendar failure during stamp rolls back temporary pending ref cleanly.
    offline_backend = FakeOtsBackend(calendar_offline=True)
    with pytest.raises(FossilsError):
        stamp(repo, cfg, ots_backend=offline_backend)
    assert git(tmp_git_repo, "for-each-ref", PENDING_REF_PREFIX) == ""
    assert not (repo.common_dir / "fossils" / "pending").exists()

    # 2. Normal stamp creates pending request and anchors c1.
    backend = FakeOtsBackend(block_height=801000, confirmed=False)
    rep1 = stamp(repo, cfg, ots_backend=backend)
    assert rep1.status == "created"
    assert rep1.request_id is not None
    assert rep1.digest_hex == expected_h
    signer_fp = public_key_fingerprint(derive_public_key(ssh_ed25519_key))
    assert rep1.signer_fingerprint == signer_fp
    assert rep1.pending_remaining == (
        PendingSummary(rep1.request_id, expected_h, c1, signer_fingerprint=signer_fp),
    )
    assert repo.resolve_ref(f"{PENDING_REF_PREFIX}{rep1.request_id}") == c1

    # 3. Repeated stamp on same content reuses existing pending (no duplicate).
    rep2 = stamp(repo, cfg, ots_backend=backend)
    assert rep2.status == "already_pending"
    assert rep2.request_id == rep1.request_id
    assert rep2.pending_remaining == rep1.pending_remaining

    # 4. Calendar offline during --update preserves original pending files untouched.
    backend.calendar_offline = True
    rep_off = update_pending(repo, cfg, ots_backend=backend)
    assert rep_off.admitted == ()
    assert rep_off.pending_remaining == rep1.pending_remaining
    assert len(rep_off.upgrade_errors) == 1
    backend.calendar_offline = False

    # 5. Amend HEAD on main to different content while pending; --update must NOT stamp new HEAD,
    # and once confirmed must still admit original anchored c1!
    (tmp_git_repo / "novel.md").write_bytes(b"rewritten draft\n")
    git(tmp_git_repo, "add", "novel.md")
    git(tmp_git_repo, "commit", "--amend", "-m", "amended")
    amended_head = git(tmp_git_repo, "rev-parse", "HEAD")
    assert amended_head != c1

    backend.confirmed = True
    rep_done = update_pending(repo, cfg, ots_backend=backend)
    assert len(rep_done.admitted) == 1
    assert rep_done.admitted[0].digest_hex == expected_h
    assert rep_done.admitted[0].block_height == 801000
    assert rep_done.admitted[0].commit_oid == c1
    assert rep_done.pending_remaining == ()
    assert git(tmp_git_repo, "for-each-ref", PENDING_REF_PREFIX) == ""
    assert list((repo.common_dir / "fossils" / "pending").iterdir()) == []

    # 6. Stamping an already-admitted content hash reuses formal proof.
    c_same = commit_files(tmp_git_repo, {"novel.md": b"original draft\n"}, msg="restore")
    assert digest_hex(merkle_from_tree(repo, c_same).root) == expected_h
    rep_reuse = stamp(repo, cfg, ots_backend=backend)
    assert rep_reuse.status == "already_stamped"
    assert rep_reuse.digest_hex == expected_h
    assert rep_reuse.request_id is None


def test_update_pending_keeps_missing_meta_digest_none_when_waiting(
    tmp_git_repo: Path, ssh_ed25519_key: Path
) -> None:
    """Missing `digest_hex` in `meta.json` stays None in summary even after receipt verification."""
    c1 = commit_files(tmp_git_repo, {"novel.md": b"draft\n"}, msg="v1")
    repo = Repo.open(tmp_git_repo)
    cfg = Config(signing_key=str(ssh_ed25519_key))
    backend = FakeOtsBackend(block_height=801001, confirmed=False)

    created = stamp(repo, cfg, ots_backend=backend)
    assert created.request_id is not None
    req_dir = repo.common_dir / "fossils" / "pending" / created.request_id
    meta_path = req_dir / "meta.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    del meta["digest_hex"]
    meta_path.write_text(json.dumps(meta), encoding="utf-8")

    waiting = update_pending(repo, cfg, ots_backend=backend)
    assert waiting.admitted == ()
    assert waiting.upgrade_errors == ()
    assert waiting.pending_remaining == (
        PendingSummary(
            created.request_id,
            None,
            c1,
            signer_fingerprint=created.signer_fingerprint,
        ),
    )

    backend.confirmed = True
    admitted = update_pending(repo, cfg, ots_backend=backend)
    assert len(admitted.admitted) == 1
    assert admitted.admitted[0].digest_hex == created.digest_hex
    assert admitted.pending_remaining == ()


def test_stamp_does_not_upgrade_existing_pending_and_dedups_offline(
    tmp_git_repo: Path,
    ssh_ed25519_key: Path,
) -> None:
    """`stamp()` submits only the target commit and never contacts calendars for older pending items."""
    from fossils.progress import progress_scope

    write_config(tmp_git_repo, signing_key=ssh_ed25519_key)
    c1 = commit_files(tmp_git_repo, {"a.md": b"v1\n"})
    repo = Repo.open(tmp_git_repo)
    cfg = Config.from_repo(repo)

    class _NoUpgradeBackend(FakeOtsBackend):
        def __init__(self) -> None:
            super().__init__(block_height=801500, confirmed=True)
            self.stamp_calls = 0

        def stamp(self, signed_bytes: bytes) -> bytes:
            self.stamp_calls += 1
            return super().stamp(signed_bytes)

        def upgrade(self, ots_bytes: bytes) -> bytes:
            raise AssertionError("stamp() must not call backend.upgrade() on existing pending")

    backend = _NoUpgradeBackend()
    rep1 = stamp(repo, cfg, target=c1, ots_backend=backend)
    assert rep1.status == "created"
    assert rep1.request_id is not None
    assert backend.stamp_calls == 1

    # Corrupt unrelated pending entry must not block stamping a new commit.
    bad_dir = repo.common_dir / "fossils" / "pending" / "000-corrupt"
    bad_dir.mkdir(parents=True)
    (bad_dir / "meta.json").write_text("{broken", encoding="utf-8")

    # Stamping c2 must not touch c1 via upgrade(), even though backend.confirmed is True.
    c2 = commit_files(tmp_git_repo, {"a.md": b"v2\n"})
    progress_seen: list[str] = []
    with progress_scope(progress_seen.append):
        rep2 = stamp(repo, cfg, target=c2, ots_backend=backend)
    assert rep2.status == "created"
    assert rep2.request_id is not None
    assert rep2.pending_remaining == (
        PendingSummary("000-corrupt", None, None, unreadable=True),
        *rep1.pending_remaining,
        PendingSummary(rep2.request_id, rep2.digest_hex, c2, signer_fingerprint=rep2.signer_fingerprint),
    )
    assert backend.stamp_calls == 2
    assert progress_seen == ["submitting timestamp...", ""]

    # Re-stamping c1 reuses its local pending receipt completely offline (no stamp/upgrade calls).
    rep_dup = stamp(repo, cfg, target=c1, ots_backend=backend)
    assert rep_dup.status == "already_pending"
    assert rep_dup.request_id == rep1.request_id
    assert backend.stamp_calls == 2


def test_concurrent_pending_cleanup_after_admission_does_not_crash(
    tmp_git_repo: Path,
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """If another concurrent `stamp --update` removes the pending ref/dir first, succeed cleanly."""
    import shutil

    from fossils import stamp as stamp_mod

    write_config(tmp_git_repo, signing_key=ssh_ed25519_key)
    commit_files(tmp_git_repo, {"doc.md": b"race\n"})
    repo = Repo.open(tmp_git_repo)
    cfg = Config.from_repo(repo)

    backend = FakeOtsBackend(block_height=802000, confirmed=False)
    rep1 = stamp(repo, cfg, ots_backend=backend)
    req_id = rep1.request_id
    assert req_id is not None

    orig_commit = stamp_mod.commit_admitted_proof

    def _racy_commit(*args, **kwargs):
        result = orig_commit(*args, **kwargs)
        # Simulate another concurrent process deleting both the pending ref and directory.
        git(tmp_git_repo, "update-ref", "-d", f"{PENDING_REF_PREFIX}{req_id}")
        shutil.rmtree(repo.common_dir / "fossils" / "pending" / req_id)
        return result

    monkeypatch.setattr(stamp_mod, "commit_admitted_proof", _racy_commit)
    backend.confirmed = True
    rep2 = update_pending(repo, cfg, ots_backend=backend)
    assert len(rep2.admitted) == 1
    assert rep2.pending_remaining == ()


def test_stamp_rejects_mismatched_companion_pub_before_calling_ots(
    tmp_git_repo: Path,
    tmp_path: Path,
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Mismatched sibling `.pub` must fail BEFORE OTS submission and roll back pending ref."""
    other_key = tmp_path / "other_ed25519"
    subprocess.run(
        ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(other_key), "-q"],
        check=True,
        capture_output=True,
    )
    other_pub_bytes = other_key.with_name(f"{other_key.name}.pub").read_bytes()
    pub_sibling = ssh_ed25519_key.with_name(f"{ssh_ed25519_key.name}.pub")
    orig_pub_bytes = pub_sibling.read_bytes()

    write_config(tmp_git_repo, signing_key=ssh_ed25519_key)
    commit_files(tmp_git_repo, {"doc.md": b"hello\n"})
    repo = Repo.open(tmp_git_repo)
    cfg = Config.from_repo(repo)

    ots_called = False

    class _RecordingBackend(FakeOtsBackend):
        def stamp(self, signed_bytes: bytes) -> bytes:
            nonlocal ots_called
            ots_called = True
            return super().stamp(signed_bytes)

    # Case 1: With a tampered sibling `.pub`, `derive_public_key` ignores the tampered `.pub`
    # and derives the true key directly from the private key, while `ssh-keygen -Y sign` refuses
    # to sign when the sibling `.pub` mismatches — so stamp fails cleanly BEFORE OTS submission.
    from fossils.signing import normalize_public_key

    pub_sibling.write_bytes(other_pub_bytes)
    assert derive_public_key(ssh_ed25519_key) == normalize_public_key(orig_pub_bytes)
    with pytest.raises(FossilsError):
        stamp(repo, cfg, ots_backend=_RecordingBackend())
    assert ots_called is False
    assert git(tmp_git_repo, "for-each-ref", PENDING_REF_PREFIX) == ""
    assert not (repo.common_dir / "fossils" / "pending").exists()

    # Case 2: If derived public key mismatches the signing key (e.g. encrypted key fallback to
    # stale `.pub`), verify_signature catches the mismatch BEFORE OTS submission and rolls back!
    pub_sibling.write_bytes(orig_pub_bytes)
    from fossils import stamp as stamp_mod

    monkeypatch.setattr(stamp_mod, "derive_public_key", lambda _p: normalize_public_key(other_pub_bytes))
    with pytest.raises(VerificationError):
        stamp(repo, cfg, ots_backend=_RecordingBackend())
    assert ots_called is False
    assert git(tmp_git_repo, "for-each-ref", PENDING_REF_PREFIX) == ""
    assert not (repo.common_dir / "fossils" / "pending").exists()


def test_stamp_calls_verify_strict_once_and_isolates_corrupt_pending(
    tmp_git_repo: Path,
    ssh_ed25519_key: Path,
) -> None:
    write_config(tmp_git_repo, signing_key=ssh_ed25519_key)
    c1 = commit_files(tmp_git_repo, {"doc.md": b"hello\n"})
    repo = Repo.open(tmp_git_repo)
    cfg = Config.from_repo(repo)
    expected_h = digest_hex(merkle_from_tree(repo, c1).root)

    backend = FakeOtsBackend(block_height=805000, confirmed=False)
    rep1 = stamp(repo, cfg, ots_backend=backend)
    assert rep1.status == "created"
    assert rep1.request_id is not None

    # Plant a corrupt pending directory that sorts BEFORE the healthy pending request.
    corrupt_dir = repo.common_dir / "fossils" / "pending" / "000-corrupt"
    corrupt_dir.mkdir(parents=True)
    (corrupt_dir / "meta.json").write_text("{not valid json", encoding="utf-8")

    backend.confirmed = True
    backend.verify_strict_calls = 0
    rep2 = update_pending(repo, cfg, ots_backend=backend)

    # Healthy pending must be admitted with exactly ONE verify_strict call (no duplicate call).
    assert backend.verify_strict_calls == 1
    assert len(rep2.admitted) == 1
    assert rep2.admitted[0].digest_hex == expected_h
    assert rep2.admitted[0].block_height == 805000

    # Corrupt pending must be preserved in pending_remaining and reported in upgrade_errors.
    assert rep2.pending_remaining == (PendingSummary("000-corrupt", None, None, unreadable=True),)
    assert len(rep2.upgrade_errors) == 1
    assert rep2.upgrade_errors[0].request_id == "000-corrupt"
    assert corrupt_dir.is_dir()


def test_records_commits_succeed_without_git_user_identity(
    tmp_path: Path,
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Fresh Git repo with NO user.name / user.email anywhere (no system/global/HOME gitconfig).
    clean_repo_dir = tmp_path / "clean_repo"
    clean_repo_dir.mkdir()
    empty_home = tmp_path / "empty_home"
    empty_home.mkdir()

    subprocess.run(
        ["git", "init", "-b", "main"],
        cwd=clean_repo_dir,
        check=True,
        capture_output=True,
    )
    (clean_repo_dir / "work.txt").write_bytes(b"hello world\n")
    subprocess.run(["git", "add", "work.txt"], cwd=clean_repo_dir, check=True)
    subprocess.run(
        ["git", "-c", "user.name=Temp", "-c", "user.email=temp@invalid", "commit", "-m", "init"],
        cwd=clean_repo_dir,
        check=True,
        capture_output=True,
    )
    c1 = git(clean_repo_dir, "rev-parse", "HEAD")

    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("HOME", str(empty_home))
    monkeypatch.setenv("USERPROFILE", str(empty_home))

    repo = Repo.open(clean_repo_dir)
    root_oid = ensure_records_root(repo)
    assert root_oid is not None

    backend = FakeOtsBackend(block_height=806000)
    mat = _make_materials(clean_repo_dir, c1, ssh_ed25519_key, block_height=806000)
    trusted = frozenset({public_key_fingerprint(derive_public_key(ssh_ed25519_key))})
    admit_proof_for_test(repo, commit_oid=c1, materials=mat, trusted_fps=trusted, ots_backend=backend)

    ident = git(
        clean_repo_dir,
        "show",
        "-s",
        "--format=%an <%ae> | %cn <%ce>",
        RECORDS_REF,
    )
    assert ident == "Fossils <fossils@local> | Fossils <fossils@local>"


def test_stamp_propagates_conflict_error_and_read_proof_batches_and_recursion_error(
    tmp_git_repo: Path,
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify #4 (ConflictError not swallowed), #6 (batched proof reads), and #8 (deep tree)."""
    from fossils import git as git_mod
    from fossils import records as rec_mod
    from fossils import stamp as stamp_mod

    write_config(tmp_git_repo, signing_key=ssh_ed25519_key)
    c1 = commit_files(tmp_git_repo, {"doc.md": b"hello\n"})
    repo = Repo.open(tmp_git_repo)
    cfg = Config.from_repo(repo)

    # #4: ConflictError during admission must propagate (exit 4), NOT degrade into a warning.
    backend = FakeOtsBackend(block_height=807000, confirmed=False)
    rep1 = stamp(repo, cfg, ots_backend=backend)
    assert rep1.status == "created"
    assert rep1.request_id is not None

    monkeypatch.setattr(
        stamp_mod,
        "commit_admitted_proof",
        lambda *_a, **_k: (_ for _ in ()).throw(git_mod.ConflictError("CAS exhausted")),
    )
    backend.confirmed = True
    with pytest.raises(git_mod.ConflictError) as exc_conflict:
        update_pending(repo, cfg, ots_backend=backend)
    assert exc_conflict.value.exit_code == 4

    # #6: select_earliest_proof reads and verifies the admitted proof from proofs/merkle-v1/<M>/.
    monkeypatch.undo()
    rep2 = update_pending(repo, cfg, ots_backend=backend)
    assert len(rep2.admitted) == 1
    records_oid = repo.resolve_ref(RECORDS_REF)
    assert records_oid is not None
    rmap = load_records_map(repo, records_oid)
    h_hex = next(iter(rmap.proofs))
    h_tree_oid = repo.resolve_ref(f"{records_oid}:proofs/merkle-v1/{h_hex}")
    assert h_tree_oid is not None
    trusted = frozenset({public_key_fingerprint(derive_public_key(ssh_ed25519_key))})
    chosen_pid, mat, chosen_height = select_earliest_proof(
        repo,
        h_tree_oid,
        h_hex,
        trusted_fps=trusted,
        ots_backend=backend,
        strict_ots=True,
    )
    assert chosen_pid == next(iter(rmap.proofs[h_hex]))
    assert chosen_height == 807000
    assert mat.digest_merkle_v1.startswith(b"merkle-v1:")

    # #8: RecursionError in normalize_snapshot_tree converts cleanly to VerificationError.
    monkeypatch.setattr(
        rec_mod,
        "_normalize_tree_recursive",
        lambda *_a, **_k: (_ for _ in ()).throw(RecursionError("maximum recursion depth")),
    )
    with pytest.raises(VerificationError, match="too deep"):
        normalize_snapshot_tree(repo, c1)


def test_proof_max_sizes_enforced_on_verify_write_and_pending_read(
    tmp_git_repo: Path,
    ssh_ed25519_key: Path,
) -> None:
    write_config(tmp_git_repo, signing_key=ssh_ed25519_key)
    c1 = commit_files(tmp_git_repo, {"doc.md": b"size-cap\n"})
    repo = Repo.open(tmp_git_repo)
    cfg = Config.from_repo(repo)
    backend = FakeOtsBackend(block_height=808000, confirmed=False)
    mat = _make_materials(tmp_git_repo, c1, ssh_ed25519_key, block_height=808000)

    with pytest.raises(VerificationError, match="exceeds maximum allowed"):
        ProofMaterials(
            digest_merkle_v1=mat.digest_merkle_v1,
            author_pub=mat.author_pub,
            work_sig=mat.work_sig,
            signed_ots=b"x" * (PROOF_MAX_SIZES["signed.ots"] + 1),
        )
    with pytest.raises(VerificationError, match="exceeds maximum allowed"):
        ProofMaterials(
            digest_merkle_v1=mat.digest_merkle_v1,
            author_pub=mat.author_pub,
            work_sig=b"x" * (PROOF_MAX_SIZES["work.sig"] + 1),
            signed_ots=mat.signed_ots,
        )

    # Exact-limit signed.ots (1048576 bytes) must still pass the size check.
    exact_ots = ProofMaterials(
        digest_merkle_v1=mat.digest_merkle_v1,
        author_pub=mat.author_pub,
        work_sig=mat.work_sig,
        signed_ots=b"x" * PROOF_MAX_SIZES["signed.ots"],
    )
    assert write_proof_tree(repo, exact_ots)

    # Oversized, symlinked, and FIFO pending files fail fast and stay isolated from healthy requests.
    rep1 = stamp(repo, cfg, ots_backend=backend)
    assert rep1.status == "created"
    assert rep1.request_id is not None
    pending_root = repo.common_dir / "fossils" / "pending"

    def _seed_pending(name: str) -> Path:
        pdir = pending_root / name
        pdir.mkdir(parents=True)
        (pdir / "meta.json").write_text(f'{{"request_id": "{name}"}}\n', encoding="utf-8")
        (pdir / "digest.merkle-v1").write_bytes(mat.digest_merkle_v1)
        (pdir / "author.pub").write_bytes(mat.author_pub)
        (pdir / "work.sig").write_bytes(mat.work_sig)
        (pdir / "signed.ots").write_bytes(mat.signed_ots)
        return pdir

    oversized_dir = _seed_pending("000-oversized")
    (oversized_dir / "signed.ots").write_bytes(b"\x00" * (PROOF_MAX_SIZES["signed.ots"] + 1))

    expected_remaining = ["000-oversized"]
    expected_substrings = {"000-oversized": "exceeds maximum allowed"}

    symlink_dir = _seed_pending("001-symlink")
    (symlink_dir / "digest.merkle-v1").unlink()
    try:
        (symlink_dir / "digest.merkle-v1").symlink_to(oversized_dir / "digest.merkle-v1")
    except OSError:
        rmtree_force(symlink_dir)
    else:
        expected_remaining.append("001-symlink")
        expected_substrings["001-symlink"] = "symlink"

    if hasattr(os, "mkfifo"):
        fifo_dir = _seed_pending("002-fifo")
        (fifo_dir / "digest.merkle-v1").unlink()
        os.mkfifo(fifo_dir / "digest.merkle-v1")
        expected_remaining.append("002-fifo")
        expected_substrings["002-fifo"] = "regular file"

    backend.confirmed = True
    rep2 = update_pending(repo, cfg, ots_backend=backend)
    assert len(rep2.admitted) == 1
    assert [entry.request_id for entry in rep2.pending_remaining] == expected_remaining
    errors = {err.request_id: err.message for err in rep2.upgrade_errors}
    assert set(errors) == set(expected_remaining)
    for req_id, expected_msg in expected_substrings.items():
        assert expected_msg in errors[req_id]


def test_batch_validate_merge_and_fail_closed(
    tmp_git_repo: Path,
    tmp_path: Path,
    ssh_ed25519_key: Path,
) -> None:
    """Batch proof verification handles empty/multi-proof trees, corrupt subtrees, and tampered deltas."""
    repo = Repo.open(tmp_git_repo)
    backend = FakeOtsBackend(confirmed=True)
    trusted = frozenset({public_key_fingerprint(derive_public_key(ssh_ed25519_key))})

    # Empty records commit passes validate_proofs.
    base_oid = ensure_records_root(repo)
    empty_rec = RecordsCommit.load(repo, base_oid)
    empty_rec.validate_proofs(trusted_fps=trusted, ots_backend=backend)
    assert empty_rec.proofs == {} and empty_rec.snapshots == {}

    # Admit 3 proofs across 2 commits (two proofs for c1, one for c2) and validate.
    c1 = commit_files(tmp_git_repo, {"a.md": b"v1\n"}, msg="c1")
    c2 = commit_files(tmp_git_repo, {"a.md": b"v2\n"}, msg="c2")
    h1, pid1a, _ = admit_proof_for_test(
        repo,
        commit_oid=c1,
        materials=_make_materials(tmp_git_repo, c1, ssh_ed25519_key, block_height=810001),
        trusted_fps=trusted,
        ots_backend=backend,
    )
    local_oid = repo.resolve_ref(RECORDS_REF)
    assert local_oid is not None

    _, pid1b, _ = admit_proof_for_test(
        repo,
        commit_oid=c1,
        materials=_make_materials(tmp_git_repo, c1, ssh_ed25519_key, block_height=810002),
        trusted_fps=trusted,
        ots_backend=backend,
    )
    h2, pid2, _ = admit_proof_for_test(
        repo,
        commit_oid=c2,
        materials=_make_materials(tmp_git_repo, c2, ssh_ed25519_key, block_height=810003),
        trusted_fps=trusted,
        ots_backend=backend,
    )
    multi_oid = repo.resolve_ref(RECORDS_REF)
    assert multi_oid is not None
    rmap = RecordsCommit.load(repo, multi_oid)
    rmap.validate_proofs(trusted_fps=trusted, ots_backend=backend)
    assert set(rmap.proofs[h1]) == {pid1a, pid1b}
    assert set(rmap.proofs[h2]) == {pid2}

    # read_proofs_subtree_batch loads all proof trees and materials in one batch.
    proofs_tree = repo.resolve_ref(f"{multi_oid}:proofs")
    assert proofs_tree is not None
    tree_oids, batch_materials = read_proofs_subtree_batch(repo, proofs_tree)
    assert set(tree_oids) == {(h1, pid1a), (h1, pid1b), (h2, pid2)}
    assert set(batch_materials) == {(h1, pid1a), (h1, pid1b), (h2, pid2)}

    # Single-digest read_digest_proofs ignores unrelated corrupt digests while full scans fail closed.
    bad_leaf = repo.mktree([TreeEntry("100644", "blob", repo.hash_object_write(b"x"), b"author.pub")])
    bad_m_hex = "f" * 64
    bad_m_tree = repo.mktree([TreeEntry("040000", "tree", bad_leaf, ("e" * 64).encode("ascii"))])
    scheme_entries = repo.ls_tree(repo.resolve_ref(f"{proofs_tree}:merkle-v1") or "")
    corrupt_scheme = repo.mktree(
        [*scheme_entries, TreeEntry("040000", "tree", bad_m_tree, bad_m_hex.encode("ascii"))]
    )
    corrupt_proofs_tree = repo.mktree([TreeEntry("040000", "tree", corrupt_scheme, b"merkle-v1")])
    corrupt_rec = repo.commit_tree(
        repo.mktree([TreeEntry("040000", "tree", corrupt_proofs_tree, b"proofs")]),
        [],
        "unrelated corrupt digest",
    )
    repo.update_refs_atomic([(RECORDS_REF, corrupt_rec, multi_oid)])
    assert set(read_digest_proofs(repo, h1)) == {pid1a, pid1b}
    assert read_digest_proofs(repo, "a" * 64) == {}
    with pytest.raises(VerificationError):
        read_digest_proofs(repo, bad_m_hex)
    with pytest.raises(VerificationError):
        read_proofs_subtree_batch(repo, corrupt_proofs_tree)
    repo.update_refs_atomic([(RECORDS_REF, multi_oid, corrupt_rec)])

    # Mismatched digest directory key (proof for h1 placed under h2) fails validate_proofs.
    swapped_proofs = build_proofs_subtree(repo, {h2: {pid1a: rmap.proofs[h1][pid1a]}})
    snaps_m1 = repo.mktree([TreeEntry("040000", "tree", rmap.snapshots[h2], h2.encode("ascii"))])
    snaps_tree = repo.mktree([TreeEntry("040000", "tree", snaps_m1, b"merkle-v1")])
    swapped_root = repo.commit_tree(
        repo.mktree(
            [
                TreeEntry("040000", "tree", swapped_proofs, b"proofs"),
                TreeEntry("040000", "tree", snaps_tree, b"snapshots"),
            ]
        ),
        [],
        "swapped",
    )
    with pytest.raises(VerificationError, match="does not match directory key"):
        RecordsCommit.load(repo, swapped_root).validate_proofs(
            trusted_fps=trusted, ots_backend=backend
        )

    # Oversized proof blob fails validate_proofs.
    base_mat = batch_materials[(h2, pid2)]
    oversized_pid = "a" * 64
    oversized_leaf = repo.mktree(
        [
            TreeEntry("100644", "blob", repo.hash_object_write(data), name)
            for name, data in (
                (b"author.pub", base_mat.author_pub),
                (b"digest.merkle-v1", base_mat.digest_merkle_v1),
                (b"signed.ots", base_mat.signed_ots),
                (b"work.sig", b"x" * (PROOF_MAX_SIZES["work.sig"] + 1)),
            )
        ]
    )
    oversized_proofs = build_proofs_subtree(repo, {h2: {oversized_pid: oversized_leaf}})
    oversized_root = repo.commit_tree(
        repo.mktree(
            [
                TreeEntry("040000", "tree", oversized_proofs, b"proofs"),
                TreeEntry("040000", "tree", snaps_tree, b"snapshots"),
            ]
        ),
        [],
        "oversized",
    )
    with pytest.raises(VerificationError, match="exceeds maximum allowed"):
        RecordsCommit.load(repo, oversized_root).validate_proofs(
            trusted_fps=trusted, ots_backend=backend
        )

    # merge_from merges valid multi-proof delta cleanly (local_oid -> multi_oid).
    local_rec = RecordsCommit.load(repo, local_oid)
    merged_oid = local_rec.merge_from(rmap, trusted_fps=trusted, ots_backend=backend)
    assert merged_oid == multi_oid

    # merge_from rejects a remote delta containing an untrusted new proof.
    stranger_key = tmp_path / "stranger_merge_ed25519"
    subprocess.run(
        ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(stranger_key), "-q"],
        check=True,
        capture_output=True,
    )
    stranger_mat = _make_materials(tmp_git_repo, c2, stranger_key, block_height=810009)
    stranger_pid = compute_proof_id(stranger_mat)
    bad_proofs = build_proofs_subtree(
        repo,
        {
            h1: {pid1a: rmap.proofs[h1][pid1a]},
            h2: {stranger_pid: write_proof_tree(repo, stranger_mat)},
        },
    )
    both_snaps = repo.mktree(
        [
            TreeEntry("040000", "tree", rmap.snapshots[h], h.encode("ascii"))
            for h in sorted((h1, h2))
        ]
    )
    bad_root = repo.mktree(
        [
            TreeEntry("040000", "tree", bad_proofs, b"proofs"),
            TreeEntry("040000", "tree", repo.mktree([TreeEntry("040000", "tree", both_snaps, b"merkle-v1")]), b"snapshots"),
        ]
    )
    bad_remote = repo.commit_tree(bad_root, [local_oid], "untrusted remote proof")
    with pytest.raises(VerificationError, match="untrusted"):
        local_rec.merge_from(
            RecordsCommit.load(repo, bad_remote), trusted_fps=trusted, ots_backend=backend
        )


def test_select_earliest_proof_picks_earliest_and_fails_closed(
    tmp_git_repo: Path,
    ssh_ed25519_key: Path,
) -> None:
    """select_earliest_proof chooses min (block_height, proof_id) and fails closed on bad trees."""
    c1 = commit_files(tmp_git_repo, {"doc.md": b"select-earliest\n"})
    repo = Repo.open(tmp_git_repo)
    backend = FakeOtsBackend(block_height=807000, confirmed=True)
    trusted = frozenset({public_key_fingerprint(derive_public_key(ssh_ed25519_key))})

    mat_late = _make_materials(tmp_git_repo, c1, ssh_ed25519_key, block_height=807000)
    mat_a = ProofMaterials(
        mat_late.digest_merkle_v1,
        mat_late.author_pub,
        mat_late.work_sig,
        make_fake_ots_proof(mat_late.signed_bytes, block_height=806000),
    )
    mat_b = ProofMaterials(
        mat_late.digest_merkle_v1,
        mat_late.author_pub,
        mat_late.work_sig,
        make_fake_ots_proof(mat_late.signed_bytes, block_height=806000, extra_heights=(806500,)),
    )
    m_hex = validate_digest_merkle_v1(mat_late.digest_merkle_v1)
    pid_a, pid_b = compute_proof_id(mat_a), compute_proof_id(mat_b)
    for mat in (mat_late, mat_a, mat_b):
        admit_proof_for_test(
            repo, commit_oid=c1, materials=mat, trusted_fps=trusted, ots_backend=backend
        )
    m_tree = repo.resolve_ref(f"{RECORDS_REF}:proofs/merkle-v1/{m_hex}")
    assert m_tree is not None

    chosen_pid, chosen_mat, chosen_height = select_earliest_proof(
        repo, m_tree, m_hex, trusted_fps=trusted, ots_backend=backend, strict_ots=True
    )
    expected_pid = min(pid_a, pid_b)
    assert (chosen_pid, chosen_height) == (expected_pid, 806000)
    assert chosen_mat == (mat_a if expected_pid == pid_a else mat_b)

    valid_leaf = write_proof_tree(repo, mat_a)
    leaf_entries = repo.ls_tree(valid_leaf)
    blob_oid = repo.hash_object_write(b"x" * 100)
    pid_a_bytes = pid_a.encode("ascii")

    def _wrap(entries: list[TreeEntry]) -> str:
        return repo.mktree([TreeEntry("040000", "tree", repo.mktree(entries), pid_a_bytes)])

    bad_sig_mat = ProofMaterials(
        mat_b.digest_merkle_v1,
        mat_b.author_pub,
        mat_b.work_sig[:-1] + bytes([mat_b.work_sig[-1] ^ 0x01]),
        mat_b.signed_ots,
    )
    bad_trees = [
        repo.mktree([]),
        repo.mktree([TreeEntry("040000", "tree", valid_leaf, b"not-hex64")]),
        repo.mktree([TreeEntry("100644", "blob", blob_oid, pid_a_bytes)]),
        _wrap(
            [
                TreeEntry(
                    "100755" if e.path == b"digest.merkle-v1" else e.mode,
                    e.obj_type,
                    e.oid,
                    e.path,
                )
                for e in leaf_entries
            ]
        ),
        _wrap([e for e in leaf_entries if e.path != b"work.sig"]),
        _wrap([*leaf_entries, TreeEntry("100644", "blob", blob_oid, b"extra.txt")]),
        _wrap([*leaf_entries, TreeEntry("040000", "tree", valid_leaf, b"nested")]),
        _wrap([TreeEntry("100644", "blob", blob_oid, e.path) for e in leaf_entries]),
        repo.mktree(
            sorted(
                [
                    TreeEntry("040000", "tree", valid_leaf, pid_a_bytes),
                    TreeEntry(
                        "040000",
                        "tree",
                        write_proof_tree(repo, bad_sig_mat),
                        compute_proof_id(bad_sig_mat).encode("ascii"),
                    ),
                ],
                key=lambda e: e.path,
            )
        ),
    ]
    for bad_tree in bad_trees:
        with pytest.raises(VerificationError):
            select_earliest_proof(
                repo, bad_tree, m_hex, trusted_fps=trusted, ots_backend=backend, strict_ots=True
            )


def test_prepare_pulled_records_returns_synced_when_oids_match(
    tmp_git_repo: Path,
    ssh_ed25519_key: Path,
) -> None:
    c1 = commit_files(tmp_git_repo, {"doc.md": b"chapter 1\n"})
    repo = Repo.open(tmp_git_repo)
    cfg = Config.from_repo(repo)
    backend = FakeOtsBackend(block_height=800010)
    trusted = frozenset({public_key_fingerprint(derive_public_key(ssh_ed25519_key))})

    admit_proof_for_test(
        repo,
        commit_oid=c1,
        materials=_make_materials(tmp_git_repo, c1, ssh_ed25519_key, block_height=800010),
        trusted_fps=trusted,
        ots_backend=backend,
    )
    records_oid = repo.resolve_ref(RECORDS_REF)
    assert records_oid is not None

    assert prepare_pulled_records(repo, cfg, records_oid, ots_backend=backend) == PulledRecordsPlan(
        status="synced", expected_local_oid=records_oid
    )
    assert repo.resolve_ref(RECORDS_REF) == records_oid


def test_prepare_pulled_records_initial_pull_loads_remote_once_and_propagates_errors(
    tmp_git_repo: Path,
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    c1 = commit_files(tmp_git_repo, {"doc.md": b"chapter 1\n"})
    repo = Repo.open(tmp_git_repo)
    backend = FakeOtsBackend(block_height=800011)
    fp = public_key_fingerprint(derive_public_key(ssh_ed25519_key))
    trusted = frozenset({fp})

    admit_proof_for_test(
        repo,
        commit_oid=c1,
        materials=_make_materials(tmp_git_repo, c1, ssh_ed25519_key, block_height=800011),
        trusted_fps=trusted,
        ots_backend=backend,
    )
    remote_oid = repo.resolve_ref(RECORDS_REF)
    assert remote_oid is not None
    git(repo.toplevel, "update-ref", "-d", RECORDS_REF)

    write_config(tmp_git_repo, trusted_fingerprints=[fp])
    cfg = Config.from_repo(repo)
    orig_load = records_mod.load_records_map
    load_calls: list[str] = []

    def _counting_load(r: Repo, treeish: str) -> records_mod.RecordsMap:
        load_calls.append(treeish)
        return orig_load(r, treeish)

    monkeypatch.setattr(records_mod, "load_records_map", _counting_load)
    plan = prepare_pulled_records(repo, cfg, remote_oid, ots_backend=backend)
    assert plan == PulledRecordsPlan(
        status="initialized", expected_local_oid=None, target_oid=remote_oid
    )
    assert repo.resolve_ref(RECORDS_REF) is None
    assert load_calls == [remote_oid]
    monkeypatch.undo()

    # Empty trust set yields untrusted_pending with fingerprints without mutating the ref.
    write_config(tmp_git_repo)
    untrusted_plan = prepare_pulled_records(
        repo, Config.from_repo(repo), remote_oid, ots_backend=backend
    )
    assert untrusted_plan == PulledRecordsPlan(
        status="untrusted_pending",
        expected_local_oid=None,
        target_oid=None,
        untrusted_fingerprints=(fp,),
    )
    assert repo.resolve_ref(RECORDS_REF) is None

    # ConfigError from missing signing key propagates directly instead of being deferred.
    write_config(tmp_git_repo, signing_key=tmp_git_repo / "missing_key")
    with pytest.raises(ConfigError):
        prepare_pulled_records(repo, Config.from_repo(repo), remote_oid, ots_backend=backend)


def test_prepare_pulled_records_resolves_ots_backend_from_config(
    tmp_git_repo: Path,
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    c1 = commit_files(tmp_git_repo, {"doc.md": b"chapter 1\n"})
    repo = Repo.open(tmp_git_repo)
    backend = FakeOtsBackend(block_height=800012)
    fp = public_key_fingerprint(derive_public_key(ssh_ed25519_key))
    trusted = frozenset({fp})

    empty_oid = ensure_records_root(repo)
    admit_proof_for_test(
        repo,
        commit_oid=c1,
        materials=_make_materials(tmp_git_repo, c1, ssh_ed25519_key, block_height=800012),
        trusted_fps=trusted,
        ots_backend=backend,
    )
    remote_oid = repo.resolve_ref(RECORDS_REF)
    assert remote_oid is not None

    seen_configs: list[Config | None] = []

    def _fake_build(cfg: Config | None = None) -> FakeOtsBackend:
        seen_configs.append(cfg)
        return backend

    monkeypatch.setattr(records_mod, "build_ots_backend", _fake_build)

    # Early exits (synced, empty-remote initialized, untrusted_pending) skip backend construction.
    write_config(tmp_git_repo)
    untrusted_cfg = Config.from_repo(repo)
    assert prepare_pulled_records(repo, untrusted_cfg, remote_oid) == PulledRecordsPlan(
        status="synced", expected_local_oid=remote_oid
    )
    git(repo.toplevel, "update-ref", "-d", RECORDS_REF)
    assert prepare_pulled_records(repo, untrusted_cfg, empty_oid) == PulledRecordsPlan(
        status="initialized", expected_local_oid=None, target_oid=empty_oid
    )
    assert prepare_pulled_records(repo, untrusted_cfg, remote_oid) == PulledRecordsPlan(
        status="untrusted_pending",
        expected_local_oid=None,
        target_oid=None,
        untrusted_fingerprints=(fp,),
    )
    assert seen_configs == []

    # Verification path resolves build_ots_backend(config) once when ots_backend is omitted.
    write_config(tmp_git_repo, trusted_fingerprints=[fp])
    trusted_cfg = Config.from_repo(repo)
    assert prepare_pulled_records(repo, trusted_cfg, remote_oid) == PulledRecordsPlan(
        status="initialized", expected_local_oid=None, target_oid=remote_oid
    )
    assert seen_configs == [trusted_cfg]


def test_validate_records_history_valid_paths_and_diverged_deltas(
    tmp_git_repo: Path,
    ssh_ed25519_key: Path,
) -> None:
    """Linear, second-proof, merge, empty-range, and diverged delta histories validate cleanly."""
    write_config(tmp_git_repo, signing_key=ssh_ed25519_key)
    repo = Repo.open(tmp_git_repo)
    cfg = Config.from_repo(repo)
    backend = FakeOtsBackend(confirmed=True)
    trusted = frozenset({public_key_fingerprint(derive_public_key(ssh_ed25519_key))})

    root_oid = ensure_records_root(repo)
    RecordsCommit.load(repo, root_oid).validate_history()

    c1 = commit_files(tmp_git_repo, {"a.md": b"v1\n"}, msg="c1")
    c2 = commit_files(tmp_git_repo, {"a.md": b"v2\n"}, msg="c2")
    c3 = commit_files(tmp_git_repo, {"a.md": b"v3\n"}, msg="c3")

    # First proof for c1, then a second proof under the same digest directory.
    admit_proof_for_test(
        repo,
        commit_oid=c1,
        materials=_make_materials(tmp_git_repo, c1, ssh_ed25519_key, block_height=820001),
        trusted_fps=trusted,
        ots_backend=backend,
    )
    admit_proof_for_test(
        repo,
        commit_oid=c1,
        materials=_make_materials(tmp_git_repo, c1, ssh_ed25519_key, block_height=820002),
        trusted_fps=trusted,
        ots_backend=backend,
    )
    shared_oid = repo.resolve_ref(RECORDS_REF)
    assert shared_oid is not None
    RecordsCommit.load(repo, shared_oid).validate_history()

    # Local branch adds c2; diverged remote branch from shared_oid adds c3.
    admit_proof_for_test(
        repo,
        commit_oid=c2,
        materials=_make_materials(tmp_git_repo, c2, ssh_ed25519_key, block_height=820003),
        trusted_fps=trusted,
        ots_backend=backend,
    )
    local_oid = repo.resolve_ref(RECORDS_REF)
    assert local_oid is not None

    git(repo.toplevel, "update-ref", RECORDS_REF, shared_oid)
    admit_proof_for_test(
        repo,
        commit_oid=c3,
        materials=_make_materials(tmp_git_repo, c3, ssh_ed25519_key, block_height=820004),
        trusted_fps=trusted,
        ots_backend=backend,
    )
    remote_oid = repo.resolve_ref(RECORDS_REF)
    assert remote_oid is not None
    git(repo.toplevel, "update-ref", RECORDS_REF, local_oid)

    RecordsCommit.load(repo, remote_oid).validate_history(since=local_oid)
    plan = prepare_pulled_records(repo, cfg, remote_oid, ots_backend=backend)
    assert plan.status == "merged"
    assert plan.expected_local_oid == local_oid
    assert plan.target_oid is not None
    assert plan.untrusted_fingerprints == ()
    assert repo.resolve_ref(RECORDS_REF) == local_oid
    repo.update_refs_atomic([(RECORDS_REF, plan.target_oid, plan.expected_local_oid)])

    merged_oid = repo.resolve_ref(RECORDS_REF)
    assert merged_oid is not None
    merged_rec = RecordsCommit.load(repo, merged_oid)
    merged_rec.validate_history()
    # Empty ranges (tip == since and tip ancestor of since) validate tip cleanly.
    merged_rec.validate_history(since=merged_oid)
    RecordsCommit.load(repo, local_oid).validate_history(since=merged_oid)
    assert prepare_pulled_records(repo, cfg, local_oid, ots_backend=backend) == PulledRecordsPlan(
        status="ahead", expected_local_oid=merged_oid
    )


def test_validate_records_history_rejects_gset_violations(
    tmp_git_repo: Path,
    ssh_ed25519_key: Path,
) -> None:
    """Dropped proofs (linear/merge) and mutations inside snapshot/proof subtrees fail closed."""
    write_config(tmp_git_repo, signing_key=ssh_ed25519_key)
    repo = Repo.open(tmp_git_repo)
    cfg = Config.from_repo(repo)
    backend = FakeOtsBackend(confirmed=True)
    trusted = frozenset({public_key_fingerprint(derive_public_key(ssh_ed25519_key))})

    c1 = commit_files(tmp_git_repo, {"a.md": b"v1\n"}, msg="c1")
    c2 = commit_files(tmp_git_repo, {"a.md": b"v2\n"}, msg="c2")
    h1, pid1, _ = admit_proof_for_test(
        repo,
        commit_oid=c1,
        materials=_make_materials(tmp_git_repo, c1, ssh_ed25519_key, block_height=830001),
        trusted_fps=trusted,
        ots_backend=backend,
    )
    c1_rec = repo.resolve_ref(RECORDS_REF)
    assert c1_rec is not None

    h2, pid2, _ = admit_proof_for_test(
        repo,
        commit_oid=c2,
        materials=_make_materials(tmp_git_repo, c2, ssh_ed25519_key, block_height=830002),
        trusted_fps=trusted,
        ots_backend=backend,
    )
    both_rec = repo.resolve_ref(RECORDS_REF)
    assert both_rec is not None
    rmap = load_records_map(repo, both_rec)

    def _root_tree(proofs_map: dict[str, dict[str, str]], snaps_map: dict[str, str]) -> str:
        proofs_tree = build_proofs_subtree(repo, proofs_map)
        snaps_m1 = repo.mktree(
            [
                TreeEntry("040000", "tree", snaps_map[h], h.encode("ascii"))
                for h in sorted(snaps_map)
            ]
        )
        snaps_tree = repo.mktree([TreeEntry("040000", "tree", snaps_m1, b"merkle-v1")])
        return repo.mktree(
            [
                TreeEntry("040000", "tree", proofs_tree, b"proofs"),
                TreeEntry("040000", "tree", snaps_tree, b"snapshots"),
            ]
        )

    only_h1_tree = _root_tree({h1: {pid1: rmap.proofs[h1][pid1]}}, {h1: rmap.snapshots[h1]})
    only_h2_tree = _root_tree({h2: {pid2: rmap.proofs[h2][pid2]}}, {h2: rmap.snapshots[h2]})
    side_h2 = repo.commit_tree(only_h2_tree, [ensure_records_root(repo)], "side h2")

    # 1. Linear drop of h2.
    linear_drop = repo.commit_tree(only_h1_tree, [both_rec], "drop h2")
    with pytest.raises(VerificationError, match="G-Set violation"):
        RecordsCommit.load(repo, linear_drop).validate_history()

    # 2. Merge dropping parent 1 (keeps only h2) or parent 2 (keeps only h1).
    merge_drop_p1 = repo.commit_tree(only_h2_tree, [c1_rec, side_h2], "merge drop p1")
    merge_drop_p2 = repo.commit_tree(only_h1_tree, [c1_rec, side_h2], "merge drop p2")
    for bad_merge in (merge_drop_p1, merge_drop_p2):
        with pytest.raises(VerificationError, match="G-Set violation"):
            RecordsCommit.load(repo, bad_merge).validate_history()

    # Host log.diffMerges config must not hide parent-2 drops in merge commits.
    for diff_merges in ("first-parent", "off", "combined"):
        git(repo.toplevel, "config", "log.diffMerges", diff_merges)
        with pytest.raises(VerificationError, match="G-Set violation"):
            RecordsCommit.load(repo, merge_drop_p2).validate_history()
    git(repo.toplevel, "config", "--unset", "log.diffMerges")

    # 3. Added or mutated file inside an existing snapshot subtree.
    extra_blob = repo.hash_object_write(b"tampered\n")
    snap_entries = repo.ls_tree(rmap.snapshots[h1])
    snap_added = repo.mktree([*snap_entries, TreeEntry("100644", "blob", extra_blob, b"z.txt")])
    snap_mutated = repo.mktree([TreeEntry("100644", "blob", extra_blob, b"a.md")])
    for bad_snap in (snap_added, snap_mutated):
        bad_tree = _root_tree(rmap.proofs, {**rmap.snapshots, h1: bad_snap})
        bad_commit = repo.commit_tree(bad_tree, [both_rec], "tamper snapshot")
        with pytest.raises(VerificationError, match="G-Set violation"):
            RecordsCommit.load(repo, bad_commit).validate_history()

    # 4. Added or mutated file inside an existing proof leaf subtree.
    leaf_entries = repo.ls_tree(rmap.proofs[h1][pid1])
    leaf_added = repo.mktree([*leaf_entries, TreeEntry("100644", "blob", extra_blob, b"z.txt")])
    leaf_added_tree = _root_tree(
        {h1: {pid1: leaf_added}, h2: dict(rmap.proofs[h2])}, rmap.snapshots
    )
    with pytest.raises(VerificationError):
        RecordsCommit.load(
            repo, repo.commit_tree(leaf_added_tree, [both_rec], "extra proof file")
        )

    partial_leaf = repo.mktree([e for e in leaf_entries if e.path != b"work.sig"])
    partial_parent = repo.commit_tree(
        _root_tree({h1: {pid1: partial_leaf}, h2: dict(rmap.proofs[h2])}, rmap.snapshots),
        [ensure_records_root(repo)],
        "partial proof parent",
    )
    added_into_leaf = repo.commit_tree(
        _root_tree(rmap.proofs, rmap.snapshots), [partial_parent], "add file to existing leaf"
    )
    leaf_mutated = repo.mktree(
        [
            TreeEntry("100644", "blob", extra_blob if e.path == b"work.sig" else e.oid, e.path)
            for e in leaf_entries
        ]
    )
    mutated_leaf = repo.commit_tree(
        _root_tree({h1: {pid1: leaf_mutated}, h2: dict(rmap.proofs[h2])}, rmap.snapshots),
        [both_rec],
        "mutate proof leaf",
    )
    for bad_leaf_commit in (added_into_leaf, mutated_leaf):
        with pytest.raises(VerificationError, match="G-Set violation"):
            RecordsCommit.load(repo, bad_leaf_commit).validate_history()

    # 5. Diverged remote branch containing a dropped proof is rejected by prepare_pulled_records.
    diverged_drop = repo.commit_tree(only_h2_tree, [c1_rec], "diverged drop h1")
    with pytest.raises(VerificationError, match="G-Set violation"):
        prepare_pulled_records(repo, cfg, diverged_drop, ots_backend=backend)


def test_align_digests_and_normalize_snapshot_tree_agree_on_canonical_rules(
    tmp_git_repo: Path,
) -> None:
    """`align_digests_to_commits` ranks newest commits first, places unmatched last, and matches normalized 100755 trees."""
    repo = Repo.open(tmp_git_repo)
    blob_oid = repo.hash_object_write(b"#!/bin/sh\necho hi\n")
    empty_oid = repo.mktree([])

    sub_755 = repo.mktree([TreeEntry("100755", "blob", blob_oid, b"run.sh")])
    nested_empty = repo.mktree([TreeEntry("040000", "tree", empty_oid, b"inner")])
    work_tree = repo.mktree(
        [
            TreeEntry("040000", "tree", nested_empty, b"empty_dir"),
            TreeEntry("040000", "tree", sub_755, b"scripts"),
        ]
    )
    snap_oid = normalize_snapshot_tree(repo, work_tree)
    m_work = digest_hex(merkle_from_tree(repo, snap_oid).root)

    newer_blob = repo.hash_object_write(b"newer work\n")
    newer_tree = repo.mktree([TreeEntry("100644", "blob", newer_blob, b"notes.txt")])
    m_newer = digest_hex(merkle_from_tree(repo, newer_tree).root)

    c_work = repo.commit_tree(work_tree, [], "work with 755 and empty dir")
    c_newer = repo.commit_tree(newer_tree, [c_work], "newer commit")
    sym_tree = repo.mktree([TreeEntry("120000", "blob", blob_oid, b"link")])
    sub_tree = repo.mktree([TreeEntry("160000", "commit", c_work, b"sub")])
    c_sym = repo.commit_tree(sym_tree, [], "symlink commit")
    c_sub = repo.commit_tree(sub_tree, [], "submodule commit")

    # Store `m_work` snapshot in `refs/fossils/records` so `_load_snapshot_tree_oids` exercises DAG normalization.
    snaps_scheme = repo.mktree([TreeEntry("040000", "tree", snap_oid, m_work.encode("ascii"))])
    snaps_tree = repo.mktree([TreeEntry("040000", "tree", snaps_scheme, b"merkle-v1")])
    rec_root = repo.mktree([TreeEntry("040000", "tree", snaps_tree, b"snapshots")])
    rec_commit = repo.commit_tree(rec_root, [], "snapshot records")

    repo.update_refs_atomic(
        [
            ("refs/heads/main", c_newer, None),
            ("refs/heads/sym", c_sym, None),
            ("refs/heads/sub", c_sub, None),
            (RECORDS_REF, rec_commit, None),
        ]
    )

    unmatched_hi = "f" * 64
    unmatched_lo = "0" * 64
    aligned = align_digests_to_commits(repo, {m_work, m_newer, unmatched_hi, unmatched_lo})
    assert all(isinstance(entry, AlignedDigest) for entry in aligned)
    assert [(entry.digest_hex, tuple(c.oid for c in entry.commits)) for entry in aligned] == [
        (m_newer, (c_newer,)),
        (m_work, (c_work,)),
        (unmatched_lo, ()),
        (unmatched_hi, ()),
    ]


def test_records_map_proof_blobs_immutability_and_snapshot_single_pass_validation(
    tmp_git_repo: Path,
    ssh_ed25519_key: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """RecordsMap deeply freezes proof_blobs and validate_normalized_snapshot rejects bad entries."""
    c1 = commit_files(tmp_git_repo, {"docs/doc.md": b"hello\n"})
    repo = Repo.open(tmp_git_repo)
    backend = FakeOtsBackend(block_height=840001)
    fp = public_key_fingerprint(derive_public_key(ssh_ed25519_key))
    trusted = frozenset({fp})

    m_hex, pid, _ = admit_proof_for_test(
        repo,
        commit_oid=c1,
        materials=_make_materials(tmp_git_repo, c1, ssh_ed25519_key, block_height=840001),
        trusted_fps=trusted,
        ots_backend=backend,
    )
    records_oid = repo.resolve_ref(RECORDS_REF)
    assert records_oid is not None

    rec = RecordsCommit.load(repo, records_oid)
    assert (m_hex, pid) in rec.tree.proof_blobs
    with pytest.raises(TypeError):
        rec.tree.proof_blobs[(m_hex, "0" * 64)] = {}  # type: ignore[index]
    with pytest.raises(TypeError):
        rec.tree.proof_blobs[(m_hex, pid)][b"extra"] = "0" * 40  # type: ignore[index]
    rec.validate_proofs(trusted_fps=trusted, ots_backend=backend)
    assert rec.fingerprints() == (fp,)

    # validate_normalized_snapshot rejects empty subtrees, bad tree modes, non-100644, symlinks, submodules, mismatch.
    blob_oid = repo.hash_object_write(b"hello\n")
    sub_tree = repo.mktree([TreeEntry("100644", "blob", blob_oid, b"doc.md")])
    canon_root = repo.mktree([TreeEntry("040000", "tree", sub_tree, b"docs")])
    canon_hex = digest_hex(merkle_from_tree(repo, canon_root).root)
    assert digest_hex(validate_normalized_snapshot(repo, canon_root, canon_hex).root) == canon_hex

    with pytest.raises(VerificationError, match="snapshot digest mismatch"):
        validate_normalized_snapshot(repo, canon_root, "0" * 64)
    empty_parent = repo.mktree([TreeEntry("040000", "tree", repo.mktree([]), b"empty")])
    with pytest.raises(VerificationError, match="empty subtree"):
        validate_normalized_snapshot(repo, empty_parent, canon_hex)
    exec_tree = repo.mktree([TreeEntry("100755", "blob", blob_oid, b"run.sh")])
    with pytest.raises(VerificationError, match="unsupported Git tree entry"):
        validate_normalized_snapshot(repo, exec_tree, canon_hex)
    sym_tree = repo.mktree([TreeEntry("120000", "blob", blob_oid, b"link")])
    with pytest.raises(VerificationError, match="symlink"):
        validate_normalized_snapshot(repo, sym_tree, canon_hex)
    sub_mod_tree = repo.mktree([TreeEntry("160000", "commit", c1, b"sub")])
    with pytest.raises(VerificationError, match="submodule"):
        validate_normalized_snapshot(repo, sub_mod_tree, canon_hex)
    with monkeypatch.context() as mp:
        mp.setattr(
            Repo,
            "ls_tree_recursive_with_trees",
            lambda _self, _t: [TreeEntry("040755", "tree", sub_tree, b"docs")],
        )
        with pytest.raises(VerificationError, match="unsupported tree mode"):
            validate_normalized_snapshot(repo, canon_root, canon_hex)


def test_records_rejects_empty_proofs_scheme_tree(tmp_git_repo: Path) -> None:
    """An empty `proofs/merkle-v1/` container must be rejected fail-closed so it cannot poison merges."""
    repo = Repo.open(tmp_git_repo)
    empty = repo.mktree([])
    empty_scheme = repo.mktree([TreeEntry("040000", "tree", empty, b"merkle-v1")])
    evil_root = repo.mktree(
        [
            TreeEntry("040000", "tree", empty_scheme, b"proofs"),
            TreeEntry("040000", "tree", empty_scheme, b"snapshots"),
        ]
    )
    evil_commit = repo.commit_tree(evil_root, [], "empty scheme container")

    with pytest.raises(VerificationError, match="must contain at least one digest"):
        load_records_map(repo, evil_commit)
    with pytest.raises(VerificationError, match="cannot build empty proofs tree"):
        build_proofs_subtree(repo, {})


def test_validate_normalized_snapshot_is_read_only_and_wraps_corrupt_tree(
    tmp_git_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`validate_normalized_snapshot` never invokes `mktree` and converts tree read errors into `VerificationError`."""
    repo = Repo.open(tmp_git_repo)
    blob_oid = repo.hash_object_write(b"read-only\n")
    snap_oid = repo.mktree([TreeEntry("100644", "blob", blob_oid, b"a.md")])
    snap_hex = digest_hex(merkle_from_tree(repo, snap_oid).root)

    monkeypatch.setattr(Repo, "mktree", lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("must not write ODB")))
    tree = validate_normalized_snapshot(repo, snap_oid, snap_hex)
    assert digest_hex(tree.root) == snap_hex

    with pytest.raises(VerificationError, match="cannot read snapshot tree"):
        validate_normalized_snapshot(repo, blob_oid, snap_hex)


