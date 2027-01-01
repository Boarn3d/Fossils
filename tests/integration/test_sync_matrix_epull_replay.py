"""Sync Matrix Table D — `epull` fetch, replay, cache self-heal, decryption & baseline (D01-D18)."""

from __future__ import annotations

from pathlib import Path

import pytest
from conftest import (
    FakeOtsBackend,
    admit_commit_for_test,
    commit_file,
    git,
    init_repo,
    make_age_keypair,
    push_rogue_encrypted_bundle,
    write_config,
)

from fossils.age import encrypt_stream_to_tree
from fossils.config import Config
from fossils.git import (
    ConfigError,
    ConflictError,
    FossilsError,
    Repo,
    TreeEntry,
    VerificationError,
    rmtree_force,
)
from fossils.sync import (
    REMOTE_RECIPIENTS_REF,
    REMOTE_RECORDS_REF,
    REMOTE_WORK_REF,
    _read_recipient_baseline,
    epull,
    epush,
)


def _outer_cache(repo: Repo) -> Path:
    return repo.common_dir / "fossils" / "outer_cache.git"


@pytest.mark.parametrize(
    ("case_id", "cfg_kwargs"),
    [
        ("D01_no_work_branch", {"work_branch": None, "remote": "REMOTE", "remote_branch": "main"}),
        ("D01_no_remote", {"work_branch": "main", "remote": None, "remote_branch": "main"}),
        ("D01_no_remote_branch", {"work_branch": "main", "remote": "REMOTE", "remote_branch": None}),
        ("D01_no_identities", {"work_branch": "main", "remote": "REMOTE", "remote_branch": "main", "ids": "none"}),
        ("D01_missing_key", {"work_branch": "main", "remote": "REMOTE", "remote_branch": "main", "ids": "missing"}),
    ],
    ids=["D01_no_work_branch", "D01_no_remote", "D01_no_remote_branch", "D01_no_identities", "D01_missing_key"],
)
def test_d01_missing_config_or_identity_rejected(
    case_id: str,
    cfg_kwargs: dict[str, object],
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    _, identity = age_keypair
    dev = init_repo(tmp_path / case_id)
    ids_mode = cfg_kwargs.get("ids", "valid")
    ids = [] if ids_mode == "none" else ([tmp_path / "missing.key"] if ids_mode == "missing" else [identity])
    remote = bare_git_repo if cfg_kwargs["remote"] == "REMOTE" else None
    write_config(
        dev,
        work_branch=cfg_kwargs["work_branch"],  # type: ignore[arg-type]
        remote=remote,
        remote_branch=cfg_kwargs["remote_branch"],  # type: ignore[arg-type]
        age_identities=ids,
    )
    repo = Repo.open(dev)
    with pytest.raises(ConfigError) as exc:
        epull(repo, Config.from_repo(repo))
    assert exc.value.exit_code == 2


def test_d01_split_url_and_d02_missing_remote_branch(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    _, identity = age_keypair
    other = tmp_path / "other.git"
    other.mkdir()
    git(other, "init", "--bare")

    dev = init_repo(tmp_path / "dev")
    git(dev, "remote", "add", "vault", str(bare_git_repo))
    git(dev, "remote", "set-url", "--push", "vault", str(other))
    write_config(
        dev,
        work_branch="main",
        remote="vault",
        remote_branch="main",
        age_identities=[identity],
    )
    repo = Repo.open(dev)
    with pytest.raises(ConfigError) as exc_split:
        epull(repo, Config.from_repo(repo))
    assert exc_split.value.exit_code == 2

    # D02: absent remote branch -> FossilsError (exit 1)
    write_config(
        dev,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="nonexistent",
        age_identities=[identity],
    )
    with pytest.raises(FossilsError, match="not found") as exc_missing:
        epull(repo, Config.from_repo(repo))
    assert exc_missing.value.exit_code == 1


def test_d03_d04_d05_d06_d07_d08_d09_d10_cache_replay_and_baseline_lifecycle(
    tmp_path: Path,
    bare_git_repo: Path,
) -> None:
    pub_a, id_a = make_age_keypair(tmp_path, "a.key")
    pub_b, id_b = make_age_keypair(tmp_path, "b.key")
    pub_c, _ = make_age_keypair(tmp_path, "c.key")

    dev_a = init_repo(tmp_path / "dev_a")
    write_config(
        dev_a,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[id_a],
        age_recipients=[pub_b],
    )
    commit_file(dev_a, "doc.md", b"v1\n", "v1")
    repo_a = Repo.open(dev_a)
    r_full1 = epush(repo_a, Config.from_repo(repo_a))
    assert r_full1.outer_commit is not None
    base1_oid = git(bare_git_repo, "rev-parse", f"{r_full1.outer_commit}:base.age")

    # D07: fresh device B pulls -> initializes remote/{work,records,recipients}
    dev_b = init_repo(tmp_path / "dev_b")
    write_config(
        dev_b,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[id_b],
        age_recipients=[pub_a],
    )
    repo_b = Repo.open(dev_b)
    fetch_head = repo_b.common_dir / "FETCH_HEAD"
    pr_fresh = epull(repo_b, Config.from_repo(repo_b), strict=True)
    assert pr_fresh.skipped_download is False
    assert not fetch_head.exists()
    b_base1 = _read_recipient_baseline(repo_b)
    assert b_base1 is not None and b_base1[0] == base1_oid

    # D03: warm cache hit -> skipped_download=True, baseline untouched
    pr_skip = epull(repo_b, Config.from_repo(repo_b), strict=True)
    assert pr_skip.skipped_download is True
    assert _read_recipient_baseline(repo_b) == b_base1

    # D04: warm cache with changed work_branch -> ConflictError (exit 4)
    write_config(
        dev_b,
        work_branch="other",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[id_b],
        age_recipients=[pub_a],
    )
    with pytest.raises(ConflictError, match="work_branch changed") as exc_wb:
        epull(repo_b, Config.from_repo(repo_b), strict=True)
    assert exc_wb.value.exit_code == 4

    # D05: tail-delta replay on same base.age preserves existing baseline (even if B changed keys!)
    git(dev_b, "fetch", str(dev_a), "main")
    fetched = fetch_head.read_bytes()
    commit_file(dev_a, "doc.md", b"v2\n", "v2")
    epush(repo_a, Config.from_repo(repo_a))
    write_config(
        dev_b,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[id_b],
        age_recipients=[pub_a, pub_c],
    )
    pr_tail = epull(repo_b, Config.from_repo(repo_b), strict=True)
    assert pr_tail.skipped_download is False
    assert fetch_head.read_bytes() == fetched
    assert (dev_b / "doc.md").read_bytes() == b"v2\n"
    assert _read_recipient_baseline(repo_b) == b_base1

    # D08: delete cache on already-synced device with same base.age -> strictly preserves old baseline!
    rmtree_force(_outer_cache(repo_b))
    epull(repo_b, Config.from_repo(repo_b), strict=True)
    assert _read_recipient_baseline(repo_b) == b_base1

    # D09: corrupt outer_cache.git config -> self-heals cleanly; unreachable remote preserves healthy cache
    (_outer_cache(repo_b) / "config").write_text("<<<corrupted", encoding="utf-8")
    commit_file(dev_a, "doc.md", b"v3\n", "v3")
    epush(repo_a, Config.from_repo(repo_a))
    epull(repo_b, Config.from_repo(repo_b), strict=True)
    assert (dev_b / "doc.md").read_bytes() == b"v3\n"
    assert _read_recipient_baseline(repo_b) == b_base1
    with pytest.raises(FossilsError):
        epull(repo_b, Config.from_repo(repo_b), remote=str(tmp_path / "unreachable.git"))
    assert (_outer_cache(repo_b) / "HEAD").is_file()

    # D06: A runs --full (brand-new base.age B2) -> B pulls B2 and advances baseline to (B2, new_digest)
    write_config(
        dev_a,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[id_a],
        age_recipients=[pub_b, pub_c],
    )
    r_full2 = epush(repo_a, Config.from_repo(repo_a), full=True)
    assert r_full2.outer_commit is not None
    base2_oid = git(bare_git_repo, "rev-parse", f"{r_full2.outer_commit}:base.age")
    assert base2_oid != base1_oid
    epull(repo_b, Config.from_repo(repo_b), strict=True)
    b_base2 = _read_recipient_baseline(repo_b)
    assert b_base2 is not None and b_base2[0] == base2_oid and b_base2[1] != b_base1[1]

    # D10: already-synced repo with missing OR corrupted baseline + deleted cache -> epull does NOT fabricate/heal it
    cur_rec = repo_b.resolve_ref(REMOTE_RECIPIENTS_REF)
    assert cur_rec is not None
    bad_blob = repo_b.hash_object_write(b"corrupt\n")
    repo_b.update_refs_atomic([(REMOTE_RECIPIENTS_REF, bad_blob, cur_rec)])
    rmtree_force(_outer_cache(repo_b))
    epull(repo_b, Config.from_repo(repo_b), strict=True)
    assert repo_b.resolve_ref(REMOTE_RECIPIENTS_REF) == bad_blob

    repo_b.update_refs_atomic([(REMOTE_RECIPIENTS_REF, None, bad_blob)])
    rmtree_force(_outer_cache(repo_b))
    epull(repo_b, Config.from_repo(repo_b), strict=True)
    assert repo_b.resolve_ref(REMOTE_RECIPIENTS_REF) is None


def test_d11_concurrent_remote_move_during_fetch(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, identity = age_keypair
    dev_a = init_repo(tmp_path / "dev_a")
    commit_file(dev_a, "doc.md", b"v1\n", "v1")
    write_config(
        dev_a,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )
    repo_a = Repo.open(dev_a)
    epush(repo_a, Config.from_repo(repo_a))

    dev_b = init_repo(tmp_path / "dev_b")
    write_config(
        dev_b,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )
    repo_b = Repo.open(dev_b)

    orig_fetch = Repo.fetch_ref
    moved = {"done": False}

    def _race_fetch(self: Repo, remote_url: str, refspec: str, **kwargs: object) -> bool:
        if not moved["done"]:
            moved["done"] = True
            commit_file(dev_a, "doc.md", b"v2-raced\n", "v2")
            epush(repo_a, Config.from_repo(repo_a))
        return orig_fetch(self, remote_url, refspec, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Repo, "fetch_ref", _race_fetch)
    with pytest.raises(ConflictError, match="moved during fetch") as exc:
        epull(repo_b, Config.from_repo(repo_b))
    assert exc.value.exit_code == 4
    monkeypatch.undo()
    assert repo_b.resolve_ref(REMOTE_WORK_REF) is None


@pytest.mark.parametrize(
    "layout_kind",
    ["missing_base", "stray_root_file", "non_dir_delta", "delta_gap", "bad_part_name"],
    ids=["D12_missing_base", "D12_stray_root", "D12_non_dir_delta", "D12_delta_gap", "D12_bad_part"],
)
def test_d12_invalid_outer_tree_layouts_rejected(
    layout_kind: str,
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
) -> None:
    _, identity = age_keypair
    bare = Repo.open_bare(bare_git_repo)
    dummy = bare.hash_object_write(b"dummy")
    if layout_kind == "missing_base":
        tree = bare.mktree([TreeEntry("100644", "blob", dummy, b"other.age")])
    elif layout_kind == "stray_root_file":
        tree = bare.mktree(
            [
                TreeEntry("100644", "blob", dummy, b"base.age"),
                TreeEntry("100644", "blob", dummy, b"README.md"),
            ]
        )
    elif layout_kind == "non_dir_delta":
        tree = bare.mktree(
            [
                TreeEntry("100644", "blob", dummy, b"base.age"),
                TreeEntry("100644", "blob", dummy, b"delta"),
            ]
        )
    elif layout_kind == "delta_gap":
        dt = bare.mktree([TreeEntry("100644", "blob", dummy, b"000002.age")])
        tree = bare.mktree(
            [
                TreeEntry("100644", "blob", dummy, b"base.age"),
                TreeEntry("040000", "tree", dt, b"delta"),
            ]
        )
    else:
        part_tree = bare.mktree([TreeEntry("100644", "blob", dummy, b"000002.part")])
        tree = bare.mktree([TreeEntry("040000", "tree", part_tree, b"base.age")])

    commit = bare.commit_tree(tree, [], f"bad layout {layout_kind}")
    bare.update_refs_atomic([("refs/heads/main", commit, None)])

    dev = init_repo(tmp_path / f"dev_{layout_kind}")
    write_config(
        dev,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )
    repo = Repo.open(dev)
    with pytest.raises(VerificationError) as exc:
        epull(repo, Config.from_repo(repo))
    assert exc.value.exit_code == 3
    assert repo.resolve_ref(REMOTE_WORK_REF) is None


def test_d13_d14_d15_d16_decryption_corruption_and_bundle_allowlist_failures(
    tmp_path: Path,
    bare_git_repo: Path,
) -> None:
    pub_a, id_a = make_age_keypair(tmp_path, "a.key")
    pub_b, id_b = make_age_keypair(tmp_path, "b.key")
    _, id_c = make_age_keypair(tmp_path, "c.key")

    dev_a = init_repo(tmp_path / "dev_a")
    write_config(
        dev_a,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[id_a],
        age_recipients=[pub_b],
    )
    commit_file(dev_a, "doc.md", b"v1\n", "v1")
    repo_a = Repo.open(dev_a)
    epush(repo_a, Config.from_repo(repo_a))

    # D13: unauthorized device C fails on base.age -> VerificationError (exit 3)
    dev_c = init_repo(tmp_path / "dev_c")
    write_config(
        dev_c,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[id_c],
    )
    repo_c = Repo.open(dev_c)
    with pytest.raises(VerificationError, match="age decryption failed") as exc_c:
        epull(repo_c, Config.from_repo(repo_c))
    assert exc_c.value.exit_code == 3
    assert repo_c.resolve_ref(REMOTE_WORK_REF) is None
    assert repo_c.resolve_ref(REMOTE_RECIPIENTS_REF) is None

    # D14: A can decrypt base.age, but cannot decrypt a rogue B-only delta -> exit 3
    dev_b_rogue = init_repo(tmp_path / "dev_b_rogue")
    write_config(
        dev_b_rogue,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[id_b],
        age_recipients=[pub_a],
    )
    repo_b_rogue = Repo.open(dev_b_rogue)
    epull(repo_b_rogue, Config.from_repo(repo_b_rogue), strict=True)
    prev_work = repo_b_rogue.resolve_commit("refs/heads/main")
    assert prev_work is not None
    commit_file(dev_b_rogue, "doc.md", b"b-only-delta\n", "b-only")
    push_rogue_encrypted_bundle(
        dev_b_rogue,
        bare_git_repo,
        remote_branch="main",
        bundle_args=["refs/heads/main", f"^{prev_work}"],
        recipients=[pub_b],
        delta_name="000001.age",
    )

    # Now A (in base.age, NOT in delta/000001.age) tries to pull from fresh repo -> exit 3
    fresh_a = init_repo(tmp_path / "fresh_a")
    write_config(
        fresh_a,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[id_a],
    )
    with pytest.raises(VerificationError, match="age decryption failed") as exc_d14:
        epull(Repo.open(fresh_a), Config.from_repo(Repo.open(fresh_a)))
    assert exc_d14.value.exit_code == 3
    assert Repo.open(fresh_a).resolve_ref(REMOTE_WORK_REF) is None

    # D16: wrong work_branch configured, base.age missing refs/fossils/recipients,
    # and delta carrying forbidden refs/fossils/recipients -> VerificationError (exit 3)
    wrong_wb = init_repo(tmp_path / "wrong_wb")
    write_config(
        wrong_wb,
        work_branch="other",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[id_b],
    )
    with pytest.raises(VerificationError, match="unexpected or duplicate ref") as exc_d16:
        epull(Repo.open(wrong_wb), Config.from_repo(Repo.open(wrong_wb)))
    assert exc_d16.value.exit_code == 3

    push_rogue_encrypted_bundle(
        dev_a,
        bare_git_repo,
        remote_branch="missing-rec-ref",
        bundle_args=["refs/heads/main", "refs/fossils/records"],
        recipients=[pub_a],
        include_recipients_ref=False,
    )
    dev_missing_rec = init_repo(tmp_path / "dev_missing_rec")
    write_config(
        dev_missing_rec,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="missing-rec-ref",
        age_identities=[id_a],
    )
    with pytest.raises(VerificationError, match="missing required ref") as exc_miss:
        epull(Repo.open(dev_missing_rec), Config.from_repo(Repo.open(dev_missing_rec)))
    assert exc_miss.value.exit_code == 3
    assert Repo.open(dev_missing_rec).resolve_ref(REMOTE_WORK_REF) is None

    # D15: corrupted ciphertext AND encrypted non-bundle payload -> VerificationError (exit 3)
    bare = Repo.open_bare(bare_git_repo)
    bad_ct = bare.hash_object_write(b"not-valid-age-ciphertext")
    bad_tree = bare.mktree([TreeEntry("100644", "blob", bad_ct, b"base.age")])
    bad_commit = bare.commit_tree(bad_tree, [], "corrupt ct")
    bare.update_refs_atomic([("refs/heads/corrupt-ct", bad_commit, None)])

    plain = tmp_path / "not_a_bundle.bin"
    plain.write_bytes(b"plain bytes, definitely not a git bundle")
    with plain.open("rb") as stream:
        encrypt_stream_to_tree(stream, tmp_path / "enc", "base.age", recipients=[pub_a], chunk_size_bytes=1024 * 1024)
    enc_blob = bare.hash_files_write([tmp_path / "enc" / "base.age"])[0]
    bad_bundle_tree = bare.mktree([TreeEntry("100644", "blob", enc_blob, b"base.age")])
    bad_bundle_commit = bare.commit_tree(bad_bundle_tree, [], "corrupt bundle")
    bare.update_refs_atomic([("refs/heads/corrupt-bundle", bad_bundle_commit, None)])

    for branch in ("corrupt-ct", "corrupt-bundle"):
        dev_x = init_repo(tmp_path / f"dev_{branch}")
        write_config(
            dev_x,
            work_branch="main",
            remote=bare_git_repo,
            remote_branch=branch,
            age_identities=[id_a],
        )
        with pytest.raises(VerificationError) as exc_d15:
            epull(Repo.open(dev_x), Config.from_repo(Repo.open(dev_x)))
        assert exc_d15.value.exit_code == 3
        assert Repo.open(dev_x).resolve_ref(REMOTE_WORK_REF) is None


def test_d17_d18_partial_deltas_and_explicit_remote_override(
    tmp_path: Path,
    bare_git_repo: Path,
    age_keypair: tuple[str, Path],
    ssh_ed25519_key: Path,
) -> None:
    _, identity = age_keypair
    backend = FakeOtsBackend(block_height=880000, confirmed=True)

    dev_a = init_repo(tmp_path / "dev_a")
    write_config(
        dev_a,
        signing_key=ssh_ed25519_key,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )
    c1 = commit_file(dev_a, "doc.md", b"v1\n", "v1")
    repo_a = Repo.open(dev_a)
    epush(repo_a, Config.from_repo(repo_a))

    # Work-only delta
    c2 = commit_file(dev_a, "doc.md", b"v2\n", "v2")
    epush(repo_a, Config.from_repo(repo_a))

    # Records-only delta
    admit_commit_for_test(dev_a, c2, ssh_ed25519_key, backend, block_height=880001)
    epush(repo_a, Config.from_repo(repo_a))
    assert c1 != c2

    # D17 + D18: Fresh device with NO [sync].remote configured recovers full chain via explicit remote override!
    dev_b = init_repo(tmp_path / "dev_b")
    write_config(
        dev_b,
        signing_key=ssh_ed25519_key,
        work_branch="main",
        remote=None,
        remote_branch="main",
        age_identities=[identity],
    )
    repo_b = Repo.open(dev_b)
    pr = epull(repo_b, Config.from_repo(repo_b), remote=str(bare_git_repo), strict=True, ots_backend=backend)
    assert pr.work_status == "checked_out"
    assert pr.records_status == "initialized"
    assert (dev_b / "doc.md").read_bytes() == b"v2\n"
    assert repo_b.resolve_ref(REMOTE_WORK_REF) == c2
    assert repo_b.resolve_ref(REMOTE_RECORDS_REF) is not None


def test_cache_self_heal_preserves_synced_head_and_baseline_mismatch_forces_base_replay(
    tmp_path: Path,
    bare_git_repo: Path,
    ssh_ed25519_key: Path,
    age_keypair: tuple[str, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Self-healing outer_cache.git preserves SYNCED_HEAD_REF on epush, and stale baseline forces full replay on epull."""
    from fossils.sync import SYNCED_HEAD_REF

    _recipient, identity = age_keypair
    dev_a = init_repo(tmp_path / "dev_a")
    write_config(
        dev_a,
        signing_key=ssh_ed25519_key,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )
    commit_file(dev_a, "doc.md", b"v1\n", "v1")
    repo_a = Repo.open(dev_a)
    cfg_a = Config.from_repo(repo_a)
    p1 = epush(repo_a, cfg_a)
    assert p1.outer_commit is not None

    # 1. Corrupt outer_cache.git objects AND make in-place fetch_ref fail so fetch_outer_head
    #    must rebuild the staged cache during a no-op epush. SYNCED_HEAD_REF must survive.
    cache_dir = repo_a.common_dir / "fossils" / "outer_cache.git"
    cache_repo = Repo.open_bare(cache_dir)
    base_oid = cache_repo.resolve_ref(f"{p1.outer_commit}:base.age")
    assert base_oid is not None
    obj_path = cache_dir / "objects" / base_oid[:2] / base_oid[2:]
    obj_path.chmod(0o644)
    obj_path.unlink()

    orig_fetch = Repo.fetch_ref

    def _fail_inplace_only(self: Repo, *args: object, **kwargs: object) -> bool:
        if self.common_dir == cache_dir:
            return False
        return orig_fetch(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Repo, "fetch_ref", _fail_inplace_only)
    noop = epush(repo_a, cfg_a)
    assert noop.nothing_to_push is True
    monkeypatch.undo()

    rebuilt_cache = Repo.open_bare(cache_dir)
    assert rebuilt_cache.resolve_ref(SYNCED_HEAD_REF) == p1.outer_commit
    # Subsequent epush still succeeds without falsely demanding `epull first`.
    assert epush(repo_a, cfg_a).nothing_to_push is True

    # 2. If REMOTE_RECIPIENTS_REF holds a different base OID than outer_cache.git,
    #    epull must fall back to full base.age replay instead of hitting an AssertionError.
    dev_b = init_repo(tmp_path / "dev_b")
    write_config(
        dev_b,
        signing_key=ssh_ed25519_key,
        work_branch="main",
        remote=bare_git_repo,
        remote_branch="main",
        age_identities=[identity],
    )
    repo_b = Repo.open(dev_b)
    cfg_b = Config.from_repo(repo_b)
    epull(repo_b, cfg_b, strict=True)

    # Push a delta from A so B has new tail delta on the same base.age.
    commit_file(dev_a, "doc.md", b"v2\n", "v2")
    epush(repo_a, cfg_a)

    # Simulate stale/mismatched base OID in B's durable REMOTE_RECIPIENTS_REF.
    cur_rec = repo_b.resolve_ref(REMOTE_RECIPIENTS_REF)
    assert cur_rec is not None
    stale_blob = repo_b.hash_object_write(f"{'0' * 40} {'1' * 64}\n".encode("ascii"))
    repo_b.update_refs_atomic([(REMOTE_RECIPIENTS_REF, stale_blob, cur_rec)])

    pr = epull(repo_b, cfg_b, strict=True)
    assert pr.work_status == "fast_forwarded"
    assert pr.recipients_mismatch is False
    refreshed = repo_b.resolve_ref(REMOTE_RECIPIENTS_REF)
    assert refreshed is not None and refreshed != stale_blob
