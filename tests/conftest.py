"""Shared pytest fixtures and deterministic test helpers for Fossils tests."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

import pytest

from fossils.config import Config
from fossils.merkle import format_merkle_v1, merkle_from_tree
from fossils.git import FossilsError, Repo
from fossils.ots import OtsBackend, OtsResult, PendingOtsError
from fossils.ots.wire import (
    OP_APPEND,
    OP_SHA256,
    BitcoinAttestation,
    OtsOp,
    PendingAttestation,
    Timestamp,
    parse_ots_proof,
    serialize_ots_proof,
)
from fossils.records import ProofMaterials, commit_admitted_proof, verify_proof_materials
from fossils.signing import derive_public_key, public_key_fingerprint, sign_digest


def make_pending_ots_proof(
    signed_bytes: bytes,
    *,
    calendar_url: str = "https://alice.btc.calendar.opentimestamps.org",
) -> bytes:
    """Build a syntactically valid OTS v1 receipt containing only a PendingAttestation."""
    root_msg = hashlib.sha256(signed_bytes).digest()
    op_append = OtsOp(OP_APPEND, b"pending-salt")
    op_sha256 = OtsOp(OP_SHA256)
    salted = op_append.apply(root_msg)
    leaf = Timestamp(msg=op_sha256.apply(salted), attestations=[PendingAttestation(calendar_url)])
    root = Timestamp(msg=root_msg, ops={op_append: Timestamp(msg=salted, ops={op_sha256: leaf})})
    return serialize_ots_proof(root)


def make_fake_ots_proof(
    signed_bytes: bytes,
    block_height: int = 800000,
    *,
    extra_heights: tuple[int, ...] = (),
    include_pending: bool = False,
) -> bytes:
    """Build a syntactically valid OTS v1 proof with one or more Bitcoin attestations."""
    root_msg = hashlib.sha256(signed_bytes).digest()
    root = Timestamp(msg=root_msg)
    if include_pending:
        root.attestations.append(PendingAttestation("https://calendar.example"))
    op_sha256 = OtsOp(OP_SHA256)
    for idx, height in enumerate((block_height, *extra_heights)):
        op_append = OtsOp(OP_APPEND, f"merkle-{idx}".encode())
        salted = op_append.apply(root_msg)
        leaf = Timestamp(msg=op_sha256.apply(salted), attestations=[BitcoinAttestation(height)])
        root.ops[op_append] = Timestamp(msg=salted, ops={op_sha256: leaf})
    return serialize_ots_proof(root)


def admit_proof_for_test(
    repo: Repo,
    *,
    commit_oid: str,
    materials: ProofMaterials,
    trusted_fps: frozenset[str],
    ots_backend: OtsBackend,
) -> tuple[str, str, int]:
    """Test helper that verifies and commits a proof directly into `refs/fossils/records`."""
    m_hex, proof_id, ots_res = verify_proof_materials(
        materials,
        trusted_fps=trusted_fps,
        ots_backend=ots_backend,
        strict_ots=True,
    )
    block_height = ots_res.block_height
    commit_admitted_proof(
        repo,
        commit_oid=commit_oid,
        materials=materials,
        m_hex=m_hex,
        proof_id=proof_id,
    )
    return m_hex, proof_id, block_height


class FakeOtsBackend:
    """Controllable in-memory OtsBackend producing genuine OTS v1 binary proofs."""

    def __init__(
        self,
        *,
        block_height: int = 800000,
        confirmed: bool = False,
        calendar_offline: bool = False,
        no_bitcoin_node: bool = False,
        incomplete_receipt: bool = False,
    ) -> None:
        self.block_height = block_height
        self.confirmed = confirmed
        self.calendar_offline = calendar_offline
        self.no_bitcoin_node = no_bitcoin_node
        self.incomplete_receipt = incomplete_receipt
        self._pending_to_signed: dict[bytes, bytes] = {}
        self.verify_strict_calls: int = 0
        self.inspect_structure_calls: int = 0

    def stamp(self, signed_bytes: bytes) -> bytes:
        if self.calendar_offline:
            raise FossilsError("simulated OTS calendar offline")
        receipt = make_pending_ots_proof(signed_bytes)
        self._pending_to_signed[receipt] = signed_bytes
        return receipt

    def upgrade(self, ots_bytes: bytes) -> bytes:
        if self.calendar_offline:
            raise FossilsError("simulated OTS calendar offline")
        if self.incomplete_receipt or not self.confirmed:
            return ots_bytes
        signed_bytes = self._pending_to_signed.get(ots_bytes)
        if signed_bytes is None:
            return ots_bytes
        return make_fake_ots_proof(signed_bytes, block_height=self.block_height)

    def verify_strict(self, signed_bytes: bytes, ots_bytes: bytes) -> OtsResult:
        self.verify_strict_calls += 1
        if self.no_bitcoin_node:
            raise FossilsError("simulated Bitcoin node unavailable")
        expected = hashlib.sha256(signed_bytes).digest()
        root = parse_ots_proof(ots_bytes, expected_signed_sha256=expected)
        btc_atts = root.bitcoin_attestations()
        if not btc_atts:
            raise PendingOtsError("OTS proof contains no complete Bitcoin block attestation")
        return OtsResult(block_height=min(height for height, _ in btc_atts))

    def inspect_structure(
        self,
        ots_bytes: bytes,
        *,
        expected_signed_sha256: bytes | None = None,
    ) -> OtsResult:
        self.inspect_structure_calls += 1
        root = parse_ots_proof(ots_bytes, expected_signed_sha256=expected_signed_sha256)
        btc_atts = root.bitcoin_attestations()
        if not btc_atts:
            raise PendingOtsError("OTS proof contains no complete Bitcoin block attestation")
        return OtsResult(block_height=min(height for height, _ in btc_atts))


def make_python_shim(directory: Path, name: str, script_body: str) -> Path:
    """Create an executable cross-platform Python shim (POSIX shebang or Windows `.cmd`)."""
    if sys.platform == "win32":
        py_path = directory / f"{name}.py"
        py_path.write_text(script_body, encoding="utf-8")
        cmd_path = directory / f"{name}.cmd"
        cmd_path.write_text(
            f'@echo off\r\n"{sys.executable}" "{py_path}" %*\r\n',
            encoding="utf-8",
        )
        return cmd_path
    shim_path = directory / name
    shim_path.write_text(f"#!{sys.executable}\n{script_body}", encoding="utf-8")
    shim_path.chmod(0o755)
    return shim_path


def run_verify_md_merkle_script(bundle_dir: Path) -> subprocess.CompletedProcess[bytes]:
    """Run the standalone Merkle verifier from `bundle_dir/VERIFY.md` without Fossils on PYTHONPATH."""
    verify_md = (bundle_dir / "VERIFY.md").read_text(encoding="utf-8")
    sh_blocks = re.findall(r"```sh\n(.*?)```", verify_md, flags=re.DOTALL)
    assert len(sh_blocks) == 2
    clean_env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    if sys.platform == "win32":
        verify_py = sh_blocks[1].split("<<'PYTHON'\n", 1)[1].rsplit("\nPYTHON", 1)[0]
        return subprocess.run(
            [sys.executable, "-c", verify_py],
            cwd=bundle_dir,
            env=clean_env,
            capture_output=True,
            check=False,
        )
    return subprocess.run(
        ["sh", "-eu"],
        cwd=bundle_dir,
        input=sh_blocks[1].encode("utf-8"),
        env=clean_env,
        capture_output=True,
        check=False,
    )


def unlink_force(path: Path) -> None:
    """Remove a single file, clearing read-only attributes (e.g. Git loose objects on Windows)."""
    os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
    path.unlink()


def git(repo_dir: Path, *args: str, input_bytes: bytes | None = None) -> str:
    """Run git in `repo_dir` and return stripped UTF-8 stdout."""
    proc = subprocess.run(
        ["git", *args],
        cwd=repo_dir,
        input=input_bytes,
        stdin=None if input_bytes is not None else subprocess.DEVNULL,
        capture_output=True,
        check=True,
    )
    return proc.stdout.decode("utf-8", errors="replace").strip()


def init_repo(path: Path, *, object_format: str = "sha1") -> Path:
    """Create and configure a clean Git repo on `main`."""
    path.mkdir(parents=True, exist_ok=True)
    cmd = ["init", "-b", "main"]
    if object_format != "sha1":
        cmd.append(f"--object-format={object_format}")
    git(path, *cmd)
    git(path, "config", "core.autocrlf", "false")
    git(path, "config", "core.longpaths", "true")
    git(path, "config", "user.name", "Author")
    git(path, "config", "user.email", "author@example.com")
    return path


def write_config(
    repo_dir: Path,
    *,
    signing_key: str | Path | None = None,
    trusted_fingerprints: Sequence[str] = (),
    age_identities: Sequence[str | Path] = (),
    age_recipients: Sequence[str] = (),
    work_branch: str | None = None,
    remote: str | Path | None = None,
    remote_branch: str | None = None,
    ssh_key: str | Path | None = None,
    chunk_size_mib: int | None = None,
    publish_remote: str | Path | None = None,
    publish_branch: str | None = None,
    publish_ssh_key: str | Path | None = None,
    ots_backend: str = "native",
    ots_bin: str = "ots",
    age_bin: str = "age",
) -> Path:
    """Serialize a `Config` instance via `Config.to_toml()` into `.git/fossils/config.toml`."""
    cfg = Config(
        work_branch=work_branch,
        signing_key=str(signing_key) if signing_key is not None else None,
        trusted_fingerprints=tuple(trusted_fingerprints),
        sync_remote=str(remote) if remote is not None else None,
        sync_remote_branch=remote_branch,
        sync_ssh_key=str(ssh_key) if ssh_key is not None else None,
        age_recipients=tuple(age_recipients),
        age_identities=tuple(str(p) for p in age_identities),
        chunk_size_mib=32 if chunk_size_mib is None else chunk_size_mib,
        publish_remote=str(publish_remote) if publish_remote is not None else None,
        publish_branch=publish_branch,
        publish_ssh_key=str(publish_ssh_key) if publish_ssh_key is not None else None,
        ots_backend=ots_backend,
        ots_bin=ots_bin,
        age_bin=age_bin,
    )
    cfg_path = Config.path_for(Repo.open(repo_dir))
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    cfg_path.write_text(cfg.to_toml(), encoding="utf-8")
    return cfg_path


def commit_files(repo_dir: Path, files: dict[str, bytes], msg: str = "commit") -> str:
    """Write multiple files, stage all, commit, and return the new commit OID."""
    for rel, data in files.items():
        target = repo_dir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    git(repo_dir, "add", "-A")
    git(repo_dir, "commit", "-m", msg)
    return git(repo_dir, "rev-parse", "HEAD")


def commit_file(repo_dir: Path, name: str, data: bytes, msg: str) -> str:
    """Write one file, commit, and return the new commit OID."""
    return commit_files(repo_dir, {name: data}, msg)


def admit_commit_for_test(
    repo_dir: Path,
    commit_oid: str,
    signing_key: Path,
    backend: OtsBackend,
    *,
    block_height: int,
) -> tuple[str, str]:
    """Sign, fake-OTS-anchor, and admit `commit_oid` into `refs/fossils/records`."""
    repo = Repo.open(repo_dir)
    d = format_merkle_v1(merkle_from_tree(repo, commit_oid).root)
    pub = derive_public_key(signing_key)
    sig = sign_digest(d, signing_key)
    ots = make_fake_ots_proof(d + sig, block_height=block_height)
    fp = public_key_fingerprint(pub)
    m_hex, pid, _ = admit_proof_for_test(
        repo,
        commit_oid=commit_oid,
        materials=ProofMaterials(d, pub, sig, ots),
        trusted_fps=frozenset({fp}),
        ots_backend=backend,
    )
    return m_hex, pid


def push_rogue_encrypted_bundle(
    source_repo_dir: Path,
    bare_remote_dir: Path,
    *,
    remote_branch: str = "main",
    bundle_args: Sequence[str],
    recipients: Sequence[str] = (),
    identities: Sequence[Path] = (),
    delta_name: str | None = None,
    include_recipients_ref: bool = True,
) -> str:
    """Write a raw encrypted bundle directly onto `bare_remote_dir` (simulating a rogue remote)."""
    import tempfile

    from fossils.age import age_recipient_targets_digest, encrypt_stream_to_tree
    from fossils.git import TreeEntry
    from fossils.sync import BUNDLE_RECIPIENTS_REF, _create_recipients_commit

    src = Repo.open(source_repo_dir)
    bare = Repo.open_bare(bare_remote_dir)
    parent = bare.resolve_commit(f"refs/heads/{remote_branch}")
    id_strs = [str(p) for p in identities]
    args = list(bundle_args)
    prev_rec = src.resolve_ref(BUNDLE_RECIPIENTS_REF)
    staged_rec: str | None = None

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        bundle_path = tmp / "rogue.bundle"
        try:
            if delta_name is None and include_recipients_ref and BUNDLE_RECIPIENTS_REF not in args:
                digest = age_recipient_targets_digest(recipients, id_strs)
                staged_rec = _create_recipients_commit(src, digest)
                src.update_refs_atomic([(BUNDLE_RECIPIENTS_REF, staged_rec, prev_rec)])
                args.append(BUNDLE_RECIPIENTS_REF)
            src.bundle_create(bundle_path, args)
        finally:
            if staged_rec is not None:
                src.update_refs_atomic([(BUNDLE_RECIPIENTS_REF, prev_rec, staged_rec)])
        pkg_name = delta_name or "base.age"
        with bundle_path.open("rb") as stream:
            encrypt_stream_to_tree(
                stream,
                tmp,
                pkg_name,
                recipients=list(recipients),
                identities=id_strs,
                chunk_size_bytes=32 * 1024 * 1024,
            )
        blob_oid = bare.hash_files_write([tmp / pkg_name])[0]

    if delta_name is None:
        tree_oid = bare.mktree([TreeEntry("100644", "blob", blob_oid, b"base.age")])
    else:
        assert parent is not None
        root_map = {e.path: e for e in bare.ls_tree(parent)}
        prev_deltas = list(bare.ls_tree(root_map[b"delta"].oid)) if b"delta" in root_map else []
        prev_deltas.append(TreeEntry("100644", "blob", blob_oid, delta_name.encode("ascii")))
        delta_tree = bare.mktree(prev_deltas)
        tree_oid = bare.mktree(
            [root_map[b"base.age"], TreeEntry("040000", "tree", delta_tree, b"delta")]
        )

    commit_oid = bare.commit_tree(tree_oid, [parent] if parent else [], "rogue encrypted bundle")
    bare.update_refs_atomic([(f"refs/heads/{remote_branch}", commit_oid, parent)])
    return commit_oid


@pytest.fixture
def tmp_git_repo(tmp_path: Path) -> Path:
    """Create a clean temporary Git repository on branch `main`."""
    return init_repo(tmp_path / "repo")


@pytest.fixture(scope="session")
def _session_ssh_ed25519_key(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Generate one real Ed25519 key pair per pytest worker; copied per test for isolation."""
    key_dir = tmp_path_factory.mktemp("ssh-key-template")
    key_path = key_dir / "id_ed25519"
    subprocess.run(
        ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key_path), "-C", "test@host", "-q"],
        check=True,
        capture_output=True,
    )
    return key_path


@pytest.fixture
def ssh_ed25519_key(tmp_path: Path, _session_ssh_ed25519_key: Path) -> Path:
    """Provide an isolated per-test copy of a real unencrypted OpenSSH Ed25519 key pair."""
    key_path = tmp_path / "id_ed25519"
    if os.name == "nt":
        # Windows OpenSSH enforces strict NTFS DACLs on private keys; `shutil.copy2`
        # drops ACLs, whereas a hard link preserves the exact ACL created by `ssh-keygen`.
        try:
            os.link(_session_ssh_ed25519_key, key_path)
        except OSError:
            subprocess.run(
                [
                    "ssh-keygen",
                    "-t",
                    "ed25519",
                    "-N",
                    "",
                    "-f",
                    str(key_path),
                    "-C",
                    "test@host",
                    "-q",
                ],
                check=True,
                capture_output=True,
            )
            return key_path
    else:
        shutil.copy2(_session_ssh_ed25519_key, key_path)
    shutil.copy2(
        _session_ssh_ed25519_key.with_name(f"{_session_ssh_ed25519_key.name}.pub"),
        key_path.with_name(f"{key_path.name}.pub"),
    )
    return key_path


def make_age_keypair(target_dir: Path, name: str = "age.key") -> tuple[str, Path]:
    """Generate a real `age` key pair and return `(recipient_pubkey, identity_path)`."""
    id_path = target_dir / name
    subprocess.run(["age-keygen", "-o", str(id_path)], check=True, capture_output=True)
    recipient = ""
    for line in id_path.read_text(encoding="utf-8").splitlines():
        if line.startswith("# public key: "):
            recipient = line.split(": ", 1)[1].strip()
            break
    assert recipient.startswith("age1"), f"failed to parse age public key from {id_path}"
    return recipient, id_path


@pytest.fixture(scope="session")
def _session_age_keypair(tmp_path_factory: pytest.TempPathFactory) -> tuple[str, Path]:
    """Generate one real `age` key pair per pytest worker; copied per test for isolation."""
    return make_age_keypair(tmp_path_factory.mktemp("age-key-template"))


@pytest.fixture
def age_keypair(
    tmp_path: Path,
    _session_age_keypair: tuple[str, Path],
) -> tuple[str, Path]:
    """Provide an isolated per-test copy of a real `age` key pair."""
    recipient, src_path = _session_age_keypair
    dst_path = tmp_path / "age.key"
    shutil.copy2(src_path, dst_path)
    return recipient, dst_path


@pytest.fixture
def bare_git_repo(tmp_path: Path) -> Path:
    """Create an empty local bare Git repository simulating an encrypted cloud remote."""
    bare_dir = tmp_path / "remote.git"
    bare_dir.mkdir()
    subprocess.run(["git", "init", "--bare"], cwd=bare_dir, check=True, capture_output=True)
    return bare_dir
