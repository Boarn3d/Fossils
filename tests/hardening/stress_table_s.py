#!/usr/bin/env python3
"""Standalone Table S numerical scale, memory, FD, and SIGKILL chaos stress harness.

Placed under `tests/hardening/` without a `test_` prefix so default `pytest` CI stays fast.
All temporary repos and payloads are created under the OS native temp directory (e.g. `/tmp`
on Linux/WSL, avoiding slow `/mnt/*` mounts) unless overridden via `--workdir`.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import random
import re
import resource
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import tracemalloc
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "src"))

from fossils.config import Config  # noqa: E402
from fossils.export import export_proof, verify_proof_dir  # noqa: E402
from fossils.fsck import run_fsck  # noqa: E402
from fossils.git import WorkRepo  # noqa: E402
from fossils.merkle import format_merkle_v1, merkle_from_tree, merkle_roots_for_trees  # noqa: E402
from fossils.ots.backend_native import NativeOtsBackend  # noqa: E402
from fossils.ots.verifier import BlockHeader, PublicQuorumVerifier  # noqa: E402
from fossils.ots.wire import (  # noqa: E402
    OP_APPEND,
    OP_PREPEND,
    OP_SHA256,
    BitcoinAttestation,
    OtsOp,
    OtsResult,
    PendingAttestation,
    PendingOtsError,
    Timestamp,
    parse_ots_proof,
    serialize_ots_proof,
)
from fossils.publish import publish_proofs  # noqa: E402
from fossils.records import (  # noqa: E402
    RECORDS_REF,
    ProofMaterials,
    compute_proof_id,
    ensure_records_root,
    normalize_snapshot_tree,
)
from fossils.search import search_repo  # noqa: E402
from fossils.signing import derive_public_key, public_key_fingerprint, sign_digest  # noqa: E402
from fossils.stamp import stamp  # noqa: E402
from fossils.status import collect_status  # noqa: E402
from fossils.sync import epull, epush  # noqa: E402


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def git(cwd: Path, *args: str, input_bytes: bytes | None = None) -> bytes:
    proc = subprocess.run(
        ["git", *args],
        cwd=cwd,
        input=input_bytes,
        stdin=None if input_bytes is not None else subprocess.DEVNULL,
        capture_output=True,
        check=True,
    )
    return proc.stdout


def init_repo(path: Path, *, bare: bool = False) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    cmd = ["init", "-b", "main"]
    if bare:
        cmd.append("--bare")
    git(path, *cmd)
    if not bare:
        git(path, "config", "core.autocrlf", "false")
        git(path, "config", "user.name", "Stress")
        git(path, "config", "user.email", "stress@example.com")
    return path


def gen_ssh_key(directory: Path, name: str = "id_ed25519") -> tuple[Path, str]:
    key = directory / name
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
        stdin=subprocess.DEVNULL,
        check=True,
        capture_output=True,
    )
    pub = derive_public_key(key)
    fp = public_key_fingerprint(pub)
    return key, fp


def gen_age_key(directory: Path, name: str = "age.key") -> tuple[Path, str]:
    key = directory / name
    proc = subprocess.run(
        ["age-keygen", "-o", str(key)],
        stdin=subprocess.DEVNULL,
        check=True,
        capture_output=True,
    )
    combined = (proc.stdout + proc.stderr).decode("utf-8", errors="replace")
    m = re.search(r"(age1[0-9a-z]+)", combined)
    assert m, f"failed to parse age pubkey: {combined}"
    return key, m.group(1)


def write_config(
    repo_dir: Path,
    *,
    signing_key: Path | None = None,
    trusted_fps: tuple[str, ...] = (),
    age_identity: Path | None = None,
    age_recipients: tuple[str, ...] = (),
    remote: Path | None = None,
    publish_remote: Path | None = None,
    chunk_size_mib: int | None = None,
) -> None:
    lines = ["[keys]"]
    if signing_key:
        lines.append(f'signing_key = "{signing_key}"')
    if trusted_fps:
        fps = ", ".join(f'"{fp}"' for fp in trusted_fps)
        lines.append(f"trusted_fingerprints = [{fps}]")
    if age_identity:
        lines.append(f'age_identities = ["{age_identity}"]')
    if age_recipients:
        recs = ", ".join(f'"{r}"' for r in age_recipients)
        lines.append(f"age_recipients = [{recs}]")
    lines.append("")
    lines.append("[sync]")
    lines.append('work_branch = "main"')
    if remote:
        lines.append(f'remote = "{remote}"')
    lines.append('remote_branch = "vault"')
    if chunk_size_mib is not None:
        lines.append(f"chunk_size_mib = {chunk_size_mib}")
    if publish_remote:
        lines.extend(["", "[publish]", f'remote = "{publish_remote}"', 'branch = "proofs"'])
    cfg_path = repo_dir / ".git" / "fossils" / "config.toml"
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    cfg_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def make_ots_proof(
    signed_bytes: bytes, *, block_height: int = 800000, salt: bytes = b"salt"
) -> tuple[bytes, bytes]:
    """Return `(ots_bytes, merkle_root_32b)` for a syntactically valid OTS v1 Bitcoin proof."""
    root_msg = hashlib.sha256(signed_bytes).digest()
    op_append = OtsOp(OP_APPEND, salt)
    op_sha256 = OtsOp(OP_SHA256)
    salted = op_append.apply(root_msg)
    leaf_msg = op_sha256.apply(salted)
    leaf = Timestamp(msg=leaf_msg, attestations=[BitcoinAttestation(block_height)])
    root = Timestamp(msg=root_msg, ops={op_append: Timestamp(msg=salted, ops={op_sha256: leaf})})
    return serialize_ots_proof(root), leaf_msg


def make_pending_ots(signed_bytes: bytes, *, salt: bytes = b"pending") -> bytes:
    root_msg = hashlib.sha256(signed_bytes).digest()
    op_append = OtsOp(OP_APPEND, salt)
    op_sha256 = OtsOp(OP_SHA256)
    salted = op_append.apply(root_msg)
    leaf = Timestamp(
        msg=op_sha256.apply(salted),
        attestations=[PendingAttestation("https://alice.btc.calendar.opentimestamps.org")],
    )
    root = Timestamp(msg=root_msg, ops={op_append: Timestamp(msg=salted, ops={op_sha256: leaf})})
    return serialize_ots_proof(root)


class FastFakeOtsBackend:
    def __init__(self, *, block_height: int = 800000, confirmed: bool = True) -> None:
        self.block_height = block_height
        self.confirmed = confirmed
        self._pending: dict[bytes, bytes] = {}

    def stamp(self, signed_bytes: bytes) -> bytes:
        receipt = make_pending_ots(signed_bytes, salt=os.urandom(8))
        self._pending[receipt] = signed_bytes
        return receipt

    def upgrade(self, ots_bytes: bytes) -> bytes:
        if not self.confirmed:
            return ots_bytes
        signed = self._pending.get(ots_bytes)
        if signed is None:
            return ots_bytes
        ots, _ = make_ots_proof(signed, block_height=self.block_height, salt=os.urandom(8))
        return ots

    def verify_strict(self, signed_bytes: bytes, ots_bytes: bytes) -> OtsResult:
        expected = hashlib.sha256(signed_bytes).digest()
        root = parse_ots_proof(ots_bytes, expected_signed_sha256=expected)
        atts = root.bitcoin_attestations()
        if not atts:
            raise PendingOtsError("pending")
        return OtsResult(block_height=min(h for h, _ in atts))

    def inspect_structure(
        self, ots_bytes: bytes, *, expected_signed_sha256: bytes | None = None
    ) -> OtsResult:
        root = parse_ots_proof(ots_bytes, expected_signed_sha256=expected_signed_sha256)
        atts = root.bitcoin_attestations()
        if not atts:
            raise PendingOtsError("pending")
        return OtsResult(block_height=min(h for h, _ in atts))


def run_verify_md(bundle_dir: Path) -> subprocess.CompletedProcess[bytes]:
    verify_md = (bundle_dir / "VERIFY.md").read_text(encoding="utf-8")
    sh_blocks = re.findall(r"```sh\n(.*?)```", verify_md, flags=re.DOTALL)
    assert len(sh_blocks) == 2
    clean_env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    return subprocess.run(
        ["sh", "-eu"],
        cwd=bundle_dir,
        input=sh_blocks[1].encode("utf-8"),
        env=clean_env,
        capture_output=True,
        check=False,
    )


def fast_import_files(
    repo_dir: Path, files: list[tuple[str, bytes]], *, branch: str = "refs/heads/main"
) -> str:
    """Create a commit containing `files` via a single `git fast-import` stream."""
    proc = subprocess.Popen(
        ["git", "fast-import", "--quiet"],
        cwd=repo_dir,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert proc.stdin is not None
    w = proc.stdin.write
    w(f"commit {branch}\n".encode())
    w(b"committer Stress <stress@example.com> 1700000000 +0000\n")
    msg = f"bulk {len(files)} files\n".encode()
    w(f"data {len(msg)}\n".encode() + msg)
    for rel_path, content in files:
        w(f"M 100644 inline {rel_path}\n".encode())
        w(f"data {len(content)}\n".encode() + content + b"\n")
    w(b"\ndone\n")
    proc.stdin.close()
    err = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
    rc = proc.wait()
    if rc != 0:
        raise RuntimeError(f"fast-import failed ({rc}): {err}")
    return git(repo_dir, "rev-parse", branch).decode().strip()


def run_isolated_python(
    code: str, *, extra_env: dict[str, str] | None = None
) -> tuple[float, float, float, str]:
    """Run Python snippet in a clean child and return `(wall_s, py_rss_mib, max_tree_rss_mib, stdout)`."""
    wrapped = (
        code
        + "\nimport os as _os\n"
        + "_hwm = 0.0\n"
        + "for _line in open('/proc/self/status'):\n"
        + "    if _line.startswith('VmHWM:'):\n"
        + "        _hwm = int(_line.split()[1]) / 1024.0\n"
        + "print(f'__PY_HWM__={_hwm:.2f}')\n"
    )
    env = dict(os.environ)
    env["PYTHONPATH"] = f"{REPO_ROOT / 'src'}:{Path(__file__).parent}"
    if extra_env:
        env.update(extra_env)
    t0 = time.perf_counter()
    proc = subprocess.Popen(
        [sys.executable, "-c", wrapped],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    _, status, rusage = os.wait4(proc.pid, 0)
    wall = time.perf_counter() - t0
    out = proc.stdout.read().decode("utf-8", errors="replace") if proc.stdout else ""
    err = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
    if not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0:
        raise RuntimeError(f"child failed (status={status}):\nSTDOUT:\n{out}\nSTDERR:\n{err}")
    py_rss_mib = 0.0
    lines = []
    for line in out.splitlines():
        if line.startswith("__PY_HWM__="):
            py_rss_mib = float(line.split("=", 1)[1])
        else:
            lines.append(line)
    maxrss_mib = rusage.ru_maxrss / 1024.0
    return wall, py_rss_mib, maxrss_mib, "\n".join(lines).strip()


@dataclass
class BenchResult:
    case_id: str
    passed: bool
    summary: str
    wall_s: float
    details: dict[str, object]


# ---------------------------------------------------------------------------
# S01 & S02: 10,000-file & 100,000-file snapshot trees
# ---------------------------------------------------------------------------


def run_s01_s02(work_root: Path, *, include_s02: bool = True) -> list[BenchResult]:
    results: list[BenchResult] = []

    t0 = time.perf_counter()
    base = work_root / "s01"
    repo_dir = init_repo(base / "repo")
    ssh_key, fp = gen_ssh_key(base)
    write_config(repo_dir, signing_key=ssh_key, trusted_fps=(fp,))

    files_10k: list[tuple[str, bytes]] = []
    for i in range(10_000):
        d1 = f"dir_{i // 1000:02d}"
        d2 = f"sub_{(i // 100) % 10:02d}"
        name = f"笔记_{i:05d}.txt" if i % 50 == 0 else f"file_{i:05d}.txt"
        files_10k.append((f"{d1}/{d2}/{name}", f"content-{i}\n".encode()))

    t_gen = time.perf_counter()
    commit_oid = fast_import_files(repo_dir, files_10k)
    gen_s = time.perf_counter() - t_gen

    repo = WorkRepo.open(repo_dir)
    cfg = Config.from_repo(repo)
    ots = FastFakeOtsBackend(block_height=800000, confirmed=True)

    tracemalloc.start()
    tm0 = time.perf_counter()
    digest_bytes = merkle_from_tree(repo, f"{commit_oid}^{{tree}}").root
    t_s01_merkle = time.perf_counter() - tm0
    _, peak_py = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    ts0 = time.perf_counter()
    stamp(repo, cfg, ots_backend=ots)
    upd = stamp(repo, cfg, update_only=True, ots_backend=ots)
    assert len(upd.admitted) == 1
    stamp_s = time.perf_counter() - ts0

    exp_dir = base / "exported"
    te0 = time.perf_counter()
    exp_res = export_proof(repo, cfg, dest=exp_dir, version=commit_oid, ots_backend=ots)
    export_s = time.perf_counter() - te0
    assert exp_res.file_count == 10_000

    tv0 = time.perf_counter()
    ver_res = verify_proof_dir(exp_dir / "proof", work_dir=exp_dir / "work", ots_backend=ots)
    verify_s = time.perf_counter() - tv0
    assert ver_res.work_verified and ver_res.verified_files == 10_000

    tvmd0 = time.perf_counter()
    proc = run_verify_md(exp_dir)
    verify_md_s = time.perf_counter() - tvmd0
    assert proc.returncode == 0, f"VERIFY.md failed: {proc.stderr.decode()}"

    results.append(
        BenchResult(
            "S01",
            True,
            f"10k files: gen={gen_s:.2f}s merkle={t_s01_merkle:.2f}s (py_peak={peak_py/1e6:.1f}MB) "
            f"stamp={stamp_s:.2f}s export={export_s:.2f}s verify={verify_s:.2f}s verify_md={verify_md_s:.2f}s",
            time.perf_counter() - t0,
            {
                "repo_dir": str(repo_dir),
                "commit_oid": commit_oid,
                "merkle_s": t_s01_merkle,
                "digest_hex": digest_bytes.hex(),
            },
        )
    )

    if include_s02:
        t0 = time.perf_counter()
        base2 = work_root / "s02"
        repo2 = init_repo(base2 / "repo")
        t_gen = time.perf_counter()
        proc_fi = subprocess.Popen(
            ["git", "fast-import", "--quiet"],
            cwd=repo2,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert proc_fi.stdin is not None
        w = proc_fi.stdin.write
        w(b"commit refs/heads/main\ncommitter Stress <s@e.com> 1700000000 +0000\ndata 5\n100k\n")
        for i in range(100_000):
            d1 = i // 10_000
            d2 = (i // 100) % 100
            payload = f"v{i}\n".encode()
            w(
                f"M 100644 inline d{d1:02d}/s{d2:02d}/f{i:06d}.txt\ndata {len(payload)}\n".encode()
                + payload
                + b"\n"
            )
        w(b"\ndone\n")
        proc_fi.stdin.close()
        assert proc_fi.wait() == 0
        gen2_s = time.perf_counter() - t_gen
        c2 = git(repo2, "rev-parse", "refs/heads/main").decode().strip()

        code = f"""
import time
from pathlib import Path
from fossils.git import WorkRepo
from fossils.merkle import merkle_from_tree
repo = WorkRepo.open(Path({str(repo2)!r}))
t0 = time.perf_counter()
d = merkle_from_tree(repo, "{c2}^{{tree}}").root
print(f"{{time.perf_counter() - t0:.4f}} {{d.hex()[:12]}}")
"""
        _, py_rss, rss_mib, out = run_isolated_python(code)
        merkle2_s = float(out.split()[0])
        ratio = merkle2_s / t_s01_merkle if t_s01_merkle else 0.0
        results.append(
            BenchResult(
                "S02",
                True,
                f"100k files: gen={gen2_s:.2f}s merkle={merkle2_s:.2f}s (scale_vs_10k={ratio:.1f}x, py_rss={py_rss:.1f}MiB, tree_rss={rss_mib:.1f}MiB)",
                time.perf_counter() - t0,
                {"merkle_s": merkle2_s, "scale_vs_10k": round(ratio, 2), "py_rss_mib": round(py_rss, 1)},
            )
        )
    return results


# ---------------------------------------------------------------------------
# S03: 10,000 admitted proofs in refs/fossils/records
# ---------------------------------------------------------------------------


def run_s03(work_root: Path) -> BenchResult:
    t0 = time.perf_counter()
    base = work_root / "s03"
    repo_dir = init_repo(base / "repo")
    pub_bare = init_repo(base / "pub.git", bare=True)
    ssh_key, fp = gen_ssh_key(base)
    write_config(repo_dir, signing_key=ssh_key, trusted_fps=(fp,), publish_remote=pub_bare)

    c1 = fast_import_files(repo_dir, [("novel.md", b"Chapter 1\n")])
    repo = WorkRepo.open(repo_dir)
    cfg = Config.from_repo(repo)
    digest_bytes = merkle_from_tree(repo, f"{c1}^{{tree}}").root
    m_hex = digest_bytes.hex()
    digest_wire = format_merkle_v1(digest_bytes)
    pub_bytes = derive_public_key(ssh_key)
    sig_bytes = sign_digest(digest_wire, ssh_key)
    signed_bytes = digest_wire + sig_bytes
    norm_tree = normalize_snapshot_tree(repo, f"{c1}^{{tree}}")
    root_rec = ensure_records_root(repo)

    t_gen = time.perf_counter()
    proc = subprocess.Popen(
        ["git", "fast-import", "--quiet"],
        cwd=repo_dir,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert proc.stdin is not None
    w = proc.stdin.write
    for mark, data in ((1, digest_wire), (2, pub_bytes), (3, sig_bytes)):
        w(f"blob\nmark :{mark}\ndata {len(data)}\n".encode() + data + b"\n")
    w(f"commit {RECORDS_REF}\n".encode())
    w(b"committer Stress <stress@example.com> 1700000001 +0000\ndata 13\n10000 proofs\n")
    w(f"from {root_rec}\n".encode())
    w(f"M 040000 {norm_tree} snapshots/merkle-v1/{m_hex}\n".encode())

    for i in range(10_000):
        salt = i.to_bytes(4, "big")
        ots_bytes, _ = make_ots_proof(signed_bytes, block_height=800000 + (i % 50), salt=salt)
        pid = compute_proof_id(ProofMaterials(digest_wire, pub_bytes, sig_bytes, ots_bytes))
        prefix = f"proofs/merkle-v1/{m_hex}/{pid}"
        w(f"M 100644 :1 {prefix}/digest.merkle-v1\n".encode())
        w(f"M 100644 :2 {prefix}/author.pub\n".encode())
        w(f"M 100644 :3 {prefix}/work.sig\n".encode())
        w(f"M 100644 inline {prefix}/signed.ots\ndata {len(ots_bytes)}\n".encode() + ots_bytes + b"\n")
    w(b"\ndone\n")
    proc.stdin.close()
    err = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
    assert proc.wait() == 0, err
    gen_s = time.perf_counter() - t_gen

    ts = time.perf_counter()
    st = collect_status(repo_dir)
    status_s = time.perf_counter() - ts
    assert len(st.confirmed_items) == 1 and st.confirmed_items[0].proof_count == 10_000

    tsearch = time.perf_counter()
    sr = search_repo(repo, c1)
    search_s = time.perf_counter() - tsearch
    assert len(sr.entries) == 1 and len(sr.entries[0].proofs) == 10_000

    tpub = time.perf_counter()
    ots = FastFakeOtsBackend(block_height=800000, confirmed=True)
    pub_res = publish_proofs(repo, cfg, publish_all=True, ots_backend=ots)
    pub_s = time.perf_counter() - tpub
    assert not pub_res.nothing_to_publish

    # Measure fsck --local --offline in subprocess with 120s timeout
    tfsck = time.perf_counter()
    code = f"""
import time
from pathlib import Path
from fossils.config import Config
from fossils.fsck import run_fsck
from fossils.git import WorkRepo
repo = WorkRepo.open(Path({str(repo_dir)!r}))
cfg = Config.from_repo(repo)
t0 = time.perf_counter()
rep = run_fsck(repo, cfg, check_local=True, check_remote=False, check_publish=False, offline=True)
print(f"{{time.perf_counter() - t0:.3f}} {{rep.local.proof_count}}")
"""
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT / "src")
    try:
        p_fsck = subprocess.run(
            [sys.executable, "-c", code],
            env=env,
            capture_output=True,
            timeout=120,
            check=False,
        )
        fsck_s = time.perf_counter() - tfsck
        fsck_ok = p_fsck.returncode == 0
        fsck_note = (
            f"fsck_offline={fsck_s:.2f}s ({p_fsck.stdout.decode().strip()})"
            if fsck_ok
            else f"fsck_offline_FAILED(rc={p_fsck.returncode}): {p_fsck.stderr.decode()[-200:]}"
        )
    except subprocess.TimeoutExpired:
        fsck_s = 120.0
        fsck_ok = False
        fsck_note = "fsck_offline=TIMEOUT(>120s — likely per-proof ssh-keygen spawn without sig dedup!)"

    return BenchResult(
        "S03",
        fsck_ok,
        f"10k proofs: gen={gen_s:.2f}s status={status_s:.2f}s search={search_s:.2f}s publish={pub_s:.2f}s {fsck_note}",
        time.perf_counter() - t0,
        {"gen_s": gen_s, "status_s": status_s, "search_s": search_s, "publish_s": pub_s, "fsck_s": fsck_s},
    )


# ---------------------------------------------------------------------------
# S04: 2,000 work commits x 200 real signed proofs
# ---------------------------------------------------------------------------


def run_s04(work_root: Path) -> BenchResult:
    t0 = time.perf_counter()
    base = work_root / "s04"
    repo_dir = init_repo(base / "repo")
    ssh_key, fp = gen_ssh_key(base)
    write_config(repo_dir, signing_key=ssh_key, trusted_fps=(fp,))

    t_gen = time.perf_counter()
    proc = subprocess.Popen(
        ["git", "fast-import", "--quiet"],
        cwd=repo_dir,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert proc.stdin is not None
    w = proc.stdin.write
    for i in range(1, 2001):
        w(b"commit refs/heads/main\n")
        w(f"mark :{i}\n".encode())
        w(f"committer Stress <s@e.com> {1700000000 + i} +0000\n".encode())
        msg = f"chapter revision {i}\n".encode()
        w(f"data {len(msg)}\n".encode() + msg)
        if i > 1:
            w(f"from :{i-1}\n".encode())
        body = f"revision text {i}\n".encode()
        w(f"M 100644 inline ch{i % 20:02d}.md\ndata {len(body)}\n".encode() + body + b"\n")
    w(b"\ndone\n")
    proc.stdin.close()
    assert proc.wait() == 0

    repo = WorkRepo.open(repo_dir)
    commits = repo.list_work_commits()
    assert len(commits) == 2000
    chosen = commits[::10]
    assert len(chosen) == 200

    tm = time.perf_counter()
    roots = merkle_roots_for_trees(repo, [c.tree_oid for c in chosen])
    merkle200_s = time.perf_counter() - tm

    pub_bytes = derive_public_key(ssh_key)

    def _make_one(c):
        m_hex = roots[c.tree_oid]
        d_wire = format_merkle_v1(bytes.fromhex(m_hex))
        sig = sign_digest(d_wire, ssh_key)
        ots, _ = make_ots_proof(d_wire + sig, block_height=800000, salt=c.oid[:8].encode())
        mat = ProofMaterials(d_wire, pub_bytes, sig, ots)
        return m_hex, compute_proof_id(mat), mat, c.tree_oid

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        items = list(ex.map(_make_one, chosen))

    root_rec = ensure_records_root(repo)
    proc = subprocess.Popen(
        ["git", "fast-import", "--quiet"],
        cwd=repo_dir,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert proc.stdin is not None
    w = proc.stdin.write
    w(f"blob\nmark :1\ndata {len(pub_bytes)}\n".encode() + pub_bytes + b"\n")
    w(f"commit {RECORDS_REF}\ncommitter Stress <s@e.com> 1700005000 +0000\ndata 11\n200 proofs\n".encode())
    w(f"from {root_rec}\n".encode())
    for m_hex, pid, mat, tree_oid in items:
        norm = normalize_snapshot_tree(repo, tree_oid)
        w(f"M 040000 {norm} snapshots/merkle-v1/{m_hex}\n".encode())
        p = f"proofs/merkle-v1/{m_hex}/{pid}"
        w(
            f"M 100644 inline {p}/digest.merkle-v1\ndata {len(mat.digest_merkle_v1)}\n".encode()
            + mat.digest_merkle_v1
            + b"\n"
        )
        w(f"M 100644 :1 {p}/author.pub\n".encode())
        w(f"M 100644 inline {p}/work.sig\ndata {len(mat.work_sig)}\n".encode() + mat.work_sig + b"\n")
        w(
            f"M 100644 inline {p}/signed.ots\ndata {len(mat.signed_ots)}\n".encode()
            + mat.signed_ots
            + b"\n"
        )
    w(b"\ndone\n")
    proc.stdin.close()
    assert proc.wait() == 0
    gen_s = time.perf_counter() - t_gen

    ts = time.perf_counter()
    st = collect_status(repo_dir)
    status_s = time.perf_counter() - ts
    assert len(st.confirmed_items) == 200

    tsearch = time.perf_counter()
    sr = search_repo(repo, chosen[0].oid)
    search_s = time.perf_counter() - tsearch
    assert len(sr.entries) == 1

    tm_all = time.perf_counter()
    all_roots = merkle_roots_for_trees(repo, [c.tree_oid for c in commits])
    merkle_2k_s = time.perf_counter() - tm_all
    assert len(all_roots) == 2000

    return BenchResult(
        "S04",
        True,
        f"2k commits x 200 proofs: gen={gen_s:.2f}s status={status_s:.2f}s search_head={search_s:.2f}s "
        f"merkle_200={merkle200_s:.2f}s merkle_2000={merkle_2k_s:.2f}s",
        time.perf_counter() - t0,
        {"status_s": status_s, "search_s": search_s, "merkle_2k_s": merkle_2k_s},
    )


# ---------------------------------------------------------------------------
# S05: 1,000 encrypted sync deltas
# ---------------------------------------------------------------------------


def run_s05(work_root: Path, *, delta_count: int = 1000) -> BenchResult:
    t0 = time.perf_counter()
    base = work_root / "s05"
    dev_a = init_repo(base / "dev_a")
    dev_b = init_repo(base / "dev_b")
    remote = init_repo(base / "vault.git", bare=True)
    age_key, age_pub = gen_age_key(base)
    write_config(dev_a, age_identity=age_key, age_recipients=(age_pub,), remote=remote)
    write_config(dev_b, age_identity=age_key, age_recipients=(age_pub,), remote=remote)

    fast_import_files(dev_a, [("doc.md", b"v0\n")])
    git(dev_a, "checkout", "-f", "main")
    repo_a = WorkRepo.open(dev_a)
    cfg_a = Config.from_repo(repo_a)
    res0 = epush(repo_a, cfg_a, full=True)
    assert res0.mode == "full"

    t_gen = time.perf_counter()
    base_tip = git(dev_a, "rev-parse", "refs/heads/main").decode().strip()
    proc = subprocess.Popen(
        ["git", "fast-import", "--quiet"],
        cwd=dev_a,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert proc.stdin is not None
    w = proc.stdin.write
    for i in range(1, delta_count + 1):
        w(b"commit refs/heads/main\n")
        w(f"mark :{i}\n".encode())
        w(f"committer Stress <s@e.com> {1700000000 + i} +0000\n".encode())
        msg = f"delta {i}\n".encode()
        w(f"data {len(msg)}\n".encode() + msg)
        w(f"from {base_tip}\n".encode() if i == 1 else f"from :{i-1}\n".encode())
        body = f"version {i}\n".encode()
        w(f"M 100644 inline doc.md\ndata {len(body)}\n".encode() + body + b"\n")
    w(b"\ndone\n")
    proc.stdin.close()
    assert proc.wait() == 0

    oids = git(dev_a, "rev-list", "--reverse", f"{base_tip}..refs/heads/main").decode().splitlines()
    assert len(oids) == delta_count
    chain = [base_tip, *oids]

    tmp_bundles = base / "bundles"
    tmp_bundles.mkdir()
    bundle_files: list[tuple[int, Path]] = []
    for idx in range(1, delta_count + 1):
        prev_oid, cur_oid = chain[idx - 1], chain[idx]
        git(dev_a, "update-ref", "refs/heads/main", cur_oid)
        bpath = tmp_bundles / f"{idx:06d}.bundle"
        git(dev_a, "bundle", "create", str(bpath), f"^{prev_oid}", "refs/heads/main")
        bundle_files.append((idx, bpath))

    def _encrypt_one(item: tuple[int, Path]) -> tuple[int, bytes]:
        idx, bpath = item
        p = subprocess.run(
            ["age", "-r", age_pub],
            input=bpath.read_bytes(),
            capture_output=True,
            check=True,
        )
        return idx, p.stdout

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        encrypted = list(ex.map(_encrypt_one, bundle_files))

    outer_parent = git(remote, "rev-parse", "refs/heads/vault").decode().strip()
    base_age_oid = git(remote, "rev-parse", f"{outer_parent}:base.age").decode().strip()
    proc = subprocess.Popen(
        ["git", "fast-import", "--quiet"],
        cwd=remote,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert proc.stdin is not None
    w = proc.stdin.write
    w(b"commit refs/heads/vault\ncommitter Stress <s@e.com> 1700010000 +0000\ndata 11\n1000 delta\n")
    w(f"from {outer_parent}\n".encode())
    w(f"M 100644 {base_age_oid} base.age\n".encode())
    for idx, ct in encrypted:
        w(f"M 100644 inline delta/{idx:06d}.age\ndata {len(ct)}\n".encode() + ct + b"\n")
    w(b"\ndone\n")
    proc.stdin.close()
    assert proc.wait() == 0
    gen_s = time.perf_counter() - t_gen

    # 1. Full replay from empty dev_b
    code_full = f"""
import time
from pathlib import Path
from fossils.config import Config
from fossils.git import WorkRepo
from fossils.sync import epull
repo = WorkRepo.open(Path({str(dev_b)!r}))
cfg = Config.from_repo(repo)
t0 = time.perf_counter()
res = epull(repo, cfg, strict=True)
print(f"{{time.perf_counter() - t0:.3f}} {{res.work_status}}")
"""
    _, full_py_rss, full_rss_mib, out_full = run_isolated_python(code_full)
    full_epull_s = float(out_full.split()[0])
    assert (dev_b / "doc.md").read_text(encoding="utf-8") == f"version {delta_count}\n"

    # 2. Append 1 more delta (#1001) using plumbing and time tail epull on dev_b
    prev_oid = chain[-1]
    blob_extra = git(
        dev_a, "hash-object", "-w", "--stdin", input_bytes=f"version {delta_count + 1}\n".encode()
    ).decode().strip()
    tree_extra = git(
        dev_a, "mktree", input_bytes=f"100644 blob {blob_extra}\tdoc.md\n".encode()
    ).decode().strip()
    c_extra = git(
        dev_a, "commit-tree", tree_extra, "-p", prev_oid, "-m", "delta extra"
    ).decode().strip()
    git(dev_a, "update-ref", "refs/heads/main", c_extra)
    b_extra = tmp_bundles / "extra.bundle"
    git(dev_a, "bundle", "create", str(b_extra), f"^{prev_oid}", "refs/heads/main")
    ct_extra = subprocess.run(
        ["age", "-r", age_pub], input=b_extra.read_bytes(), capture_output=True, check=True
    ).stdout
    outer_prev = git(remote, "rev-parse", "refs/heads/vault").decode().strip()
    p2 = subprocess.Popen(
        ["git", "fast-import", "--quiet"], cwd=remote, stdin=subprocess.PIPE, stderr=subprocess.PIPE
    )
    assert p2.stdin is not None
    p2.stdin.write(
        f"commit refs/heads/vault\ncommitter Stress <s@e.com> 1700020000 +0000\ndata 6\nextra\nfrom {outer_prev}\n"
        f"M 100644 inline delta/{delta_count + 1:06d}.age\ndata {len(ct_extra)}\n".encode()
        + ct_extra
        + b"\ndone\n"
    )
    p2.stdin.close()
    assert p2.wait() == 0

    repo_b = WorkRepo.open(dev_b)
    cfg_b = Config.from_repo(repo_b)
    t_tail = time.perf_counter()
    res_tail = epull(repo_b, cfg_b, strict=True)
    tail_s = time.perf_counter() - t_tail
    assert res_tail.work_status == "fast_forwarded"
    assert (dev_b / "doc.md").read_text(encoding="utf-8") == f"version {delta_count + 1}\n"

    # 3. fsck --remote --offline
    t_fsck = time.perf_counter()
    rep = run_fsck(repo_b, cfg_b, check_local=False, check_remote=True, check_publish=False, offline=True)
    fsck_s = time.perf_counter() - t_fsck
    assert rep.remote is not None and rep.remote.replay.delta_count == delta_count + 1

    return BenchResult(
        "S05",
        True,
        f"{delta_count} deltas: gen={gen_s:.2f}s full_epull={full_epull_s:.2f}s (py_rss={full_py_rss:.1f}MiB) "
        f"tail1_epull={tail_s:.2f}s fsck_remote={fsck_s:.2f}s",
        time.perf_counter() - t0,
        {
            "gen_s": gen_s,
            "full_epull_s": full_epull_s,
            "full_rss_mib": round(full_rss_mib, 1),
            "tail1_epull_s": tail_s,
            "fsck_remote_s": fsck_s,
        },
    )


# ---------------------------------------------------------------------------
# S06: Large binary streaming boundary (256 MiB random payload, multi-.part)
# ---------------------------------------------------------------------------


def run_s06(work_root: Path, *, size_mib: int = 256) -> BenchResult:
    t0 = time.perf_counter()
    base = work_root / "s06"
    dev_a = init_repo(base / "dev_a")
    dev_b = init_repo(base / "dev_b")
    remote = init_repo(base / "vault.git", bare=True)
    ssh_key, fp = gen_ssh_key(base)
    age_key, age_pub = gen_age_key(base)
    write_config(
        dev_a,
        signing_key=ssh_key,
        trusted_fps=(fp,),
        age_identity=age_key,
        age_recipients=(age_pub,),
        remote=remote,
        chunk_size_mib=32,
    )
    write_config(
        dev_b,
        trusted_fps=(fp,),
        age_identity=age_key,
        age_recipients=(age_pub,),
        remote=remote,
        chunk_size_mib=32,
    )

    t_gen = time.perf_counter()
    total_bytes = size_mib * 1024 * 1024
    proc = subprocess.Popen(
        ["git", "fast-import", "--quiet"],
        cwd=dev_a,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert proc.stdin is not None
    proc.stdin.write(
        f"commit refs/heads/main\ncommitter Stress <s@e.com> 1700000000 +0000\ndata 6\nlarge\n"
        f"M 100644 inline big.bin\ndata {total_bytes}\n".encode()
    )
    for _ in range(size_mib // 4):
        proc.stdin.write(os.urandom(4 * 1024 * 1024))
    proc.stdin.write(b"\n\ndone\n")
    proc.stdin.close()
    assert proc.wait() == 0
    git(dev_a, "checkout", "-f", "main")
    gen_s = time.perf_counter() - t_gen
    commit_oid = git(dev_a, "rev-parse", "HEAD").decode().strip()

    repo_a = WorkRepo.open(dev_a)
    cfg_a = Config.from_repo(repo_a)
    ots = FastFakeOtsBackend(block_height=800000, confirmed=True)
    stamp(repo_a, cfg_a, ots_backend=ots)
    stamp(repo_a, cfg_a, update_only=True, ots_backend=ots)

    phases: dict[str, dict[str, float]] = {}

    w_m, py_m, rss_m, _ = run_isolated_python(
        f"from pathlib import Path; from fossils.git import WorkRepo; from fossils.merkle import merkle_from_tree; "
        f"r = WorkRepo.open(Path({str(dev_a)!r})); print(merkle_from_tree(r, '{commit_oid}^{{tree}}').root.hex())"
    )
    phases["merkle"] = {"s": round(w_m, 2), "py_mib": round(py_m, 1), "tree_mib": round(rss_m, 1)}

    w_push, py_push, rss_push, _ = run_isolated_python(
        f"from pathlib import Path; from fossils.config import Config; from fossils.git import WorkRepo; from fossils.sync import epush; "
        f"r = WorkRepo.open(Path({str(dev_a)!r})); epush(r, Config.from_repo(r), full=True)"
    )
    phases["epush_part"] = {"s": round(w_push, 2), "py_mib": round(py_push, 1), "tree_mib": round(rss_push, 1)}

    w_pull, py_pull, rss_pull, _ = run_isolated_python(
        f"from pathlib import Path; from fossils.config import Config; from fossils.git import WorkRepo; from fossils.sync import epull; "
        f"from stress_table_s import FastFakeOtsBackend; "
        f"r = WorkRepo.open(Path({str(dev_b)!r})); epull(r, Config.from_repo(r), strict=True, ots_backend=FastFakeOtsBackend())"
    )
    phases["epull_part"] = {"s": round(w_pull, 2), "py_mib": round(py_pull, 1), "tree_mib": round(rss_pull, 1)}

    exp_dir = base / "exported"
    w_exp, py_exp, rss_exp, _ = run_isolated_python(
        f"from pathlib import Path; from fossils.config import Config; from fossils.git import WorkRepo; from fossils.export import export_proof; "
        f"from stress_table_s import FastFakeOtsBackend; "
        f"r = WorkRepo.open(Path({str(dev_a)!r})); export_proof(r, Config.from_repo(r), dest=Path({str(exp_dir)!r}), version={commit_oid!r}, ots_backend=FastFakeOtsBackend())"
    )
    phases["export"] = {"s": round(w_exp, 2), "py_mib": round(py_exp, 1), "tree_mib": round(rss_exp, 1)}

    w_ver, py_ver, rss_ver, _ = run_isolated_python(
        f"from pathlib import Path; from fossils.export import verify_proof_dir; "
        f"from stress_table_s import FastFakeOtsBackend; "
        f"res = verify_proof_dir(Path({str(exp_dir / 'proof')!r}), work_dir=Path({str(exp_dir / 'work')!r}), ots_backend=FastFakeOtsBackend()); "
        f"assert res.work_verified"
    )
    phases["verify"] = {"s": round(w_ver, 2), "py_mib": round(py_ver, 1), "tree_mib": round(rss_ver, 1)}

    t_vmd = time.perf_counter()
    p_vmd = run_verify_md(exp_dir)
    assert p_vmd.returncode == 0, p_vmd.stderr.decode()
    phases["verify_md"] = {"s": round(time.perf_counter() - t_vmd, 2), "py_mib": -1.0, "tree_mib": -1.0}

    max_py_rss = max(v["py_mib"] for v in phases.values() if v["py_mib"] > 0)
    streaming_ok = max_py_rss < size_mib * 0.5
    summary = f"{size_mib}MiB random (gen={gen_s:.1f}s): " + " ".join(
        f"{k}={v['s']}s(py={v['py_mib']}MiB,sub={v['tree_mib']}MiB)" if v["py_mib"] > 0 else f"{k}={v['s']}s"
        for k, v in phases.items()
    )
    return BenchResult("S06", streaming_ok, summary, time.perf_counter() - t0, {"phases": phases, "max_py_rss_mib": max_py_rss})


# ---------------------------------------------------------------------------
# S07: High-volume OTS tree & PublicQuorumVerifier header cache stress
# ---------------------------------------------------------------------------


def run_s07(work_root: Path) -> BenchResult:
    t0 = time.perf_counter()

    def _run_cohort(n_proofs: int, n_heights: int) -> tuple[float, int]:
        heights = [800000 + h for h in range(n_heights)]
        per_h = n_proofs // n_heights
        proofs: list[tuple[bytes, bytes]] = []
        roots_by_height: dict[int, bytes] = {}
        for h in heights:
            items = [f"msg-{h}-{j}".encode() for j in range(per_h)]
            leaf_hashes = [hashlib.sha256(m).digest() for m in items]
            layers = [leaf_hashes]
            cur = leaf_hashes
            while len(cur) > 1:
                nxt = []
                for k in range(0, len(cur), 2):
                    left = cur[k]
                    right = cur[k + 1] if k + 1 < len(cur) else cur[k]
                    nxt.append(hashlib.sha256(left + right).digest())
                layers.append(nxt)
                cur = nxt
            roots_by_height[h] = cur[0]
            for idx, msg in enumerate(items):
                pos = idx
                ops: list[OtsOp] = []
                val = leaf_hashes[idx]
                for lvl in range(len(layers) - 1):
                    layer = layers[lvl]
                    if pos % 2 == 0:
                        sib = layer[pos + 1] if pos + 1 < len(layer) else layer[pos]
                        op1 = OtsOp(OP_APPEND, sib)
                    else:
                        sib = layer[pos - 1]
                        op1 = OtsOp(OP_PREPEND, sib)
                    v1 = op1.apply(val)
                    op2 = OtsOp(OP_SHA256)
                    val = op2.apply(v1)
                    ops.extend((op1, op2))
                    pos //= 2
                node = Timestamp(msg=val, attestations=[BitcoinAttestation(h)])
                for op in reversed(ops):
                    node = Timestamp(msg=b"", ops={op: node})
                root_ts = (
                    Timestamp(msg=leaf_hashes[idx], ops=node.ops)
                    if ops
                    else Timestamp(msg=leaf_hashes[idx], attestations=[BitcoinAttestation(h)])
                )
                proofs.append((msg, serialize_ots_proof(root_ts)))

        # Exercise the REAL PublicQuorumVerifier with its internal _BlockHeaderCache!
        fetch_calls = 0

        def _make_fetcher(src_name: str):
            def _fetch(height: int, _timeout: float) -> BlockHeader:
                nonlocal fetch_calls
                fetch_calls += 1
                return BlockHeader(
                    height=height,
                    block_hash=f"{height:064x}",
                    merkle_root=roots_by_height[height],
                    block_time=1700000000 + height,
                    source=src_name,
                )

            return _fetch

        verifier = PublicQuorumVerifier(
            sources=("mempool.space", "blockstream.info", "mempool.emzy.de"),
            quorum=3,
        )
        verifier._sources = (
            ("s1", _make_fetcher("s1")),
            ("s2", _make_fetcher("s2")),
            ("s3", _make_fetcher("s3")),
        )
        backend = NativeOtsBackend(verifier=verifier)
        t1 = time.perf_counter()
        for msg, ots_bytes in proofs:
            res = backend.verify_strict(msg, ots_bytes)
            assert res.block_height >= 800000
        dt = time.perf_counter() - t1
        # Expect exact 3 sources * n_heights total fetches (100% cache hit for repeated heights!)
        return dt, fetch_calls

    dt_a, fetches_a = _run_cohort(2000, 20)
    dt_b, fetches_b = _run_cohort(2000, 500)
    ok = fetches_a == 20 * 3 and fetches_b == 500 * 3
    return BenchResult(
        "S07",
        ok,
        f"2k OTS + PublicQuorumVerifier cache: cohortA(20h)={dt_a:.2f}s fetches={fetches_a}/60; "
        f"cohortB(500h)={dt_b:.2f}s fetches={fetches_b}/1500",
        time.perf_counter() - t0,
        {"dt_a": dt_a, "fetches_a": fetches_a, "dt_b": dt_b, "fetches_b": fetches_b},
    )


# ---------------------------------------------------------------------------
# S08: Deep nesting (64 levels) + long paths (>300 chars)
# ---------------------------------------------------------------------------


def run_s08(work_root: Path) -> BenchResult:
    t0 = time.perf_counter()
    base = work_root / "s08"
    repo_dir = init_repo(base / "repo")
    ssh_key, fp = gen_ssh_key(base)
    write_config(repo_dir, signing_key=ssh_key, trusted_fps=(fp,))

    deep_path = "/".join(f"lvl{i:02d}" for i in range(64)) + "/leaf_document.txt"
    long_name = "a" * 200 + ".txt"
    c1 = fast_import_files(
        repo_dir,
        [(deep_path, b"deep content\n"), (f"longdir/{long_name}", b"long filename\n")],
    )
    repo = WorkRepo.open(repo_dir)
    cfg = Config.from_repo(repo)
    ots = FastFakeOtsBackend(block_height=800000, confirmed=True)
    stamp(repo, cfg, ots_backend=ots)
    stamp(repo, cfg, update_only=True, ots_backend=ots)

    exp_dir = base / "exported"
    exp = export_proof(repo, cfg, dest=exp_dir, version=c1, ots_backend=ots)
    assert exp.file_count == 2
    ver = verify_proof_dir(exp_dir / "proof", work_dir=exp_dir / "work", ots_backend=ots)
    assert ver.work_verified and ver.verified_files == 2
    p = run_verify_md(exp_dir)
    assert p.returncode == 0, p.stderr.decode()

    return BenchResult(
        "S08",
        True,
        f"64-level path ({len(deep_path)} chars) + 204-char name: export + verify + VERIFY.md passed",
        time.perf_counter() - t0,
        {"deep_path_len": len(deep_path)},
    )


# ---------------------------------------------------------------------------
# S09: 500 mixed pending backlog (450 healthy + 50 varied corruptions)
# ---------------------------------------------------------------------------


def run_s09(work_root: Path) -> BenchResult:
    t0 = time.perf_counter()
    base = work_root / "s09"
    repo_dir = init_repo(base / "repo")
    ssh_key, fp = gen_ssh_key(base)
    write_config(repo_dir, signing_key=ssh_key, trusted_fps=(fp,))
    c1 = fast_import_files(repo_dir, [("chapter.md", b"hello\n")])

    repo = WorkRepo.open(repo_dir)
    cfg = Config.from_repo(repo)
    digest_bytes = merkle_from_tree(repo, f"{c1}^{{tree}}").root
    d_wire = format_merkle_v1(digest_bytes)
    pub_bytes = derive_public_key(ssh_key)
    sig_bytes = sign_digest(d_wire, ssh_key)
    signed_bytes = d_wire + sig_bytes

    ots = FastFakeOtsBackend(block_height=800000, confirmed=True)
    pending_root = repo_dir / ".git" / "fossils" / "pending"
    pending_root.mkdir(parents=True, exist_ok=True)

    for i in range(450):
        req_id = f"healthy-{i:04d}"
        pdir = pending_root / req_id
        pdir.mkdir()
        (pdir / "meta.json").write_text(
            json.dumps({"request_id": req_id, "commit_oid": c1, "digest_hex": digest_bytes.hex()}),
            encoding="utf-8",
        )
        (pdir / "digest.merkle-v1").write_bytes(d_wire)
        (pdir / "author.pub").write_bytes(pub_bytes)
        (pdir / "work.sig").write_bytes(sig_bytes)
        (pdir / "signed.ots").write_bytes(ots.stamp(signed_bytes))

    for i in range(50):
        req_id = f"corrupt-{i:04d}"
        pdir = pending_root / req_id
        pdir.mkdir()
        kind = i % 5
        if kind == 0:
            (pdir / "meta.json").write_bytes(b"{broken")
            for fn in ("digest.merkle-v1", "author.pub", "work.sig", "signed.ots"):
                (pdir / fn).write_bytes(b"")
        elif kind == 1:
            (pdir / "meta.json").write_text(
                json.dumps({"request_id": req_id, "commit_oid": c1, "digest_hex": digest_bytes.hex()}),
                encoding="utf-8",
            )
            (pdir / "digest.merkle-v1").write_bytes(d_wire)
            (pdir / "author.pub").write_bytes(pub_bytes)
            (pdir / "work.sig").write_bytes(sig_bytes)
        elif kind == 2:
            (pdir / "meta.json").write_text(
                json.dumps({"request_id": req_id, "commit_oid": c1, "digest_hex": digest_bytes.hex()}),
                encoding="utf-8",
            )
            (pdir / "digest.merkle-v1").write_bytes(d_wire)
            (pdir / "author.pub").write_bytes(pub_bytes)
            (pdir / "work.sig").write_bytes(sig_bytes)
            (pdir / "signed.ots").write_bytes(b"\x00OpenTimestamps\x00trunc")
        elif kind == 3:
            # mismatched meta.json digest_hex
            (pdir / "meta.json").write_text(
                json.dumps({"request_id": req_id, "commit_oid": c1, "digest_hex": "0" * 64}),
                encoding="utf-8",
            )
            (pdir / "digest.merkle-v1").write_bytes(d_wire)
            (pdir / "author.pub").write_bytes(pub_bytes)
            (pdir / "work.sig").write_bytes(sig_bytes)
            (pdir / "signed.ots").write_bytes(ots.stamp(signed_bytes))
        else:
            (pdir / "nested_dir").mkdir()

    ts = time.perf_counter()
    st = collect_status(repo_dir)
    status_s = time.perf_counter() - ts
    assert len(st.pending_items) == 500
    unreadable_in_status = sum(1 for p in st.pending_items if p.unreadable)

    tu = time.perf_counter()
    upd = stamp(repo, cfg, update_only=True, ots_backend=ots)
    update_s = time.perf_counter() - tu

    ok = len(upd.admitted) == 450 and len(upd.upgrade_errors) == 50
    return BenchResult(
        "S09",
        ok,
        f"500 pending (450 ok + 50 corrupt): status={status_s:.2f}s (unreadable={unreadable_in_status}) "
        f"update={update_s:.2f}s (admitted={len(upd.admitted)}, errors={len(upd.upgrade_errors)})",
        time.perf_counter() - t0,
        {
            "status_s": status_s,
            "update_s": update_s,
            "admitted": len(upd.admitted),
            "errors": len(upd.upgrade_errors),
            "unreadable_in_status": unreadable_in_status,
        },
    )


# ---------------------------------------------------------------------------
# S10: Selective disclosure extremes on 10k-file tree (1 file vs 5,000 files)
# ---------------------------------------------------------------------------


def run_s10(work_root: Path, s01_info: dict[str, object]) -> BenchResult:
    t0 = time.perf_counter()
    repo_dir = Path(str(s01_info["repo_dir"]))
    commit_oid = str(s01_info["commit_oid"])
    repo = WorkRepo.open(repo_dir)
    cfg = Config.from_repo(repo)
    ots = FastFakeOtsBackend(block_height=800000, confirmed=True)
    base = work_root / "s10"

    d1 = base / "only_1"
    t1 = time.perf_counter()
    export_proof(
        repo,
        cfg,
        dest=d1,
        version=commit_oid,
        only=("dir_05/sub_00/笔记_05000.txt",),
        ots_backend=ots,
    )
    exp1_s = time.perf_counter() - t1
    inc1_bytes = (d1 / "proof" / "inclusion.json").stat().st_size
    ver1 = verify_proof_dir(d1 / "proof", work_dir=d1 / "work", ots_backend=ots)
    assert ver1.work_verified and ver1.verified_files == 1
    assert run_verify_md(d1).returncode == 0

    d5k = base / "only_5000"
    t5 = time.perf_counter()
    res5 = export_proof(
        repo,
        cfg,
        dest=d5k,
        version=commit_oid,
        only=("dir_00", "dir_01", "dir_02", "dir_03", "dir_04"),
        ots_backend=ots,
    )
    exp5_s = time.perf_counter() - t5
    inc5_bytes = (d5k / "proof" / "inclusion.json").stat().st_size
    assert res5.file_count == 5000

    tv5 = time.perf_counter()
    ver5 = verify_proof_dir(d5k / "proof", work_dir=d5k / "work", ots_backend=ots)
    ver5_s = time.perf_counter() - tv5
    assert ver5.work_verified and ver5.verified_files == 5000

    tvmd5 = time.perf_counter()
    assert run_verify_md(d5k).returncode == 0
    vmd5_s = time.perf_counter() - tvmd5

    return BenchResult(
        "S10",
        True,
        f"10k tree selective: only_1(exp={exp1_s:.2f}s, inc={inc1_bytes}B) | "
        f"only_5000(exp={exp5_s:.2f}s, inc={inc5_bytes/1024:.1f}KiB, verify={ver5_s:.2f}s, verify_md={vmd5_s:.2f}s)",
        time.perf_counter() - t0,
        {"inc1_bytes": inc1_bytes, "inc5_bytes": inc5_bytes},
    )


# ---------------------------------------------------------------------------
# S11: Strict open-FD ceiling (RLIMIT_NOFILE = 128)
# ---------------------------------------------------------------------------


def run_s11(work_root: Path) -> BenchResult:
    t0 = time.perf_counter()
    base = work_root / "s11"
    repo_dir = init_repo(base / "repo")
    dev_b = init_repo(base / "dev_b")
    remote = init_repo(base / "vault.git", bare=True)
    ssh_key, fp = gen_ssh_key(base)
    age_key, age_pub = gen_age_key(base)
    write_config(
        repo_dir,
        signing_key=ssh_key,
        trusted_fps=(fp,),
        age_identity=age_key,
        age_recipients=(age_pub,),
        remote=remote,
    )
    write_config(
        dev_b,
        trusted_fps=(fp,),
        age_identity=age_key,
        age_recipients=(age_pub,),
        remote=remote,
    )

    files_2k = [(f"d{i//100:02d}/f{i:04d}.txt", f"x{i}\n".encode()) for i in range(2000)]
    c1 = fast_import_files(repo_dir, files_2k)
    git(repo_dir, "checkout", "-f", "main")
    repo = WorkRepo.open(repo_dir)
    cfg = Config.from_repo(repo)
    ots = FastFakeOtsBackend(block_height=800000, confirmed=True)
    stamp(repo, cfg, ots_backend=ots)
    stamp(repo, cfg, update_only=True, ots_backend=ots)
    epush(repo, cfg, full=True)

    code = f"""
import resource
from pathlib import Path
soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
resource.setrlimit(resource.RLIMIT_NOFILE, (128, hard))
from stress_table_s import FastFakeOtsBackend
from fossils.config import Config
from fossils.export import export_proof, verify_proof_dir
from fossils.fsck import run_fsck
from fossils.git import WorkRepo
from fossils.merkle import merkle_from_tree
from fossils.sync import epull

ots = FastFakeOtsBackend()
ra = WorkRepo.open(Path({str(repo_dir)!r}))
ca = Config.from_repo(ra)
merkle_from_tree(ra, "{c1}^{{tree}}")
exp_dir = Path({str(base / 'exported')!r})
export_proof(ra, ca, dest=exp_dir, version="{c1}", ots_backend=ots)
ver = verify_proof_dir(exp_dir / "proof", work_dir=exp_dir / "work", ots_backend=ots)
assert ver.work_verified and ver.verified_files == 2000

rb = WorkRepo.open(Path({str(dev_b)!r}))
cb = Config.from_repo(rb)
epull(rb, cb, strict=True, ots_backend=ots)
run_fsck(rb, cb, check_local=True, check_remote=True, check_publish=False, offline=True)
print("OK_NOFILE_128")
"""
    w, py_rss, rss, out = run_isolated_python(code)
    assert out == "OK_NOFILE_128"
    return BenchResult(
        "S11",
        True,
        f"RLIMIT_NOFILE=128 (2k files + export + verify + epull + fsck): {w:.2f}s py_rss={py_rss:.1f}MiB",
        time.perf_counter() - t0,
        {"wall_s": w, "py_rss_mib": py_rss},
    )


# ---------------------------------------------------------------------------
# S12: High-frequency real SIGKILL chaos loop (TX-1 .. TX-6)
# ---------------------------------------------------------------------------


def run_s12(work_root: Path, *, rounds: int = 50) -> BenchResult:
    """Kill real `fossils` subprocesses mid-flight with SIGKILL and verify zero corruption + convergence."""
    t0 = time.perf_counter()
    base = work_root / "s12"
    base.mkdir(parents=True, exist_ok=True)
    ssh_key, fp = gen_ssh_key(base)
    age_key, age_pub = gen_age_key(base)
    rng = random.Random(42)
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT / "src")

    shim_dir = base / "bin"
    shim_dir.mkdir()
    ots_shim = shim_dir / "ots"
    ots_shim.write_text(
        f"""#!{sys.executable}
import hashlib, sys
from pathlib import Path
sys.path.insert(0, {str(REPO_ROOT / 'src')!r})
from fossils.ots.wire import OP_APPEND, OP_SHA256, OtsOp, PendingAttestation, Timestamp, serialize_ots_proof

cmd = sys.argv[1]
if cmd == "stamp":
    target = Path(sys.argv[-1])
    data = target.read_bytes()
    root_msg = hashlib.sha256(data).digest()
    op1 = OtsOp(OP_APPEND, b"shim")
    op2 = OtsOp(OP_SHA256)
    s1 = op1.apply(root_msg)
    leaf = Timestamp(msg=op2.apply(s1), attestations=[PendingAttestation("https://alice.btc.calendar.opentimestamps.org")])
    root = Timestamp(msg=root_msg, ops={{op1: Timestamp(msg=s1, ops={{op2: leaf}})}})
    Path(str(target) + ".ots").write_bytes(serialize_ots_proof(root))
    sys.exit(0)
sys.exit(1)
""",
        encoding="utf-8",
    )
    ots_shim.chmod(0o755)
    env["PATH"] = f"{shim_dir}:{env.get('PATH', '')}"

    stats: dict[str, dict[str, int]] = {}
    failures: list[str] = []

    def _run_cli(cwd: Path, cli_args: list[str]) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(
            [sys.executable, "-m", "fossils", *cli_args],
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
        )

    def _chaos_loop(label: str, setup_fn, cmd_fn, verify_and_recover_fn) -> None:
        killed_mid = 0
        finished_before = 0
        ctx = setup_fn()
        t_b = time.perf_counter()
        p0 = _run_cli(ctx["cwd"], cmd_fn(ctx, 0))
        t_base = max(0.015, time.perf_counter() - t_b)
        assert p0.returncode == 0, f"{label} baseline failed: {p0.stderr.decode()}"

        for r in range(1, rounds + 1):
            cli_args = cmd_fn(ctx, r)
            delay = rng.uniform(0.05 * t_base, 0.90 * t_base)
            proc = subprocess.Popen(
                [sys.executable, "-m", "fossils", *cli_args],
                cwd=ctx["cwd"],
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            time.sleep(delay)
            if proc.poll() is None:
                try:
                    os.kill(proc.pid, signal.SIGKILL)
                    killed_mid += 1
                except ProcessLookupError:
                    finished_before += 1
            else:
                finished_before += 1
            proc.wait()

            ok, err_msg = verify_and_recover_fn(ctx, r)
            if not ok:
                failures.append(f"{label}[round={r}]: {err_msg}")
                break

        stats[label] = {"rounds": rounds, "killed_mid": killed_mid, "finished_before": finished_before}

    # 1. SIGKILL during `epush` (TX-4)
    def _setup_epush():
        d = base / "chaos_epush"
        repo_d = init_repo(d / "repo")
        rem_d = init_repo(d / "vault.git", bare=True)
        write_config(repo_d, age_identity=age_key, age_recipients=(age_pub,), remote=rem_d)
        fast_import_files(repo_d, [(f"f{i}.txt", os.urandom(4096)) for i in range(50)])
        git(repo_d, "checkout", "-f", "main")
        return {"cwd": repo_d, "rem": rem_d}

    def _cmd_epush(ctx, r):
        (ctx["cwd"] / "counter.txt").write_text(f"round-{r}\n", encoding="utf-8")
        git(ctx["cwd"], "add", "counter.txt")
        git(ctx["cwd"], "commit", "-q", "-m", f"r{r}")
        return ["epush"] if r > 0 else ["epush", "--full"]

    def _recover_epush(ctx, r):
        p_fsck = _run_cli(ctx["cwd"], ["fsck", "--local", "--offline"])
        if p_fsck.returncode != 0:
            return False, f"local fsck failed: {p_fsck.stderr.decode()}"
        p_push = _run_cli(ctx["cwd"], ["epush"])
        if p_push.returncode == 4:
            p_pull = _run_cli(ctx["cwd"], ["epull", "--strict"])
            if p_pull.returncode != 0:
                return False, f"epull recovery failed ({p_pull.returncode}): {p_pull.stderr.decode()}"
            p_push = _run_cli(ctx["cwd"], ["epush"])
        if p_push.returncode != 0:
            return False, f"epush convergence failed ({p_push.returncode}): {p_push.stderr.decode()}"
        return True, ""

    # 2. SIGKILL during `epull --strict` (TX-3 + TX-5)
    def _setup_epull():
        d = base / "chaos_epull"
        dev_a = init_repo(d / "dev_a")
        dev_b = init_repo(d / "dev_b")
        rem_d = init_repo(d / "vault.git", bare=True)
        write_config(dev_a, age_identity=age_key, age_recipients=(age_pub,), remote=rem_d)
        write_config(dev_b, age_identity=age_key, age_recipients=(age_pub,), remote=rem_d)
        fast_import_files(dev_a, [(f"f{i}.txt", os.urandom(4096)) for i in range(60)])
        git(dev_a, "checkout", "-f", "main")
        assert _run_cli(dev_a, ["epush", "--full"]).returncode == 0
        return {"cwd": dev_b, "dev_a": dev_a, "rem": rem_d}

    def _cmd_epull(ctx, r):
        if r > 0:
            (ctx["dev_a"] / "step.txt").write_text(f"step-{r}\n", encoding="utf-8")
            git(ctx["dev_a"], "add", "step.txt")
            git(ctx["dev_a"], "commit", "-q", "-m", f"s{r}")
            assert _run_cli(ctx["dev_a"], ["epush"]).returncode == 0
        return ["epull", "--strict"]

    def _recover_epull(ctx, r):
        p_fsck = _run_cli(ctx["cwd"], ["fsck", "--local", "--offline"])
        if p_fsck.returncode != 0:
            return False, f"local fsck failed: {p_fsck.stderr.decode()}"
        p_pull = _run_cli(ctx["cwd"], ["epull", "--strict"])
        if p_pull.returncode != 0:
            return False, f"epull retry failed ({p_pull.returncode}): {p_pull.stderr.decode()}"
        if (ctx["cwd"] / "step.txt").read_text(encoding="utf-8") != f"step-{r}\n":
            return False, "worktree content mismatch after convergence"
        return True, ""

    # 3. SIGKILL during `export` into fresh/empty target dir (TX-6)
    def _setup_export():
        d = base / "chaos_export"
        repo_d = init_repo(d / "repo")
        write_config(repo_d, signing_key=ssh_key, trusted_fps=(fp,))
        fast_import_files(repo_d, [(f"doc_{i:03d}.txt", os.urandom(8192)) for i in range(150)])
        git(repo_d, "checkout", "-f", "main")
        repo = WorkRepo.open(repo_d)
        cfg = Config.from_repo(repo)
        ots = FastFakeOtsBackend(block_height=800000, confirmed=True)
        stamp(repo, cfg, ots_backend=ots)
        stamp(repo, cfg, update_only=True, ots_backend=ots)
        c_exp = git(repo_d, "rev-parse", "HEAD").decode().strip()
        return {"cwd": repo_d, "out_root": d / "exports", "ver": c_exp, "ots": ots}

    def _cmd_export(ctx, r):
        dest = ctx["out_root"] / f"run_{r}"
        ctx["last_dest"] = dest
        return ["export", ctx["ver"], str(dest)]

    def _recover_export(ctx, r):
        # TX-6 invariant: after SIGKILL, `dest` must either NOT exist (or be empty), OR be 100% complete & valid!
        # Never a half-populated bogus directory!
        dest = ctx["last_dest"]
        if dest.exists() and any(dest.iterdir()):
            try:
                ver = verify_proof_dir(dest / "proof", work_dir=dest / "work", ots_backend=ctx["ots"])
                if not (ver.work_verified and ver.verified_files == 150):
                    return False, "TX-6 VIOLATION: half-written export dir left at final dest!"
            except Exception as exc:
                return False, f"TX-6 VIOLATION: corrupt partial export dir at final dest: {exc}"
        else:
            # Must be cleanly retryable into the same target path
            p_exp = _run_cli(ctx["cwd"], ["export", ctx["ver"], str(dest)])
            if p_exp.returncode != 0:
                return False, f"export retry failed ({p_exp.returncode}): {p_exp.stderr.decode()}"
            ver = verify_proof_dir(dest / "proof", work_dir=dest / "work", ots_backend=ctx["ots"])
            if not (ver.work_verified and ver.verified_files == 150):
                return False, "export retry output failed verification"
        shutil.rmtree(dest, ignore_errors=True)
        return True, ""

    # 4. SIGKILL during `stamp` (TX-1)
    def _setup_stamp():
        d = base / "chaos_stamp"
        repo_d = init_repo(d / "repo")
        write_config(repo_d, signing_key=ssh_key, trusted_fps=(fp,))
        cfg_p = repo_d / ".git" / "fossils" / "config.toml"
        cfg_p.write_text(cfg_p.read_text(encoding="utf-8") + '\n[ots]\nbackend = "cli"\n', encoding="utf-8")
        fast_import_files(repo_d, [(f"p_{i:03d}.txt", os.urandom(4096)) for i in range(80)])
        git(repo_d, "checkout", "-f", "main")
        return {"cwd": repo_d}

    def _cmd_stamp(ctx, r):
        return ["stamp"]

    def _recover_stamp(ctx, r):
        p_fsck = _run_cli(ctx["cwd"], ["fsck", "--local", "--offline"])
        if p_fsck.returncode != 0:
            return False, f"TX-1 VIOLATION: fsck failed after stamp SIGKILL: {p_fsck.stderr.decode()}"
        return True, ""

    _chaos_loop("epush", _setup_epush, _cmd_epush, _recover_epush)
    _chaos_loop("epull", _setup_epull, _cmd_epull, _recover_epull)
    _chaos_loop("export", _setup_export, _cmd_export, _recover_export)
    _chaos_loop("stamp", _setup_stamp, _cmd_stamp, _recover_stamp)

    ok = len(failures) == 0
    parts = [f"{k}(mid={v['killed_mid']}/{v['rounds']})" for k, v in stats.items()]
    summary = ("SIGKILL chaos: " + ", ".join(parts)) + ("" if ok else f" | FAILURES: {failures}")
    return BenchResult("S12", ok, summary, time.perf_counter() - t0, {"stats": stats, "failures": failures})


# ---------------------------------------------------------------------------
# Main runner
# ---------------------------------------------------------------------------


def main() -> int:
    parser = argparse.ArgumentParser(description="Fossils Table S numerical stress & SIGKILL chaos suite")
    parser.add_argument("--only", nargs="*", help="Subset of cases (e.g. S01 S03 S12)")
    parser.add_argument("--workdir", type=Path, default=None, help="Base dir for temp repos (default: OS temp dir / /tmp)")
    parser.add_argument("--keep", action="store_true", help="Keep temporary workspace after run")
    parser.add_argument("--s05-deltas", type=int, default=1000)
    parser.add_argument("--s06-mib", type=int, default=256)
    parser.add_argument("--s12-rounds", type=int, default=50)
    args = parser.parse_args()

    selected = set(args.only) if args.only else {f"S{i:02d}" for i in range(1, 13)}
    base_tmp = str(args.workdir) if args.workdir else tempfile.gettempdir()
    work_root = Path(tempfile.mkdtemp(prefix="fossils-stress-", dir=base_tmp))
    print(f"=== Fossils Table S Stress Harness (workspace: {work_root}) ===", flush=True)
    results: list[BenchResult] = []
    s01_info: dict[str, object] | None = None

    try:
        if "S01" in selected or "S02" in selected or "S10" in selected:
            res_12 = run_s01_s02(work_root, include_s02=("S02" in selected))
            for r in res_12:
                if r.case_id == "S01":
                    s01_info = r.details
                if r.case_id in selected:
                    results.append(r)
                    print(f"[{'PASS' if r.passed else 'FAIL'}] {r.case_id} ({r.wall_s:.2f}s): {r.summary}", flush=True)

        runners = [
            ("S03", lambda: run_s03(work_root)),
            ("S04", lambda: run_s04(work_root)),
            ("S05", lambda: run_s05(work_root, delta_count=args.s05_deltas)),
            ("S06", lambda: run_s06(work_root, size_mib=args.s06_mib)),
            ("S07", lambda: run_s07(work_root)),
            ("S08", lambda: run_s08(work_root)),
            ("S09", lambda: run_s09(work_root)),
            ("S10", lambda: run_s10(work_root, s01_info or {})),
            ("S11", lambda: run_s11(work_root)),
            ("S12", lambda: run_s12(work_root, rounds=args.s12_rounds)),
        ]
        for cid, fn in runners:
            if cid not in selected:
                continue
            try:
                r = fn()
            except Exception as exc:
                import traceback

                r = BenchResult(cid, False, f"EXCEPTION: {exc}\n{traceback.format_exc()}", 0.0, {})
            results.append(r)
            print(f"[{'PASS' if r.passed else 'FAIL'}] {r.case_id} ({r.wall_s:.2f}s): {r.summary}", flush=True)
    finally:
        if not args.keep:
            shutil.rmtree(work_root, ignore_errors=True)

    print("\n=== Summary ===", flush=True)
    passed = sum(1 for r in results if r.passed)
    print(f"Passed: {passed}/{len(results)}")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
