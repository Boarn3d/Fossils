"""Static documentation templates distributed alongside proofs."""

from __future__ import annotations

PUBLISH_README_MD = """\
# Fossils Public Proofs (`fossils-v2`)

This branch stores standalone cryptographic existence proofs generated in the
`fossils-v2` format. It contains only public proofs and verification instructions —
no private work snapshots, filenames, commit histories, or encryption keys.

## Directory Layout

```text
.gitattributes                            Disables Git line-ending conversion (* -text)
README.md                                 This guide
VERIFY.md                                 Independent verification instructions
proofs/merkle-v1/<M>/<proof-id>/
├── digest.merkle-v1                      Merkle root (RFC 6962 variant): merkle-v1:<base64>\\n
├── author.pub                            Normalized OpenSSH Ed25519 public key
├── work.sig                              Detached OpenSSH signature (namespace fossils-v2)
└── signed.ots                            Complete OpenTimestamps Bitcoin proof
```

## Locating a Proof

Each proof directory is keyed by `<M>`, the 64-character lowercase hexadecimal
encoding of the 32-byte `merkle-v1` Merkle Tree root of the work snapshot. A
single `<M>` may contain one or more independent `<proof-id>` subdirectories.

See [`VERIFY.md`](./VERIFY.md) to verify a proof and match it against either a
complete snapshot or selectively disclosed files using only standard tools
(`python3`, `ssh-keygen`, and `ots`).
"""

VERIFY_MD = """\
# Independent Verification Guide (`fossils-v2`)

This document specifies how to verify a Fossils proof and (optionally) either a
full snapshot directory or selectively disclosed files using standard tools only
— without installing Fossils or accessing Git.

> **Snapshot-only commitment:** A proof binds strictly to the exact relative
> file paths and raw bytes of the stamped snapshot—not to `fossils export`, Git
> history, or any archive format. Any backup that faithfully reproduces those
> paths and bytes works with `proof/` for full verification and selective
> disclosure. Operating systems, sync services, and archive utilities may
> silently add, rename, or alter files; if you store this snapshot in a backup,
> test verifying a restored copy to confirm its fidelity, and keep `proof/`
> outside the committed file tree.

## 1. Signed Bytes & Merkle Tree Specification (`merkle-v1:`)

A work snapshot is committed with a deterministic, unsalted binary Merkle Tree
variant based on RFC 6962 (using a domain-separated empty root `SHA256(0x02)`
instead of RFC 6962 Section 2.1's `SHA256("")`) over its regular files:

- Read raw bytes of every regular file (no CRLF conversion, no Unicode normalization).
- Ignore empty directories, file permissions, and timestamps.
- Relative paths use `/` separators (no leading `/`), sorted by UTF-8 bytes ascending.
- Disallowed paths: control characters, backslashes (`\\`), Windows-forbidden
  characters (`< > : " | ? *`), trailing spaces or periods in path segments,
  Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`,
  `LPT1`–`LPT9`, with or without extensions), symlinks, submodules, Git LFS v1
  pointers, `.git` components, non-UTF-8 paths, and case-folding path collisions.

Domain-separated SHA-256 hashes prevent second-preimage attacks:

```text
EmptyRoot         = SHA256(0x02)                                     # 0 files (domain-separated variant)
Leaf(path, bytes) = SHA256(0x00 || SHA256(bytes) || UTF8(path))      # 32-byte file hash + path
Node(L, R)        = SHA256(0x01 || L || R)                           # 32-byte L + 32-byte R

MTH(leaves[0..n]):
  n == 0 -> EmptyRoot
  n == 1 -> leaves[0]
  n >= 2 -> let k = largest power of 2 strictly less than n
            Node(MTH(leaves[0..k]), MTH(leaves[k..n]))

raw_root = MTH(sorted_leaves)                                        # 32 bytes
M        = lowercase_hex(raw_root)                                   # 64 lowercase hex chars
D        = ASCII("merkle-v1:") || ASCII(base64(raw_root)) || LF      # 55 bytes
S        = OpenSSH-Sign(namespace="fossils-v2", message=D)
signed   = D || S
```

- `proof/digest.merkle-v1` contains `D` (55 bytes).
- `proof/author.pub` contains normalized `ssh-ed25519 <base64>\\n` (no comments).
- `proof/work.sig` contains the detached OpenSSH Ed25519 signature `S`.
- `proof/signed.ots` contains the complete OpenTimestamps proof for `D || S`.
- `proof/inclusion.json` (present only for selective disclosure) lists `tree_size`
  and each disclosed file's `path`, `index`, and bottom-up sibling `audit_path`.
- `proof-id`:

```text
frame(b) = ASCII(len(b)) || NUL || b
P        = ASCII("fossils-proof-v2") || LF || frame(D) || frame(author.pub)
           || frame(S) || frame(signed.ots)
proof-id = lowercase_hex(SHA256(P))
```

## 2. Verify the Proof Only (Digest, Signature, and Bitcoin Timestamp)

Requires Python 3, OpenSSH (`ssh-keygen`), and the official OpenTimestamps client
(`ots`) connected to a trusted Bitcoin node.

```sh
set -e
python3 - <<'PYTHON'
import base64, re
from pathlib import Path

d = Path("proof/digest.merkle-v1").read_bytes()
k = Path("proof/author.pub").read_bytes()
if not re.fullmatch(rb"merkle-v1:[A-Za-z0-9+/]{43}=\\n", d):
    if b"\\r\\n" in d:
        raise ValueError("invalid digest format: CRLF line endings detected (re-clone with git clone -c core.autocrlf=false)")
    raise ValueError("invalid digest format")
raw = base64.b64decode(d[10:-1], validate=True)
if len(raw) != 32 or base64.b64encode(raw) != d[10:-1]:
    raise ValueError("invalid digest length or non-canonical base64")
if not re.fullmatch(rb"ssh-ed25519 [A-Za-z0-9+/]+=*\\n", k):
    raise ValueError("invalid public key format")
PYTHON

ssh-keygen -lf proof/author.pub
# Verify the author public key fingerprint through an independent channel.
printf 'writer %s\\n' "$(cat proof/author.pub)" > allowed_signers
ssh-keygen -Y verify -f allowed_signers -I writer -n fossils-v2 \\
  -s proof/work.sig < proof/digest.merkle-v1
cat proof/digest.merkle-v1 proof/work.sig > signed
cp proof/signed.ots signed.ots
ots verify signed.ots
```

## 3. Verify the Snapshot Contents (`work/`)

Place the snapshot files in `work/` alongside `proof/`. On Windows, if cloning a
public Git repository, use `git clone -c core.autocrlf=false` to preserve line endings.

The script below automatically verifies **either** a full snapshot (when
`proof/inclusion.json` is absent) **or** selectively disclosed file(s) (when
`proof/inclusion.json` is present):

```sh
python3 - <<'PYTHON'
import base64
import hashlib
import json
import os
import re
import stat
from pathlib import Path

HEX64_RE = re.compile(r"\\A[0-9a-f]{64}\\Z")
DIGEST_RE = re.compile(rb"\\Amerkle-v1:[A-Za-z0-9+/]{43}=\\n\\Z")
LFS_OID_RE = re.compile(rb"\\Aoid sha256:[0-9a-f]{64}\\Z")
LFS_SIZE_RE = re.compile(rb"\\Asize [0-9]+\\Z")
LFS_EXT_RE = re.compile(rb"\\Aext-[0-9]+-[a-z0-9.-]+ [^\\r\\n]+\\Z")
WIN_BAD = frozenset('<>:"|?*')
WIN_RES = frozenset(
    {"con", "prn", "aux", "nul"}
    | {f"com{i}" for i in range(1, 10)}
    | {f"lpt{i}" for i in range(1, 10)}
)

def validate_path(raw: bytes, seen: dict[str, str]) -> bytes:
    if not raw or any(b < 0x20 or b == 0x7F for b in raw):
        raise ValueError(f"invalid path bytes: {raw!r}")
    text = raw.decode("utf-8", errors="strict")
    if "\\\\" in text or text.startswith("/") or text.endswith("/"):
        raise ValueError(f"invalid path: {text!r}")
    segs = text.split("/")
    for s in segs:
        if s in ("", ".", "..") or s.casefold() == ".git":
            raise ValueError(f"invalid path segment: {text!r}")
        if any(c in WIN_BAD for c in s) or s.endswith((" ", ".")):
            raise ValueError(f"disallowed path character: {text!r}")
        if s.split(".", 1)[0].rstrip(" ").casefold() in WIN_RES:
            raise ValueError(f"reserved path name: {text!r}")
    parts = [s.casefold() for s in segs]
    folded = "/".join(parts)
    prefixes = [("/".join(parts[:i]), "/".join(segs[:i])) for i in range(1, len(parts))]
    if folded in seen or f"{folded}/" in seen:
        raise ValueError(f"case-folding path collision: {text!r}")
    for fp, rp in prefixes:
        if fp in seen or (f"{fp}/" in seen and seen[f"{fp}/"] != rp):
            raise ValueError(f"case-folding path collision: {text!r}")
    seen[folded] = text
    for fp, rp in prefixes:
        seen[f"{fp}/"] = rp
    return raw

def is_lfs_pointer(data: bytes) -> bool:
    if len(data) > 1024 or not data.startswith(b"version https://git-lfs.github.com/spec/v1\\n"):
        return False
    lines = data.splitlines()
    if len(lines) < 3 or lines[0] != b"version https://git-lfs.github.com/spec/v1":
        return False
    has_oid = has_size = False
    for line in lines[1:]:
        if LFS_OID_RE.fullmatch(line):
            if has_oid:
                return False
            has_oid = True
        elif LFS_SIZE_RE.fullmatch(line):
            if has_size:
                return False
            has_size = True
        elif not LFS_EXT_RE.fullmatch(line):
            return False
    return has_oid and has_size

def read_regular_bounded(path: Path, max_bytes: int) -> bytes:
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
        raise ValueError(f"invalid or oversized regular file: {path}")
    data = path.read_bytes()
    if len(data) > max_bytes:
        raise ValueError(f"oversized file: {path}")
    return data

def file_sha256(path: Path) -> bytes:
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError(f"non-regular file: {path}")
    h = hashlib.sha256()
    small = bytearray()
    with path.open("rb") as f:
        while chunk := f.read(65536):
            if len(small) <= 1024:
                small.extend(chunk[: 1025 - len(small)])
            h.update(chunk)
    if len(small) <= 1024 and is_lfs_pointer(bytes(small)):
        raise ValueError(f"Git LFS pointer not allowed: {path}")
    return h.digest()

def leaf_hash(rel_bytes: bytes, content_sha256: bytes) -> bytes:
    return hashlib.sha256(b"\\x00" + content_sha256 + rel_bytes).digest()

def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\\x01" + left + right).digest()

def mth(leaves: list[bytes]) -> bytes:
    n = len(leaves)
    if n == 0:
        return hashlib.sha256(b"\\x02").digest()
    if n == 1:
        return leaves[0]
    k = 1 << ((n - 1).bit_length() - 1)
    return node_hash(mth(leaves[:k]), mth(leaves[k:]))

def verify_inclusion(leaf: bytes, idx: int, size: int, audit: list[bytes]) -> bytes:
    if size <= 0 or not (0 <= idx < size):
        raise ValueError("invalid leaf index or tree_size")
    sides = []
    lo, hi = 0, size
    while hi - lo > 1:
        k = 1 << ((hi - lo - 1).bit_length() - 1)
        if idx < lo + k:
            sides.append("R")
            hi = lo + k
        else:
            sides.append("L")
            lo = lo + k
    if len(audit) != len(sides):
        raise ValueError("audit_path length mismatch")
    acc = leaf
    for sibling, side in zip(audit, reversed(sides)):
        acc = node_hash(acc, sibling) if side == "R" else node_hash(sibling, acc)
    return acc

root_dir = Path("work")
if not root_dir.is_dir() or root_dir.is_symlink():
    raise ValueError("expected work directory")

files = {}
seen_work: dict[str, str] = {}
pending = [root_dir]
while pending:
    for path in pending.pop().iterdir():
        st = path.lstat()
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"symlink not allowed: {path}")
        if stat.S_ISDIR(st.st_mode):
            pending.append(path)
        elif stat.S_ISREG(st.st_mode):
            rel = validate_path(os.fsencode(path.relative_to(root_dir).as_posix()), seen_work)
            files[rel] = path
        else:
            raise ValueError(f"unsupported file type: {path}")

expected_digest = read_regular_bounded(Path("proof/digest.merkle-v1"), 128)
if not DIGEST_RE.fullmatch(expected_digest):
    if b"\\r\\n" in expected_digest:
        raise ValueError("invalid digest.merkle-v1 format: CRLF line endings detected (re-clone with git clone -c core.autocrlf=false)")
    raise ValueError("invalid digest.merkle-v1 format")
expected_root = base64.b64decode(expected_digest[10:-1], validate=True)
if len(expected_root) != 32 or base64.b64encode(expected_root) != expected_digest[10:-1]:
    raise ValueError("invalid digest length or non-canonical base64")

inc_path = Path("proof/inclusion.json")
if inc_path.exists() or inc_path.is_symlink():
    inc = json.loads(read_regular_bounded(inc_path, 16 * 1024 * 1024).decode("utf-8"))
    if not isinstance(inc, dict) or set(inc) != {"format", "digest", "tree_size", "files"}:
        raise ValueError("invalid inclusion.json structure")
    if inc["format"] != "fossils-inclusion-v2":
        raise ValueError("unsupported inclusion format")
    if not isinstance(inc["digest"], str) or inc["digest"] != expected_digest.decode("ascii").rstrip("\\n"):
        raise ValueError("inclusion.json digest mismatch")
    tree_size = inc["tree_size"]
    if type(tree_size) is not int or tree_size < 1:
        raise ValueError("invalid tree_size")
    raw_files = inc["files"]
    if not isinstance(raw_files, list) or not raw_files:
        raise ValueError("inclusion.json files must be a non-empty list")
    seen_inc: dict[str, str] = {}
    seen_idx: set[int] = set()
    entries = []
    for item in raw_files:
        if not isinstance(item, dict) or set(item) != {"path", "index", "audit_path"}:
            raise ValueError("invalid file entry in inclusion.json")
        if not isinstance(item["path"], str):
            raise ValueError("invalid path type")
        rel_b = validate_path(item["path"].encode("utf-8"), seen_inc)
        idx = item["index"]
        if type(idx) is not int or not (0 <= idx < tree_size) or idx in seen_idx:
            raise ValueError(f"invalid or duplicate leaf index: {idx!r}")
        seen_idx.add(idx)
        raw_audit = item["audit_path"]
        if not isinstance(raw_audit, list) or any(
            not isinstance(h, str) or not HEX64_RE.fullmatch(h) for h in raw_audit
        ):
            raise ValueError(f"invalid audit_path for {item['path']!r}")
        entries.append((rel_b, idx, [bytes.fromhex(h) for h in raw_audit]))
    if set(files) != {rel_b for rel_b, _, _ in entries}:
        raise ValueError("work/ files do not match inclusion.json paths")
    for rel_b, idx, audit in entries:
        got = verify_inclusion(leaf_hash(rel_b, file_sha256(files[rel_b])), idx, tree_size, audit)
        if got != expected_root:
            raise ValueError(f"Merkle inclusion mismatch for {rel_b.decode('utf-8')!r}")
    print(f"Verified {len(entries)} of {tree_size} files against Merkle root (merkle-v1).")
else:
    leaves = [leaf_hash(rel_b, file_sha256(files[rel_b])) for rel_b in sorted(files)]
    if mth(leaves) != expected_root:
        raise ValueError("full snapshot Merkle root mismatch")
    print(f"Full snapshot ({len(leaves)} files) matches signed Merkle root (merkle-v1).")
PYTHON
```

### Cross-Check Test Vector

For `a.md` = hex `41 0a` and `b.md` = hex `42`:

```text
merkle-v1:vUmipNhRdKHF9gLh9fGUYjyugK3rN/m52ELluN2Pdu0=
bd49a2a4d85174a1c5f602e1f5f194623cae80adeb37f9b9d842e5b8dd8f76ed
```
"""
