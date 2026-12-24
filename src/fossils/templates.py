"""Static documentation templates distributed alongside proofs."""

from __future__ import annotations

PUBLISH_README_MD = """\
# Fossils Public Proofs (`fossils-v2`)

This branch stores standalone cryptographic existence proofs generated in the
`fossils-v2` format. It contains only public proofs and verification instructions —
no private work snapshots, filenames, commit histories, or encryption keys.

## Directory Layout

```text
README.md                                 This guide
VERIFY.md                                 Independent verification instructions
proofs/merkle-v1/<M>/<proof-id>/
├── digest.merkle-v1                      RFC 6962 Merkle root: merkle-v1:<base64>\\n
├── author.pub                            Normalized OpenSSH Ed25519 public key
├── work.sig                              Detached OpenSSH signature (namespace fossils-v2)
└── signed.ots                            Complete OpenTimestamps Bitcoin proof
```

## Locating a Proof

Each proof directory is keyed by `<M>`, the 64-character lowercase hexadecimal
encoding of the 32-byte RFC 6962 Merkle Tree root (`merkle-v1:`) of the work
snapshot. A single `<M>` may contain one or more independent `<proof-id>`
subdirectories.

See [`VERIFY.md`](./VERIFY.md) to verify a proof and match it against either a
complete snapshot or selectively disclosed files using only standard tools
(`python3`, `ssh-keygen`, and `ots`).
"""

VERIFY_MD = """\
# Independent Verification Guide (`fossils-v2`)

This document specifies how to verify a Fossils proof and (optionally) either a
full snapshot directory or selectively disclosed files using standard tools only
— without installing Fossils or accessing Git.

## 1. Signed Bytes & Merkle Tree Specification (`merkle-v1:`)

A work snapshot is committed with a deterministic, unsalted RFC 6962 binary
Merkle Tree over its regular files:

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
EmptyRoot         = SHA256(0x02)                                     # 0 files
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
    raise ValueError("invalid digest format")
if len(base64.b64decode(d[10:-1], validate=True)) != 32:
    raise ValueError("invalid digest length")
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
from pathlib import Path

def file_sha256(path: Path) -> bytes:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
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
pending = [root_dir]
while pending:
    for path in pending.pop().iterdir():
        if path.is_symlink():
            raise ValueError(path)
        if path.is_dir():
            pending.append(path)
        elif path.is_file():
            rel = path.relative_to(root_dir).as_posix()
            files[rel.encode("utf-8")] = path
        else:
            raise ValueError(path)

expected_digest = Path("proof/digest.merkle-v1").read_bytes()
expected_root = base64.b64decode(expected_digest[10:-1], validate=True)
inc_path = Path("proof/inclusion.json")

if inc_path.is_file():
    inc = json.loads(inc_path.read_text(encoding="utf-8"))
    if inc["format"] != "fossils-inclusion-v2":
        raise ValueError("unsupported inclusion format")
    if inc["digest"].encode("ascii") + b"\\n" != expected_digest:
        raise ValueError("inclusion.json digest mismatch")
    expected_paths = {item["path"].encode("utf-8") for item in inc["files"]}
    if set(files) != expected_paths:
        raise ValueError("work/ files do not match inclusion.json paths")
    for item in inc["files"]:
        rel_b = item["path"].encode("utf-8")
        leaf = leaf_hash(rel_b, file_sha256(files[rel_b]))
        audit = [bytes.fromhex(h) for h in item["audit_path"]]
        got = verify_inclusion(leaf, item["index"], inc["tree_size"], audit)
        if got != expected_root:
            raise ValueError(f"Merkle inclusion mismatch for {item['path']}")
    print(f"Verified {len(inc['files'])} of {inc['tree_size']} files against Merkle root (merkle-v1).")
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
