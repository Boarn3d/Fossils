"""Static documentation templates distributed alongside proofs."""

from __future__ import annotations

PUBLISH_README_MD = """\
# Fossils Public Proofs (`fossils-v1`)

This branch stores standalone cryptographic existence proofs generated in the
`fossils-v1` format. It contains only public proofs and verification instructions —
no private work snapshots, commit histories, or encryption keys.

## Directory Layout

```text
README.md                                 This guide
VERIFY.md                                 Independent verification instructions
proofs/h1/<H>/<proof-id>/
├── digest.h1                             Go dirhash (Hash1) digest: h1:<base64>\\n
├── author.pub                            Normalized OpenSSH Ed25519 public key
├── work.sig                              Detached OpenSSH signature (namespace fossils-v1)
└── signed.ots                            Complete OpenTimestamps Bitcoin proof
```

## Locating a Proof

Each proof directory is keyed by `<H>`, the 64-character lowercase hexadecimal
encoding of the 32-byte Go `dirhash.Hash1` (`h1:`) digest of the work snapshot.
A single `<H>` may contain one or more independent `<proof-id>` subdirectories.

See [`VERIFY.md`](./VERIFY.md) to verify a proof and match it against delivered
work files using only standard tools (`python3`, `ssh-keygen`, and `ots`).
"""

VERIFY_MD = """\
# Independent Verification Guide (`fossils-v1`)

This document specifies how to verify a Fossils proof and (optionally) a snapshot
directory using standard tools only — without installing Fossils or accessing Git.

## 1. Signed Bytes & Format Specification

A work snapshot is hashed using the Go `dirhash` `Hash1` (`h1:`) standard
(`golang.org/x/mod/sumdb/dirhash`):

- Read raw bytes of every regular file (no CRLF conversion, no Unicode normalization).
- Ignore empty directories, file permissions, and timestamps.
- Relative paths use `/` separators (no leading `/`), sorted by UTF-8 bytes ascending.
- Disallowed paths: newlines, control characters, symlinks, submodules, and
  case-folding path collisions.

```text
line(path, b) = ASCII(lowercase_hex(SHA256(b))) || "  " || UTF8(path) || LF
summary       = line_1 || ... || line_n
raw_digest    = SHA256(summary)                         # 32 bytes
H             = lowercase_hex(raw_digest)               # 64 lowercase hex chars
D             = ASCII("h1:") || ASCII(base64(raw_digest)) || LF
S             = OpenSSH-Sign(namespace="fossils-v1", message=D)
signed        = D || S
```

- `proof/digest.h1` contains `D` (48 bytes).
- `proof/author.pub` contains normalized `ssh-ed25519 <base64>\\n` (no comments).
- `proof/work.sig` contains the detached OpenSSH Ed25519 signature `S`.
- `proof/signed.ots` contains the complete OpenTimestamps proof for `D || S`.
- `proof-id`:

```text
frame(b) = ASCII(len(b)) || NUL || b
P        = ASCII("fossils-proof-v1") || LF || frame(D) || frame(author.pub)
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

d = Path("proof/digest.h1").read_bytes()
k = Path("proof/author.pub").read_bytes()
if not re.fullmatch(rb"h1:[A-Za-z0-9+/]{43}=\\n", d):
    raise ValueError("invalid digest format")
if len(base64.b64decode(d[3:-1], validate=True)) != 32:
    raise ValueError("invalid digest length")
if not re.fullmatch(rb"ssh-ed25519 [A-Za-z0-9+/]+=*\\n", k):
    raise ValueError("invalid public key format")
PYTHON

ssh-keygen -lf proof/author.pub
# Verify the author public key fingerprint through an independent channel.
printf 'writer %s\\n' "$(cat proof/author.pub)" > allowed_signers
ssh-keygen -Y verify -f allowed_signers -I writer -n fossils-v1 \\
  -s proof/work.sig < proof/digest.h1
cat proof/digest.h1 proof/work.sig > signed
cp proof/signed.ots signed.ots
ots verify signed.ots
```

## 3. Verify the Snapshot Contents (`work/`)

Place the snapshot files in `work/` alongside `proof/`. On Windows, if cloning a
public Git repository, use `git clone -c core.autocrlf=false` to preserve line endings.

```sh
python3 - <<'PYTHON'
import base64
import hashlib
from pathlib import Path

root = Path("work")
if not root.is_dir() or root.is_symlink():
    raise ValueError("expected work directory")

files = []
pending = [root]
while pending:
    for path in pending.pop().iterdir():
        if path.is_symlink():
            raise ValueError(path)
        if path.is_dir():
            pending.append(path)
        elif path.is_file():
            name = path.relative_to(root).as_posix()
            if "\\n" in name:
                raise ValueError(f"newline in path: {name!r}")
            files.append((name.encode("utf-8"), path))
        else:
            raise ValueError(path)

summary = hashlib.sha256()
for name_bytes, path in sorted(files):
    fh = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(65536):
            fh.update(chunk)
    summary.update(fh.hexdigest().encode("ascii") + b"  " + name_bytes + b"\\n")

digest = b"h1:" + base64.b64encode(summary.digest()) + b"\\n"
if digest != Path("proof/digest.h1").read_bytes():
    raise ValueError("snapshot mismatch")
print("Snapshot matches the signed Go dirhash (h1).")
PYTHON
```

### Cross-Check Test Vector

For `a.md` = hex `41 0a` and `b.md` = hex `42`:

```text
h1:d1qlo+v86jD69+vuMm3hwQ7M7YeHOQXvrFBgf8uzytM=
775aa5a3ebfcea30faf7ebee326de1c10ecced87873905efac50607fcbb3cad3
```
"""
