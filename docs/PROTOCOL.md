# Fossils Protocol & Cryptography Specification (`fossils-v1`)

This document specifies the exact on-disk formats, cryptographic constructions, encrypted sync layout, and manual recovery procedures used by Fossils. Everything in Fossils is built from standard, auditable tools so that proofs can be verified and encrypted backups can be recovered **without installing Fossils**.

## 1. Cryptographic Primitives

| Role | Standard / Tool | Notes |
| --- | --- | --- |
| Snapshot digest | Go `dirhash` `Hash1` (`h1:`) | `golang.org/x/mod/sumdb/dirhash`, SHA-256 over raw file bytes and sorted paths |
| Author signature | OpenSSH Ed25519 (`ssh-keygen -Y`) | Detached signature under namespace `fossils-v1` |
| Timestamp anchor | OpenTimestamps v1 (`ots`) | SHA-256 root hash anchored to Bitcoin block headers |
| Sync encryption | `age` v1 (`age -e` / `age -d`) | Streaming AEAD encryption of standard `git bundle` files |

---

## 2. Existence Proofs (`fossils-v1`)

### 2.1 Work Snapshot Digest (`digest.h1`)

Given a Git tree or exported `work/` directory:

1. Walk all regular files (rejecting symlinks, submodules, FIFOs/devices, control characters, empty/`.`/`..` segments, `.git` components, non-UTF-8 paths, and case-folding path collisions).
2. Read each file's raw bytes as-is (no CRLF conversion, no Unicode normalization). Ignore empty directories, file permissions, and timestamps.
3. Sort relative paths (using `/` separators, no leading `/`) by UTF-8 byte order ascending.
4. Compute:

```text
line(path, bytes) = ASCII(lowercase_hex(SHA256(bytes))) || "  " || UTF8(path) || "\n"
summary           = line_1 || line_2 || ... || line_n
raw_digest        = SHA256(summary)                            # 32 bytes
H                 = lowercase_hex(raw_digest)                  # 64 lowercase hex chars
digest.h1         = "h1:" || base64(raw_digest) || "\n"        # 48 bytes
```

### 2.2 Public Key, Signature, and OTS Receipt

- **`author.pub`**: Strictly normalized single-line OpenSSH Ed25519 public key (`ssh-ed25519 <base64>\n`, no comment). Trust is checked by comparing `ssh-keygen -lf` (`SHA256:...`) against the local trust set.
- **`work.sig`**: Detached OpenSSH signature produced over `digest.h1` using namespace `fossils-v1`:
  ```sh
  ssh-keygen -Y sign -f <signing_key> -n fossils-v1 digest.h1
  ```
- **`signed.ots`**: OpenTimestamps v1 SHA-256 proof (33-byte fixed prefix `\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94\x01\x08`) anchoring the concatenation:
  ```text
  signed_bytes = digest.h1 || work.sig
  ```
- **`proof-id`**: Content-addressed identifier for a complete proof directory:
  ```text
  frame(b) = ASCII(len(b)) || "\x00" || b
  proof-id = lowercase_hex(SHA256(
      "fossils-proof-v1\n"
      || frame(digest.h1)
      || frame(author.pub)
      || frame(work.sig)
      || frame(signed.ots)
  ))
  ```

### 2.3 Git Storage Layouts

**Local formal records (`refs/fossils/records`, append-only G-Set):**

```text
refs/fossils/records
├── snapshots/h1/<H>/              Normalized all-100644 Git tree (empty subdirs stripped)
└── proofs/h1/<H>/<proof-id>/
    ├── digest.h1
    ├── author.pub
    ├── work.sig
    └── signed.ots
```

- Snapshots reuse Git's underlying blob objects (no duplicate file copies) while surviving `amend`/`rebase` on the working branch.
- Merging two `refs/fossils/records` histories takes the set union of snapshots and proofs, verifying monotonicity (no existing proofs may disappear) and rejecting any conflicting bytes for the same key.

**Public proof branch (`fossils publish`):**

```text
<publishBranch>
├── README.md
├── VERIFY.md
└── proofs/h1/<H>/<proof-id>/
    ├── digest.h1
    ├── author.pub
    ├── work.sig
    └── signed.ots
```

The public branch never contains `snapshots/`, work content, or private commit history.

---

## 3. Encrypted Multi-Device Sync (`epush` / `epull`)

### 3.1 Outer Encrypted Branch Layout

The encrypted remote branch stores only `age`-encrypted Git bundles—no plaintext filenames, commit messages, or private metadata:

```text
<remoteBranch>
├── base.age                       Encrypted full Git bundle (single file or chunk directory)
└── delta/                         Optional incremental bundles, numbered from 000001
    ├── 000001.age
    ├── 000002.age
    └── ...
```

### 3.2 Encryption & Chunking

1. **Bundle creation**: Fossils creates a standard `git bundle` containing `refs/heads/<workBranch>` and (when applicable) `refs/fossils/records`:
   - **Full (`base.age`)**: Complete history of `<workBranch>` and `refs/fossils/records`.
   - **Delta (`delta/NNNNNN.age`)**: Incremental range `^<last_synced_tip> <local_tip>`. If local `refs/fossils/records` does not yet contain remote records (e.g. an offline travel device), a delta push uploads work commits only without touching remote records.
   - Before encrypting, Fossils verifies `git bundle list-heads` matches the exact pinned commit OIDs so concurrent branch moves cannot corrupt sync state.
2. **`age` encryption**: The plaintext bundle is streamed through `age -e` using all configured `[keys].age_identities` (`-i <identity>`) and `[keys].age_recipients` (`-r <recipient>`) as encryption targets.
3. **Chunk splitting**:
   - If the ciphertext fits within `[sync].chunk_size_mib` (default `32` MiB), it is stored as a single Git blob (`base.age` or `delta/000001.age`).
   - If it exceeds `chunkSizeMiB`, the raw ciphertext byte stream is sliced into fixed-size chunks inside a directory of the same name:
     ```text
     base.age/
     ├── 000001.part
     ├── 000002.part
     └── ...
     ```
   - Concatenating `000001.part`, `000002.part`, ... in numeric order reproduces the exact single `age` ciphertext stream.
4. **Outer push**: Outer commits are assembled with Git plumbing (`hash-object --no-filters`, `mktree`, `commit-tree`) in a local rebuildable bare cache (`.git/fossils/outer_cache.git`) and pushed with `--force-with-lease`.

### 3.3 Decryption & Verification Order (`epull`)

1. Fetch the outer branch tip into `.git/fossils/outer_cache.git` and validate the tree layout (`base.age` + consecutive `delta/000001.age`..).
2. If the cache already synced an ancestor commit on the same `base.age`, replay only the newly appended tail `delta/` packages; otherwise replay `base.age` followed by every `delta/` package in order.
3. For each package: stream blobs in order into `age -d -i <identity>...`, run `git bundle verify`, and fetch into temporary refs inside `.git/fossils/`.
4. **Work & records separation**:
   - Record remote tracking refs (`refs/fossils/remote/work`, `refs/fossils/remote/records`).
   - Verify remote `refs/fossils/records` (G-Set monotonicity, normalized snapshots, Ed25519 signatures against trusted fingerprints, and strict Bitcoin OTS verification) before updating local `refs/fossils/records`. If keys are not yet trusted or OTS verification cannot run offline, work is still recovered while formal records remain deferred in `refs/fossils/remote/records`.
   - Fast-forward the local work branch only when checked out cleanly, passing `--no-overwrite-ignore` so ignored local files are never overwritten.

---

## 4. Disaster Recovery & Independent Verification (Without Fossils)

### 4.1 Decrypting an Encrypted Sync Remote Manually

All you need is `git`, `age`, and your `age` identity key (`age.key`):

```sh
# 1. Clone the encrypted outer repository
git clone <encrypted-remote-url> outer
cd outer

# 2. Helper: decrypt a single-file or chunked .age entry into a .bundle
decrypt_pkg() {
  if [ -d "$1" ]; then
    cat "$1"/*.part | age -d -i /path/to/age.key > "$2"
  else
    age -d -i /path/to/age.key "$1" > "$2"
  fi
}

# 3. Decrypt base.age and any delta/*.age bundles in order
mkdir -p ../recovered_bundles
decrypt_pkg base.age ../recovered_bundles/base.bundle
for d in delta/*.age; do
  [ -e "$d" ] || break
  decrypt_pkg "$d" "../recovered_bundles/$(basename "$d" .age).bundle"
done

# 4. Restore the Git repository from the bundles
cd ..
git clone recovered_bundles/base.bundle restored-repo
cd restored-repo
for b in ../recovered_bundles/[0-9]*.bundle; do
  [ -e "$b" ] || break
  git fetch "$b" 'refs/heads/*:refs/heads/*' 'refs/fossils/records:refs/fossils/records'
done
```

### 4.2 Verifying a Proof Manually

Every exported folder (`fossils export`) and every published branch (`fossils publish`) includes a self-contained `VERIFY.md` with exact commands to verify `digest.h1`, `work.sig`, `signed.ots`, and `work/` using only `python3`, `ssh-keygen`, and `ots`.

---

## 5. Security Boundaries

- **Protected**: Proof forgery or backdating (Ed25519 + Bitcoin PoW), proof stripping across devices (G-Set monotonicity), ciphertext eavesdropping or tampering on the sync remote (`age` AEAD), work content and private history exposure on the public proof branch (isolated tree), and host Git config/hook/ignore interference.
- **Not protected / out of scope**:
  - **Authorship & identity**: Cryptographic proofs establish snapshot existence and possession of the signing private key by a Bitcoin block time; real-world identity, originality, and legal rights require separate evidence.
  - **Remote & network metadata**: The encrypted sync host can observe ciphertext sizes, chunk counts, push timestamps/frequency, outer commit history, and network/account metadata; published proofs expose digests, public keys, signatures, and timestamps (allowing correlation across records sharing a key or verification of candidate work).
  - **Sync scope & availability**: Encrypted sync covers only the configured `work_branch` and `refs/fossils/records`—not uncommitted files, untracked files, other branches, `.git/fossils/pending/`, `.git/fossils/config.toml`, private keys, or external Git LFS objects. Tamper-evident proofs do not replace backup redundancy, key backups, or remote availability.
- **Assumed trusted**: Your local operating system and execution environment, custody of your OpenSSH signing key and `age` decryption identity, the underlying `git` / `openssh` / `age` / `ots` implementations, and the Bitcoin consensus and verification node used for `ots verify`.
