# Fossils Protocol & Cryptography Specification (`fossils-v2`)

This document specifies the exact on-disk formats, cryptographic constructions, encrypted sync layout, and manual recovery procedures used by Fossils. Everything in Fossils is built from standard, auditable tools so that proofs can be verified and encrypted backups can be recovered **without installing Fossils**.

## 1. Cryptographic Primitives

| Role | Standard / Tool | Notes |
| --- | --- | --- |
| Snapshot commitment | RFC 6962-style binary Merkle Tree variant (`merkle-v1:`) | Deterministic unsalted SHA-256 Merkle tree over raw file bytes and sorted paths (with domain-separated empty root `SHA256(0x02)`); enables both full and selective file-level verification |
| Author signature | OpenSSH Ed25519 (`ssh-keygen -Y`) | Detached signature under namespace `fossils-v2` |
| Timestamp anchor | OpenTimestamps v1 (built-in pure-Python client; optional `ots` CLI) | SHA-256 root hash anchored to Bitcoin block headers; verified via local Bitcoin Core RPC or a strict multi-source public API quorum (default 3-of-4 independent sources with 80-byte PoW header checks) |
| Sync encryption | `age` v1 (`age -e` / `age -d`) | Streaming AEAD encryption of standard `git bundle` files |

---

## 2. Existence Proofs (`fossils-v2`)

### 2.1 Work Snapshot Merkle Root (`digest.merkle-v1`)

Given a Git tree or exported `work/` directory:

1. Walk all regular files (rejecting symlinks, submodules, Git LFS v1 pointers, FIFOs/devices, control characters, backslashes (`\`), Windows-forbidden characters `< > : " | ? *`, path segments ending with a space or period, Windows reserved device names `CON`/`PRN`/`AUX`/`NUL`/`COM1`–`COM9`/`LPT1`–`LPT9` with or without extensions, empty/`.`/`..` segments, `.git` components, non-UTF-8 paths, and case-folding path collisions).
2. Read each file's raw bytes as-is (no CRLF conversion, no Unicode normalization). Ignore empty directories, file permissions, and timestamps.
3. Sort relative paths (using `/` separators, no leading `/`) by UTF-8 byte order ascending.
4. Compute the RFC 6962-style binary Merkle Tree root with domain-separated SHA-256 hashes (preventing second-preimage attacks; `EmptyRoot = SHA256(0x02)` is a deliberate domain-separated variant of RFC 6962 Section 2.1's `SHA256("")`):

```text
EmptyRoot         = SHA256(0x02)                                     # 0 files (variant; RFC 6962 §2.1 uses SHA256(""))
Leaf(path, bytes) = SHA256(0x00 || SHA256(bytes) || UTF8(path))      # 32-byte file hash + UTF-8 path
Node(L, R)        = SHA256(0x01 || L || R)                           # 32-byte L + 32-byte R

MTH(leaves[0..n]):
  n == 0 -> EmptyRoot
  n == 1 -> leaves[0]
  n >= 2 -> let k = largest power of 2 strictly less than n
            Node(MTH(leaves[0..k]), MTH(leaves[k..n]))

raw_root         = MTH(sorted_leaves)                                # 32 bytes
M                = lowercase_hex(raw_root)                           # 64 lowercase hex chars
digest.merkle-v1 = "merkle-v1:" || base64(raw_root) || "\n"          # 55 bytes
```

### 2.2 Public Key, Signature, and OTS Receipt

- **`author.pub`**: Strictly normalized single-line OpenSSH Ed25519 public key (`ssh-ed25519 <base64>\n`, no comment). Trust is checked by comparing `ssh-keygen -lf` (`SHA256:...`) against the local trust set.
- **`work.sig`**: Detached OpenSSH signature produced over `digest.merkle-v1` using namespace `fossils-v2`:
  ```sh
  ssh-keygen -Y sign -f <signing_key> -n fossils-v2 digest.merkle-v1
  ```
- **`signed.ots`**: OpenTimestamps v1 SHA-256 proof (33-byte fixed prefix `\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94\x01\x08`) anchoring the concatenation:
  ```text
  signed_bytes = digest.merkle-v1 || work.sig
  ```
- **`proof-id`**: Content-addressed identifier for a complete 4-file proof directory:
  ```text
  frame(b) = ASCII(len(b)) || "\x00" || b
  proof-id = lowercase_hex(SHA256(
      "fossils-proof-v2\n"
      || frame(digest.merkle-v1)
      || frame(author.pub)
      || frame(work.sig)
      || frame(signed.ots)
  ))
  ```
- **Protocol file size bounds (fail-closed)**: `digest.merkle-v1` ≤ 64 bytes (exact valid wire size: 55 bytes), `author.pub` ≤ 1 KiB (1,024 bytes), `work.sig` ≤ 64 KiB (65,536 bytes), `signed.ots` ≤ 1 MiB (1,048,576 bytes).

### 2.3 Selective File-Level Disclosure (`proof/inclusion.json`)

Because the Merkle tree is deterministic and unsalted, any holder of the full snapshot (from `refs/fossils/records`, a decrypted backup, or an ordinary ZIP archive) can later carve out a selective-disclosure evidence package for any single file, subset of files, or selected directories without re-stamping:

- `proof/inclusion.json` is generated on demand at `fossils export --only ...` time and is **never** stored in `refs/fossils/records` or the public `publish` branch (so public proofs remain free of filenames).
- JSON schema (`fossils-inclusion-v2`):
  ```json
  {
    "format": "fossils-inclusion-v2",
    "digest": "merkle-v1:<base64>",
    "tree_size": 5,
    "files": [
      {
        "path": "chapters/ch01.md",
        "index": 2,
        "audit_path": ["<64-char hex>", "..."]
      }
    ]
  }
  ```
- Each `audit_path` lists the bottom-up sibling hashes along the RFC 6962-style path from leaf `index` to the root (`(index, tree_size)` uniquely determines every left/right concatenation order and exact path length).
- **Disclosure boundaries (inclusion vs. completeness)**: Selective disclosure proves *inclusion* (that each disclosed file existed with those exact bytes and path in the snapshot), not *completeness* (it does not prove that every file in a directory was disclosed or that no surrounding context was withheld; full context requires full-snapshot verification). It hides undisclosed filenames and contents, while revealing `tree_size` (total file count), each disclosed file's sorted `index`, and sibling hashes along the audit path (for an unsalted tree, a verifier who independently guesses an exact adjacent low-entropy file's path and contents could test that guess against a leaf-level sibling hash).
- **Size bound**: `inclusion.json` stores one audit path per disclosed file and is capped at 16 MiB on both export and verify. It is intended for disclosing single files or moderate subsets; when disclosing nearly an entire large repository, use a full export instead. Because `inclusion.json` is generated offline on demand and never anchored on-chain, more compact formats (such as Merkle multiproofs) can be added later without affecting existing `merkle-v1` proofs.

### 2.4 Git Storage Layouts

**Local formal records (`refs/fossils/records`, append-only G-Set):**

```text
refs/fossils/records
├── snapshots/merkle-v1/<M>/       Normalized all-100644 Git tree (empty subdirs stripped)
└── proofs/merkle-v1/<M>/<proof-id>/
    ├── digest.merkle-v1
    ├── author.pub
    ├── work.sig
    └── signed.ots
```

- Snapshots reuse Git's underlying blob objects (no duplicate file copies) while surviving `amend`/`rebase` on the working branch.
- Merging two `refs/fossils/records` histories takes the set union of snapshots and proofs, verifying monotonicity (no existing proofs may disappear) and rejecting any conflicting bytes for the same key.

**Public proof branch (`fossils publish`):**

```text
<publishBranch>
├── .gitattributes
├── README.md
├── VERIFY.md
└── proofs/merkle-v1/<M>/<proof-id>/
    ├── digest.merkle-v1
    ├── author.pub
    ├── work.sig
    └── signed.ots
```

The public branch never contains `snapshots/`, `inclusion.json`, work content, or private commit history.

### 2.5 Cross-Version Durable Contracts vs. Local Runtime State

To keep long-term storage and verification stable across Fossils upgrades, the protocol explicitly separates **cross-version durable formats** from **local rebuildable or ephemeral runtime state**:

- **Cross-version durable contracts** (frozen across `v1.x`):
  - Local formal records commit/tree format at `refs/fossils/records` (`snapshots/merkle-v1/<M>/` and `proofs/merkle-v1/<M>/<proof-id>/`);
  - Public proofs branch layout (`.gitattributes`, `README.md`, `VERIFY.md`, `proofs/merkle-v1/<M>/<proof-id>/`);
  - Standalone export bundle layout (`work/`, `proof/`, `VERIFY.md`, optional `proof/inclusion.json` in `fossils-inclusion-v2`);
  - Encrypted sync outer branch layout (`base.age`, `delta/NNNNNN.age`, `NNNNNN.part`, sealed `refs/fossils/recipients` -> `recipients.sha256`).
- **Local runtime / rebuildable internal state** (not archival formats; never published or uploaded):
  - `.git/fossils/pending/<request-id>/` (ephemeral unconfirmed OTS requests + `meta.json`) and `refs/fossils/pending/<request-id>`;
  - `.git/fossils/outer_cache.git` (rebuildable bare sync cache) and `.git/fossils/*.lock` (process locks);
  - Local tracking and temporary Git refs: `refs/fossils/remote/{work,records,recipients}`, `refs/fossils/synced/{head,work-branch}`, `refs/fossils/outer/<branch>`, and transient `refs/fossils/tmp/*`.

---

## 3. Encrypted Multi-Device Sync (`epush` / `epull`)

> For the exhaustive state-space and edge-case decision matrices covering `epush` and `epull`, see [docs/dev/SYNC_MATRIX.md](./dev/SYNC_MATRIX.md).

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

1. **Bundle creation**: Fossils creates a standard `git bundle` containing `refs/heads/<workBranch>` and (when applicable) `refs/fossils/records` (after verifying the work branch tip obeys cross-platform path safety rules and contains no Git LFS v1 pointers):
   - **Full (`base.age`)**: Complete history of `<workBranch>`, `refs/fossils/records`, and a minimal sealed metadata commit at `refs/fossils/recipients` containing a single file `recipients.sha256` (the 64-hex SHA-256 digest of the canonicalized effective `age` recipient public-key set used to encrypt `base.age`—never plaintext public keys, and strictly inside the encrypted bundle so the outer remote sees zero recipient metadata).
   - **Delta (`delta/NNNNNN.age`)**: Incremental range `^<last_synced_tip> <local_tip>` for `<workBranch>` and/or `refs/fossils/records` only (`refs/fossils/recipients` is forbidden in delta bundles). If local `refs/fossils/records` does not yet contain remote records (e.g. an offline travel device), a delta push uploads work commits only without touching remote records.
   - Before encrypting, Fossils verifies `git bundle list-heads` matches the exact pinned commit OIDs so concurrent branch moves cannot corrupt sync state.
2. **`age` encryption**: The plaintext bundle is streamed through `age -e` using all configured `[keys].age_identities` (`-i <identity>`) and `[keys].age_recipients` (`-r <recipient>`) as encryption targets. All writing devices using separate keys must keep their effective recipient sets aligned. For native `age` X25519 identity keys (`AGE-SECRET-KEY-1...`), Fossils derives the canonical lowercase `age1...` public keys and combines them with `[keys].age_recipients` into a cross-device canonical recipient-set digest (`fossils-age-targets-v2`), sealing it inside `base.age` (`refs/fossils/recipients`) and recording the authoritative `(base_oid, targets_digest)` baseline in the main repository (`refs/fossils/remote/recipients`, outside the disposable `outer_cache.git`). On `epull`, Fossils still allows recovery whenever any local identity can decrypt `base.age`, records the sealed authoritative baseline on fresh sync or new `base.age`, and warns immediately if local encryption targets do not match it. Incremental `delta` pushes are allowed **only** when that baseline exists, matches the current remote `base.age` OID, and matches the current local encryption targets; whenever keys are added, removed, rotated, misaligned across devices, or the baseline is unknown/corrupted (including after deleting or rebuilding `outer_cache.git`), Fossils rejects incremental `delta` pushes and requires aligning recipients or running `epush --full` so every current device can independently decrypt the entire chain from `base.age` forward. Re-encrypting with `epush --full` does not revoke a removed key's ability to decrypt previously saved ciphertext commits.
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
   - By default, `epull` exits `0` after safely updating `refs/fossils/remote/*` even when formal records are `deferred`/`untrusted_pending` or the work branch is `dirty_skipped`/`diverged`/`branch_not_checked_out` (so work can still be recovered when an OTS node or trust entry is temporarily missing). Passing `--strict` enforces **verify-before-apply** for local authoritative state: if either records verification fails (`VerificationError`, exit `3`) or the work branch cannot be cleanly updated (`ConflictError`, exit `4`), `epull --strict` leaves local `refs/heads/<workBranch>`, working-tree files, and local `refs/fossils/records` untouched. Individual Git ref updates use compare-and-swap (`old_oid`), not a single cross-object transaction spanning working-tree files and multiple refs: if an external Git lock races `refs/fossils/records` after `work_branch` advances (see Sync Matrix `E19`), `epull --strict` exits `4`, reports the partial state, and re-running `epull --strict` idempotently completes `refs/fossils/records`.

---

## 4. Disaster Recovery & Independent Verification (Without Fossils)

### 4.1 Decrypting an Encrypted Sync Remote Manually

All you need is `git`, `age`, `bash`, and your `age` identity key (`age.key`). Set the four variables at the top to match your remote URL, encrypted branch name, work branch name, and key path:

```bash
#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

REMOTE_URL="${REMOTE_URL:?set REMOTE_URL}"
REMOTE_BRANCH="${REMOTE_BRANCH:-main}"
WORK_BRANCH="${WORK_BRANCH:-main}"
AGE_KEY="${AGE_KEY:?set AGE_KEY}"

# 1. Clone the specific encrypted outer branch
git clone --single-branch --branch "$REMOTE_BRANCH" -- "$REMOTE_URL" outer

# 2. Helper: decrypt a single-file or .part-chunked .age entry into a .bundle
decrypt_pkg() {
  local src="$1" dst="$2"
  if [ -d "$src" ]; then
    local parts=()
    shopt -s nullglob
    for p in "$src"/*; do
      [[ "$(basename "$p")" =~ ^[0-9]{6}\.part$ ]] || { echo "unexpected part: $p" >&2; exit 1; }
      parts+=("$p")
    done
    shopt -u nullglob
    [ "${#parts[@]}" -gt 0 ] || { echo "empty chunk dir: $src" >&2; exit 1; }
    cat -- "${parts[@]}" | age -d -i "$AGE_KEY" > "$dst"
  elif [ -f "$src" ]; then
    age -d -i "$AGE_KEY" "$src" > "$dst"
  else
    echo "missing encrypted package: $src" >&2
    exit 1
  fi
}

# 3. Decrypt base.age and any delta/*.age bundles in numeric order
mkdir -p recovered_bundles
decrypt_pkg outer/base.age recovered_bundles/base.bundle
shopt -s nullglob
for d in outer/delta/*.age; do
  [[ "$(basename "$d")" =~ ^[0-9]{6}\.age$ ]] || { echo "unexpected delta: $d" >&2; exit 1; }
  decrypt_pkg "$d" "recovered_bundles/$(basename "$d" .age).bundle"
done
shopt -u nullglob

# 4. Initialize an empty repository matching the bundle's object format (sha1 or sha256)
OBJ_FMT=sha1
while IFS= read -r line; do
  [ -z "$line" ] && break
  [ "$line" = "@object-format=sha256" ] && OBJ_FMT=sha256
done < recovered_bundles/base.bundle
git init -b "$WORK_BRANCH" --object-format="$OBJ_FMT" restored-repo

# 5. Replay base.bundle and all delta bundles into temporary refs (handles partial deltas safely)
WORK_REF="refs/heads/$WORK_BRANCH"
RECORDS_REF="refs/fossils/records"
(
  cd restored-repo
  shopt -s nullglob
  bundles=(../recovered_bundles/base.bundle ../recovered_bundles/[0-9][0-9][0-9][0-9][0-9][0-9].bundle)
  shopt -u nullglob
  for b in "${bundles[@]}"; do
    git bundle verify "$b" >/dev/null
    specs=()
    while read -r oid ref; do
      case "$ref" in
        "$WORK_REF")             specs+=("$WORK_REF:refs/recover/work") ;;
        "$RECORDS_REF")          specs+=("$RECORDS_REF:refs/recover/records") ;;
        "refs/fossils/recipients") ;; # Sealed recipient-set digest (metadata only)
        *) echo "unexpected ref in bundle $b: $ref" >&2; exit 1 ;;
      esac
    done < <(git bundle list-heads "$b")
    [ "${#specs[@]}" -gt 0 ] || { echo "empty bundle: $b" >&2; exit 1; }
    git -c gc.auto=0 -c maintenance.auto=false fetch --no-tags -- "$b" "${specs[@]}"
  done

  # 6. Verify object integrity and materialize final refs + working tree
  git rev-parse --verify refs/recover/work >/dev/null
  git rev-parse --verify refs/recover/records >/dev/null
  git fsck --full
  git update-ref "$RECORDS_REF" "$(git rev-parse refs/recover/records)"
  git -c core.autocrlf=false checkout -B "$WORK_BRANCH" refs/recover/work
  git update-ref -d refs/recover/work
  git update-ref -d refs/recover/records
)
```

> **Retrieving vs. verifying records**: The script above recovers your working tree (`refs/heads/<workBranch>`) and retrieves the stored formal records commit (`refs/fossils/records`) with full Git object integrity (`git fsck --full`). Retrieving `refs/fossils/records` does **not** by itself cryptographically verify the proofs inside it. To independently verify a recovered proof without Fossils, inspect `git ls-tree -r --name-only refs/fossils/records`, extract `proofs/merkle-v1/<M>/<proof-id>/` and `snapshots/merkle-v1/<M>/`, and follow §4.2 (`VERIFY.md`) to verify `digest.merkle-v1`, `author.pub` (against your trusted key fingerprint), `work.sig`, and `signed.ots`.

### 4.2 Verifying a Proof Manually

Every exported folder (`fossils export`) and every published branch (`fossils publish`) includes a self-contained `VERIFY.md` with exact commands to verify `digest.merkle-v1`, `work.sig`, `signed.ots`, and either a full `work/` snapshot or selectively disclosed files (`proof/inclusion.json`) using only `python3`, `ssh-keygen`, and `ots`.

### 4.3 Automated Consistency Checks & Recovery Drills (`fossils fsck`)

`fossils fsck` runs read-only checks without modifying local refs, working tree files, `.git/fossils/outer_cache.git`, or remote branches:

- **`--local`**: Rejects shallow clones and Git LFS pointers in `work_branch`, runs `git fsck --full`, verifies every snapshot and proof in `refs/fossils/records`, and inspects `.git/fossils/pending/` for corruption.
- **`--remote`**: Fetches `<remoteBranch>` into a fresh isolated temporary outer repo (bypassing local cache), decrypts and replays `base.age` and every `delta/*.age` into a fresh empty inner repo matching the bundle's object format, runs `git fsck --full` and LFS checks, and verifies the recovered `refs/fossils/records`. Because `age` X25519 stanzas are anonymous, `--remote` success proves only that the currently configured local `[keys].age_identities` (logical OR across multiple local identities) can decrypt and recover the chain—it does **not** prove that other devices' keys not present on this machine can decrypt it.
- **`--publish`**: Fetches the public proofs branch into an isolated temporary repo, runs `git fsck --full`, enforces the exact `{README.md, VERIFY.md, proofs/}` (plus optional `.gitattributes` containing `* -text`) zero-leakage layout, and verifies every published proof.
- **Strict by default**: Without `--offline`, all proof checks require strict on-chain Bitcoin OTS verification and fail loudly if the verification node is unavailable. Passing `--offline` explicitly switches OTS checks to offline header/root-hash/structure inspection and reports that Bitcoin verification was skipped.

---

## 5. Security Boundaries

See [docs/SECURITY.md](./SECURITY.md) for the full threat model, network/HTTP client hardening (TLS ≥ 1.2, zero redirects, OTS calendar whitelist, RPC proxy bypass, private-host plaintext-HTTP guard, and error sanitization), and metadata privacy breakdown.

- **Protected**: Proof forgery or backdating (Ed25519 + Bitcoin PoW), proof stripping across devices (G-Set monotonicity), ciphertext eavesdropping or tampering on the sync remote (`age` AEAD), work content and private history exposure on the public proof branch (isolated tree), and host Git config/hook/ignore interference.
- **Key protocol boundaries**:
  - **Existence & signature ≠ legal authorship**: Proofs anchor exact snapshot bytes and signing-key possession to a Bitcoin block height (with miner-declared header time subject to Bitcoin's timestamp consensus bounds); real-world identity and legal ownership require external evidence.
  - **Remote & network metadata**: The encrypted sync host observes ciphertext sizes, chunk counts, push timing, and outer commit history; published proofs expose digests, public keys, signatures, and timestamps.
  - **Sync scope, freshness & availability**: Encrypted sync covers only `work_branch` and `refs/fossils/records` (Git LFS v1 pointer blobs are refused fail-closed in `stamp`, `verify`, and `epush`). A single untrusted remote cannot prove rollback freshness if all local devices are lost.
  - **Atomicity scope vs. power-loss durability**: Fossils verifies before modifying authoritative state and uses staged directory renames, per-ref Git CAS updates, and non-destructive cache swaps, rather than cross-object ACID transactions across the working tree and multiple refs or explicit `fsync` barriers.
