# Fossils Roadmap

This document outlines the planned engineering priorities after `v0.2.0`. It focuses on **what we are building next and why**, rather than speculative release dates or version numbers.

## Current Baseline (`v0.2.0`)

- Stable Git-native encrypted sync (`epush` / `epull`), append-only G-Set proof records (`refs/fossils/records`), zero-leakage proof publishing (`publish`), standalone evidence export/verification (`export` / `verify`), and disaster-recovery drills (`fsck`).
- Zero third-party Python runtime dependencies and an executable state-transition test matrix ([docs/SYNC_MATRIX.md](./SYNC_MATRIX.md)).

## Cross-Cutting Architecture Principle: Thin `Protocol` Boundaries

Git (`Repo` / `WorkRepo`) remains the permanent storage and object-integrity foundation.

Every non-Git cryptographic or external subsystem should sit behind a small, explicit `typing.Protocol` boundary (3–4 methods, no heavy plugin framework or factory ceremony):

| Subsystem | Boundary Goal |
| --- | --- |
| **Timestamping (`OtsBackend`)** | Already a `Protocol`; supports native stdlib OTS, external `ots` CLI, or custom timestamp adapters. |
| **Bitcoin Verification** | Pluggable block-header / Merkle-root verifier: local Bitcoin Core RPC, multi-source public API quorum, or user-supplied / decentralized verifiers. |
| **Encryption (`CipherBackend`)** | Streaming encrypt/decrypt + recipient-target digest for private sync (`age`, `rage`, hardware-backed plugins, or custom encryptors). |
| **Signing (`SignerBackend`)** | Detached sign, verify, and fingerprint normalization (`ssh-keygen`, `ssh-agent` / FIDO2 hardware keys, or custom signers). |
| **Snapshot Commitment** | Clean boundary for computing and verifying snapshot roots and inclusion proofs. |

**Format honesty rule:** Swapping an implementation is free when it produces the exact same on-disk format and trust model. Any backend that changes the underlying cryptographic primitive or trust boundary (e.g. a non-Bitcoin attestation source or a new proof format) must use an explicit format identifier and report its verification assumptions transparently—never masquerading as a stronger guarantee.

---

## Priorities (In Order)

### 1. Selective Disclosure via Merkle Tree File-Level Proofs *(Completed)*

Allow proving that a **single file, chosen subset of files, or selected directories** existed at a timestamped snapshot without revealing the rest of the repository's contents or filenames:

- **Clean pre-1.0 break (replace `h1:` directly)**: Because Fossils has no external production deployments yet, replace the flat Go `dirhash` (`h1:`) commitment directly with a canonical unsalted deterministic binary Merkle Tree (`fossils-v2` / `merkle-v1:`) rather than maintaining two parallel snapshot formats forever.
- **Unified full & partial verification**:
  - **Full snapshot**: Recompute the Merkle root directly from `work/` (preserving single-command full verification and method-independent verification from any plain backup/ZIP).
  - **Selective disclosure (`--only`)**: Export selected file(s)/directories alongside their $O(\log N)$ sibling-hash inclusion proofs (`proof/inclusion.json`)—both from a Git repo (`fossils export <version> <dest> --only ...`) and completely standalone from any unencrypted full folder + 4 proof files (`fossils export --work <dir> --proof <proof> <dest> --only ...`).
- **Cryptographic hygiene**:
  - RFC 6962 canonical tree splitting with strict domain separation (`0x00` leaves, `0x01` internal nodes, `0x02` empty tree) to prevent second-preimage attacks.
  - Self-contained `VERIFY.md` with compact, zero-dependency Python verification scripts for both full snapshots and selective-disclosure inclusion proofs.

### 2. Native OpenTimestamps Backend & Multi-Source Bitcoin Verification *(Completed)*

Lowering the steepest operational barrier—installing external `ots` and running a local Bitcoin full node—while keeping verification trust boundaries explicit:

- **Built-in pure-Python OTS v1 backend (`fossils/ots/`)**: Implemented OpenTimestamps v1 calendar submission, proof upgrading, binary parsing/serialization, pure-Python RIPEMD-160, and Merkle-path evaluation using Python stdlib (`hashlib`, `urllib.request`) in `NativeOtsBackend` behind `OtsBackend`, keeping `CliOtsBackend` as an optional swappable backend.
- **Pluggable `BitcoinVerifier` Protocol with local node + multi-source quorum**:
  - **`BitcoinCoreRpcVerifier`** (highest trust; zero third-party network dependency; supports `.cookie` auth, `FOSSILS_BITCOIN_RPC_PASSWORD` env var, and SSH-tunneled remote nodes).
  - **`PublicQuorumVerifier`** (default 3-of-4 independent sources: `mempool.space`, `blockstream.info`, `mempool.emzy.de`, `blockcypher.com`, plus configurable custom Esplora HTTPS URLs), validating 80-byte raw PoW block headers and failing closed on any source disagreement or quorum shortfall.
  - **Explicit `--offline` mode** verifying OTS v1 header/structure/root binding purely offline with zero external `ots` binary required.
- **Transparent reporting**: Verification output (`verify`, `fsck`, `status`) explicitly states *how* Bitcoin block headers are verified.

### 3. Windows Support

Extend Fossils beyond Linux with native Windows support and `windows-latest` CI coverage:

- Directly simplified by Priority 2 removing the external `ots` binary dependency (leaving only `git`, `age`, and Windows built-in OpenSSH `ssh-keygen`).
- Address existing POSIX-specific details across the codebase:
  - Replace POSIX-only `start_new_session=True` and `SSH_ASKPASS=/bin/false` handling in `signing.py` and `age.py`.
  - Handle read-only `.git/objects/pack/*` files during temporary directory cleanup (`onexc` permission clearing).
  - Make `export.py` directory replacement and permissions cross-platform (avoiding POSIX `umask`/`chmod` assumptions and Windows `os.replace` over existing directories).
  - Make `config edit` editor defaults/argument splitting and `file://` URL normalization platform-aware.
  - Guard against Windows `core.autocrlf=true` line-ending rewriting and reserved filenames (`CON`, `NUL`, etc.).

### 4. Onboarding & Usability Polish

Make Fossils approachable for writers, researchers, and artists who are not Git/cryptography specialists:

- **Guided setup (`fossils init`)**: Interactive wizard that chooses a workflow profile, generates dedicated Ed25519 / `age` keys, reminds users to back up private keys, and writes a clean, transparent `.git/fossils/config.toml`.
- **Practical user handbook (`docs/GUIDE.md`)**: Step-by-step setup, multi-device key alignment, key rotation, troubleshooting exit codes, and periodic `fsck` drills.
- **Day-to-day polish**: Uniform recovery hints in CLI errors, delta-chain compaction reminders in `fossils status`, PyPI packaging (`pipx install fossils`), and easier third-party verification on Windows/non-CLI environments (e.g., PowerShell snippets or an optional zero-dependency offline HTML verifier).

---

## Explicitly Deferred

- **Frozen cross-version golden corpus**: Freeze a canonical `merkle-v1` encrypted remote + records + exported proof fixture for permanent backward-compatibility CI (now that Priority 1 has finalized the `merkle-v1` Merkle Tree format).
- **Scale profiling & OS-level crash/fault injection**: Benchmarking 1,000+ deltas / 10,000+ proofs and testing hard `SIGKILL` / ENOSPC scenarios prior to `v1.0`.
- **macOS native support**: Deferred until hardware/need arises; expected to follow naturally once Windows + Linux portability is in place.
