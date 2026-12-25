# Fossils Roadmap

This document outlines the planned engineering priorities after `v0.4.1`. It focuses on **what we are working on next and what we deliberately choose NOT to expand**, rather than speculative release dates.

## Current Baseline (`v0.4.1`)

- Complete core workflow: Git-native Bitcoin timestamping (`stamp`, `merkle-v1` / `fossils-v2` with built-in pure-Python OTS v1 client + `BitcoinVerifier` RPC/quorum backends), `age`-encrypted multi-device sync (`epush` / `epull`), append-only G-Set proof records (`refs/fossils/records`), zero-leakage proof publishing (`publish`), full & selective standalone evidence export/verification (`export` / `verify`), and disaster-recovery drills (`fsck`).
- Zero third-party Python runtime dependencies, executable state-transition sync test matrix ([docs/SYNC_MATRIX.md](./SYNC_MATRIX.md)), dual-verifier conformance tests (`fossils verify` vs. standalone `VERIFY.md`), and frozen cross-version golden vectors.

## Scope Freeze & Anti-Bloat Principle

Fossils' core functional scope is **feature-complete**. Every additional subsystem multiplies state combinations and long-term maintenance cost for a tool whose primary value is auditability and longevity.

- **No new major subsystems**: Fossils will not expand into a hosted service, custom database, GUI, multi-chain notary, or general-purpose backup suite.
- **No speculative abstractions**: Keep small `typing.Protocol` boundaries only where two real production implementations already exist (`OtsBackend`, `BitcoinVerifier`). Do not introduce speculative abstractions (e.g. generic cipher/signer plugin layers) for single implementations.
- **Format honesty rule**: Any future backend that changes the underlying cryptographic primitive or trust boundary must use an explicit format identifier and report its verification assumptions transparently—never masquerading as a stronger guarantee.

---

## Completed Milestones

### 1. Selective Disclosure via Merkle Tree File-Level Proofs *(Completed)*

- Deterministic, unsalted RFC 6962-style binary Merkle Tree variant (`merkle-v1:`, with domain-separated `0x00` leaves, `0x01` internal nodes, and `0x02` empty root).
- Unified full-snapshot and selective (`--only` + `proof/inclusion.json`) export/verification from both Git repos and plain directories.
- Hardened self-contained `VERIFY.md` scripts cross-checked against the main verifier via a conformance test matrix and frozen golden vectors.

### 2. Native OpenTimestamps Backend & Multi-Source Bitcoin Verification *(Completed)*

- Built-in pure-Python OpenTimestamps v1 client (`NativeOtsBackend`) behind `OtsBackend`, keeping `CliOtsBackend` as an optional swappable backend and interoperability reference.
- Pluggable `BitcoinVerifier` with `BitcoinCoreRpcVerifier` (local/SSH-tunnel/LAN/Tailscale Bitcoin Core node, zero third-party trust) and `PublicQuorumVerifier` (default 3-of-4 independent public APIs with 80-byte PoW header checks and fail-closed disagreement handling).
- Explicit `--offline` mode and transparent verification-source reporting across `verify`, `fsck`, and `status`.

---

## Active Priorities (In Order)

### 3. Codebase Tightening & Maintenance Hygiene

Before expanding platform coverage, reduce accidental complexity in the largest existing modules (`sync.py`, `records.py`, `cli.py`, `ots/verifier.py`) by removing redundant paths and keeping flows flat—strictly deletion and simplification, without mechanical file-splitting or new abstractions.

### 4. Native Windows Support (`windows-latest` CI)

Extend Fossils beyond Linux with native Windows support and `windows-latest` CI coverage (directly simplified by Priority 2 removing the external `ots` CLI requirement, leaving only `git`, `age`, and Windows built-in OpenSSH `ssh-keygen`):

- Replace POSIX-only `fcntl` repo locking (`git.py`) and guard POSIX-only `start_new_session=True` / `SSH_ASKPASS=/bin/false` / `pty` test helpers.
- Handle read-only `.git/objects/pack/*` files during temporary directory cleanup (`onexc` permission clearing).
- Make `export.py` directory replacement and permissions cross-platform (avoiding POSIX `umask`/`chmod` assumptions and Windows `os.replace` over existing directories).
- Make `config edit` editor defaults/argument splitting and `file://` URL normalization platform-aware.
- Verify `core.autocrlf=false` line-ending preservation and Windows reserved filename guards on native Windows CI.

### 5. Lightweight Onboarding & Packaging Polish

Keep onboarding friction low without adding new subsystems:

- PyPI packaging (`pipx install fossils`) and release-proof automation.
- Practical documentation improvements (including eventual i18n) and clear recovery hints in CLI errors.
- Optional small interactive `fossils init` only if it stays a thin wrapper over the existing `.git/fossils/config.toml` template.

---

## Explicitly Deferred

- **Scale profiling & OS-level crash/fault injection**: Benchmarking 1,000+ deltas / 10,000+ proofs and testing hard `SIGKILL` / ENOSPC scenarios prior to `v1.0`.
- **macOS native support**: Deferred until hardware/need arises; expected to follow naturally once Windows + Linux portability is in place.
