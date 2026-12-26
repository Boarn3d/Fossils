# Fossils Roadmap

This document outlines the completed milestones and remaining engineering priorities. It focuses on **what we are working on next and what we deliberately choose NOT to expand**, rather than speculative release dates.

## Current Baseline (Post-`v0.5.0`)

- Complete core workflow: Git-native Bitcoin timestamping (`stamp`, `merkle-v1` / `fossils-v2` with built-in pure-Python OTS v1 client + `BitcoinVerifier` RPC/quorum backends), `age`-encrypted multi-device sync (`epush` / `epull`), append-only G-Set proof records (`refs/fossils/records`), zero-leakage proof publishing (`publish` with `.gitattributes` LF protection), full & selective standalone evidence export/verification (`export` / `verify`), offline bidirectional lookup (`search`), and disaster-recovery drills (`fsck`).
- Zero third-party Python runtime dependencies, native Linux & Windows support (verified on Linux + sharded `windows-latest` CI), executable state-transition sync test matrix ([docs/SYNC_MATRIX.md](./SYNC_MATRIX.md)), dual-verifier conformance tests (`fossils verify` vs. standalone `VERIFY.md`), frozen cross-version golden vectors, and practical troubleshooting docs ([docs/FAQ.md](./FAQ.md)).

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

### 3. Codebase Tightening & Maintenance Hygiene *(Completed)*

- Reduced accidental complexity in the largest modules (`sync.py`, `records.py`, `cli.py`, `ots/verifier.py`, `git.py`) by flattening flows, unifying batched Git plumbing (`_cat_file_batch`, batched ref/tree lookups), and eliminating redundant paths without mechanical file-splitting or new abstractions.
- Added offline bidirectional commit/proof lookup (`fossils search` with streaming atomic CSV export), strict unambiguous version selectors, and richer `status` output.

### 4. Native Windows Support (`windows-latest` CI) *(Completed)*

- Portable repo locking (`fcntl` / `msvcrt` with fail-closed `EACCES` handling), stdlib capability detection (zero `sys.platform` branches in `src/fossils/`), read-only `.git/objects/*` temp cleanup (`onexc`), `os.O_BINARY` file hashing, Windows drive-letter/`file://` URL normalization, `export` directory replacement, and safe non-UTF-8 (GBK/cp1252) stdio handling.
- Cross-platform line-ending defense-in-depth: public `proofs` branches ship root `.gitattributes` (`* -text`), `fsck --publish` audits its content, both verifiers emit explicit CRLF diagnostics, and `docs/FAQ.md` documents Windows/CRLF pitfalls.
- Sharded `windows-latest` CI coverage alongside Linux Python 3.12/3.13, Ruff lint, and wheel build checks.

---

## Active Priorities

### 5. Lightweight Onboarding & Packaging Polish

Keep onboarding friction low without adding new subsystems:

- PyPI packaging (`pipx install fossils`) and release-proof automation.
- Practical documentation improvements (including eventual i18n) and clear recovery hints in CLI errors.
- Optional small interactive `fossils init` only if it stays a thin wrapper over the existing `.git/fossils/config.toml` template.

---

## Explicitly Deferred

- **Scale profiling & OS-level crash/fault injection**: Benchmarking 1,000+ deltas / 10,000+ proofs and testing hard `SIGKILL` / ENOSPC scenarios prior to `v1.0`.
- **macOS native support**: Deferred until hardware/need arises; expected to work naturally given stdlib capability detection across `src/fossils/`.
