# Fossils Roadmap

This document outlines the completed milestones and remaining engineering priorities. It focuses on **what we are working on next and what we deliberately choose NOT to expand**, rather than speculative release dates.

## Current Baseline (`v0.6.3`)

- Complete core workflow: Git-native Bitcoin timestamping (`stamp`, `merkle-v1` / `fossils-v2` with built-in pure-Python OTS v1 client + `BitcoinVerifier` RPC/quorum backends), `age`-encrypted multi-device sync (`epush` / `epull`), append-only G-Set proof records (`refs/fossils/records`), zero-leakage proof publishing (`publish` with `.gitattributes` LF protection), full & selective standalone evidence export/verification (`export` / `verify`), offline bidirectional lookup (`search`), and disaster-recovery drills (`fsck`).
- Zero third-party Python runtime dependencies, native Linux & Windows support (verified on Linux + sharded `windows-latest` CI), executable state-transition sync test matrix ([docs/SYNC_MATRIX.md](./SYNC_MATRIX.md)), dual-verifier conformance tests (`fossils verify` vs. standalone `VERIFY.md`), frozen cross-version golden vectors, automated GitHub release-proof attachment, an interactive static `Try it` verification demo, and practical troubleshooting docs ([docs/FAQ.md](./FAQ.md)).

## Scope Freeze & Anti-Bloat Principle

Fossils' core functional scope is **feature-complete**. Every additional subsystem multiplies state combinations and long-term maintenance cost for a tool whose primary value is auditability and longevity.

- **No new major subsystems**: Fossils will not expand into a hosted service, custom database, GUI, background daemon, multi-chain notary, web-based general proof verifier, or general-purpose backup suite. (The static `Try it` page remains purely a conceptual demo; editor integrations belong in separate repositories.)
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
- Explicit `fsck --offline` mode (with `status` always offline and `verify` always strict) and transparent verification-source reporting across `verify`, `fsck`, and `status`.

### 3. Native Windows Support (`windows-latest` CI) *(Completed)*

- Portable repo locking (`fcntl` / `msvcrt` with fail-closed `EACCES` handling), stdlib capability detection (zero `sys.platform` branches in `src/fossils/`), read-only `.git/objects/*` temp cleanup (`onexc`), `os.O_BINARY` file hashing, Windows drive-letter/`file://` URL normalization, `export` directory replacement, and safe non-UTF-8 (GBK/cp1252) stdio handling.
- Cross-platform line-ending defense-in-depth: public `proofs` branches ship root `.gitattributes` (`* -text`), `fsck --publish` audits its content, both verifiers emit explicit CRLF diagnostics, and `docs/FAQ.md` documents Windows/CRLF pitfalls.
- Sharded `windows-latest` CI coverage alongside Linux Python 3.12/3.13, Ruff lint, and wheel build checks.

---

## Ongoing & Active Priorities (Path to `v1.0`)

### 4. Codebase Tightening & Maintenance Hygiene *(Ongoing)*

Continuous simplification, invariant tightening, and hardening passes ("spring cleaning") rather than a one-time milestone:

- Ongoing passes across core modules (`sync.py`, `records.py`, `cli.py`, `ots/verifier.py`, `git.py`, `stamp.py`) to flatten flows, unify batched Git plumbing, enforce valid-by-construction boundaries (`RecordsCommit`, `PendingReceipt`), and delete dead paths without speculative abstractions (see [docs/dev/REFACTOR.md](./dev/REFACTOR.md)).
- Keep architecture guardrails (`tests/unit/test_guardrails.py`) and cross-version golden vectors tight as the codebase evolves.

### 5. Distribution, Platform Closure & Onboarding

Make first-time adoption fast and intuitive without adding subsystems or hidden global state:

- **PyPI packaging**: Publish official releases via Trusted Publishing so users can install with `pipx install fossils` / `uv tool install fossils`.
- **Native macOS support & CI**: Add `macos-latest` CI coverage and validate macOS-specific behaviors (including APFS/HFS+ Unicode NFD path handling).
- **Thin interactive `fossils init`**: A minimal interactive setup over `.git/fossils/config.toml` that checks for an existing default Ed25519 signing key (e.g., `~/.ssh/fossils_ed25519`), offers to generate one if missing, and lets subsequent repositories reuse the same key with a single Enter—always writing explicit repo-local configuration with no implicit global state.
- **Focused onboarding docs**: Maintain an entry-level `README.zh-CN.md` (without duplicating the full long-form documentation) and keep [docs/FAQ.md](./FAQ.md) sharp as recurring evaluation and usage questions emerge.

### 6. Workflow QoL Polish

Refine day-to-day ergonomics strictly from real usage:

- Clearer recovery hints in CLI errors and readable summaries across daily commands.
- Documentation-level automation recipes (e.g., scheduled `fossils stamp --update --strict` and reusable release-proof workflows) while keeping Fossils itself daemon-free.

### 7. Extreme Edge-Case Hardening & Pre-`v1.0` Freeze

Systematically research, stress-test, and harden extreme edge cases before freezing `v1.0`:

- **OS-level crash & fault injection**: `SIGKILL` interruption mid-write (records, outer cache, `epull` replay, `export` directory swap), `ENOSPC`, read-only permissions, cross-filesystem (`EXDEV`) atomic replace boundaries, and multi-process lock contention (`fcntl` / `msvcrt`).
- **Git & filesystem edge cases**: Linked worktrees (`.git` file), bare and shallow repositories, detached `HEAD`, orphan/empty trees, SHA-256 object-format repositories, macOS Unicode NFD paths, and hostile host `git config` settings.
- **Scale & path limits**: Profiling and stress-testing 1,000+ deltas, 10,000+ proofs, large file counts / binary payloads, deep directory nesting, and Windows `MAX_PATH` limits.
- **Network & adversarial inputs**: Stalled, malformed, oversized, or conflicting public Bitcoin API responses (including chain reorganizations), deeply nested or malformed `signed.ots` proofs, and boundary-sized `inclusion.json` payloads.
- **`v1.0` contract freeze review**: Final audit of on-disk formats (`fossils-v2`, `merkle-v1`, `fossils-inclusion-v2`, encrypted sync layout), CLI flags, configuration keys, and exit codes before declaring `v1.0` stability.

---

## Long-Term Separate Ecosystem Projects

To keep Fossils core minimal and zero-dependency, editor and knowledge-base integrations are planned as **separate repositories** rather than additions to this codebase:

- **VS Code extension** — thin wrapper over the stable `fossils` CLI for developers and technical writers.
- **Obsidian plugin** — thin wrapper over the stable `fossils` CLI for writers and researchers working in Markdown vaults.
