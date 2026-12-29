# Hardening, Chaos & Numerical Scale Matrix

This document defines the systematic fault-domain, adversarial-input, crash-recovery, and numerical scale-stress specification for Fossils. It complements [SYNC_MATRIX.md](./SYNC_MATRIX.md) (which exhaustively specifies the logical state-transition matrix of `epush` / `epull`) by covering cross-cutting infrastructure failures, hostile host environments, extreme repository/filesystem topologies, Byzantine network faults, cryptographic payload bombs, and large-scale resource benchmarks.

Every deterministic table (`Table T`, `G`, `H`, `N`, `P`) maps to dedicated automated tests under `tests/unit/` and `tests/integration/` (run on every CI build). `Table S` lives in `tests/hardening/stress_table_s.py`—intentionally placed under `tests/hardening/` without a `test_` filename prefix so default `pytest` runs and CI skip it automatically.

---

## 1. First-Principles Fault Model & Core Invariants

At runtime, a `fossils` process interacts with the external world across **five orthogonal fault axes**:

```text
Fossils Process
 ├── [Axis 1] Storage & Filesystem       (ENOSPC, EIO, EXDEV, bit-rot, permissions, FS semantics)
 ├── [Axis 2] Network & Remote Services  (Git remotes, OTS calendars, Bitcoin RPC / public APIs)
 ├── [Axis 3] Process & Compute Limits   (SIGKILL, concurrency locks, RAM/FD/ARG_MAX, clock jumps)
 ├── [Axis 4] Host Env & Subprocesses    (hostile git config/hooks, locales, missing/broken tools)
 └── [Axis 5] Data Topology & Payloads   (unusual Git repos, extreme scale, adversarial payloads)
```

Across every cell in this matrix, Fossils enforces **four global invariants**:

1. **Fail-Closed (Zero False Positives)**: Any corruption, truncation, quorum disagreement, tampering, path violation, or limit breach fails loudly with the proper error class—never silently skipping or succeeding.
2. **Non-Destructive (All-or-Nothing State Transitions)**: Mid-flight failures (`ENOSPC`, `EXDEV`, `EACCES`, `SIGKILL`, network drop, lock contention) must never corrupt or overwrite previously valid authoritative state (`work_branch`, `refs/fossils/records`, valid `pending/signed.ots`, healthy `outer_cache.git`, existing `export` directories, or ignored local files).
3. **Idempotent Crash Recovery**: After an abrupt `SIGKILL` at any point, `fossils fsck` clearly diagnoses state (if any cache/temp residue exists) and re-running the interrupted command converges cleanly without data loss.
4. **Bounded Resources**: Time, memory, open file descriptors, and external subprocess counts remain linearly bounded or hard-capped regardless of input size or adversarial crafting.

---

## 2. Atomic Transaction Boundaries (Write-Path Convergence)

Most crash, disk-full, permission, and concurrency failures converge onto **seven durable write boundaries** in Fossils. Each boundary follows a strict **stage-first, verify-before-swap, atomic-commit** discipline:

| Tx ID | Durable Target | Atomic Commit Mechanism | Post-Crash / Mid-Failure Guarantee |
| --- | --- | --- | --- |
| **TX-1** | `.git/fossils/pending/<id>/` | Stage in same-parent temp dir/file, verify fully, then `os.replace` | Never leaves half-written pending dirs treated as valid; never overwrites a stronger/valid `signed.ots` |
| **TX-2** | `refs/fossils/records` | Git plumbing (`hash-object` / `mktree` / `commit-tree`) → CAS `update-ref` | G-Set proof monotonicity preserved; concurrent CAS race raises `ConflictError` (`4`) |
| **TX-3** | `.git/fossils/outer_cache.git` | Rebuild corrupted cache in same-parent temp repo, verify reachability, then swap | Unreachable remote or failed rebuild never deletes an existing healthy cache |
| **TX-4** | Encrypted sync remote (`epush`) | Verify `bundle_list_heads` → encrypt → `--force-with-lease` → update local tracking refs | Rejected push leaves remote & local refs untouched; post-push local crash converges via `epull` |
| **TX-5** | Local recovery (`epull`) | Isolated decrypt/replay → verify records → update `remote/*` → apply `work_branch` / `records` | Under `--strict`, verification or worktree conflict leaves `work_branch`, worktree & `records` untouched |
| **TX-6** | Evidence export dir (`export`) | Assemble & verify in target's parent temp dir → atomic directory swap | Never deletes an existing target dir before replacement succeeds; never leaves a bogus complete dir |
| **TX-7** | Public proofs branch (`publish`) | Git plumbing (including root `.gitattributes`) → CAS push | Never drops existing remote proofs; never corrupts `.gitattributes` LF protection |

---

## 3. Table Overview & Execution Tiers

| Table | Scope | Cell IDs | Test / Harness File | Execution Tier |
| --- | --- | --- | --- | --- |
| **Table T** | Atomic transactions, OS faults, bit-rot & multi-process locking | `T01`–`T14` | `tests/integration/test_hardening_transactions.py` | Default CI (deterministic faults); high-iteration `SIGKILL` runs in `S12` |
| **Table G** | Extreme Git repository topologies & filesystem semantics | `G01`–`G14` | `tests/integration/test_hardening_git_host.py` | Default CI (Linux / macOS / Windows) |
| **Table H** | Hostile host environment, global Git config & external toolchains | `H01`–`H10` | `tests/integration/test_hardening_git_host.py` | Default CI |
| **Table N** | Network failures, protocol malformations & Byzantine Bitcoin/OTS sources | `N01`–`N14` | `tests/unit/test_hardening_network_payloads.py` (+ `tests/unit/test_ots_native.py`) | Default CI (real local `http.server` / TCP sockets) |
| **Table P** | Adversarial cryptographic payloads, parser bombs & dual-verifier conformance | `P01`–`P12` | `tests/unit/test_hardening_network_payloads.py` (+ `tests/integration/test_stamp_export_verify.py`) | Default CI |
| **Table S** | Numerical scale limits, peak RSS, FD ceilings & `SIGKILL` chaos loops | `S01`–`S12` | `tests/hardening/stress_table_s.py` | Standalone local stress harness (**not** collected by default `pytest` / CI) |

---

## 4. Table T — Atomic Transactions, OS Faults, Bit-Rot & Locking

| ID | Target / Tx | Injected Fault | Expected Outcome & Invariant |
| --- | --- | --- | --- |
| `T01` | TX-1 `pending/` | `ENOSPC` / `OSError` mid-write during `stamp` or `stamp --update` upgrade | Existing valid `signed.ots` remains byte-identical; no half-written `.tmp-*` is mistaken for a pending entry |
| `T02` | TX-1 → TX-2 | Process killed after `refs/fossils/records` admits proof, before `pending/<id>` is deleted | Re-running `stamp --update` converges idempotently, removes the already-admitted pending entry, and leaves `records` intact |
| `T03` | TX-2 `records` | Concurrent writer advances `refs/fossils/records` during CAS `update-ref` | Raises `ConflictError` (`4`); never swallowed into `deferred` or success; zero proof loss |
| `T04` | TX-3 `outer_cache` | `outer_cache.git` has missing loose object, corrupt `config`, or dangling `HEAD` while remote is unreachable (then reachable) | Fails cleanly (`1`) without wiping healthy state when offline; auto-rebuilds non-destructively once remote returns |
| `T05` | TX-4 `epush` | Remote `--force-with-lease` succeeds, but process dies before updating local `remote/*` and `synced/*` | Remote commit is intact; next `epush` blocks (`4`) and instructs `epull`; `epull` converges cleanly |
| `T06` | TX-4 `epush` | External `git commit` advances `work_branch` while `git bundle create` is running | `bundle_list_heads` catches the TOCTOU drift and raises `ConflictError` (`4`); remote & tracking refs untouched |
| `T07` | TX-5 `epull` | `ENOSPC` / `EIO` mid-way through replaying delta $k$ of $N$ | Temporary `refs/fossils/tmp/*` cleaned up; local `remote/*`, `work_branch`, and `records` completely untouched |
| `T08` | TX-6 `export` | Export target resides on a different mount/filesystem from system `TMPDIR` (cross-device `EXDEV`) | Staging occurs under the target's parent directory (avoiding `EXDEV`); existing target stays intact on error |
| `T09` | TX-6 `export` | Existing target dir contains read-only files (Windows/POSIX) and replacement fails mid-way (or succeeds) | On failure, existing target remains intact; on success, read-only files are cleanly replaced |
| `T10` | Repo Bit-rot | 1-byte flip or truncation in an admitted proof blob under `.git/objects/` | `fsck`, `export`, and `verify` fail closed with clear corruption diagnostics; never silently skipped |
| `T11` | `pending/` Bit-rot | Corrupt entries inside `.git/fossils/pending/` (0-byte file, truncated `.ots`, missing file, mismatched `meta.json` digest / tampered `work.sig`, nested dir) | Corrupted entry is isolated and reported (`unreadable` / `upgrade_errors`) without blocking healthy siblings |
| `T12` | Read-Only Media | Repository directory and `.git/objects/` mounted/chmodded read-only (`a-w`) | Read-only commands (`verify`, `status`, `search`, `fsck`, `export` to writable dest) succeed or fail cleanly with `error:` (zero tracebacks) |
| `T13` | Multi-Process Lock | Two real subprocesses run mutating commands (`epush` / `epull` / `stamp`) simultaneously on one repo | `fcntl` / `msvcrt` enforces mutual exclusion; loser exits cleanly without corrupting repository state |
| `T14` | Stale Lock Recovery | Lock-holding child process is terminated with `SIGKILL`, leaving `.git/fossils/lock` on disk | OS releases the file lock; the next command acquires the lock immediately without hanging |

---

## 5. Table G — Extreme Git Topologies & Filesystem Semantics

| ID | Topology / FS Edge Case | Commands Covered | Expected Outcome & Invariant |
| --- | --- | --- | --- |
| `G01` | **Linked Worktree** (`.git` is a regular `gitdir:` pointer file, not a directory) | `init`, `status`, `stamp`, `epush`, `epull`, `export`, `fsck` | Resolves `git-dir` / `git-common-dir` properly; never assumes `.git` is a directory or corrupts shared repo state |
| `G02` | **Bare Repository** (no working tree) | `status`, `search`, `export`, `fsck`, `epush`, `stamp` | Supported read/plumbing commands work or fail cleanly with `ConfigError` (`2`); no raw `git` tracebacks |
| `G03` | **Detached `HEAD`** | `status`, `stamp`, `export`, `epush`, `epull` | Handled explicitly without creating bogus `refs/heads/HEAD` or mutating the wrong branch |
| `G04` | **Orphan Branch & Empty Tree** (0-file commit `4b825dc...`) | `stamp`, `export`, `verify`, `VERIFY.md`, `epush`, `epull` | Empty-tree Merkle root (`0x02` domain separator) passes end-to-end with 100% conformance between `verify` and `VERIFY.md` |
| `G05` | **SHA-256 Repo (Non-Sync Commands)** (`git init --object-format=sha256`) | `init`, `stamp`, `status`, `search`, `publish`, `export`, `verify`, `fsck` | Zero 40-hex OID assumptions across CLI, `--json`, `--csv`, publish audit, and record verification |
| `G06` | **Special Tree Entries**: Git submodule (`160000`), symlink (`120000`), executable (`100755`) | `stamp`, `export`, `verify`, `VERIFY.md` | Handled strictly per protocol or rejected fail-closed; never follows symlinks outside the committed tree |
| `G07` | **FIFO Named Pipes & Special Files** | `verify`, `config`, `status`, `stamp --update` | Placing a FIFO at `config.toml`, `proof/*`, `pending/*`, or a verified work file fails closed immediately without hanging |
| `G08` | **Case-Collision Paths** (`Notes.md` and `notes.md` in same Git tree) | `epush`, `export`, `verify` | Cross-platform path guard catches collisions cleanly instead of silently overwriting files on APFS/NTFS |
| `G09` | **macOS Unicode NFD Paths** (`cafe\u0301.md` vs `caf\u00e9.md`) | `stamp`, `export`, `verify`, `VERIFY.md` | Commits and checks exact path bytes without silent rewriting; diagnostics stay accurate |
| `G10` | **Hostile Valid Filenames** (spaces, quotes, parens, backslashes, emoji, newlines, non-UTF-8 bytes) | `stamp`, `export`, `verify`, `VERIFY.md`, `search --json/--csv` | Safely handled or rejected fail-closed; JSON stays valid, CSV stays intact, dual verifiers agree |
| `G11` | **Active Merge Conflict** (`MERGE_HEAD` present with unmerged index entries) | `stamp`, `epush`, `epull`, `status` | Refuses to overwrite conflicted worktree or push inconsistent state; reports status clearly |
| `G12` | **Unborn Repo + Dirty / Ignored Files** | `status`, `stamp`, `epull`, `fsck` | Never creates `refs/heads/<work_branch>` on a dirty unborn checkout; preserves untracked and `.gitignore`d files |
| `G13` | **Partial Clone** (`--filter=blob:none`, missing local blobs) | `stamp`, `epush`, `export`, `fsck` | Fails closed with clear error rather than silently fetching or hashing incomplete trees |
| `G14` | **Path Component & Windows Naming Limits** (255-byte component, reserved names `CON`/`NUL`, trailing dot/space) | `epush`, `export`, `verify` | Rejected uniformly by cross-platform path validation (aligned with `SYNC_MATRIX A15`) |

---

## 6. Table H — Hostile Host Environment & External Toolchains

| ID | Hostile Environment Injection | Scope | Expected Outcome & Invariant |
| --- | --- | --- | --- |
| `H01` | **Output-Polluting `GIT_CONFIG_GLOBAL`**: `color.ui=always`, `core.quotePath=true`, `log.showSignature=true`, `diff.noprefix=true`, `core.abbrev=4`, `i18n.logOutputEncoding=gbk` | All commands | `git.py` isolates all invocations; parsed paths, OIDs, and `--json` output remain completely unpolluted |
| `H02` | **Write-Polluting `GIT_CONFIG_GLOBAL`**: `core.autocrlf=true`, `core.eol=crlf`, `commit.gpgSign=true`, `tag.gpgSign=true`, `core.excludesFile` (ignoring `*.md`), `gc.auto=1` | `stamp`, `epush`, `epull`, `publish`, `export`, `verify` | Plumbing commits ignore global gitignore and GPG signing; committed bytes remain exact |
| `H03` | **Hostile Git Hooks** (`.git/hooks/pre-commit`, `post-checkout`, `post-merge` printing garbage or exiting `1`) | `epush`, `epull`, `publish`, `stamp` | Plumbing paths never invoke hooks; worktree paths are not corrupted by hook stdout |
| `H04` | **Hostile Remote / Protocol Config** (`url.<x>.insteadOf`, `protocol.file.allow=never`, split `pushurl`) | `epush`, `epull`, `publish` | Split fetch/push URLs rejected fail-closed; never silently pushes to an unintended target |
| `H05` | **Harsh Locales & Encodings** (`LANG=C`, `LC_ALL=C`, Windows `CP936`/`CP1252` with non-ASCII paths & subjects) | All commands + `--json` | Zero `UnicodeEncodeError` / `UnicodeDecodeError`; `--json` remains valid ASCII-escaped JSON |
| `H06` | **Passphrase-Protected SSH Key Without TTY** (headless `spawn` / redirected stdin) | `stamp`, `stamp --json` | Fails fast without hanging for a passphrase prompt; emits clean error or JSON error envelope |
| `H07` | **Missing External Binaries** (`git`, `ssh-keygen`, `age`, `ots` absent from `PATH`) | All commands + `status` | Clear missing-tool diagnostic; `status` reports `available=false`; zero unhandled tracebacks |
| `H08` | **Broken / Malicious Tool Shims** (non-zero exit, massive garbage stdout, invalid output format) | `signing`, `age`, `backend_cli` | Fails closed without OOM; stderr/stdout sanitized and bounded |
| `H09` | **Invalid / Mismatched Key Material** (RSA/ECDSA key where Ed25519 required, `authorized_keys` options, passphrase-encrypted `age` identity) | `config`, `stamp`, `epush`, `epull` | Rejected fail-closed at boundary; never silently accepted or hung |
| `H10` | **Wall-Clock Jump** (`time.time()` jumping backwards/forwards by years during execution) | HTTP / RPC deadline enforcement | All timeouts rely strictly on `time.monotonic()`, unaffected by wall-clock jumps |

---

## 7. Table N — Network Failures, Protocol Malformations & Byzantine Sources

> Tested against real local TCP sockets (`http.server`) rather than mocks alone.

| ID | Fault Class | Concrete Simulation | Expected Outcome & Invariant |
| --- | --- | --- | --- |
| `N01` | **TCP Blackhole / Accept-and-Hang** | Server accepts TCP connection and sends zero bytes | Bounded by per-request and shared global deadline; 4-source fan-out does not multiply total stall time |
| `N02` | **Slowloris Drip Attack** | Server trickles 1 byte every 200ms past total deadline | Shared monotonic deadline aborts connection cleanly without hanging indefinitely |
| `N03` | **Premature EOF / TCP RST** | Server sends `Content-Length: 4096`, writes 100 bytes, resets socket | Fails closed with clean `FossilsError`; truncated body never treated as valid |
| `N04` | **Infinite / Oversized Stream (OOM DoS)** | Server streams > `MAX_HTTP_BYTES` (e.g. 50 MB) | Aborts immediately upon crossing `MAX_HTTP_BYTES` with constant bounded memory |
| `N05` | **Redirect Traps & SSRF** | 302 loop; HTTPS → HTTP downgrade; redirect to `file://` or `127.0.0.1` | Redirects blocked fail-closed; auth headers never leaked across hosts |
| `N06` | **Malformed / Non-JSON HTTP 200** | HTML error page, empty body, 500-deep nested JSON, `NaN`/`Infinity`, wrong JSON field types | Clean `FossilsError` / `VerificationError`; zero `RecursionError`, `KeyError`, or `TypeError` |
| `N07` | **80-Byte Header Length & Hash Lying** | 79B/81B raw header; computed hash ≠ claimed hash; `merkle_root` ≠ OTS leaf | `VerificationError` (`3`) fail-closed |
| `N08` | **Forged PoW Target Bits** | `bits` with `exponent > 32`, negative sign bit, `mantissa == 0`, `target > _BITCOIN_MAX_TARGET`, or `hash > target` | `VerificationError` (`3`) fail-closed |
| `N09` | **3-of-4 Quorum Split (2 vs 2)** | 2 sources return valid header A, 2 sources return valid header B | Fails closed (no quorum of 3) |
| `N10` | **3-of-4 Quorum Degradation** | 2 sources agree, 1 times out, 1 returns HTTP 500 | Fails closed (quorum 3 not met) |
| `N11` | **3-of-4 Minority Disagreement (3 vs 1)** | 3 sources return valid header A, 1 returns conflicting header B | Enforces documented disagreement policy deterministically (never silently returns B) |
| `N12` | **Simulated Chain Reorg** | Same height `H` returns header A on call 1, conflicting header B on call 2 | Cache coherence and provenance reporting remain consistent and fail-closed on conflict |
| `N13` | **Poisoned OTS Calendar** | Returns >1 MB payload, garbage bytes, mismatched root digest, or downgrades an already-confirmed `.ots` to pending | Full verification runs before disk write; existing valid `signed.ots` is never clobbered |
| `N14` | **Credential Redaction Audit** | URLs containing `user:secret@` trigger timeout, HTTP 500, auth error, and `--json` error | Plaintext credentials appear **zero times** across stderr, `--json` stdout, and error strings |

---

## 8. Table P — Adversarial Cryptographic Payloads & Dual-Verifier Conformance

| ID | Payload Class | Concrete Construction | Expected Outcome & Invariant |
| --- | --- | --- | --- |
| `P01` | **OTS Depth Limit Boundary** | Operation chain depth = `_MAX_OTS_DEPTH` (`256`) vs `257` | `256` accepted; `257` rejected immediately with `VerificationError` (no Python stack overflow) |
| `P02` | **OTS Node Count Boundary** | Forked tree nodes = `_MAX_OTS_NODES` (`4096`) vs `4097` | `4096` accepted; `4097` rejected immediately with `VerificationError` |
| `P03` | **OTS Operator Expansion Bomb** | Repeated `OP_HEXLIFY` (32→64→…→8192) or oversized `OP_APPEND` hitting `_MAX_OP_MSG_BYTES` (`4096`) / `_MAX_VARBYTES` (`8192`) | Rejected immediately upon crossing limit; negligible CPU/RAM |
| `P04` | **OTS Wire Edge Cases** | 1 trailing garbage byte after valid proof, unknown attestation tag, non-SHA256 header opcode, invalid `PendingAttestation` URI (newline/space/`javascript:`) | All rejected fail-closed (`VerificationError`) |
| `P05` | **Multi-Branch Earlier-Height Spoofing** | Single `.ots` combining a valid height-800000 branch with a forged/unverifiable height-500000 branch | Rejected fail-closed; never reports `500000` and never silently ignores an invalid earlier branch |
| `P06` | **`inclusion.json` Path & Size Attacks** | `../escape`, `/etc/passwd`, `C:\foo`, `a\b`, empty path, duplicate paths, oversized file, deeply nested JSON | **Both** `fossils verify` and standalone `VERIFY.md` reject |
| `P07` | **`inclusion.json` Merkle Tampering** | Flipped sibling hash, flipped left/right direction bit, mismatched tree height/leaf count, forged proof against empty tree | **Both** `fossils verify` and standalone `VERIFY.md` reject |
| `P08` | **Records Path Spoofing** | `proofs/merkle-v1/<H>/<proof-id>` directory name disagrees with recomputed `digest.merkle-v1` or `proof-id` | Rejected by all consumers (`fsck`, `epull`, `export`, `publish`, `search`) |
| `P09` | **Records Canonical Layout Violations** | Extra 5th file inside proof dir, non-`100644` file mode (`100755`/`120000`), any file exceeding `PROOF_MAX_SIZES` by 1 byte | Rejected fail-closed |
| `P10` | **Cross-Snapshot Signature Replay** | Valid `work.sig` copied onto a different `digest.merkle-v1` with a matching valid `.ots` | Signature verification fails closed (`VerificationError`) |
| `P11` | **Untrusted Signer Injection** | Cryptographically valid signature + confirmed OTS, but `author.pub` fingerprint absent from `trusted_fingerprints` / `--require-signer` | Rejected by `epull --strict` and `verify --require-signer` |
| `P12` | **Dual-Verifier Adversarial Parity** | Run `P06`–`P11` plus CRLF line-ending tampering and stray hidden file injection against both `fossils verify` and standalone `VERIFY.md` | 100% pass/fail parity between both independent verifiers |

---

## 9. Table S — Numerical Scale, Memory, FD & `SIGKILL` Chaos Suite

> **Location & execution model**: Implemented in `tests/hardening/stress_table_s.py`. Because the file intentionally omits the `test_` prefix, default `pytest` runs and CI do **not** execute it. Run it locally on demand (`python3 tests/hardening/stress_table_s.py` or `--only S01 S06 S12`). It requires zero network access, generates all fixtures programmatically with real Git plumbing / `age` / `ssh-keygen` / `fossils.ots.wire`, creates temporary repositories under the OS native temp directory (`/tmp` on Linux/WSL to avoid slow cross-OS mounts, overridable via `--workdir`), and cleans up automatically on exit.

| ID | Stress Axis | Target Scale | Programmatic Generation Strategy | Commands / Paths Exercised | Acceptance Redlines |
| --- | --- | --- | --- | --- | --- |
| `S01` | **10k-File Snapshot Tree** | **10,000 files** (nested dirs, mixed ASCII/non-ASCII) | Single `git fast-import` stream (<1s) | `merkle_from_tree`, `stamp`, `export`, `verify`, `VERIFY.md` | Linear $O(N)$ wall time, zero per-file subprocesses, zero `ARG_MAX` errors, dual-verifier pass |
| `S02` | **100k-File Extreme Tree** | **100,000 files** (local high-watermark run) | Single `git fast-import` stream | `merkle_from_tree`, `merkle_roots_for_trees` | ~10x scaling vs `S01` (no $O(N^2)$ knee), bounded peak RSS |
| `S03` | **10k Admitted Proofs** | **10,000 proofs** in `refs/fossils/records` | 1 real `digest` + `work.sig` paired with 10,000 distinct random-salt valid `signed.ots` via `wire.serialize_ots_proof` → single `git fast-import` (<2s) | `status --json`, `search --json`, `publish`, `fsck --offline`, G-Set merge | Full untruncated `--json` output, linear merge/listing, batched `cat-file --batch` |
| `S04` | **2k History Commits × 200 Real Signed Proofs** | **2,000 work commits**, **200 distinct signed proofs** | `git fast-import` for 2,000 commits + 200 real `ssh-keygen` signatures + synthetic `.ots` | `status`, `search`, `merkle_roots_for_trees` | Linear history alignment without redundant subprocesses or quadratic rescanning |
| `S05` | **1,000 Encrypted Sync Deltas** | **1,000 deltas** (`base.age` + `000001.age`…`001000.age`) | `git fast-import` 1,000 inner commits → batched `git bundle` + real `age` encrypt → bare outer remote | Full `epull`, tail-1 `epull`, `fsck --remote --offline` | Flat memory across full replay; tail `epull` decrypts **only 1 delta**; zero leaked temp refs |
| `S06` | **Large Binary Streaming Boundary** | **256 MB / 512 MB** incompressible random payload (spanning multiple `.part` chunks) | Chunked `os.urandom` → `git fast-import` | `merkle_from_tree`, `epush` (multi-`.part`), `epull`, `export`, `verify`, `VERIFY.md` | **Peak RSS strictly below payload size** (proves streaming, no full-file RAM load); byte-exact round-trip |
| `S07` | **High-Volume OTS Tree & Header-Cache Stress** | **2,000 proofs** (Cohort A: 20 shared heights; Cohort B: 500 distinct heights) | `make_fake_ots_proof` + in-memory `BitcoinVerifier` returning matching `BlockHeader`s | `NativeOtsBackend.verify_strict`, `fsck --local` | Header fetch count equals exact unique height count (`20` / `500`), zero thread/lock leaks |
| `S08` | **Deep Nesting & Long Paths** | **64 directory levels** + paths **>300 chars** (beyond Windows `MAX_PATH`) | `git fast-import` deep tree | `merkle_from_tree`, `export`, `verify`, `VERIFY.md` | Zero recursion overflow; clean behavior on Linux/macOS and Windows (`core.longpaths` or explicit error) |
| `S09` | **Large Mixed `pending/` Backlog** | **500 pending entries** (450 healthy + 50 varied corruptions) | Batch-written `.git/fossils/pending/` dirs | `status --json`, `stamp --update --strict --json`, `fsck` | All 450 healthy entries admit cleanly; all 50 corrupt entries isolated & reported; zero $O(N^2)$ |
| `S10` | **Selective Disclosure Scale Extremes** | `S01` 10,000-file tree: `--only` **1 file** vs **5,000 files** | Reuses `S01` repo | `export --only`, `verify`, `VERIFY.md` | 1-file `inclusion.json` stays $O(\log N)$ small; 5,000-file disclosure hits neither OOM nor `ARG_MAX` |
| `S11` | **Strict Open-FD Ceiling** | `RLIMIT_NOFILE = 128` (stricter than macOS default `256`) running scaled `S01` (2k) + `S03` (2k) + `S05` (200) | `resource.setrlimit(RLIMIT_NOFILE, ...)` | `merkle`, `export`, `verify`, `epull`, `fsck` | Zero `EMFILE` (`Too many open files`) errors across entire run |
| `S12` | **High-Frequency `SIGKILL` Chaos Loop** | **100 iterations each** of `epush`, `epull`, `stamp`, `export` killed at random 5ms–300ms delays | Real subprocess `Popen` + random delay + `os.kill(SIGKILL)` → `fsck` + retry | TX-1 through TX-6 end-to-end | **100/100 iterations**: zero unrecoverable corruption, zero data loss, retry converges cleanly |
