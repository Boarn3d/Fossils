# Encrypted Sync State-Space Matrix (`epush` / `epull`)

This document defines the formal state-space and transition specification for Fossils encrypted sync (`fossils epush` and `fossils epull`). It is scoped strictly to the sync subsystem (orthogonal workflows such as `stamp`, `export`, and `publish` are specified in [PROTOCOL.md](../PROTOCOL.md)).

Every table maps **1-to-1** to a dedicated integration test file under `tests/integration/`, and every numbered cell ID (`A01`, `B01`, …) corresponds directly to a test case.

---

## 1. Formal Transition Model & Orthogonal State Dimensions

We model each sync operation as a deterministic state transition:

```text
(S_{t+1}, Y_t) = T(S_t, A_t, E_t)
```

where:
- **$S_t$ (Pre-State)**: Pure initial repository, remote, cache, key, and baseline facts prior to invoking the command.
- **$A_t$ (Action)**: The user command and flags (`epush` or `epull`).
- **$E_t$ (External Runtime Events)**: Events occurring during execution (concurrent remote branch moves, concurrent local ref CAS races, OTS verification node availability).
- **$Y_t$ (Outcome)**: Exit code, exception class, and structured return statuses (`PushResult` / `PullResult`).
- **$S_{t+1}$ (Post-State)**: Resulting remote refs, main-repo refs, working tree, and cache state.

### Pre-State Dimensions ($S_t$)

Properties that can hold simultaneously are represented as independent boolean predicates rather than forced into fake mutually-exclusive enums:

| Group | Axis | Exact Domain |
| --- | --- | --- |
| **Work Repo** | **W1** Repository compliance predicates | `(is_shallow: bool, has_lfs_pointer: bool, has_corrupt_objects: bool)` — evaluated in strict guard order (Table J) |
| | **W2** `work` topology (`local` vs `remote/work`) | `{unborn, first_sync(no remote/work), synced, ahead, behind, diverged}` |
| | **W3** Worktree & `HEAD` state (`epull`) | `(worktree_dirty_or_ignored_conflict: bool, head_on_work_branch: bool, repo_unborn: bool)` |
| | **W4** `work_branch` config match | `{matches_synced_branch, changed_to_different_branch}` |
| **Records** | **R1** `records` topology (`local` vs `remote/records`) | `{both_empty, local_absent, synced, ahead, behind, diverged}` |
| | **R2** Remote `records` input properties (`epull`) | `(has_new_proofs: bool, trusted_fps_configured: bool, all_signers_trusted: bool, tree_and_proofs_valid: bool, gset_monotonic: bool)` |
| **Remote** | **O1** Outer branch initial state | `{empty(absent), base_only, base_plus_deltas, invalid_layout, split_url_or_unreachable}` |
| | **O2** Physical storage format | `{inner: sha1\|sha256} × {outer: sha1\|sha256} × {base: single\|part} × {delta: single\|part}` (16 exhaustive cells) |
| **Cache** | **C1** Disposable `outer_cache.git` state | `{warm_hit(synced==outer_head), behind_same_base, behind_new_base, missing(deleted), corrupt(config_or_missing_blob)}` |
| **Keys & Baseline** | **K1** Durable main-repo baseline (`refs/fossils/remote/recipients`) | `{valid_matching_base_oid, valid_old_base_oid, missing, corrupt(malformed_or_non_blob)}` |
| | **K2** Local effective encryption targets vs baseline | `{unchanged, add_recipient, remove_recipient, rotate_identity_inplace, recipient_only_writer, partial_identity_only, none_or_missing_file}` |
| | **K3** Local decryption capability vs remote ciphertext | `{decrypts_all, decrypts_base_fails_delta, fails_base(unauthorized/wrong_key), corrupt_ciphertext_or_bundle}` |

### Actions ($A_t$) & External Runtime Events ($E_t$)

| Symbol | Dimension | Domain |
| --- | --- | --- |
| **$A_t$** | **P1** `epush` invocation | `{auto, --delta, --full, --full --force, invalid_flag_combo}` |
| | **P2** `epull` invocation | `{default, --strict}` |
| **$E_t$** | **E1** Remote concurrency | `{stable, remote_moved_before_fetch, remote_moved_before_push_cas}` |
| | **E2** Local concurrency | `{stable, work_ref_moved_during_bundle, records_ref_cas_conflict}` |
| | **E3** External OTS node (`epull`) | `{reachable_confirmed, unavailable}` |

### State Storage Invariant (Trust vs. Cache Separation)

| Tier | Location | Refs / Files | Deletion Consequence |
| --- | --- | --- | --- |
| **Authoritative** | Main repo / `.git/fossils/` | `refs/heads/<work_branch>`, `refs/fossils/records`, `config.toml`, `pending/`, private keys | Irreplaceable user data |
| **Durable Sync Safety State** | Main repo `refs/fossils/remote/*` | `refs/fossils/remote/work`, `refs/fossils/remote/records`, **`refs/fossils/remote/recipients`** (`<base_oid> <targets_digest>\n`) | Never stored in `outer_cache.git`; missing/corrupt/stale `remote/recipients` forces fail-closed `epush --full` |
| **Rebuildable Derived Cache** | `.git/fossils/outer_cache.git` | `refs/fossils/synced/head`, `refs/fossils/synced/work-branch`, `refs/fossils/outer/<branch>`, outer objects | Deleting `outer_cache.git` at any time **must never weaken any security invariant** |

---

## 2. Table-to-Test-File Mapping

| Table | Scope | 1-to-1 Test File |
| --- | --- | --- |
| **Table A** | `epush` pre-flight guards, config, and mode legality | `tests/integration/test_sync_matrix_epush_guards.py` |
| **Table B** | `epush` keys × durable baseline × cache × single/multi-device recovery | `tests/integration/test_sync_matrix_epush_keys.py` |
| **Table C** | `epush` `work` × `records` full 60-cell topology Cartesian product | `tests/integration/test_sync_matrix_epush_topology.py` |
| **Table D** | `epull` fetch, replay, cache self-heal, decryption, and baseline update | `tests/integration/test_sync_matrix_epull_replay.py` |
| **Table E** | `epull` worktree apply, records merge, and `--strict` decision matrix | `tests/integration/test_sync_matrix_epull_apply.py` |
| **Table F** | Physical format exhaustive 16-cell matrix + dynamic transition (`F01`–`F17`) | `tests/integration/test_sync_matrix_formats.py` |
| **Table G** | Multi-device deterministic sequences, seeded state-machine model & invariants | `tests/integration/test_sync_state_machine.py` |
| **Table I** | Multi-device recipient configuration alignment & misalignment boundaries | `tests/integration/test_sync_matrix_multi_device_keys.py` |
| **Table J** | Compound errors and deterministic guard evaluation precedence | `tests/integration/test_sync_matrix_precedence.py` |

---

## 3. Table A — `epush` Pre-Flight Guards, Config & Mode Legality

> **Test file**: `tests/integration/test_sync_matrix_epush_guards.py`
>
> `*` denotes a short-circuited / don't-care axis because an earlier guard deterministically decides the outcome.

| ID | Precondition (`P1` / `W1` / `W4` / `O1` / `C1` / `E1` / `E2`) | Expected Outcome ($Y_t$) | Post-Condition Invariants ($S_{t+1}$) |
| --- | --- | --- | --- |
| `A01` | `P1`: `--full` and `--delta` both set | Exit `2` (`ConfigError`) | Remote & local refs untouched |
| `A02` | `P1`: `--force` without `--full` | Exit `2` (`ConfigError`) | Remote & local refs untouched |
| `A03` | Missing `[sync].work_branch`, `[sync].remote`, or `[sync].remote_branch` | Exit `2` (`ConfigError`) | Remote & local refs untouched |
| `A04` | Neither `age_identities` nor `age_recipients` configured, OR configured identity file does not exist | Exit `2` (`ConfigError`) | Remote & local refs untouched |
| `A05` | `W2`: `work_branch` is unborn (no commits) | Exit `2` (`ConfigError`) | Remote & local refs untouched |
| `A06` | `W1`: `is_shallow = True` (`git clone --depth=1`) | Exit `2` (`ConfigError`) | Remote untouched; prompts `git fetch --unshallow` |
| `A07` | `O1`: configured remote has split fetch/push URLs (`pushurl != url`) | Exit `2` (`ConfigError`) | Remote untouched |
| `A08` | `O1`: empty remote branch + `P1 = --delta` | Exit `2` (`ConfigError`) | Remote remains empty |
| `A09` | `O1`: empty remote branch + `P1 ∈ {auto, --full}` + compliant repo | Exit `0` (`mode="full"`, `base.age`) | Initializes `records` root if absent; atomically writes `remote/{work,records,recipients}` + cache |
| `A10` | `O1`: non-empty remote + `remote/work` or `remote/records` missing (`P1 ∈ {auto, --delta, --full}`) | Exit `4` (`ConflictError`) | Remote untouched; prompts `epull` |
| `A11` | `O1`: non-empty remote + `C1`: cache missing or `synced_head != outer_head` (`P1 ∈ {auto, --delta, --full, --full --force}`) | Exit `4` (`ConflictError`) | Remote untouched; prompts `epull` |
| `A12` | `O1`: non-empty remote contains invalid non-Fossils tree (e.g. normal code branch) + `P1 ∈ {auto, --full}` | Exit `3` (`VerificationError`) | Remote code branch completely untouched |
| `A13` | `W4`: `work_branch` changed (`synced_work_branch != work_branch`) + `P1 ∈ {auto, --delta}` | Exit `4` (`ConflictError`) | Remote untouched; prompts `epush --full` |
| `A14` | `W4`: `work_branch` changed + `P1 = --full` (descendant of `remote/work`, or `--full --force` if diverged) | Exit `0` (`mode="full"`, new `base.age`) | `SYNCED_WORK_BRANCH_REF` & `REMOTE_RECIPIENTS_REF` updated for new branch |
| `A15` | `W1`: `has_lfs_pointer = True` in full history (`--full`) / newly pushed range (`delta`), OR `work_branch` tip violates cross-platform path rules (`< > : " \| ? *`, trailing space/dot, Windows reserved names, etc.) | Exit `3` (`VerificationError`) | Remote untouched; LFS pointers and unsafe cross-platform paths rejected fail-closed |
| `A16` | `E1`: remote moved before `push_ref` (`--force-with-lease` CAS) OR `E2`: `work_ref` moved during `bundle_create` (`bundle_list_heads` mismatch) | Exit `4` (`ConflictError`) | Remote other-device commit preserved; local tracking refs untouched |

---

## 4. Table B — `epush` Keys × Durable Baseline × Cache × Recovery Matrix

> **Test file**: `tests/integration/test_sync_matrix_epush_keys.py`
>
> Assumes non-empty valid Fossils remote and passing Table A pre-flight checks. Every rejected delta leaves the remote outer commit OID strictly unchanged.

| ID | Cache State (`C1`) | Durable Baseline (`K1`) | Key Config / Role (`K2`) | Mode (`P1`) | Expected Outcome ($Y_t$) | Post-Condition Invariants ($S_{t+1}$) |
| --- | --- | --- | --- | --- | --- | --- |
| `B01` | Warm hit | Valid & matches `base_oid` | Unchanged | `auto` / `--delta` | Exit `0` (`delta`) | Appends `delta/NNNNNN.age`; baseline stays `(base_oid, digest)` |
| `B02` | Deleted → rebuilt via `epull --strict` (same `base.age`) | Valid & matches `base_oid` | Unchanged | `auto` / `--delta` | Exit `0` (`delta`) | Normal delta succeeds after cache deletion when keys are unchanged |
| `B03` | Corrupt (missing loose blob, self-heals during `epush`) | Valid & matches `base_oid` | Unchanged | `auto` / `--delta` | Exit `0` (`delta`) | Cache auto-rebuilds non-destructively; delta succeeds |
| `B04` | Warm hit | Valid & matches `base_oid` | Add recipient `C` | `auto` / `--delta` | Exit `4` (`ConflictError`) | Remote untouched; prompts `epush --full` |
| `B05` | **Deleted → rebuilt via `epull --strict` (same `base.age`)** | Valid & matches `base_oid` | **Add recipient `C`** | `auto` / `--delta` | **Exit `4` (`ConflictError`)** | **Regression for `7e2173e`**: `epull` kept old baseline; remote untouched |
| `B06` | Behind same `base.age` → tail-delta `epull` | Valid & matches `base_oid` | Add recipient `C` | `auto` / `--delta` | Exit `4` (`ConflictError`) | Tail-delta `epull` keeps old baseline; remote untouched |
| `B07` | Warm hit | Valid & matches `base_oid` | Remove recipient `B` | `auto` / `--delta` | Exit `4` (`ConflictError`) | Remote untouched; prompts `epush --full` |
| `B08` | **Deleted → rebuilt via `epull --strict` (same `base.age`)** | Valid & matches `base_oid` | **Remove recipient `B`** | `auto` / `--delta` | **Exit `4` (`ConflictError`)** | Baseline preserved across cache rebuild; remote untouched |
| `B09` | Warm hit | Valid & matches `base_oid` | Rotate identity key in-place (same path) | `auto` / `--delta` | Exit `4` (`ConflictError`) | Remote untouched; prompts `epush --full` |
| `B10` | **Deleted → rebuilt via `epull --strict` (same `base.age`, dual-key file)** | Valid & matches `base_oid` | **Rotate identity key in-place** | `auto` / `--delta` | **Exit `4` (`ConflictError`)** | Baseline preserved across cache rebuild; remote untouched |
| `B11` | Warm hit | Valid & matches `base_oid` | Add recipient `C`, **no new work/records commits** | `auto` / `--delta` | Exit `4` (`ConflictError`) | Fails closed BEFORE `nothing_to_push` shortcut |
| `B12` | Warm hit | **Missing** (`REMOTE_RECIPIENTS_REF` absent) | Unchanged | `auto` / `--delta` | Exit `4` (`ConflictError`) | Fail-closed: `unknown` is never treated as `match` |
| `B13` | Deleted → rebuilt via `epull --strict` (already-synced repo) | **Missing** (`REMOTE_RECIPIENTS_REF` absent) | Unchanged | `auto` / `--delta` | Exit `4` (`ConflictError`) | `epull` does NOT fabricate baseline on an already-synced repo |
| `B14` | Warm hit OR deleted → `epull --strict` | **Corrupted** (malformed text or non-blob OID) | Unchanged | `auto` / `--delta` | Exit `4` (`ConflictError`) | `epull` does NOT silently heal corrupted baseline; remote untouched |
| `B15` | Warm hit | **Stale `base_oid`** (`stored_base_oid != current_base_oid`) | Unchanged | `auto` / `--delta` | Exit `4` (`ConflictError`) | Fail-closed when baseline OID does not match current `base.age` |
| `B16` | Any mismatch/unknown state (`B04`–`B15`) | Any | Valid current key set | `--full` | Exit `0` (`full`) | New `base.age` written; `REMOTE_RECIPIENTS_REF` atomically updated; every current recipient independently restores from empty repo (and any removed recipient fails with exit `3`) |
| `B17` | Warm hit | Valid & matches `base_oid` | Recipient-only writer (`age_identities = []`, `age_recipients = [a, b]`) | `auto` / `--delta` | Exit `0` (`delta`); Exit `4` after adding `c` | Works without local decryption identity; still enforces full push on recipient change |
| `B18` | Fresh Device `B` (`age_identities = [b]`, `age_recipients = [a]`) after first `epull` | Initialized from sealed `base.age` `refs/fossils/recipients` to `(B1, H({A, B}))` | Aligned (`{A, B}`) | `auto` / `--delta` | Exit `0` (`delta`) | Normal multi-device delta workflow works without forced `--full` ping-pong (`recipients_mismatch=False`) |
| `B19` | Partial-identity Device `B2` first pulls with `age_recipients = []` (omitting `a_pub`), attempts delta, then aligns `age_recipients = [a_pub]` | Initialized from sealed `base.age` to `(B1, H({A, B}))` | Misaligned `{B}` → aligned `{A, B}` | `auto` / `--delta` | `epull` warns (`recipients_mismatch=True`); delta blocked (`4`) while misaligned; delta succeeds (`0`) once aligned to `{A, B}` (and blocks `4` if expanded to `{A, B, C}`) | Sealed authoritative digest blocks misaligned delta while letting aligned writers proceed without redundant `--full` |
| `B20` | Device `A` ran `--full` (`B2` for `{A, B, C}`) → Device `B` updates config to `{B, A, C}`, runs `epull`, commits | Advanced from sealed `B2` to `(B2, H({A, B, C}))` | Aligned (`{A, B, C}`) | `auto` / `--delta` | Exit `0` (`delta`) | `B` pushes delta on `B2`; Device `C` independently restores `B`'s commit from empty repo |

---

## 5. Table C — `epush` Topology Matrix (Full 60-Cell Cartesian Product)

> **Test file**: `tests/integration/test_sync_matrix_epush_topology.py`
>
> Covers all **4 × 5 × 3 = 60** combinations of:
> - `work_rel ∈ {synced, ahead, behind, diverged}`
> - `records_rel ∈ {synced, ahead, behind, local_absent, diverged}` (`local_absent` = `refs/fossils/records` does not exist locally at all, separated explicitly from `behind`)
> - `mode ∈ {delta, --full, --full --force}`

| ID | Mode (`P1`) | `work` vs `remote/work` (`W2`) | `records` vs `remote/records` (`R1`) | Cell Count | Expected Outcome ($Y_t$) | Post-Condition Invariants ($S_{t+1}$) |
| --- | --- | --- | --- | ---: | --- | --- |
| `C01` | `delta` | `synced` | `synced` | 1 | Exit `0` (`nothing_to_push=True`, `records_untouched=False`) | No new outer commit created |
| `C02` | `delta` | `synced` | `ahead` | 1 | Exit `0` (`delta`, records-only) | Delta bundle contains ONLY `refs/fossils/records`; `remote/work` unchanged |
| `C03` | `delta` | `synced` | `behind` | 1 | Exit `0` (`nothing_to_push=True`, `records_untouched=True`) | No new outer commit; `remote/records` preserved |
| `C04` | `delta` | `synced` | `local_absent` | 1 | Exit `0` (`nothing_to_push=True`, `records_untouched=True`) | No new outer commit; `remote/records` preserved |
| `C05` | `delta` | `synced` | `diverged` | 1 | Exit `4` (`ConflictError`) | Remote untouched |
| `C06` | `delta` | `ahead` | `synced` | 1 | Exit `0` (`delta`, work-only) | Delta bundle contains ONLY `refs/heads/<work_branch>`; `remote/records` unchanged |
| `C07` | `delta` | `ahead` | `ahead` | 1 | Exit `0` (`delta`, work + records) | Delta bundle contains both refs; both tracking refs advance |
| `C08` | `delta` | `ahead` | `behind` | 1 | Exit `0` (`delta`, `records_untouched=True`) | Offline travel device (stale local records): work-only delta; `remote/records` untouched |
| `C09` | `delta` | `ahead` | `local_absent` | 1 | Exit `0` (`delta`, `records_untouched=True`) | Offline travel device (no local `RECORDS_REF`): work-only delta; `remote/records` untouched |
| `C10` | `delta` | `ahead` | `diverged` | 1 | Exit `4` (`ConflictError`) | Remote untouched; prompts `epull` to merge records |
| `C11` | `delta` | `behind` | all 5 `records_rel` | 5 | Exit `4` (`ConflictError`) | Remote & local tracking refs untouched |
| `C12` | `delta` | `diverged` | all 5 `records_rel` | 5 | Exit `4` (`ConflictError`) | Remote & local tracking refs untouched |
| `C13` | `--full` | `synced`, `ahead` | `synced`, `ahead` | 4 | Exit `0` (`full`, new `base.age`) | Rebuilds `base.age` with both refs, clears `delta/`, prunes cache |
| `C14` | `--full` | `synced`, `ahead` | `behind`, `local_absent`, `diverged` | 6 | Exit `4` (`ConflictError`) | Never drops unmerged remote proofs |
| `C15` | `--full` | `behind`, `diverged` | `synced`, `ahead` | 4 | Exit `4` (`ConflictError`) | Prompts `--full --force` to replace rewritten work history |
| `C16` | `--full` | `behind`, `diverged` | `behind`, `local_absent`, `diverged` | 6 | Exit `4` (`ConflictError`) | Remote untouched |
| `C17` | `--full --force` | `synced`, `ahead` | `synced`, `ahead` | 4 | Exit `0` (`full`, new `base.age`) | Rebuilds `base.age` cleanly |
| `C18` | `--full --force` | `behind`, `diverged` | `synced`, `ahead` | 4 | Exit `0` (`full`, new `base.age`) | Replaces rewritten work history while keeping all formal proofs intact |
| `C19` | `--full --force` | all 4 `work_rel` | `behind`, `local_absent` | 8 | Exit `4` (`ConflictError`) | `--force` NEVER overrides missing/unmerged remote records |
| `C20` | `--full --force` | all 4 `work_rel` | `diverged` | 4 | Exit `4` (`ConflictError`) | `--force` NEVER overrides diverged remote records |

*(Total: $1+1+1+1+1+1+1+1+1+1+5+5+4+6+4+6+4+4+8+4 = 60$ cells, all individually parametrized and executed.)*

---

## 6. Table D — `epull` Fetch, Replay, Cache Self-Heal, Decryption & Baseline Matrix

> **Test file**: `tests/integration/test_sync_matrix_epull_replay.py`

| ID | Cache (`C1`) | Remote (`O1`) / Branch (`W4`) / Event (`E1`) | Original Baseline (`K1`) | Decryption (`K3`) | Expected Outcome ($Y_t$) | Post-Condition Invariants ($S_{t+1}$) |
| --- | --- | --- | --- | --- | --- | --- |
| `D01` | `*` | Missing config (`work_branch`/`remote`/`remote_branch`/`age_identities`), missing key file, or split fetch/push URL | `*` | `*` | Exit `2` (`ConfigError`) | Local refs & cache untouched |
| `D02` | `*` | Remote branch absent (`outer_head is None`) | `*` | `*` | Exit `1` (`FossilsError`) | Local refs & cache untouched |
| `D03` | Warm hit (`synced == outer_head`) | `W4` matches; tracking refs present | Any | `*` (not invoked) | Exit `0` (`skipped_download=True`) | Zero decryptions; `REMOTE_RECIPIENTS_REF` untouched |
| `D04` | Warm hit (`synced == outer_head`) | `W4` changed (`synced_work_branch != work_branch`) | Any | `*` | Exit `4` (`ConflictError`) | Prompts `epush --full`; local refs untouched |
| `D05` | Behind same `base.age` | Remote appended new tail `delta/*.age` | Valid `(B1, D_old)` | Decrypts tail deltas | Exit `0` (`skipped_download=False`) | Replays ONLY new tail deltas (not `base.age`); **preserves `(B1, D_old)`** |
| `D06` | Behind old `base.age` (`B1`) | Remote switched to brand-new `base.age` (`B2`) via `--full` | Valid `(B1, D_old)` | Decrypts `B2` + deltas | Exit `0` | Replays full chain from `B2`; **advances baseline to `(B2, sealed_digest(B2))`** and sets `recipients_mismatch` if local config differs |
| `D07` | Missing (fresh device) | Valid `base.age` + deltas | Missing (and `remote/{work,records}` absent) | Decrypts all | Exit `0` | Initializes `remote/{work,records}` and sets baseline to `(B1, sealed_digest(B1))` (warning if local config differs) |
| `D08` | **Deleted** on already-synced device | Remote still on **same `base.age` (`B1`)** | Valid `(B1, D_old)` (local config may have changed to `D_new`) | Decrypts all | Exit `0` | Rebuilds cache & replays `B1`; **strictly preserves `(B1, D_old)` untouched** |
| `D09` | **Corrupted** (bad config or missing loose blob) | Valid remote (or unreachable remote during rebuild) | Valid `(B1, D_old)` | Decrypts all | Exit `0` on healthy remote; Exit `1` on unreachable remote | Rebuilds in temp dir and swaps atomically; failed fetch **never wipes existing healthy cache** |
| `D10` | Deleted on already-synced device (`remote/work` exists) | Valid remote (`B1`) | **Missing or corrupted** | Decrypts all | Exit `0` | Rebuilds cache & tracking refs; **does NOT fabricate/heal `REMOTE_RECIPIENTS_REF`** |
| `D11` | Behind / missing | `E1`: remote branch moved concurrently between `ls-remote` and `fetch` | Any | `*` | Exit `4` (`ConflictError`) | Local tracking refs & baseline untouched |
| `D12` | Behind / missing | Invalid outer layout (missing `base.age`, stray root entry, non-dir `delta`, non-consecutive delta numbering, invalid `.part` numbering) | Any | `*` | Exit `3` (`VerificationError`) | Local tracking refs & baseline untouched |
| `D13` | Missing / behind | Valid outer layout | Any | Cannot decrypt `base.age` (wrong/unauthorized key) | Exit `3` (`VerificationError`) | Temp refs cleaned up; local tracking refs & baseline untouched |
| `D14` | Missing / behind | Valid `base.age` + deltas | Any | Decrypts `base.age`, **fails on later `delta/000002.age`** | Exit `3` (`VerificationError`) | Temp refs cleaned up; local tracking refs & baseline untouched |
| `D15` | Missing / behind | Valid outer layout | Any | Corrupted/truncated ciphertext OR corrupted inner Git bundle | Exit `3` (`VerificationError`) | Temp refs cleaned up; local tracking refs & baseline untouched |
| `D16` | Missing / behind | Valid outer layout | Any | Bundle advertises disallowed ref (wrong branch / tag / duplicate / empty heads), `base.age` lacks or corrupts `refs/fossils/recipients`, or `delta/*.age` contains `refs/fossils/recipients` | Exit `3` (`VerificationError`) | Temp refs cleaned up; local tracking refs & baseline untouched |
| `D17` | Missing / behind | Chain contains work-only delta and/or records-only delta | Valid or fresh | Decrypts all | Exit `0` | Untouched ref OID carried cleanly across partial deltas |
| `D18` | Missing (fresh device) | No `[sync].remote` configured; explicit `epull <remote>` override | Missing | Decrypts all | Exit `0` | Recovers work & records cleanly from override remote |

---

## 7. Table E — `epull` Worktree Apply, Records Verification & `--strict` Matrix

> **Test file**: `tests/integration/test_sync_matrix_epull_apply.py`
>
> Assumes Table D decryption & staging succeeded (`remote/work` and `remote/records` already updated atomically).
>
> **Strict precedence**: When `--strict` is set and BOTH records and work have issues, records verification errors (`VerificationError`, exit `3`) are raised before work-branch update conflicts (`ConflictError`, exit `4`).

| ID | Work State (`W2` / `W3`) | Records State (`R1` / `R2` / `E2` / `E3`) | Mode (`P2`) | Expected Outcome ($Y_t$) | Post-Condition Invariants ($S_{t+1}$) |
| --- | --- | --- | --- | --- | --- |
| `E01` | Unborn + clean worktree | Empty or verified remote proofs | `default` / `--strict` | Exit `0` (`work="checked_out"`, `records="initialized"`) | `work_branch` created & checked out; `records` initialized |
| `E02` | Unborn + **dirty worktree** | Empty or verified | `default` | Exit `0` (`work="dirty_skipped"`) | Dirty files untouched; **`refs/heads/<work_branch>` NOT created** |
| `E03` | Unborn + **dirty worktree** | Empty or verified | `--strict` | Exit `4` (`ConflictError`) | Same safe worktree state as `E02`, explicit failure exit |
| `E04` | Unborn `work_branch`, `HEAD` on another committed branch | Empty or verified | `default` / `--strict` | Default: Exit `0` (`work="branch_not_checked_out"`)<br>Strict: Exit `4` (`ConflictError`) | Never yanks `HEAD` off another active branch |
| `E05` | Clean on `work_branch`, `synced` | `synced` | `default` / `--strict` | Exit `0` (`work="synced"`, `records="synced"`) | Idempotent no-op |
| `E06` | Clean on `work_branch`, `behind` | Verified `behind` / `diverged` (disjoint proofs) | `default` / `--strict` | Exit `0` (`work="fast_forwarded"`, `records="fast_forwarded"\|"merged"`) | Work fast-forwarded; records merged via G-Set union |
| `E07` | Clean on `work_branch`, `behind`, **ignored file collides with incoming tracked file** | Verified | `default` / `--strict` | Fails closed (`--no-overwrite-ignore`, `FossilsError`) | Ignored local file is never silently overwritten |
| `E08` | **Dirty worktree** on `work_branch`, `behind` | Verified | `default` / `--strict` | Default: Exit `0` (`work="dirty_skipped"`)<br>Strict: Exit `4` (`ConflictError`) | Uncommitted local edits preserved; `remote/work` updated |
| `E09` | Clean worktree, **checked out on different branch**, `work_branch` `behind` | Verified | `default` / `--strict` | Default: Exit `0` (`work="branch_not_checked_out"`)<br>Strict: Exit `4` (`ConflictError`) | Active branch untouched; `remote/work` updated |
| `E10` | Local `work_branch` **`ahead`** of `remote/work` | `synced` / `ahead` / verified `merged` | `default` / `--strict` | Exit `0` (`work="ahead"`) | Local unpushed work preserved; allowed under `--strict` |
| `E11` | Local `work_branch` **`diverged`** from `remote/work` | Verified | `default` / `--strict` | Default: Exit `0` (`work="diverged"`)<br>Strict: Exit `4` (`ConflictError`) | Local branch untouched; `remote/work` updated for manual merge |
| `E12` | Clean (`unborn` or `behind`) | Remote has new proofs, **`trusted_fingerprints` empty** | `default` | Exit `0` (`records="untrusted_pending"`, `untrusted_fingerprints` populated, `work="checked_out"\|"fast_forwarded"`) | Work STILL recovered; `RECORDS_REF` untouched; `remote/records` saved |
| `E13` | Clean (`unborn` or `behind`) | Remote has new proofs, **`trusted_fingerprints` empty** | `--strict` | Exit `3` (`VerificationError`) | Atomic strict failure: `remote/*` saved, while local `work_branch`, worktree, and `RECORDS_REF` remain untouched |
| `E14` | Clean (`unborn` or `behind`) | Trusted fingerprints configured, remote proof signed by **untrusted key** | `default` / `--strict` | Default: Exit `0` (`records="deferred"`)<br>Strict: Exit `3` (`VerificationError`) | Default recovers work; `--strict` leaves local `work_branch`, worktree, and `RECORDS_REF` untouched |
| `E15` | Clean (`unborn` or `behind`) | Trusted key, `E3`: **OTS node unavailable** | `default` / `--strict` | Default: Exit `0` (`records="deferred"`)<br>Strict: Exit `3` (`VerificationError`) | Default recovers work; `--strict` leaves local `work_branch`, worktree, and `RECORDS_REF` untouched; retries cleanly once node returns |
| `E16` | Clean (`unborn` or `behind`) | **Corrupt remote `records` tree** (stray blob / invalid proof / snapshot digest mismatch) | `default` / `--strict` | Default: Exit `0` (`records="deferred"`)<br>Strict: Exit `3` (`VerificationError`) | Default recovers work; `--strict` leaves local `work_branch`, worktree, and `RECORDS_REF` untouched; corrupt records quarantined in `remote/records` |
| `E17` | Clean (`synced`, `behind`, or fresh `unborn`) | **G-Set monotonicity violation** (remote `records` drops an existing proof from an ancestor commit) | `default` / `--strict` | Default: Exit `0` (`records="deferred"`)<br>Strict: Exit `3` (`VerificationError`) | Rejected uniformly by `epush`, `fsck --local/--remote`, existing-device `epull`, and fresh empty-repo `epull`; `--strict` leaves local work & records untouched |
| `E18` | Dirty worktree (`dirty_skipped`) **AND** `deferred` / `untrusted_pending` records | Both degraded simultaneously | `--strict` | Exit `3` (`VerificationError`) | Strict precedence: records error (`3`) raised before work conflict (`4`); local work & records untouched |
| `E19` | Clean (`unborn` or `behind`) | `E2`: concurrent local `RECORDS_REF` CAS / lock conflict during `epull` | `default` / `--strict` | Exit `4` (`ConflictError`) | Never swallowed into `deferred`; under `--strict`, verification passes before apply, so if a concurrent local lock blocks `RECORDS_REF` after `work_branch` advances, the error explicitly reports the partial state (`work_branch` updated, `RECORDS_REF` unchanged) and re-running `epull --strict` idempotently completes `RECORDS_REF` |

---

## 8. Table F — Physical Format Exhaustive Matrix (16 Static + 1 Dynamic)

> **Test file**: `tests/integration/test_sync_matrix_formats.py`
>
> Exhaustively tests all **$2 \times 2 \times 2 \times 2 = 16$** static combinations of `(inner_fmt, outer_fmt, base_chunked, delta_chunked)` across `epush --full`, `epush delta`, layout & `base_oid` verification, fresh empty-repo `epull --strict`, byte-for-byte comparison, and `fsck --remote --offline`, plus `F17` for dynamic cross-format transition.

| ID | Inner Format | Outer Format | `base.age` Storage | `delta/000001.age` Storage | Verification |
| --- | --- | --- | --- | --- | --- |
| `F01`–`F04` | `sha1` | `sha1` | `{single, part}` | `{single, part}` | Full 4 combinations (`epush --full` → `delta` → fresh `epull --strict` → `fsck --remote --offline`) |
| `F05`–`F08` | `sha1` | `sha256` | `{single, part}` | `{single, part}` | Full 4 combinations + 64-hex `base_oid` baseline enforcement |
| `F09`–`F12` | `sha256` | `sha1` | `{single, part}` | `{single, part}` | Full 4 combinations + 40-hex `base_oid` baseline enforcement |
| `F13`–`F16` | `sha256` | `sha256` | `{single, part}` | `{single, part}` | Full 4 combinations + 64-hex `base_oid` baseline enforcement |
| `F17` | `sha256` | `sha256` | Transition: `part` (tree OID) → `--full` → `single` (blob OID) | `single` | Verifies `REMOTE_RECIPIENTS_REF` tracks OID transition across tree↔blob and enforces key-change block after cache wipe |

---

## 9. Table G — Multi-Device Temporal Sequences, State-Machine Model & Global Invariants

> **Test file**: `tests/integration/test_sync_state_machine.py`

### Part 1: Deterministic Order-Sensitive Sequences (`G-Seq-01`–`G-Seq-07`)

Always executed on every CI run to cover history-dependent paths:

| ID | Ordered Action Sequence | Key Property Verified |
| --- | --- | --- |
| `G-Seq-01` | `epush` → change keys → delete cache → `epull --strict` → `epush` | Dual path 1: delta strictly rejected (exit `4`); remote unchanged |
| `G-Seq-02` | `epush` → delete cache → `epull --strict` → change keys → `epush` | Dual path 2: delta strictly rejected (exit `4`); remote unchanged |
| `G-Seq-03` | Device `A` runs `epush --full` (new `base.age`) while `B` commits offline → `B` `epull` (diverged/merge) → `B` `epush` | `B` reconciles work & advances baseline to new `base.age`, then delta succeeds |
| `G-Seq-04` | Fresh Device `B` first `epull --strict` → `B` modifies recipients → `B` `epush` | Baseline initialized on first pull immediately protects against local recipient drift |
| `G-Seq-05` | `epush` remote push succeeds → local ref update interrupted → retry `epush` (rejected) → `epull` → `epush` | Crash recovery reconciles tracking refs & baseline without losing data |
| `G-Seq-06` | `epull` defers records (OTS node down) → local device keeps committing & pushing work-only deltas → OTS node returns → `epull --strict` | Work sync continues unblocked; formal records admit cleanly once verifiable |
| `G-Seq-07` | Change `work_branch` locally → another device pushes to remote → `epull` (fails branch allowlist) vs `epush --full` after sync | Never silently mixes two branches into one `base.age` chain |
| `G-Seq-08` | `A+B` bootstrap → add `C` via `--full` → `C` commits work + proof & pushes delta → remove `C` via `--full` → `C` recovery fails (exit `3`) → re-add `C` via `--full` | Verifies full third-device join, proof authorship, exclusion, and re-admission lifecycle |

### Part 2: Seeded Randomized Multi-Device State Machine (`G01`–`G06`)

Deterministic-seed (`random.Random(seed)`, zero third-party dependencies) simulation over aligned writing devices `A`, `B`, `C` sharing a bare remote `vault.git`. A lightweight ground-truth reference model tracks the real recipient sets of `base.age` and every active `delta/*.age`, authoritative work tips, and admitted formal proofs.

| ID | Transition Family | Actions |
| --- | --- | --- |
| `G01` | Local mutations | Commit work file; admit verified formal proof into `refs/fossils/records` |
| `G02` | Key mutations | Add recipient, remove recipient, or rotate identity key in-place |
| `G03` | Cache disruptions | Delete `outer_cache.git`, corrupt `outer_cache.git/config`, or delete a loose ciphertext blob |
| `G04` | Push operations | `epush` (auto/delta) and `epush --full` |
| `G05` | Pull operations | `epull` and `epull --strict` |
| `G06` | Recovery & audit checks | `fsck --remote --offline` and fresh empty-repo `epull --strict` for every device |

### Part 3: Global Invariants (Verified After Every Step)

1. **Delta-to-base recipient consistency (enforced end-to-end via sealed `refs/fossils/recipients`)**:
   - Every `base.age` bundle seals the canonical SHA-256 digest of its effective `age` recipient public-key set (`fossils-age-targets-v2`) inside encrypted `refs/fossils/recipients` (zero outer metadata leakage).
   - Every `epull` initializes (on fresh sync) or advances (on new `base.age`) `refs/fossils/remote/recipients` from that sealed authoritative digest—never guessing from local config—and immediately sets `recipients_mismatch=True` (printing a CLI warning) whenever local encryption targets differ.
   - Every incremental `delta` push MUST match the durable baseline's exact `base_oid` and canonical recipient-set digest. Any local recipient/key change, cross-device recipient omission, missing/corrupted baseline, or stale `base_oid` strictly rejects `epush` delta (`ConflictError`, exit `4`)—regardless of intervening cache deletions or rebuilds—requiring recipient alignment or `epush --full`.
   - Writing devices are still expected to keep `[keys].age_recipients` aligned as an operational precondition; sealed verification turns accidental omission from a silent lockout into a loud warning on `epull` and a hard block on `epush`.
2. **Stage-separated failure safety (no unauthorized overwrite, no proof loss, no unverified admission)**:
   - **Any rejected `epush`**: remote outer commit OID and local authoritative/tracking refs remain completely unchanged (including rolling back any empty `refs/fossils/records` root created for a failed initial push).
- **Verified worktree post-conditions**: `merge_ff_only` (`--no-squash --commit -c merge.ff=only`) and `checkout_branch` verify actual `HEAD` / branch ref / clean-worktree post-conditions rather than trusting Git exit code `0` under host config overrides (`branch.<name>.mergeOptions`, `status.showUntrackedFiles`).
   - **Pre-flight, fetch, decryption, or bundle-replay failures in `epull`**: remote and all local authoritative/tracking refs remain completely unchanged.
   - **Records verification failures in default `epull` (`untrusted_pending` / `deferred` / G-Set violation)**: local `refs/fossils/records` is never polluted or shrunk; independently valid work recovery on a clean worktree is explicitly permitted to succeed in default recovery mode.
   - **Atomic `epull --strict` failure**: any records verification failure (`VerificationError`, exit `3`) OR worktree conflict (`ConflictError`, exit `4` / `--no-overwrite-ignore`) leaves local `refs/heads/<work_branch>`, working-tree files, and local `refs/fossils/records` completely untouched (`remote/*` tracking refs still cache the fetched remote snapshot for inspection/retry).
   - **Worktree conflicts in default `epull` (`dirty_skipped` / `branch_not_checked_out` / `diverged`)**: local uncommitted files and local `work_branch` are never overwritten; `remote/*` tracking refs preserve the fetched state for safe reconciliation.
3. **Independent empty-repo recovery**:
   - Every device in the ground-truth intersection of recipients for `base.age` and all active `delta/*.age` succeeds on fresh empty-directory `epull --strict` and `fsck --remote --offline`, matching exact work bytes and `refs/fossils/records`.
   - Every device excluded from `base.age` or any active `delta/*.age` fails recovery with `VerificationError` (exit `3`).
4. **G-Set proof monotonicity**:
   - The set of admitted `(H, proof-id)` entries in `refs/fossils/records` never shrinks on any device across arbitrary sync, key-rotation, and `--full` transitions.

---

## 10. Table I — Multi-Device Recipient Alignment & Sealed Enforcement

> **Test file**: `tests/integration/test_sync_matrix_multi_device_keys.py`
>
> Verifies both aligned multi-device workflows and end-to-end sealed recipient-set enforcement (`refs/fossils/recipients` inside `base.age`) when devices are misaligned, stale, read-only, or using equivalent local representations.

| ID | Multi-Device Configuration Scenario | Expected Behavior & Security Invariant |
| --- | --- | --- |
| `I01` | All writing devices (`A`, `B`, `C`) configured with identical effective recipient set `{A, B, C}` | Alternating `epush` deltas and `epull --strict` across all devices succeed with `recipients_mismatch=False`; every device independently restores from empty repo |
| `I02` | `A` creates `base.age` for `{A, B}`; fresh `B` misconfigures only `age_identities=[b]` (omitting `a_pub`), runs `epull --strict`, then attempts `epush` delta | `epull --strict` recovers work cleanly while setting `recipients_mismatch=True` (CLI warning) and storing sealed authoritative `H({A, B})`; `B`'s incremental `epush` is strictly rejected (`ConflictError`, exit `4`) so `A` is never locked out; once `B` adds `a_pub`, delta succeeds and `A` recovers cleanly |
| `I03` | `A` runs `epush --full` (`B2` for `{A, B, C}`); `B` still has stale config `{B, A}` (missing `C`), pulls `B2`, and attempts `epush` delta | `B` decrypts `B2`, advances baseline to sealed `(B2, H({A, B, C}))`, and emits `recipients_mismatch=True` warning; `B`'s incremental `epush` is strictly rejected (`ConflictError`, exit `4`) so `C` is never locked out; once `B` adds `c_pub`, `B` pushes delta cleanly and `C` recovers cleanly |
| `I04` | Fresh read-only recovery device `C` has only `age_identities=[c]`, `age_recipients=[]` | `C` runs `epull --strict` (recovering cleanly with `recipients_mismatch=True` warning) and `fsck --remote --offline` cleanly; incremental `epush` is rejected (`4`) while read-only, and succeeds cleanly once `C` aligns `age_recipients=[a_pub, b_pub]` (or fails `4` if `C` adds an unaligned key `d_pub`) |
| `I05` | `A` rotates keys & pushes `--full` (`B2`) while `B` made offline commits on `B1`; `B` updates keys, pulls, merges work, and pushes | `B` advances baseline to sealed `B2` on `epull` (`recipients_mismatch=False`), merges diverged work, and pushes delta cleanly; all new recipients recover |
| `I06` | `A` and `B` concurrently change recipients and both run `epush --full` against the same `outer_head` | First writer wins; second writer's `--force-with-lease` fails with `ConflictError` (exit `4`), preserving the winner's `base.age` |
| `I07` | Equivalent effective recipient set written in different local forms (`age_identities=[a], age_recipients=[b_pub]` vs `age_identities=[a], age_recipients=[b_pub, a_pub]`) | Canonical X25519 public-key derivation produces the exact same recipient-set digest (`H({A, B})`); equivalent local forms allow incremental `epush` without spurious `--full` |

---

## 11. Table J — Compound Errors & Guard Evaluation Precedence

> **Test file**: `tests/integration/test_sync_matrix_precedence.py`
>
> Defines deterministic precedence when multiple faults coexist simultaneously in $S_t$.

| ID | Coexisting Faults | Winning Guard / Expected Outcome ($Y_t$) | Post-Condition Invariants ($S_{t+1}$) |
| --- | --- | --- | --- |
| `J01` | `epush`: `is_shallow = True` **AND** `has_lfs_pointer = True` | Exit `2` (`ConfigError`, shallow checked before LFS) | Remote untouched |
| `J02` | `epush`: cache missing (`outer_cache.git` deleted) **AND** recipients changed | Exit `4` (`ConflictError`, stale/missing cache demands `epull` first) | Remote untouched; durable baseline untouched |
| `J03` | `epush`: cache corrupt (missing loose `base.age` blob) **AND** recipients changed | Exit `4` (`ConflictError`, cache auto-heals then durable baseline rejects delta) | Remote untouched; durable baseline untouched |
| `J04` | `epull --strict`: dirty worktree (`dirty_skipped`) **AND** `untrusted_pending` / `deferred` records | Exit `3` (`VerificationError`, records verification error takes precedence over worktree conflict) | Worktree untouched; `RECORDS_REF` untouched |
| `J05` | `epush` / `epull`: missing required config (`work_branch` / `age_identities`) **AND** unreachable remote | Exit `2` (`ConfigError`, local config validated before network) | No network call or ref mutation |
| `J06` | `epush`: remote advanced by another device **AND** local `REMOTE_RECIPIENTS_REF` corrupted | First `epush` exits `4` (`run epull first`); after `epull` (which refuses to heal corrupted baseline), `epush` delta STILL exits `4` until `epush --full` | Remote untouched until valid `--full` |
