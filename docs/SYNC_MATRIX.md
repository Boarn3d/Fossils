# Encrypted Sync State-Space Matrix (`epush` / `epull`)

This document defines the complete, mutually exclusive and collectively exhaustive (MECE) state-space specification for Fossils encrypted sync (`fossils epush` and `fossils epull`). It is scoped strictly to the sync subsystem (orthogonal workflows such as `stamp`, `export`, and `publish` are specified in [PROTOCOL.md](./PROTOCOL.md)).

Every table maps **1-to-1** to a dedicated integration test file under `tests/integration/`, and every numbered cell ID (`A01`, `B01`, …) corresponds directly to a test case.

---

## 1. Orthogonal State Dimensions (MECE Universe)

All externally observable behavior of `epush` and `epull` is determined by 6 groups (13 orthogonal axes):

| Group | Axis | Exhaustive Partition (MECE) |
| --- | --- | --- |
| **Work Repo** | **W1** Repository compliance | `{healthy, shallow, contains_lfs_pointer, corrupt_objects}` |
| | **W2** `work` topology (`local` vs `remote/work`) | `{unborn, first_sync(no remote/work), synced, ahead, behind, diverged}` |
| | **W3** Worktree & `HEAD` state (`epull`) | `{clean_on_work_branch, dirty_or_ignored_conflict, checked_out_other_branch, unborn_clean, unborn_dirty}` |
| | **W4** `work_branch` config match | `{matches_synced_branch, changed_to_different_branch}` |
| **Records** | **R1** `records` topology (`local` vs `remote/records`) | `{both_empty_or_absent, synced, ahead, behind_or_local_absent, diverged}` |
| | **R2** Remote `records` verification (`epull`) | `{verified_ok, untrusted_pending(no trusted keys), deferred(untrusted_key/ots_unavailable/corrupt_records/gset_violation), local_cas_conflict}` |
| **Remote** | **O1** Outer branch state | `{empty(absent), base_only, base_plus_deltas, concurrent_move(CAS/fetch race), invalid_layout, split_url_or_unreachable}` |
| | **O2** Physical storage format | `{inner: sha1 | sha256} × {outer: sha1 | sha256} × {single_blob | .part_chunks}` |
| **Cache** | **C1** Disposable `outer_cache.git` state | `{warm_hit(synced==outer_head), behind_same_base, behind_new_base, missing(deleted), corrupt(config_or_missing_blob)}` |
| **Keys & Baseline** | **K1** Durable main-repo baseline (`refs/fossils/remote/recipients`) | `{valid_matching_base_oid, valid_old_base_oid, missing, corrupt(malformed_or_non_blob)}` |
| | **K2** Local effective encryption targets vs baseline | `{unchanged, add_recipient, remove_recipient, rotate_identity_inplace, recipient_only_writer, partial_identity_only, none_or_missing_file}` |
| | **K3** Decryption capability against remote ciphertext | `{decrypts_all, decrypts_base_fails_delta, fails_base(unauthorized/wrong_key), corrupt_ciphertext_or_bundle}` |
| **Command** | **P1** Invocation mode & flags | `epush`: `{auto, --delta, --full, --full --force, invalid_flag_combo}`<br>`epull`: `{default, --strict}` |

### State Storage Invariant (Trust vs. Cache Separation)

| Tier | Location | Refs / Files | Deletion Consequence |
| --- | --- | --- | --- |
| **Authoritative** | Main repo / `.git/fossils/` | `refs/heads/<work_branch>`, `refs/fossils/records`, `config.toml`, `pending/`, private keys | Irreplaceable user data |
| **Durable Sync Safety State** | Main repo `refs/fossils/remote/*` | `refs/fossils/remote/work`, `refs/fossils/remote/records`, **`refs/fossils/remote/recipients`** (`<base_oid> <targets_digest>\n`) | Never stored in `outer_cache.git`; missing/corrupt `remote/recipients` forces fail-closed `epush --full` |
| **Rebuildable Derived Cache** | `.git/fossils/outer_cache.git` | `refs/fossils/synced/head`, `refs/fossils/synced/work-branch`, `refs/fossils/outer/<branch>`, outer objects | Deleting `outer_cache.git` at any time **must never weaken any security invariant** |

---

## 2. Table-to-Test-File Mapping

| Table | Scope | 1-to-1 Test File |
| --- | --- | --- |
| **Table A** | `epush` pre-flight guards, config, and mode legality | `tests/integration/test_sync_matrix_epush_guards.py` |
| **Table B** | `epush` keys × durable baseline × cache × multi-device recovery | `tests/integration/test_sync_matrix_epush_keys.py` |
| **Table C** | `epush` `work` × `records` full topology Cartesian product | `tests/integration/test_sync_matrix_epush_topology.py` |
| **Table D** | `epull` fetch, replay, cache self-heal, decryption, and baseline update | `tests/integration/test_sync_matrix_epull_replay.py` |
| **Table E** | `epull` worktree apply, records merge, and `--strict` decision matrix | `tests/integration/test_sync_matrix_epull_apply.py` |
| **Table F** | Physical format orthogonal matrix (`sha1`/`sha256` × single/chunked) | `tests/integration/test_sync_matrix_formats.py` |
| **Table G** | Multi-device stateful random transition model & global invariants | `tests/integration/test_sync_state_machine.py` |

---

## 3. Table A — `epush` Pre-Flight Guards, Config & Mode Legality

> **Test file**: `tests/integration/test_sync_matrix_epush_guards.py`
>
> `*` denotes a short-circuited / don't-care axis because an earlier guard deterministically decides the outcome.

| ID | Precondition (`P1` / `W1` / `W4` / `O1` / `C1`) | Expected Result (Exit / Error) | Post-Condition Invariants |
| --- | --- | --- | --- |
| `A01` | `P1`: `--full` and `--delta` both set | Exit `2` (`ConfigError`) | Remote & local refs untouched |
| `A02` | `P1`: `--force` without `--full` | Exit `2` (`ConfigError`) | Remote & local refs untouched |
| `A03` | Missing `[sync].work_branch`, `[sync].remote`, or `[sync].remote_branch` | Exit `2` (`ConfigError`) | Remote & local refs untouched |
| `A04` | Neither `age_identities` nor `age_recipients` configured, OR configured identity file does not exist | Exit `2` (`ConfigError`) | Remote & local refs untouched |
| `A05` | `W2`: `work_branch` is unborn (no commits) | Exit `2` (`ConfigError`) | Remote & local refs untouched |
| `A06` | `W1`: local repo is a shallow clone (`--depth=1`) | Exit `2` (`ConfigError`) | Remote untouched; prompts `git fetch --unshallow` |
| `A07` | `O1`: configured remote has split fetch/push URLs (`pushurl != url`) | Exit `2` (`ConfigError`) | Remote untouched |
| `A08` | `O1`: empty remote branch + `P1 = --delta` | Exit `2` (`ConfigError`) | Remote remains empty |
| `A09` | `O1`: empty remote branch + `P1 ∈ {auto, --full}` + compliant repo | Exit `0` (`mode="full"`, `base.age`) | Initializes `records` root if absent; atomically writes `remote/{work,records,recipients}` + cache |
| `A10` | `O1`: non-empty remote + `remote/work` or `remote/records` missing (`P1 ∈ {auto, --delta, --full}`) | Exit `4` (`ConflictError`) | Remote untouched; prompts `epull` |
| `A11` | `O1`: non-empty remote + `C1`: cache missing or `synced_head != outer_head` (`P1 ∈ {auto, --delta, --full, --full --force}`) | Exit `4` (`ConflictError`) | Remote untouched; prompts `epull` |
| `A12` | `O1`: non-empty remote contains invalid non-Fossils tree (e.g. normal code branch) + `P1 ∈ {auto, --full}` | Exit `3` (`VerificationError`) | Remote code branch completely untouched |
| `A13` | `W4`: `work_branch` changed (`synced_work_branch != work_branch`) + `P1 ∈ {auto, --delta}` | Exit `4` (`ConflictError`) | Remote untouched; prompts `epush --full` |
| `A14` | `W4`: `work_branch` changed + `P1 = --full` (descendant of `remote/work`, or `--full --force` if diverged) | Exit `0` (`mode="full"`, new `base.age`) | `SYNCED_WORK_BRANCH_REF` & `REMOTE_RECIPIENTS_REF` updated for new branch |
| `A15` | `W1`: Git LFS v1 pointer in full history (`--full`) OR in newly pushed range `^remote_work..work_ref` (`delta`) | Exit `3` (`VerificationError`) | Remote untouched; LFS pointers rejected fail-closed |
| `A16` | `O1`: concurrent remote advance before `push_ref` (`--force-with-lease` CAS) OR `work_ref` moved during `bundle_create` (`bundle_list_heads` check) | Exit `4` (`ConflictError`) | Remote other-device commit preserved; local tracking refs untouched |

---

## 4. Table B — `epush` Keys × Durable Baseline × Cache × Multi-Device Matrix

> **Test file**: `tests/integration/test_sync_matrix_epush_keys.py`
>
> Assumes non-empty valid Fossils remote and passing Table A pre-flight checks. Every rejected delta leaves the remote outer commit OID strictly unchanged.

| ID | Cache State (`C1`) | Durable Baseline (`K1`) | Key Config / Role (`K2`) | Mode (`P1`) | Expected Result (Exit / Error) | Post-Condition Invariants |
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
| `B18` | Fresh Device `B` (`age_identities = [b]`, `age_recipients = [a]`) after first `epull` | Initialized by fresh `epull` to `(B1, D_B)` | Unchanged | `auto` / `--delta` | Exit `0` (`delta`) | Normal multi-device delta workflow works without forced `--full` ping-pong |
| `B19` | Partial-identity Device `B` first pulls with `age_recipients = []`, then adds `a_pub` before first push | Initialized to `(B1, digest({b}))` | Added `a_pub` | `auto` / `--delta` | Exit `4` (`ConflictError`) | Conservatively requires `--full` when encryption targets expand after pull |
| `B20` | Device `A` ran `--full` (`B2` for `{A, B, C}`) → Device `B` updates config to `{B, A, C}`, runs `epull`, commits | Advanced by `epull` from `B1` → `(B2, D_B2)` | Unchanged relative to `B2` | `auto` / `--delta` | Exit `0` (`delta`) | `B` pushes delta on `B2`; Device `C` independently restores `B`'s commit from empty repo |

---

## 5. Table C — `epush` Topology Matrix (`work` × `records` Full Cartesian Product)

> **Test file**: `tests/integration/test_sync_matrix_epush_topology.py`
>
> Covers all **4 × 4 × 3 = 48** cells of `work_rel ∈ {synced, ahead, behind, diverged}` × `records_rel ∈ {synced, ahead, behind/local_absent, diverged}` × `mode ∈ {delta, --full, --full --force}` (assuming Table A & B checks pass).

| ID | Mode (`P1`) | `work` vs `remote/work` (`W2`) | `records` vs `remote/records` (`R1`) | Expected Result (Exit / Error) | Post-Condition Invariants |
| --- | --- | --- | --- | --- | --- |
| `C01` | `delta` | `synced` | `synced` | Exit `0` (`nothing_to_push=True`, `records_untouched=False`) | No new outer commit created |
| `C02` | `delta` | `synced` | `ahead` | Exit `0` (`delta`, records-only) | Delta bundle contains ONLY `refs/fossils/records`; `remote/work` unchanged |
| `C03` | `delta` | `synced` | `behind` / local absent | Exit `0` (`nothing_to_push=True`, `records_untouched=True`) | No new outer commit; `remote/records` preserved |
| `C04` | `delta` | `synced` | `diverged` | Exit `4` (`ConflictError`) | Remote untouched |
| `C05` | `delta` | `ahead` | `synced` | Exit `0` (`delta`, work-only) | Delta bundle contains ONLY `refs/heads/<work_branch>`; `remote/records` unchanged |
| `C06` | `delta` | `ahead` | `ahead` | Exit `0` (`delta`, work + records) | Delta bundle contains both refs; both tracking refs advance |
| `C07` | `delta` | `ahead` | `behind` / local absent | Exit `0` (`delta`, `records_untouched=True`) | Offline travel-device workflow: pushes work-only delta without touching `remote/records` |
| `C08` | `delta` | `ahead` | `diverged` | Exit `4` (`ConflictError`) | Remote untouched; prompts `epull` to merge records |
| `C09` | `delta` | `behind` | `synced` / `ahead` / `behind` / `diverged` | Exit `4` (`ConflictError`) | Remote untouched (4 cells collapsed) |
| `C10` | `delta` | `diverged` | `synced` / `ahead` / `behind` / `diverged` | Exit `4` (`ConflictError`) | Remote untouched (4 cells collapsed) |
| `C11` | `--full` | `synced` / `ahead` | `synced` / `ahead` | Exit `0` (`full`, new `base.age`) | Rebuilds `base.age` with both refs, clears `delta/`, prunes cache (4 cells) |
| `C12` | `--full` | `synced` / `ahead` | `behind` / local absent / `diverged` | Exit `4` (`ConflictError`) | Never drops unmerged remote proofs (4 cells) |
| `C13` | `--full` | `behind` / `diverged` | `synced` / `ahead` | Exit `4` (`ConflictError`) | Prompts `--full --force` to replace rewritten work history (4 cells) |
| `C14` | `--full` | `behind` / `diverged` | `behind` / local absent / `diverged` | Exit `4` (`ConflictError`) | Remote untouched (4 cells) |
| `C15` | `--full --force` | `synced` / `ahead` | `synced` / `ahead` | Exit `0` (`full`, new `base.age`) | Rebuilds `base.age` cleanly (4 cells) |
| `C16` | `--full --force` | `behind` / `diverged` (amended / rebased) | `synced` / `ahead` | Exit `0` (`full`, new `base.age`) | Replaces rewritten work history while keeping all formal proofs intact (4 cells) |
| `C17` | `--full --force` | `synced` / `ahead` / `behind` / `diverged` | `behind` / local absent | Exit `4` (`ConflictError`) | `--force` NEVER overrides unmerged remote records (4 cells) |
| `C18` | `--full --force` | `synced` / `ahead` / `behind` / `diverged` | `diverged` | Exit `4` (`ConflictError`) | `--force` NEVER overrides diverged remote records (4 cells) |

---

## 6. Table D — `epull` Fetch, Replay, Cache Self-Heal, Decryption & Baseline Matrix

> **Test file**: `tests/integration/test_sync_matrix_epull_replay.py`

| ID | Cache (`C1`) | Remote (`O1`) & Branch (`W4`) | Original Baseline (`K1`) | Decryption (`K3`) | Expected Result (Exit / Error) | Post-Condition Invariants |
| --- | --- | --- | --- | --- | --- | --- |
| `D01` | `*` | Missing config (`work_branch`/`remote`/`remote_branch`/`age_identities`), missing key file, or split fetch/push URL | `*` | `*` | Exit `2` (`ConfigError`) | Local refs & cache untouched |
| `D02` | `*` | Remote branch absent (`outer_head is None`) | `*` | `*` | Exit `1` (`FossilsError`) | Local refs & cache untouched |
| `D03` | Warm hit (`synced == outer_head`) | `W4` matches; tracking refs present | Any | `*` (not invoked) | Exit `0` (`skipped_download=True`) | Zero decryptions; `REMOTE_RECIPIENTS_REF` untouched |
| `D04` | Warm hit (`synced == outer_head`) | `W4` changed (`synced_work_branch != work_branch`) | Any | `*` | Exit `4` (`ConflictError`) | Prompts `epush --full`; local refs untouched |
| `D05` | Behind same `base.age` | Remote appended new tail `delta/*.age` | Valid `(B1, D_old)` | Decrypts tail deltas | Exit `0` (`skipped_download=False`) | Replays ONLY new tail deltas (not `base.age`); **preserves `(B1, D_old)`** |
| `D06` | Behind old `base.age` (`B1`) | Remote switched to brand-new `base.age` (`B2`) via `--full` | Valid `(B1, D_old)` | Decrypts `B2` + deltas | Exit `0` | Replays full chain from `B2`; **advances baseline to `(B2, current_digest)`** |
| `D07` | Missing (fresh device) | Valid `base.age` + deltas | Missing (and `remote/{work,records}` absent) | Decrypts all | Exit `0` | Initializes `remote/{work,records}` and sets baseline to `(B1, current_digest)` |
| `D08` | **Deleted** on already-synced device | Remote still on **same `base.age` (`B1`)** | Valid `(B1, D_old)` (local config may have changed to `D_new`) | Decrypts all | Exit `0` | Rebuilds cache & replays `B1`; **strictly preserves `(B1, D_old)` untouched** |
| `D09` | **Corrupted** (bad config or missing loose blob) | Valid remote (or unreachable remote during rebuild) | Valid `(B1, D_old)` | Decrypts all | Exit `0` on healthy remote; Exit `1` on unreachable remote | Rebuilds in temp dir and swaps atomically; failed fetch **never wipes existing healthy cache** |
| `D10` | Deleted on already-synced device (`remote/work` exists) | Valid remote (`B1`) | **Missing or corrupted** | Decrypts all | Exit `0` | Rebuilds cache & tracking refs; **does NOT fabricate/heal `REMOTE_RECIPIENTS_REF`** |
| `D11` | Behind / missing | Remote branch moved concurrently between `ls-remote` and `fetch` | Any | `*` | Exit `4` (`ConflictError`) | Local tracking refs & baseline untouched |
| `D12` | Behind / missing | Invalid outer layout (missing `base.age`, stray root entry, non-dir `delta`, non-consecutive delta numbering, invalid `.part` numbering) | Any | `*` | Exit `3` (`VerificationError`) | Local tracking refs & baseline untouched |
| `D13` | Missing / behind | Valid outer layout | Any | Cannot decrypt `base.age` (wrong/unauthorized key) | Exit `3` (`VerificationError`) | Temp refs cleaned up; local tracking refs & baseline untouched |
| `D14` | Missing / behind | Valid `base.age` + deltas | Any | Decrypts `base.age`, **fails on later `delta/000002.age`** | Exit `3` (`VerificationError`) | Temp refs cleaned up; local tracking refs & baseline untouched |
| `D15` | Missing / behind | Valid outer layout | Any | Corrupted/truncated ciphertext OR corrupted inner Git bundle | Exit `3` (`VerificationError`) | Temp refs cleaned up; local tracking refs & baseline untouched |
| `D16` | Missing / behind | Valid outer layout | Any | Bundle advertises disallowed ref (wrong branch / tag / duplicate / empty heads) | Exit `3` (`VerificationError`) | Temp refs cleaned up; local tracking refs & baseline untouched |
| `D17` | Missing / behind | Chain contains work-only delta and/or records-only delta | Valid or fresh | Decrypts all | Exit `0` | Untouched ref OID carried cleanly across partial deltas |
| `D18` | Missing (fresh device) | No `[sync].remote` configured; explicit CLI `epull <remote>` override | Missing | Decrypts all | Exit `0` | Recovers work & records cleanly from override remote |

---

## 7. Table E — `epull` Worktree Apply, Records Verification & `--strict` Matrix

> **Test file**: `tests/integration/test_sync_matrix_epull_apply.py`
>
> Assumes Table D decryption & staging succeeded (`remote/work` and `remote/records` already updated atomically).
>
> **Strict precedence**: When `--strict` is set and BOTH records and work have issues, records verification errors (`VerificationError`, exit `3`) are raised before work-branch update conflicts (`ConflictError`, exit `4`).

| ID | Work State (`W2` / `W3`) | Records State (`R1` / `R2`) | Mode (`P1`) | Expected Result (Exit / Status) | Post-Condition Invariants |
| --- | --- | --- | --- | --- | --- |
| `E01` | Unborn + clean worktree | Empty or verified remote proofs | `default` / `--strict` | Exit `0` (`work="checked_out"`, `records="initialized"`) | `work_branch` created & checked out; `records` initialized |
| `E02` | Unborn + **dirty worktree** | Empty or verified | `default` | Exit `0` (`work="dirty_skipped"`) | Dirty files untouched; **`refs/heads/<work_branch>` NOT created** (prevents mass-staged deletion) |
| `E03` | Unborn + **dirty worktree** | Empty or verified | `--strict` | Exit `4` (`ConflictError`) | Same safe worktree state as `E02`, explicit failure exit |
| `E04` | Unborn `work_branch`, `HEAD` on another committed branch | Empty or verified | `default` / `--strict` | Default: Exit `0` (`work="branch_not_checked_out"`)<br>Strict: Exit `4` (`ConflictError`) | Never yanks `HEAD` off another active branch |
| `E05` | Clean on `work_branch`, `synced` | `synced` | `default` / `--strict` | Exit `0` (`work="synced"`, `records="synced"`) | Idempotent no-op |
| `E06` | Clean on `work_branch`, `behind` | Verified `behind` / `diverged` (disjoint proofs) | `default` / `--strict` | Exit `0` (`work="fast_forwarded"`, `records="fast_forwarded"\|"merged"`) | Work fast-forwarded; records merged via G-Set union |
| `E07` | Clean on `work_branch`, `behind`, **untracked ignored file collides with incoming tracked file** | Verified | `default` / `--strict` | Fails closed (`--no-overwrite-ignore`) | Ignored local file is never silently overwritten |
| `E08` | **Dirty worktree** on `work_branch`, `behind` | Verified | `default` / `--strict` | Default: Exit `0` (`work="dirty_skipped"`)<br>Strict: Exit `4` (`ConflictError`) | Uncommitted local edits preserved; `remote/work` updated |
| `E09` | Clean worktree, **checked out on different branch**, `work_branch` `behind` | Verified | `default` / `--strict` | Default: Exit `0` (`work="branch_not_checked_out"`)<br>Strict: Exit `4` (`ConflictError`) | Active branch untouched; `remote/work` updated |
| `E10` | Local `work_branch` **`ahead`** of `remote/work` | `synced` / `ahead` / verified `merged` | `default` / `--strict` | Exit `0` (`work="ahead"`) | Local unpushed work preserved; allowed under `--strict` |
| `E11` | Local `work_branch` **`diverged`** from `remote/work` | Verified | `default` / `--strict` | Default: Exit `0` (`work="diverged"`)<br>Strict: Exit `4` (`ConflictError`) | Local branch untouched; `remote/work` updated for manual merge |
| `E12` | Clean (`unborn` or `behind`) | Remote has new proofs, **`trusted_fingerprints` empty** (`untrusted_pending`) | `default` | Exit `0` (`records="untrusted_pending"`, `untrusted_fingerprints` populated, `work="checked_out"\|"fast_forwarded"`) | Work STILL recovered; `RECORDS_REF` not updated; `remote/records` saved |
| `E13` | Clean (`unborn` or `behind`) | `untrusted_pending` (`trusted_fingerprints` empty) | `--strict` | Exit `3` (`VerificationError`) | Work & `remote/*` preserved; fails loudly with fingerprint list |
| `E14` | Clean (`unborn` or `behind`) | Trusted fingerprints configured, remote proof signed by **untrusted key** | `default` / `--strict` | Default: Exit `0` (`records="deferred"`)<br>Strict: Exit `3` (`VerificationError`) | Work STILL recovered; `RECORDS_REF` untouched |
| `E15` | Clean (`unborn` or `behind`) | Trusted key, **Bitcoin OTS node unavailable** | `default` / `--strict` | Default: Exit `0` (`records="deferred"`)<br>Strict: Exit `3` (`VerificationError`) | Work STILL recovered; retries cleanly once node returns |
| `E16` | Clean (`unborn` or `behind`) | **Corrupt remote `records` tree** (stray blob / invalid proof / snapshot digest mismatch) | `default` / `--strict` | Default: Exit `0` (`records="deferred"`)<br>Strict: Exit `3` (`VerificationError`) | Work STILL recovered; corrupt records quarantined in `remote/records` |
| `E17` | Clean (`synced` or `behind`) | **G-Set monotonicity violation** (remote `records` drops an existing local proof, even via fast-forward commit) | `default` / `--strict` | Default: Exit `0` (`records="deferred"`, `deferred_reason` mentions stripped proof)<br>Strict: Exit `3` (`VerificationError`) | Local `RECORDS_REF` preserves all prior proofs |
| `E18` | Dirty worktree (`dirty_skipped`) **AND** `deferred` / `untrusted_pending` records | Both degraded simultaneously | `--strict` | Exit `3` (`VerificationError`) | Verifies strict precedence: records error (`3`) reported before work conflict (`4`) |
| `E19` | Clean | Concurrent local `RECORDS_REF` CAS modification during `epull` | `default` / `--strict` | Exit `4` (`ConflictError`) | Never swallowed into `deferred` |

---

## 8. Table F — Physical Format Orthogonal Matrix (Pairwise)

> **Test file**: `tests/integration/test_sync_matrix_formats.py`
>
> Validates that all object-format and chunking combinations work identically across `epush --full`, `epush delta`, `epull --strict`, `REMOTE_RECIPIENTS_REF` OID tracking, and `fsck --remote --offline`.

| ID | Inner Repo Format | Outer Remote Format | Package Chunking | Operations Verified |
| --- | --- | --- | --- | --- |
| `F01` | `sha1` | `sha1` | Single blob (`base.age`, `delta/000001.age`) | `epush --full` → `epush delta` → `epull --strict` → `fsck --remote --offline` |
| `F02` | `sha1` | `sha256` | Multi-part `.part` dirs (`base.age/000001.part`…) | Same full round-trip + 64-hex `base_oid` stored & matched in `REMOTE_RECIPIENTS_REF` |
| `F03` | `sha256` | `sha1` | Multi-part `.part` dirs | Same full round-trip + 40-hex `base_oid` stored & matched in `REMOTE_RECIPIENTS_REF` |
| `F04` | `sha256` | `sha256` | Single blob | Same full round-trip + 64-hex `base_oid` baseline enforcement across cache wipe |
| `F05` | `sha1` | `sha1` | Mixed: single-blob `base.age` + chunked `delta/`, and chunked `base.age` + single-blob `delta/` | Delta replay, fresh restore, and `fsck --remote --offline` |
| `F06` | `sha256` | `sha256` | Transition: chunked `base.age` (tree OID) → `--full` → single-blob `base.age` (blob OID) + key change across cache wipe | Baseline transitions cleanly between tree OID and blob OID without false match |

---

## 9. Table G — Multi-Device Stateful Model & Global Invariants

> **Test file**: `tests/integration/test_sync_state_machine.py`
>
> Deterministic-seed (`random.Random(seed)`, zero third-party dependencies) simulation over devices `A`, `B`, `C` sharing a bare encrypted remote `vault.git`. A lightweight ground-truth model tracks the real encryption recipient sets of `base.age` and each `delta/*.age`, authoritative work tips, and admitted formal proofs.

### Action Pool

| ID | Transition Family | Concrete Actions Executed |
| --- | --- | --- |
| `G01` | Local mutations | Commit work file on a device; admit a new verified formal proof into `refs/fossils/records` |
| `G02` | Key mutations | Add a recipient, remove a recipient, or rotate an identity key file in-place (dual-key or replacement) |
| `G03` | Cache disruptions | Delete `outer_cache.git`, corrupt `outer_cache.git/config`, or delete a loose ciphertext blob from `outer_cache.git` |
| `G04` | Push operations | `epush` (auto/delta) and `epush --full` |
| `G05` | Pull operations | `epull` and `epull --strict` |
| `G06` | Recovery & audit checks | `fsck --remote --offline` and fresh empty-directory `epull --strict` for every device |

### Global Invariants Verified After Every Step

1. **No silent incompatible delta**: Whenever a device's current effective recipient set differs from the recipients of the remote `base.age` it previously synced, `epush` (delta) is strictly rejected (`ConflictError`, exit `4`)—regardless of intervening cache deletions, cache corruptions, or `epull` rebuilds.
2. **Non-destructive failures**: Any rejected `epush` or `epull` (`ConflictError` / `VerificationError`) leaves the remote outer commit OID and local authoritative refs (`work`, `records`) completely unchanged.
3. **Independent empty-repo recovery**: Every device in the ground-truth intersection of recipients for `base.age` and all active `delta/*.age` succeeds on fresh empty-directory `epull --strict` and `fsck --remote --offline`, matching exact work bytes and `refs/fossils/records`; every device excluded from `base.age` or any active `delta/*.age` fails with `VerificationError` (exit `3`).
4. **G-Set proof monotonicity**: The set of admitted `(H, proof-id)` entries in `refs/fossils/records` never shrinks on any device across arbitrary sync, key-rotation, and `--full` transitions.
