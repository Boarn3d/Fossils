# Fossils CLI Machine Contract (`--json` Schema v1 & `--csv`)

This document specifies the stable machine-readable CLI contract for scripts, CI pipelines, and external editor integrations (such as VS Code extensions or Obsidian plugins).

- Human-oriented usage and configuration reference: [docs/GUIDE.md](../GUIDE.md)
- Cryptographic & on-disk protocol specification: [docs/PROTOCOL.md](../PROTOCOL.md)

---

## 1. Exit Codes

| Code | `error.type` | Meaning |
| --- | --- | --- |
| `0` | *(none)* | Success |
| `1` | `"error"` | Runtime, I/O, network, or missing external tool error |
| `2` | `"config_error"` | Configuration, invalid selector, or CLI usage/argument error |
| `3` | `"verification_error"` | Digest mismatch, untrusted signer, OTS/Bitcoin verification failure, Git LFS pointer, or corrupt proof/bundle |
| `4` | `"conflict_error"` | Sync conflict, CAS ref race, dirty worktree blocking update, or recipient-set mismatch |
| `5` | `"pending"` | `fossils stamp --update --strict` completed without errors, but pending request(s) still await Bitcoin confirmation |
| `130` | `"interrupted"` | Interrupted by user (`KeyboardInterrupt` / SIGINT) |

For `fossils stamp --update --strict`, exit-code precedence across multiple pending items is `3 > 2 > 1 > 5 > 0`.

---

## 2. `--json` Envelope (`schema_version = 1`)

All 10 non-interactive commands (`status`, `config`, `stamp`, `epush`, `epull`, `publish`, `export`, `verify`, `fsck`, `search`) accept `--json`. (`init` is interactive-only and rejects `--json` with exit `2` on `stderr`.)

When `--json` is active:
- Writes a single pretty-printed UTF-8 JSON object to `stdout` (`stderr` remains empty).
- Disables terminal progress output, redacts URL credentials, and emits full un-truncated lists and 64-character `digest_hex` values.
- CLI usage/parse errors on any of the 10 JSON-capable commands (missing required arguments, mutually exclusive flags, unknown options) also emit a standard JSON error envelope on `stdout` with `exit_code: 2` and `error.type: "config_error"`. (`--help` and `--version` still exit `0` normally.)

### Top-Level Envelope

```json
{
  "schema_version": 1,
  "fossils_version": "<semver>",
  "ok": true,
  "command": "<subcommand>",
  "exit_code": 0,
  "data": { "...": "..." }
}
```

- `schema_version` (`int`): Currently `1`. Incremented only on breaking schema changes.
- `fossils_version` (`str`): Installed Fossils version.
- `ok` (`bool`): Always `exit_code == 0`.
- `command` (`str`): Subcommand name.
- `exit_code` (`int`): Identical to process exit code.
- `data` (`object`, present on success and on `stamp --update --strict` non-zero exits): Command-specific payload.
- `error` (`object`, present whenever `ok` is `false`): `{"type": "<error.type>", "message": "<str>"}`.

---

## 3. Shared Sub-Objects

| Type | Exact Keys & Types |
| --- | --- |
| **CommitSummary** | `oid` (`str`), `tree_oid` (`str`), `date_iso` (`str`), `tags` (`list[str]`), `subject` (`str`) |
| **ToolStatus** | `name` (`str`), `available` (`bool`), `version` (`str \| null`), `error` (`str \| null`) |
| **SyncState** | `state` (`"not_synced" \| "remote_only" \| "synced" \| "ahead" \| "behind" \| "diverged"`), `ahead` (`int`), `behind` (`int`) |
| **PendingRef** | `request_id` (`str`), `digest_hex` (`str \| null`), `commit_oid` (`str \| null`), `unreadable` (`bool`) |
| **AdmittedProof** | `digest_hex` (`str`), `proof_id` (`str`), `block_height` (`int`), `commit_oid` (`str`) |
| **UpgradeError** | `request_id` (`str`), `message` (`str`), `exit_code` (`int`) |

---

## 4. Per-Command `data` Schemas

### `status`

| Key | Type | Notes |
| --- | --- | --- |
| `in_repo` | `bool` | `false` when run outside a Git repository |
| `repo_root` | `str \| null` | Repository top-level path |
| `config_path` | `str \| null` | `.git/fossils/config.toml` path |
| `config_exists` | `bool` | Whether config file exists |
| `work_branch` | `str \| null` | Configured `[sync].work_branch` |
| `tools` | `list[ToolStatus]` | `git`, `ssh-keygen`, `age`, and `ots` (built-in native by default, or external `[tools].ots_bin` when `[ots].backend = "cli"`) |
| `signing_key_exists` | `bool` | Whether `[keys].signing_key` file exists |
| `signing_key_fingerprint` | `str \| null` | `SHA256:...` fingerprint of `[keys].signing_key` |
| `effective_trusted_fingerprints` | `list[str]` | Deduplicated trusted `SHA256:...` fingerprints |
| `proof_count` | `int` | Total formal proofs in `refs/fossils/records` (`0` outside repo) |
| `confirmed` | `list[object]` | `{digest_hex: str, proof_count: int, commit: CommitSummary \| null}` |
| `pending` | `list[object]` | `{request_id: str, digest_hex: str \| null, commit_oid: str \| null, commit: CommitSummary \| null, unreadable: bool}` |
| `work_sync` | `SyncState \| null` | Local `work_branch` vs `refs/fossils/remote/work` |
| `records_sync` | `SyncState \| null` | Local `refs/fossils/records` vs `refs/fossils/remote/records` |

### `config`

- `fossils config path --json` and `fossils config init --json`:
  - `action` (`"path" | "init"`), `path` (`str`)
- `fossils config --json` (show):
  - `action` (`"show"`), `path` (`str`), `exists` (`bool`), `config` (`object | null`, redacted `{keys, sync, publish, ots, tools}` effective settings)

### `stamp`

- `fossils stamp [<commit>] --json` (`action = "stamp"`):
  - `action`: `"stamp"`
  - `status`: `"created" | "already_pending" | "already_stamped"`
  - `request_id`: `str | null` (`null` when `status == "already_stamped"`)
  - `digest_hex`: `str` (64-char hex)
  - `commit_oid`: `str`
  - `signer_fingerprint`: `str` (`SHA256:...` Ed25519 signing key fingerprint)
  - `pending_remaining`: `list[PendingRef]`
- `fossils stamp --update [--strict] --json` (`action = "update"`):
  - `action`: `"update"`
  - `admitted`: `list[AdmittedProof]`
  - `pending_remaining`: `list[PendingRef]`
  - `upgrade_errors`: `list[UpgradeError]`
  - *(With `--strict`, non-zero exit includes both `data` and `error`.)*

### `epush`

| Key | Type | Notes |
| --- | --- | --- |
| `mode` | `"full" \| "delta"` | Push mode executed (or selected) |
| `nothing_to_push` | `bool` | `true` when already up to date |
| `outer_commit` | `str \| null` | Pushed outer encrypted commit OID |
| `package_name` | `str \| null` | `"base.age"` or `"delta/NNNNNN.age"` |
| `work_oid` | `str` | Local `work_branch` commit OID |
| `records_oid` | `str` | Local `refs/fossils/records` commit OID |
| `records_untouched` | `bool` | `true` when remote records were deferred/unverified and left untouched |
| `work_branch` | `str` | Configured `[sync].work_branch` |
| `current_branch` | `str \| null` | Currently checked-out branch name (`null` if detached `HEAD`) |
| `pending_ids` | `list[str]` | Local pending request IDs (never uploaded by `epush`) |

### `epull`

| Key | Type | Notes |
| --- | --- | --- |
| `outer_commit` | `str` | Remote encrypted tip commit OID |
| `skipped_download` | `bool` | `true` when local outer cache already matched remote tip |
| `records_status` | `str` | `"synced" \| "initialized" \| "fast_forwarded" \| "merged" \| "ahead" \| "untrusted_pending" \| "deferred"` |
| `work_status` | `str` | `"checked_out" \| "synced" \| "fast_forwarded" \| "ahead" \| "diverged" \| "dirty_skipped" \| "branch_not_checked_out"` |
| `untrusted_fingerprints` | `list[str]` | Unconfigured signer fingerprints when `records_status == "untrusted_pending"` |
| `deferred_reason` | `str \| null` | Failure reason when `records_status == "deferred"` |
| `recipients_mismatch` | `bool` | `true` when local `age` recipients differ from sealed remote `base.age` baseline |

### `publish`

| Key | Type | Notes |
| --- | --- | --- |
| `remote_url` | `str` | Redacted target remote URL |
| `branch` | `str` | Target public proofs branch |
| `commit_oid` | `str` | Resulting public branch tip OID |
| `published_paths` | `list[str]` | Newly added `proofs/merkle-v1/<M>/<proof-id>` paths |
| `nothing_to_publish` | `bool` | `true` when remote already had all selected proofs and templates |

### `export`

| Key | Type | Notes |
| --- | --- | --- |
| `dest` | `str` | Destination directory path |
| `digest_hex` | `str` | 64-char `merkle-v1` hex root |
| `proof_id` | `str` | 64-char `fossils-proof-v2` ID |
| `block_height` | `int` | Earliest confirmed Bitcoin block height in `signed.ots` |
| `file_count` | `int` | Number of files exported into `work/` |
| `total_files` | `int` | Total files in the committed snapshot |
| `selective` | `bool` | `true` when `--only` was used (`proof/inclusion.json` written) |

### `verify`

| Key | Type | Notes |
| --- | --- | --- |
| `digest_hex` | `str` | 64-char `merkle-v1` hex root |
| `proof_id` | `str` | 64-char `fossils-proof-v2` ID |
| `author_fingerprint` | `str` | `SHA256:...` Ed25519 fingerprint |
| `block_height` | `int` | Verified Bitcoin block height |
| `block_time` | `int \| null` | Unix timestamp (seconds, UTC) from verified Bitcoin block header (`null` under external `ots` CLI backend) |
| `verified_by` | `str \| null` | Verification source description (e.g., public quorum or Bitcoin Core RPC) |
| `work_verified` | `bool` | `true` when a work path was supplied and verified |
| `work_mode` | `"full" \| "selective" \| null` | Verification mode when `work_verified` is `true` |
| `verified_files` | `int` | Count of verified files (`0` if `work_verified` is `false`) |
| `total_files` | `int` | Total files in the snapshot (`0` if `work_verified` is `false`) |
| `matched_path` | `str \| null` | Matched relative path when verifying a single file against selective `inclusion.json` |

### `fsck`

| Key | Type | Notes |
| --- | --- | --- |
| `offline_ots` | `bool` | `true` when `--offline` was passed |
| `ots_source` | `str` | Description of OTS verification mode |
| `skipped` | `list[str]` | Unconfigured scopes skipped during default full run (`"remote"`, `"publish"`) |
| `local` | `object \| null` | `{object_format, records_present, snapshot_count, proof_count, pending_healthy, work_commit_date}` |
| `remote` | `object \| null` | `{remote_url, remote_branch, outer_commit, delta_count, inner_object_format, work_oid, records_oid, work_commit_date, snapshot_count, proof_count, work_relation, records_relation}` |
| `publish` | `object \| null` | `{remote_url, branch, commit_oid, snapshot_count, proof_count}` |

`work_relation` and `records_relation` values: `"synced" | "local_missing" | "remote_unfetched" | "remote_ahead" | "local_ahead" | "diverged"`.

### `search`

| Key | Type | Notes |
| --- | --- | --- |
| `query` | `str` | Original search target argument |
| `entries` | `list[object]` | `{digest_hex: str, commits: list[CommitSummary], proofs: list[ProofInfo]}` |

`ProofInfo` keys: `status` (`"confirmed" | "pending" | "external"`), `proof_id` (`str | null`), `signer_fingerprint` (`str | null`), `block_height` (`int | null`), `source` (`str`).

---

## 5. `search --csv` Contract

`fossils search <target> --csv <path|->` writes RFC 4180 UTF-8 CSV with `\n` (LF) line endings (mutually exclusive with `--json`). Raw repository metadata (commit subjects, tags, paths) is written faithfully without formula-injection rewriting.

Exact 12-column header order:

1. `digest_hex` — 64-char `merkle-v1` hex root
2. `digest_merkle_v1` — `merkle-v1:<base64>` wire string
3. `commit_oid` — full Git commit OID (or empty)
4. `commit_short` — 8-char commit OID prefix (or empty)
5. `tags` — `;`-joined Git tag names (or empty)
6. `commit_date` — ISO-8601 commit date (or empty)
7. `commit_subject` — raw commit subject line (or empty)
8. `proof_status` — `confirmed`, `pending`, `external` (or empty)
9. `proof_id` — 64-char proof ID or local pending request ID (or empty)
10. `signer_fingerprint` — `SHA256:...` fingerprint (or empty)
11. `block_height` — decimal Bitcoin block height (or empty)
12. `proof_source` — `refs/fossils/records`, local pending path, or external proof path (or empty)
