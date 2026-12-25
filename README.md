# Fossils

[![CI](https://github.com/Boarn3d/Fossils/actions/workflows/ci.yml/badge.svg)](https://github.com/Boarn3d/Fossils/actions/workflows/ci.yml)
![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue)
![Zero Runtime Dependencies](https://img.shields.io/badge/runtime%20deps-0-brightgreen)
[![License: MITNC-1.0](https://img.shields.io/badge/license-MITNC--1.0-lightgrey)](./LICENSE)

**Cryptographically timestamp and sign Git snapshots of private work—without exposing the work itself or relying on a single notary.**

Fossils is a Git-native CLI for writers, researchers, artists, and engineers who want independently verifiable proof that a specific work snapshot and signature existed by a given time. It lets you anchor Ed25519-signed digests to Bitcoin via OpenTimestamps, sync `age`-encrypted Git bundles across devices, publish verifiable proof records without exposing work contents or private history, and export standalone evidence folders built on open formats and standard tools.

## What You Can Do With It

- **Timestamp private work without publishing it**: Commit a Git snapshot into a deterministic RFC 6962 binary Merkle Tree (`merkle-v1:`), sign the root with your OpenSSH Ed25519 key, and anchor the signed root to Bitcoin via OpenTimestamps—only a cryptographic commitment is sent to OTS calendars, never your work contents.
- **Sync encrypted work & proofs across devices**: Encrypt full and incremental (`delta`) Git bundles for your configured work branch and formal records with `age`, and push them to any ordinary Git remote (GitHub, Gitea, or a bare SSH server). The host cannot read your work contents, filenames, or private commit history without the decryption key (though it can still observe ciphertext size, sync timing, and outer repository metadata).
- **Publish verifiable proofs without exposing work contents**: Push only proof records (`digest.merkle-v1`, `author.pub`, `work.sig`, `signed.ots`) and `VERIFY.md` to a separate public Git branch—never work contents, original filenames, or private Git history. Published proofs intentionally allow anyone with a candidate copy of the work to verify a match, and records sharing a public key can be linked.
- **Export full or selectively disclosed evidence for independent verification**: Export a standalone folder containing either the full `work/` snapshot or only chosen files/directories (`--only`, with Merkle sibling hashes in `proof/inclusion.json`) alongside `proof/` and `VERIFY.md`—either from a Git repo or directly from any plain unencrypted directory + proof folder. Anyone can verify the Merkle root/inclusion proof and Ed25519 signature offline with standard tools (`python3` and `ssh-keygen`), and verify the Bitcoin timestamp anchor with `ots` against a Bitcoin verification environment.

## How It Works

Fossils builds directly on Git's content-addressed object database instead of inventing a custom database:

```mermaid
flowchart LR
    Work["Work Branch (refs/heads/main)"]
    Pending[".git/fossils/pending/"]
    Records["refs/fossils/records (append-only G-Set)"]
    Vault["Encrypted Sync Remote (base.age + delta/*.age)"]
    Public["Public Proofs Branch (proofs + VERIFY.md)"]
    Export["Standalone Evidence (work/ + proof/ + VERIFY.md)"]

    Work -->|"stamp (merkle-v1 + Ed25519 + OTS)"| Pending
    Pending -->|"stamp --update (Bitcoin verify)"| Records
    Work -->|"epush / epull (age bundles)"| Vault
    Records -->|"epush / epull (age bundles)"| Vault
    Records -->|"publish (no work content)"| Public
    Records -->|"export"| Export
```

```text
Your local repo
├── refs/heads/main            Normal Git history of your work
├── .git/fossils/config.toml   Repo-local TOML configuration (never committed or synced)
├── .git/fossils/pending/      In-flight OTS requests (local only; never blocks sync)
└── refs/fossils/records       Append-only G-Set of strictly verified proofs
    ├── snapshots/merkle-v1/<M>/ Normalized snapshot tree (survives rebase/amend)
    └── proofs/merkle-v1/<M>/<id>/ digest.merkle-v1 + author.pub + work.sig + signed.ots

External remotes
├── Encrypted sync remote      age-encrypted base.age + delta/NNNNNN.age bundles
└── Public proofs branch       Proofs + VERIFY.md only (zero work content or history)
```

### Usage Philosophy

- **Keep your Git workflow untouched**: Commit, branch, amend, and rebase as you normally do. Fossils stays out of your working tree and never forces a new editor, folder layout, or platform.
- **No accounts, no vendor lock-in**: Works with your own SSH and `age` keys on any plain Git remote—GitHub, Gitea, a self-hosted server, or an offline USB drive. There is no third-party service to sign up for or shut down.
- **Private by default, public only on your terms**: Encrypted sync protects the confidentiality of synced Git objects against hosts without your `age` key; publishing proofs shares only cryptographic receipts—never work contents, original filenames, or private commit history.
- **Your evidence outlives this tool**: Proofs use publicly documented formats and standard tools to minimize dependence on Fossils itself. As long as you retain the work, proof files, specification, and verifiable Bitcoin chain data, anyone can verify exported evidence years later even if Fossils is no longer maintained.

## Typical Workflow

```sh
# 1. Check installed tools, keys, and repository state
fossils status

# 2. Request a Bitcoin timestamp for HEAD (creates a local pending receipt)
fossils stamp

# 3. Back up & sync your encrypted work immediately (not blocked by pending OTS)
fossils epush

# 4. A few hours later, upgrade & strictly verify pending receipts into refs/fossils/records
fossils stamp --update

# 5. Sync newly admitted proofs to your encrypted remote
fossils epush

# 6. Optionally publish proofs (without work text) to a public branch
fossils publish --all

# 7. Export a full or selectively disclosed evidence folder for any stamped commit or merkle-v1:<base64>
fossils export HEAD ./evidence-v1
fossils verify ./evidence-v1/proof ./evidence-v1/work

# Or disclose only selected file(s) / directories without revealing the rest of the repo
fossils export HEAD ./evidence-ch1 --only chapters/ch01.md --only figures/
fossils verify ./evidence-ch1/proof ./evidence-ch1/work
```

## Installation & Requirements (Linux)

### Prerequisites

- Python 3.12+ (zero third-party Python runtime dependencies; includes a built-in pure-Python OpenTimestamps v1 client)
- `git`
- `openssh-client` (`ssh-keygen`)
- `age` (for `epush` / `epull` encrypted sync)
- Optional: a local Bitcoin Core node (`[ots].verify_mode = "bitcoin_rpc"`) for zero-third-party block-header verification, or the external `ots` CLI (`[ots].backend = "cli"`)

### Install

```sh
# Isolated CLI install with pipx (recommended)
pipx install git+https://github.com/Boarn3d/Fossils.git

# Or with uv
uv tool install git+https://github.com/Boarn3d/Fossils.git

# Or into an existing Python 3.12+ environment
pip install git+https://github.com/Boarn3d/Fossils.git
```

Verify the installation and external tool availability:

```sh
fossils --version
fossils status
```

## Configuration (`.git/fossils/config.toml`)

Fossils stores per-repository settings in `.git/fossils/config.toml` (inside `.git/`, never committed, stamped, or synced). Fossils never guesses your signing key or branch names—create the template and explicitly enable only what you use:

```sh
fossils config init   # creates an intentionally unconfigured template
fossils config edit   # opens in $EDITOR and validates on save
fossils config        # validates and prints effective settings
```

Pick only the sections your workflow needs:

- **Local timestamping & export only** (`stamp`, `export`):
  ```toml
  [keys]
  signing_key = "/path/to/your-fossils-ed25519-key"  # fingerprint is auto-trusted
  ```
- **Public repo proofs branch (no encryption)** (`stamp`, `publish`):
  ```toml
  [keys]
  signing_key = "/path/to/your-fossils-ed25519-key"

  [publish]
  remote = "origin"
  branch = "proofs"
  ```
- **Private multi-device encrypted sync** (`stamp`, `epush`, `epull`):
  ```toml
  [keys]
  signing_key = "/path/to/your-fossils-ed25519-key"
  age_identities = ["/path/to/your-fossils-age.key"] # auto-included when encrypting

  [sync]
  work_branch = "main"
  remote = "vault"
  remote_branch = "main"
  ```
- **Third-party verification** (`fossils verify ./proof ./work`): **zero configuration required** (doesn't even need a Git repo).

For multi-device signing keys, append extra fingerprints to `[keys].trusted_fingerprints`. For encrypted sync across devices, either share the same dedicated `age` key across your devices or list every other device's public key in `[keys].age_recipients` on every writing device. Whenever you add, remove, or rotate an `age` key/recipient (or if the local recipient baseline for the current remote `base.age` cannot be verified), `epush` refuses incremental deltas and requires `fossils epush --full` to re-encrypt `base.age` so every intended device can independently recover from scratch (note: `epush --full` does not revoke a removed key's access to previously saved ciphertext history on the remote or in backups). Optional tuning fields live under `[sync]` (`chunk_size_mib = 32`) and `[tools]` (`ots_bin`, `age_bin`).

## Commands

| Command | Description |
| --- | --- |
| `fossils --version` | Print Fossils version |
| `fossils status` | Read-only offline check of tools, trust configuration, formal/pending proofs, and sync state |
| `fossils config [init \| edit \| path]` | Inspect/validate, initialize, edit, or print the path of `.git/fossils/config.toml` |
| `fossils stamp [<commit>]` / `fossils stamp --update` | Upgrade and admit pending OTS receipts, and optionally create a new timestamp request (default `HEAD`) |
| `fossils epush [--full [--force] \| --delta]` | Encrypt work + formal records Git bundles with `age` and push to the encrypted remote (fast-forward by default; `--full --force` replaces rewritten work history with lease check) |
| `fossils epull [--strict] [<remote>]` | Fetch, decrypt, verify, and merge work + formal records from the encrypted remote (default recovers work even if records verification is deferred; `--strict` is atomic and leaves local `work_branch`, worktree, and `refs/fossils/records` untouched on any verification or worktree failure) |
| `fossils publish <version> [--remote <r>] [--branch <b>]`<br>`fossils publish --all [--remote <r>] [--branch <b>]` | Strictly verify and publish formal proofs to an independent public Git branch |
| `fossils export <version> <dir> [--only <path>...]`<br>`fossils export --work <dir> --proof <dir> <dest> [--only <path>...]` | Offline-verify and export full or selectively disclosed `work/`, `proof/`, and standalone `VERIFY.md` (from a Git repo or any plain folder + proof directory) |
| `fossils verify <proof_dir> [<work_path> \| --work <work_path>] [--require-signer <fp>...]` | Independently verify a proof directory and optionally verify a full `work/` snapshot, selectively disclosed `work/` subset, or single file (`--require-signer` fails with exit `3` unless the proof was signed by a listed `SHA256:...` fingerprint) |
| `fossils fsck [--local] [--remote] [--publish] [--offline]` | Read-only consistency check and disaster-recovery drill (checks all configured scopes by default; strict Bitcoin OTS verification unless `--offline` is passed; `--remote` covers only the locally configured `age_identities`, not other devices' keys) |

`<version>` accepts a Git commit revision or `merkle-v1:<base64>`.

## Scope, Privacy & Trust Boundaries

### Data Scope & Visibility

| Scope | Included / Visible | Not Included / Protected |
| --- | --- | --- |
| **Encrypted sync (`epush` / `epull`)** | Configured `[sync].work_branch` Git history and admitted `refs/fossils/records` (formal proofs + normalized snapshots) | Uncommitted working-tree edits, untracked files, other Git branches, unconfirmed `.git/fossils/pending/` requests, `.git/fossils/config.toml`, signing/decryption private keys, and external Git LFS objects (Git LFS pointers are rejected fail-closed by `stamp`, `verify`, and `epush`) |
| **Encrypted remote host** | Ciphertext sizes, `.part` chunk counts, push timestamps/frequency, outer commit history, and account/network metadata (no traffic obfuscation or anonymity) | Plaintext work contents, original filenames, private commit messages, and inner Git history (protected by `age` AEAD) |
| **Public proofs branch (`publish`)** | `digest.merkle-v1`, `author.pub`, `work.sig`, `signed.ots`, `README.md`, and `VERIFY.md` (allows third parties to match candidate work or link records sharing a public key) | Work contents, `snapshots/`, `inclusion.json`, original filenames, and private Git history |

### Guarantees & Assumptions

- **Existence & signature, not legal authorship**: Proofs establish that a specific work snapshot (or selectively disclosed files within it) and an Ed25519 signature over its Merkle root existed no later than a Bitcoin block time. Real-world identity, independent creation, originality, and legal ownership require separate evidence.
- **Verification layers & OTS privacy**: Checking `digest.merkle-v1` against `work/` (full snapshot or `proof/inclusion.json` selective disclosure) and verifying `work.sig` against `author.pub` work completely offline. Full timestamp verification checks Bitcoin block headers via either the default 3-of-4 independent public API quorum (`mempool.space`, `blockstream.info`, `mempool.emzy.de`, `blockcypher.com`, verifying 80-byte PoW headers and rejecting any disagreement) or a configured local Bitcoin Core RPC node (highest trust; zero third-party queries). Public API queries never send your work, digest, or signature—only the public Bitcoin block height—though queried API operators can observe your IP address requesting that block height.
- **Inclusion vs. completeness in selective disclosure**: Selective disclosure (`--only`) proves *inclusion*—that each disclosed file existed with those exact bytes and path in the timestamped snapshot—while hiding undisclosed filenames and contents (exposing `tree_size`, sorted leaf indices, and audit-path sibling hashes). It does **not** prove *completeness* (e.g., that all files in a directory were disclosed or that no other context was omitted); proving full context requires verifying the complete snapshot.
- **Tamper-evidence ≠ availability or rollback freshness**: Content digests, signatures, timestamps, and G-Set merge rules detect tampering and prevent silent proof stripping during normal sync, but a single untrusted remote cannot cryptographically prove it was not rolled back as a whole to an earlier valid state if your local devices are lost. Managing backup redundancy (e.g. multiple remotes or a second device), comparing `fsck --remote` latest commit dates / public proofs, key custody, and remote uptime remains your responsibility.
- **Trust assumptions**: Security relies on a trusted local OS environment, proper custody of your SSH signing key and `age` identity, correct implementations of `git`/`openssh`/`age`/`ots`, and Bitcoin consensus / verification node assumptions. See [docs/PROTOCOL.md](./docs/PROTOCOL.md) for the full technical specification.

## Development Setup & Tests

```sh
pip install -e ".[dev]"
ruff check src tests
pytest
```

## Specification & Contributing

- [docs/PROTOCOL.md](./docs/PROTOCOL.md) — Exact cryptographic formats, encrypted sync bundle layout, and manual recovery without Fossils.
- [docs/SYNC_MATRIX.md](./docs/SYNC_MATRIX.md) — Formal state-transition specification and decision matrices for `epush` / `epull` mapped 1-to-1 to integration test suites.
- [docs/ROADMAP.md](./docs/ROADMAP.md) — Upcoming engineering priorities and architectural boundaries.
- [AGENTS.md](./AGENTS.md) — Engineering guidelines and minimalist code style rules.

## License

[MIT + NO CLAUDE License (MITNC-1.0)](./LICENSE) (`LicenseRef-MITNC-1.0`).
