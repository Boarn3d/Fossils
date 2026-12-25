# Fossils

[![CI](https://github.com/Boarn3d/Fossils/actions/workflows/ci.yml/badge.svg)](https://github.com/Boarn3d/Fossils/actions/workflows/ci.yml)
![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue)
![Zero Runtime Dependencies](https://img.shields.io/badge/runtime%20deps-0-brightgreen)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](./LICENSE)

<br>

<p align="center">
  <em>"Poetry is as useful as a machine."</em><br>
  <sub>— Frank O'Hara, 1950</sub>
</p>

<br>

**Cryptographically timestamp and sign Git snapshots of private work—without exposing the work itself or relying on a single notary.**

Fossils is a Git-native CLI for writers, researchers, artists, and engineers who want independently verifiable proof that a specific work snapshot and signature existed by a given time. It lets you anchor Ed25519-signed digests to Bitcoin via OpenTimestamps, sync `age`-encrypted Git bundles across devices, publish verifiable proof records without exposing work contents or private history, and export standalone evidence folders built on open formats and standard tools.

## What You Can Do With It

- **Timestamp private work without publishing it**: Commit a Git snapshot into a deterministic RFC 6962-style binary Merkle Tree variant (`merkle-v1:`), sign the root with your OpenSSH Ed25519 key, and anchor the signed root to Bitcoin via OpenTimestamps—only a cryptographic commitment is sent to OTS calendars, never your work contents.
- **Sync encrypted work & proofs across devices**: Encrypt full and incremental (`delta`) Git bundles for your configured work branch and formal records with `age`, and push them to any ordinary Git remote (GitHub, Gitea, or a bare SSH server). The host cannot read your work contents, filenames, or private commit history without the decryption key (though it can still observe ciphertext size, sync timing, and outer repository metadata).
- **Publish verifiable proofs without exposing work contents**: Push only proof records (`digest.merkle-v1`, `author.pub`, `work.sig`, `signed.ots`) and `VERIFY.md` to a separate public Git branch—never work contents, original filenames, or private Git history. Published proofs intentionally allow anyone with a candidate copy of the work to verify a match, and records sharing a public key can be linked.
- **Export full or selectively disclosed evidence for independent verification**: Export a standalone folder containing either the full `work/` snapshot or only chosen files/directories (`--only`, with Merkle sibling hashes in `proof/inclusion.json`) alongside `proof/` and `VERIFY.md`—either from a Git repo or directly from any plain unencrypted directory + proof folder. Anyone can verify the Merkle root/inclusion proof and Ed25519 signature offline with standard tools (`python3` and `ssh-keygen`), and verify the Bitcoin timestamp anchor with `ots` against a Bitcoin verification environment.

## How It Works

Fossils builds directly on Git's content-addressed object database instead of inventing a custom database:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/architecture-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="./docs/assets/architecture-light.svg" />
  <img alt="Fossils architecture overview" src="./docs/assets/architecture-light.svg" />
</picture>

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

# 7. Export a full or selectively disclosed evidence folder (pass a Git tag or 8+ char commit/digest hex)
fossils export v0.1.0 ./evidence-v1
fossils verify ./evidence-v1/proof ./evidence-v1/work

# Or disclose only selected file(s) / directories without revealing the rest of the repo
fossils export v0.1.0 ./evidence-ch1 --only chapters/ch01.md --only figures/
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

Out of the box, `[ots]` needs no configuration—Fossils defaults to its built-in pure-Python OpenTimestamps v1 client with a 3-of-4 public Bitcoin API quorum (an external honest-majority trust model; configure `[ots].verify_mode = "bitcoin_rpc"` against your own Bitcoin Core node for zero third-party trust). For full configuration options (including `[ots]` with a local/Tailscale/SSH-tunneled Bitcoin Core node, multi-device `age` key rotation, `[sync].chunk_size_mib`, and `[tools]`), see [docs/GUIDE.md](./docs/GUIDE.md).

## Commands

| Command | Description |
| --- | --- |
| `fossils --version` | Print Fossils version |
| `fossils status` | Read-only offline check of tools, trust configuration, formal/pending proofs, and sync state |
| `fossils config [init \| edit \| path]` | Inspect/validate, initialize, edit, or print the path of `.git/fossils/config.toml` |
| `fossils stamp [<commit>]` / `fossils stamp --update` | Upgrade and admit pending OTS receipts, and optionally create a new timestamp request (default `HEAD`) |
| `fossils epush [--full [--force] \| --delta]` | Encrypt work + formal records Git bundles with `age` and push to the encrypted remote (fast-forward by default; `--full --force` replaces rewritten work history with lease check) |
| `fossils epull [--strict] [<remote>]` | Fetch, decrypt, verify, and merge work + formal records from the encrypted remote (default recovers work even if records verification is deferred; `--strict` enforces verify-before-apply and leaves local `work_branch`, worktree, and `refs/fossils/records` untouched on any verification or worktree failure; individual ref updates use CAS, and a concurrent external Git lock on `refs/fossils/records` reports the partial state for idempotent retry) |
| `fossils publish <version> [--remote <r>] [--branch <b>]`<br>`fossils publish --all [--remote <r>] [--branch <b>]` | Strictly verify and publish formal proofs to an independent public Git branch |
| `fossils export <version> <dir> [--only <path>...] [--signer <fp>]`<br>`fossils export --work <dir> --proof <dir> <dest> [--only <path>...]` | Offline-verify and export full or selectively disclosed `work/`, `proof/`, and standalone `VERIFY.md` (from a Git repo or any plain folder + proof directory; `--signer` selects a specific trusted `SHA256:...` signer when a snapshot has multiple proofs) |
| `fossils verify <proof_dir> [<work_path> \| --work <work_path>] [--require-signer <fp>...]` | Independently verify a proof directory and optionally verify a full `work/` snapshot, selectively disclosed `work/` subset, or single file (`--require-signer` fails with exit `3` unless the proof was signed by a listed `SHA256:...` fingerprint) |
| `fossils search <target> [--proofs <dir>] [--csv <path\|->] ` | Offline read-only bidirectional lookup between commits and proofs (accepts a proof file/directory, public `proofs/` tree, Git tag, or 8+ char commit/digest hex; does not cryptographically verify) |
| `fossils fsck [--local] [--remote] [--publish] [--offline]` | Read-only consistency check and disaster-recovery drill (checks all configured scopes by default; strict Bitcoin OTS verification unless `--offline` is passed; `--remote` covers only the locally configured `age_identities`, not other devices' keys) |

`<version>` in `publish` and `export` requires a pinned selector: an exact Git tag, an 8+ character Git commit hex prefix, or an 8+ character `merkle-v1` digest hex prefix (moving refs like `HEAD`/`main` and `merkle-v1:<base64>` are rejected).

## Scope, Privacy & Trust Boundaries

### Data Scope & Visibility

| Scope | Included / Visible | Not Included / Protected |
| --- | --- | --- |
| **Encrypted sync (`epush` / `epull`)** | Configured `[sync].work_branch` Git history and admitted `refs/fossils/records` (formal proofs + normalized snapshots) | Uncommitted working-tree edits, untracked files, other Git branches, unconfirmed `.git/fossils/pending/` requests, `.git/fossils/config.toml`, signing/decryption private keys, and external Git LFS objects (Git LFS pointers are rejected fail-closed by `stamp`, `verify`, and `epush`) |
| **Encrypted remote host** | Ciphertext sizes, `.part` chunk counts, push timestamps/frequency, outer commit history, and account/network metadata (no traffic obfuscation or anonymity) | Plaintext work contents, original filenames, private commit messages, and inner Git history (protected by `age` AEAD) |
| **Public proofs branch (`publish`)** | `digest.merkle-v1`, `author.pub`, `work.sig`, `signed.ots`, `README.md`, and `VERIFY.md` (allows third parties to match candidate work or link records sharing a public key) | Work contents, `snapshots/`, `inclusion.json`, original filenames, and private Git history |

### Key Boundaries

- **Existence & signature ≠ legal authorship**: A verified proof shows that exact work bytes (and an Ed25519 signature over their Merkle root) existed no later than a Bitcoin block time; real-world identity, originality, and legal ownership require separate evidence.
- **Inclusion ≠ completeness (`--only`)**: Selective disclosure proves each disclosed file existed with those exact bytes and path in the timestamped snapshot (while exposing `tree_size`, sorted leaf indices, and sibling hashes), but does not prove that no other files or context were omitted.
- **Tamper-evidence ≠ rollback freshness or key revocation**: Digests and G-Set rules detect tampering and proof stripping during sync, but a single untrusted remote can still be rolled back as a whole if local devices are lost (keep redundant remotes/devices or cross-check against `publish`), and removing an `age` key with `epush --full` does not revoke access to previously copied ciphertext history.
- **Public OTS & Bitcoin API trust model**: Default timestamping and 3-of-4 public API verification never send work contents, raw digests, or signatures, but still rely on an honest-majority assumption across the queried external APIs and expose your outbound IP and queried block height. Configure `[ots].verify_mode = "bitcoin_rpc"` against your own Bitcoin Core node (local, SSH tunnel, or Tailscale/LAN) for zero third-party trust and zero external block queries.

For the full threat model, network/HTTP client hardening, and cryptographic boundaries, see [docs/SECURITY.md](./docs/SECURITY.md).

## Development Setup & Tests

```sh
pip install -e ".[dev]"
ruff check src tests
pytest
```

## Specification & Contributing

- [docs/GUIDE.md](./docs/GUIDE.md) — Key generation, complete `.git/fossils/config.toml` reference, `[ots]` / Bitcoin Core RPC setup, multi-device key rotation, selective disclosure, and troubleshooting.
- [docs/SCENARIOS.md](./docs/SCENARIOS.md) — Orthogonal 3-channel deployment matrix and copy-paste recipes (local-only, proof-only cloud, open source, single-repo encrypted vault + proofs, split private/public repos, stealth vault).
- [docs/PROTOCOL.md](./docs/PROTOCOL.md) — Exact cryptographic formats, encrypted sync bundle layout, and manual recovery without Fossils.
- [docs/SECURITY.md](./docs/SECURITY.md) — Threat model, non-obvious cryptographic boundaries, network/HTTP client hardening, and privacy trade-offs.
- [docs/SYNC_MATRIX.md](./docs/SYNC_MATRIX.md) — Formal state-transition specification and decision matrices for `epush` / `epull` mapped 1-to-1 to integration test suites.
- [docs/ROADMAP.md](./docs/ROADMAP.md) — Upcoming engineering priorities and architectural boundaries.
- [AGENTS.md](./AGENTS.md) — Engineering guidelines and minimalist code style rules.

## License

Fossils is licensed under the [MIT License](./LICENSE).

### A Note on Sharing

I believe that knowledge, ideas, and technology serve the world best when they are allowed to flow freely.

Everyone is welcome to study, use, adapt, and share this project, or to draw inspiration from it and build an independent implementation of their own.

At a time when AI is advancing so rapidly, I built Fossils with a simple hope in mind — that anyone, whether a student, a creator, a researcher, an independent developer, or a business, could have a decentralized and independently verifiable way to establish what their work contained and when it already existed.

I respect commercial activity and the right of everyone to benefit from the value they create through their own work. I hope that the work behind Fossils will be treated with the same respect. I do not encourage the commercial resale of Fossils through mere repackaging, rebranding, or hosting, and I do not condone deliberately concealing its origins or passing off the work of others as one's own.

Fossils itself owes its existence to countless open-source projects, specifications, and tools that others have generously shared. I am grateful to everyone who made this possible.

I hope that this spirit of sharing endures, and that everyone who has benefited from it will one day have the opportunity to pass it on.

*The above is a personal statement of values and imposes no additional legal restrictions. This project is licensed under the [MIT License](./LICENSE).*

### A Note on Anthropic

I strongly condemn Anthropic's double standards in the development of AI.

Anthropic has trained its models on publicly available information and synthetic data generated by other models, while explicitly restricting the use of its own services to develop competing products or train competing AI models.

I consider this a blatant exploitation of the open exchange of knowledge for the purpose of consolidating commercial power and suppressing competition.

I oppose such practices regardless of which company engages in them.
