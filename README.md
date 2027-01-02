# Fossils

[![CI](https://github.com/Boarn3d/Fossils/actions/workflows/ci.yml/badge.svg)](https://github.com/Boarn3d/Fossils/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![Zero third-party Python runtime dependencies](https://img.shields.io/badge/Python%20runtime%20deps-0-brightgreen)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](./LICENSE)

English | [简体中文](./README.zh-CN.md)

<br>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/icon-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="./docs/assets/icon-light.svg" />
    <img alt="Fossils" src="./docs/assets/icon-light.svg" width="180" />
  </picture>
</p>

<p align="center">
  <em>"Poetry is as useful as a machine."</em><br>
  <sub>— Frank O'Hara, 1950</sub>
</p>

<br>

**Decentralized timestamping, encrypted sync, and selective disclosure for private work in Git.**

Fossils is a Git-native CLI for students, writers, researchers, artists, engineers, and creators of all kinds. It lets you establish what your work contained and that it existed by a given point in time, without having to make it public.

It signs a committed snapshot and anchors the signed digest to Bitcoin via [OpenTimestamps](https://opentimestamps.org/). You can sync your work across devices in `age`-encrypted Git bundles, publish the proof alone, or disclose individual files from the original snapshot.

[Try it.](https://boarn3d.github.io/Fossils/try/) · [No. 11.668](https://boarn3d.github.io/Fossils/no-11.668/?lang=en)

## Design Philosophy

- **Keep your Git workflow untouched.** Stamping reads directly from Git's object database and leaves your working tree alone. Commit, branch, amend, and rebase as usual.
- **No accounts, no vendor lock-in.** You control your keys and can use any ordinary Git remote, from a self-hosted server to an offline drive.
- **Your evidence outlives this tool.** Fossils commits only to a snapshot's exact file paths and raw bytes, independent of how it is produced or stored. Each export includes a standalone `VERIFY.md`. With the files, proof, and Bitcoin chain data, anyone can verify the evidence using Python, `ssh-keygen`, and `ots`, even if Fossils is no longer maintained.

## Quick Start

Suppose you've finished a derivation in `paper/derivation.tex` and want a record of it before revising your paper. Later, a collaborator can verify that this exact derivation already existed at the time, without seeing the rest of your notes.

### Setup

Fossils runs on Linux, macOS ([notes](./docs/FAQ.md#is-macos-supported)), and Windows with Git and OpenSSH 8.1+ (`ssh-keygen`). Only encrypted sync requires `age`.

**Recommended (no Python setup needed):**

```sh
# Linux / macOS
curl -fsSL https://raw.githubusercontent.com/Boarn3d/Fossils/main/install/install.sh | sh
```

```powershell
# Windows (PowerShell)
irm https://raw.githubusercontent.com/Boarn3d/Fossils/main/install/install.ps1 | iex
```

Before running the installer, keep a few things in mind:

- **Install Git and OpenSSH first.** Git and OpenSSH (`ssh-keygen`) must be installed first and available on your `PATH` wherever you use Fossils (not only inside a temporary environment).
- **Your existing Python stays untouched.** The script uses [`uv`](https://docs.astral.sh/uv/) to install Fossils with its own isolated Python 3.12 for the current user (no `sudo` or admin rights). If `uv` is not installed yet, the script will ask before downloading it.
- **Reopen your terminal if prompted.** After installation finishes, open a new terminal window if the installer asks you to so `fossils` is picked up. To upgrade later, run `uv tool upgrade fossils`.

If you already manage Python tools yourself, you can install directly instead:

```sh
uv tool install --python 3.12 --managed-python fossils
# or, with Python 3.11+ already installed:
pipx install fossils
```

Then initialize Fossils inside your Git repository:

```sh
fossils init
```

`fossils init` sets up your Ed25519 signing key (creating `~/.ssh/fossils_ed25519` if needed, or reusing it in other repositories), optionally configures encrypted sync or public proof publishing, and writes `.git/fossils/config.toml`. Re-run `fossils init` (or edit `.git/fossils/config.toml` directly) anytime to update settings.

### 1. Commit and stamp

- **Commit as usual** with `git commit`, then run `fossils stamp`. It signs the full snapshot at `HEAD`, sends only a salted hash to OpenTimestamps, and saves a local receipt.
- **Keep working.** Further edits and commits leave the pending request unchanged. Bitcoin confirmation typically takes 10 minutes to 2 hours.
- If you use encrypted sync, `fossils epush` backs up committed work and confirmed proofs. **Pending receipts remain local to the repository where you stamped the snapshot.**

### 2. Confirm your proof

Return to the original repository to retrieve and verify the timestamp against Bitcoin.

```sh
fossils stamp --update
```

- **Pending.** Run `fossils stamp --update` again later. A successful exit alone does not imply confirmation.
- **Confirmed.** Fossils has stored the proof and snapshot in Git. Your next `fossils epush` includes both.

Use `fossils status` at any time to inspect local records and pending requests. It does not update them.

### 3. Share on your terms

To share just the derivation, export it from the stamped snapshot. Use the original commit ID or a unique prefix of at least eight hex digits for `<commit-id>`. A tag or snapshot digest also works.

```sh
fossils export <commit-id> ../evidence --only paper/derivation.tex
fossils verify ../evidence/proof ../evidence/work
```

Send the `evidence/` directory to your collaborator. They can verify the file's exact contents and path against the signed snapshot.

- **Full snapshot.** Omit `--only paper/derivation.tex` to export the entire repository snapshot as it was at that commit.
- **Proof alone.** Run `fossils publish <commit-id>` to publish the signature and timestamp without the work. See [this repository's `proofs` branch](https://github.com/Boarn3d/Fossils/tree/proofs) for an example.

Use `fossils search <commit-id>` to find proofs offline, `fossils fsck` to check repository integrity, and `fossils fsck --remote` to test recovery from an encrypted backup.

## Architecture

Fossils builds a Merkle tree over file paths and contents and signs the root digest (prefixed with `merkle-v1:`) with Ed25519. It then hashes the concatenated digest and signature and submits only a salted hash to OpenTimestamps. Identical file paths and contents yield the same Merkle root, regardless of commit metadata or ancestry.

Fossils maintains an append-only history of confirmed proofs and their corresponding snapshots under `refs/fossils/records`, independently of your working branch. Snapshots reuse existing Git blobs without duplicating file contents. Even if you rewrite your branch history with rebase, the original snapshots remain accessible.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/architecture-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="./docs/assets/architecture-light.svg" />
  <img alt="Fossils architecture overview" src="./docs/assets/architecture-light.svg" />
</picture>

## Evidence Independence

**Fossils is designed to become unnecessary once your evidence is established.**

### Snapshot-Only Commitment

Fossils commits only to relative paths and raw file bytes. Any faithful backup, together with `proof/`, enables full verification and selective disclosure years later, even without `fossils export` or Git history. Always verify your restored backups (see [FAQ](./docs/FAQ.md)).

### Implementation Independence

Once the timestamp is confirmed and the proof updated, Fossils has served its purpose. Independent verification requires only the standalone `VERIFY.md` and standard cryptographic tools (SHA-256, OpenSSH Ed25519, OpenTimestamps on Bitcoin).

Encrypted backups are recoverable with `git`, `age`, and your decryption key alone (see [Protocol](./docs/PROTOCOL.md)).

## Boundaries at a Glance

- **Time.** A verified proof establishes that the signed snapshot existed no later than the creation of the corresponding Bitcoin block. The block header provides only an approximate timestamp and cannot establish the exact time of creation of the work.
- **Authorship.** The signature identifies a key. Connecting that key to a person and establishing authorship require separate evidence.
- **Selective disclosure.** An inclusion proof establishes that a file belonged to the snapshot. It reveals the total file count but cannot establish that all relevant context was disclosed.
- **Bitcoin verification.** By default, at least three of four public Bitcoin APIs must agree. Any disagreement fails verification. To use your own Bitcoin Core node, set `verify_mode = "bitcoin_rpc"` under `[ots]`.
- **Sync scope.** `epush` and `epull` sync the configured work branch and confirmed records. Uncommitted changes, untracked files, pending receipts, and local configuration stay on the device. Back up private keys separately. Fossils rejects Git LFS pointers.

## Documentation

### Getting Started

- [User guide](./docs/GUIDE.md) — Signing keys, commands, and repository configuration.
- [FAQ](./docs/FAQ.md) — Pending receipts, line endings, Windows paths, and troubleshooting.
- [Deployment scenarios](./docs/SCENARIOS.md) — Examples for encrypted sync and public proof branches.

### Advanced Topics

- [Security](./docs/SECURITY.md) — Threat model, verification assumptions, and metadata exposure.
- [Protocol](./docs/PROTOCOL.md) — Proof formats, storage layout, and manual recovery without Fossils.
- [Edge cases](./docs/dev/EDGE_CASES.md) — Unexpected SSH identities, ambiguous Git names, and verification failures after a restore.
- [Sync matrix](./docs/dev/SYNC_MATRIX.md) — How `epush` and `epull` handle divergence, conflicts, and retries.
- [Hardening matrix](./docs/dev/HARDENING_MATRIX.md) — Crash recovery, hostile environments, adversarial payloads, and scale stress benchmarks.

### For Developers

- [Development setup](#development) — Install development dependencies and run the checks.
- [CLI contract](./docs/dev/CLI_CONTRACT.md) — Machine-readable `--json` (schema v1), `--csv`, and exit-code specification.
- [Architecture and refactoring](./docs/dev/REFACTOR.md) — Design principles and implementation trade-offs.
- [Roadmap](./docs/ROADMAP.md) — Engineering priorities and project scope.

## Development

```sh
pip install -e ".[dev]"
ruff check src tests
pytest
```

## License

Fossils software and technical documentation (including `site/try/`) are licensed under the [MIT License](./LICENSE).

Original story manuscripts and prose in `docs/stories/` and story pages under `site/` (such as `site/no-11.668/`) are licensed under [CC BY-NC-SA 4.0](./docs/stories/LICENSE). Bundled third-party fonts (such as Noto Serif SC) remain under their upstream licenses (SIL OFL 1.1).

### A Few Thoughts

Everyone is welcome to study, use, modify, and share this project. You are equally welcome to draw inspiration from it and build your own implementation.

I believe that the free sharing of knowledge, ideas, and technology benefits the entire world. To me, this is what makes the Internet's spirit of sharing so remarkable.

My motivation for building Fossils was simple. As AI advances rapidly, tracing the origins of creative work is becoming increasingly important. Whether you are a student, a writer, a researcher, an independent developer, or a creator of any kind, you should have a decentralized way to establish that your work existed by a given point in time and what it contained then, providing evidence in support of your claim to originality.

I respect commercial activity and everyone's right to benefit from the fruits of their own labor. I hope Fossils will be treated with the same respect.

I discourage the commercial resale of Fossils through mere repackaging, renaming, or hosting. I also oppose deliberately obscuring the origins of a work and passing off the work of others as one's own.

Fossils would not exist today had so many people not generously shared their open-source projects, technical specifications, and tools. I am grateful to everyone who made this project possible.

I hope this spirit of sharing on the Internet endures, and that everyone who has benefited from it will one day be the reason someone else does, too.

*These are my personal views and impose no additional legal restrictions. This project is licensed under the [MIT License](./LICENSE).*

### On Anthropic

I strongly condemn Anthropic's double standards in the development of AI.

Anthropic has trained its models on publicly available data and humanity's shared intellectual and cultural heritage, while explicitly restricting others from using its services to develop competing products or train competing AI models.

In my view, this is a blatant exploitation of the free exchange of knowledge to consolidate its own commercial position and suppress competition.

I oppose this practice regardless of which company engages in it.
