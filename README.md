# Fossils

[![CI](https://github.com/Boarn3d/Fossils/actions/workflows/ci.yml/badge.svg)](https://github.com/Boarn3d/Fossils/actions/workflows/ci.yml)
![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue)
![Zero third-party Python runtime dependencies](https://img.shields.io/badge/Python%20runtime%20deps-0-brightgreen)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](./LICENSE)

<br>

<p align="center">
  <em>"Poetry is as useful as a machine."</em><br>
  <sub>— Frank O'Hara, 1950</sub>
</p>

<br>

**Decentralized timestamping, encrypted sync, and selective disclosure for private work in Git.**

Fossils is a Git-native CLI for writers, researchers, artists, and engineers who want a verifiable record of their work before they're ready to share it.

It signs a committed snapshot and anchors the signed digest to Bitcoin via [OpenTimestamps](https://opentimestamps.org/). You can sync your work across devices in `age`-encrypted Git bundles, publish the proof alone, or disclose individual files from the original snapshot.

[Try it.](https://boarn3d.github.io/Fossils/try/)

## Design Philosophy

- **Keep your Git workflow untouched.** Stamping reads directly from Git's object database and leaves your working tree alone. Commit, branch, amend, and rebase as usual.
- **No accounts, no vendor lock-in.** You control your keys and can use any ordinary Git remote, from a self-hosted server to an offline drive.
- **Orthogonal by design.** Timestamping, encrypted sync, and proof publication work independently. You can timestamp a draft without a Git remote and decide years later which files to disclose.
- **Your evidence outlives this tool.** Each export includes a standalone `VERIFY.md`. With the files, proof, and Bitcoin chain data, anyone can verify the evidence using Python, `ssh-keygen`, and `ots`, even if Fossils is no longer maintained.

## Quick Start

Suppose you've finished a derivation in `paper/derivation.tex` and want a record of it before revising your paper. Later, a collaborator may need to verify that version without seeing your other notes.

### Setup

Fossils runs on Linux and Windows with Python 3.12+, Git, and OpenSSH (`ssh-keygen`). Only encrypted sync requires `age`.

```sh
pipx install git+https://github.com/Boarn3d/Fossils.git

# Inside your Git repository
fossils init
```

`fossils init` sets up your Ed25519 signing key (creating `~/.ssh/fossils_ed25519` if needed, or reusing it in other repositories), optionally configures encrypted sync or public proof publishing, and writes `.git/fossils/config.toml`. Re-run `fossils init` (or `fossils config edit`) anytime to update settings.

### 1. Commit and stamp

- **Commit as usual**, then run `fossils stamp`. It signs the full snapshot at `HEAD`, sends only a salted hash to OpenTimestamps, and saves a local receipt.
- **Keep working.** Further edits and commits leave the pending request unchanged. Bitcoin confirmation typically takes 10 minutes to 2 hours.
- **If you use encrypted sync**, `fossils epush` backs up committed work and confirmed proofs. Pending receipts stay in the original repository.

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

- **Full snapshot.** Omit `--only paper/derivation.tex` to include every committed file.
- **Proof alone.** Run `fossils publish <commit-id>` to publish the signature and timestamp without the work. See [this repository's `proofs` branch](https://github.com/Boarn3d/Fossils/tree/proofs) for an example.

Use `fossils search <commit-id>` to find proofs offline, `fossils fsck` to check repository integrity, and `fossils fsck --remote` to test recovery from an encrypted backup.

## Architecture

Fossils builds a Merkle tree over file paths and contents, signs the root (`merkle-v1:`) with Ed25519, and timestamps the digest together with the signature. Identical snapshots have the same root regardless of commit metadata or ancestry.

Confirmed proofs and normalized snapshots form an append-only history under `refs/fossils/records`. Snapshots reuse Git blobs and remain reachable after a rebase.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/architecture-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="./docs/assets/architecture-light.svg" />
  <img alt="Fossils architecture overview" src="./docs/assets/architecture-light.svg" />
</picture>

## Boundaries at a Glance

- **Time.** A verified proof ties a signed snapshot to a Bitcoin block. The block header gives an approximate timestamp.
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
- [Sync matrix](./docs/SYNC_MATRIX.md) — How `epush` and `epull` handle divergence, conflicts, and retries.

### For Developers

- [Development setup](#development) — Install development dependencies and run the checks.
- [Architecture and refactoring](./docs/dev/REFACTOR.md) — Design principles and implementation trade-offs.
- [Roadmap](./docs/ROADMAP.md) — Engineering priorities and project scope.

## Development

```sh
pip install -e ".[dev]"
ruff check src tests
pytest
```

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
