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

Fossils is a Git-native CLI for writers, researchers, artists, and engineers who want independently verifiable proof that a specific work snapshot and signature existed by a given time. It anchors Ed25519-signed Merkle roots (`merkle-v1:`) to Bitcoin via OpenTimestamps, optionally syncs `age`-encrypted Git bundles across devices, publishes verifiable proof records without leaking work contents, and exports standalone evidence folders built on open formats and standard tools.

## Design Philosophy

- **Keep your Git workflow untouched**: Fossils builds directly on Git's object database, stays out of your working tree, and never forces a new editor or folder layout. Commit, branch, amend, and rebase as you normally do.
- **No accounts, no vendor lock-in, zero runtime dependencies**: Pure Python 3.12+ standard library (with a built-in pure-Python OpenTimestamps v1 client), using your own SSH and `age` keys against any plain Git remote—GitHub, Gitea, a self-hosted SSH server, or an offline drive.
- **Orthogonal by design**: Local timestamping (`stamp`), `age`-encrypted sync (`epush` / `epull`), public proof publishing (`publish`), and full or file-level selective disclosure (`export --only`) are independent channels. Combine only what your workflow needs—local-only, proof-only cloud, open source, encrypted vault + public proofs, or a stealth vault—without exposing what you chose to keep private.
- **Your evidence outlives this tool**: Exported evidence uses open cryptographic formats and standard tools (`python3`, `ssh-keygen`, `ots`, and a standalone `VERIFY.md`). As long as you keep the work, proof files, and verifiable Bitcoin chain data, anyone can verify your evidence years later even if Fossils is no longer maintained.

## How It Works

Fossils stores formal proofs and normalized snapshots inside Git's content-addressed object database (`refs/fossils/records`) rather than inventing a custom database:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/architecture-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="./docs/assets/architecture-light.svg" />
  <img alt="Fossils architecture overview" src="./docs/assets/architecture-light.svg" />
</picture>

For exact wire/storage layouts and manual recovery without Fossils, see [docs/PROTOCOL.md](./docs/PROTOCOL.md).

## Quick Start

### Install (Linux)

Requires Python 3.12+, `git`, and `openssh-client` (`ssh-keygen`); `age` is only needed for encrypted sync (`epush` / `epull`).

```sh
pipx install git+https://github.com/Boarn3d/Fossils.git   # recommended
# or: uv tool install git+https://github.com/Boarn3d/Fossils.git
# or: pip install git+https://github.com/Boarn3d/Fossils.git
```

### Core Proof Loop

```sh
# 1. Initialize .git/fossils/config.toml and set your Ed25519 signing key
fossils config init
fossils config edit            # opens in $EDITOR, or edit .git/fossils/config.toml directly

# 2. Request a Bitcoin timestamp for HEAD (local pending receipt)
fossils stamp

# 3. A few hours later, upgrade & strictly verify into refs/fossils/records
fossils stamp --update

# 4. Export a standalone evidence folder and verify it independently
fossils export v0.1.0 ./evidence-v1
fossils verify ./evidence-v1/proof ./evidence-v1/work
```

From there, enable only the orthogonal capabilities you need:

- **Encrypted multi-device sync**: `fossils epush` / `fossils epull [--strict]`
- **Public proofs branch (zero work content)**: `fossils publish <version>` / `fossils publish --all`
- **Selective file-level disclosure**: `fossils export <version> <dir> --only <path>...`
- **Offline lookup & disaster-recovery drills**: `fossils search <target> [--csv <path|->]` / `fossils fsck`

See [docs/SCENARIOS.md](./docs/SCENARIOS.md) for copy-paste deployment topologies and [docs/GUIDE.md](./docs/GUIDE.md) for the complete command & configuration reference.

## Boundaries at a Glance

- **Existence ≠ legal authorship**: A verified proof anchors exact work bytes and an Ed25519 signature to a Bitcoin block height (whose declared block header timestamp is subject to Bitcoin's ~2-hour consensus window, not an exact wall clock); real-world identity and copyright require external evidence.
- **Inclusion ≠ completeness**: Selective disclosure (`--only`) proves each disclosed file belonged to the snapshot, not that no other files or context were omitted.
- **Bitcoin verification trust model**: Defaults to a built-in 3-of-4 public Bitcoin API quorum; point `[ots].verify_mode = "bitcoin_rpc"` at your own Bitcoin Core node for zero third-party trust.
- **Sync scope**: `epush` / `epull` sync only `[sync].work_branch` and `refs/fossils/records`—never uncommitted edits, untracked files, `.git/fossils/pending/`, `config.toml`, private keys, or Git LFS pointers (rejected fail-closed).

For the full threat model, network hardening, and metadata privacy trade-offs, see [docs/SECURITY.md](./docs/SECURITY.md).

## Documentation

- [docs/GUIDE.md](./docs/GUIDE.md) — Key setup, complete command & `.git/fossils/config.toml` reference, Bitcoin Core RPC, key rotation, and troubleshooting.
- [docs/FAQ.md](./docs/FAQ.md) — Common questions, cross-platform CRLF/Windows pitfalls, and non-obvious behaviors.
- [docs/SCENARIOS.md](./docs/SCENARIOS.md) — Orthogonal 3-channel deployment matrix and copy-paste configuration recipes.
- [docs/PROTOCOL.md](./docs/PROTOCOL.md) — Cryptographic formats, encrypted sync layout, and manual recovery without Fossils.
- [docs/SECURITY.md](./docs/SECURITY.md) — Threat model, cryptographic boundaries, network hardening, and privacy trade-offs.
- [docs/SYNC_MATRIX.md](./docs/SYNC_MATRIX.md) — Formal state-transition specification for `epush` / `epull`.
- [docs/ROADMAP.md](./docs/ROADMAP.md) — Engineering priorities and scope boundaries.
- [AGENTS.md](./AGENTS.md) — Engineering guidelines and minimalist code style rules.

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
