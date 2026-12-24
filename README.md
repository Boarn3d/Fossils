# Fossils

**Prove you created your work before a specific point in time—without trusting a centralized notary or exposing your private drafts.**

Fossils is a Git-native CLI for writers, researchers, artists, and engineers who want long-term, cryptographically verifiable proof of authorship and existence. It keeps your unpublished work completely private while letting you anchor proofs to Bitcoin, back up and sync encrypted repositories across devices, publish zero-leakage public proofs, and export self-contained evidence packages that anyone can verify years later—even if Fossils itself no longer exists.

## What You Can Do With It

- **Timestamp unpublished work privately**: Hash a Git snapshot (`Go dirhash h1:`), sign it with your OpenSSH Ed25519 key, and anchor the signature to the Bitcoin blockchain via OpenTimestamps—only a digest leaves your machine.
- **Sync private work & proofs across devices**: Encrypt full and incremental (`delta`) Git bundles with `age` and push them to any ordinary Git remote (GitHub, Gitea, or a bare SSH server). The host only ever sees opaque `.age` ciphertext chunks.
- **Publish public proof without leaking drafts**: Push only verifiable proof records (`digest.h1`, `author.pub`, `work.sig`, `signed.ots`) to a separate public Git branch—zero manuscript text, commit messages, or private history leak out.
- **Prove authorship independently**: When you release a work or need to settle a dispute, export a standalone folder (`work/`, `proof/`, and `VERIFY.md`). Anyone can verify it offline or against Bitcoin using standard tools (`ssh-keygen`, `ots`, and Go `dirhash`).

## How It Works

Fossils builds directly on Git's content-addressed object database instead of inventing a custom database:

```text
Your local repo
├── refs/heads/main            Normal Git history of your work
├── .git/fossils/config.toml   Repo-local TOML configuration (never committed or synced)
├── .git/fossils/pending/      In-flight OTS requests (local only; never blocks sync)
└── refs/fossils/records       Append-only G-Set of strictly verified proofs
    ├── snapshots/h1/<H>/      Normalized snapshot tree (survives rebase/amend)
    └── proofs/h1/<H>/<id>/    digest.h1 + author.pub + work.sig + signed.ots

External remotes
├── Encrypted sync remote      age-encrypted base.age + delta/NNNNNN.age bundles
└── Public proofs branch       Proofs + VERIFY.md only (zero work content or history)
```

### Usage Philosophy

- **Keep your Git workflow untouched**: Commit, branch, amend, and rebase as you normally do. Fossils stays out of your working tree and never forces a new editor, folder layout, or platform.
- **No accounts, no vendor lock-in**: Works with your own SSH and `age` keys on any plain Git remote—GitHub, Gitea, a self-hosted server, or an offline USB drive. There is no third-party service to sign up for or shut down.
- **Private by default, public only on your terms**: Encrypted sync hides everything from the hosting server; publishing proofs shares only cryptographic receipts—never drafts, filenames, or commit history.
- **Your evidence outlives this tool**: Proofs are anchored to your work's content rather than a fragile commit hash or platform account. Any stamped version can be exported and verified years later with standard command-line tools.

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

# 7. Export a self-contained verification bundle for any stamped commit or h1:<base64>
fossils export HEAD ./evidence-v1
fossils verify ./evidence-v1/proof ./evidence-v1/work
```

## Requirements (Linux)

- Python 3.12+
- `git`
- `openssh-client` (`ssh-keygen`)
- `age` (for `epush` / `epull` encrypted sync)
- `ots` (OpenTimestamps client, for `stamp`, `export`, and on-chain verification)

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

For multi-device signing keys, append extra fingerprints to `[keys].trusted_fingerprints`. For encrypted sync across devices, either share the same dedicated `age` key across your devices or list every other device's public key in `[keys].age_recipients` on every writing device (after adding a new recipient, run `fossils epush --full` to re-encrypt `base.age` so the new device can recover full history). Optional tuning fields live under `[sync]` (`chunk_size_mib = 32`) and `[tools]` (`ots_bin`, `age_bin`).

## Commands

| Command | Description |
| --- | --- |
| `fossils --version` | Print Fossils version |
| `fossils status` | Read-only offline check of tools, trust configuration, formal/pending proofs, and sync state |
| `fossils config [init \| edit \| path]` | Inspect/validate, initialize, edit, or print the path of `.git/fossils/config.toml` |
| `fossils stamp [<commit>]` / `fossils stamp --update` | Upgrade and admit pending OTS receipts, and optionally create a new timestamp request (default `HEAD`) |
| `fossils epush [--full [--force] \| --delta]` | Encrypt work + formal records Git bundles with `age` and push to the encrypted remote (fast-forward by default; `--full --force` replaces rewritten work history with lease check) |
| `fossils epull [<remote>]` | Fetch, decrypt, verify, and merge work + formal records from the encrypted remote |
| `fossils publish <version> [--remote <r>] [--branch <b>]`<br>`fossils publish --all [--remote <r>] [--branch <b>]` | Strictly verify and publish formal proofs to an independent public Git branch |
| `fossils export <version> <dir>` | Offline-verify and export `work/`, `proof/`, and standalone `VERIFY.md` |
| `fossils verify <proof_dir> [<work_dir> \| --work <work_dir>]` | Independently verify a proof directory (and optionally match a `work/` directory's Go `dirhash`) |

`<version>` accepts a Git commit revision or `h1:<base64>`.

## Development Setup & Tests

```sh
pip install -e ".[dev]"
ruff check src tests
pytest -m "not live_ots"
```

## License

[MIT + NO CLAUDE License (MITNC-1.0)](./LICENSE) (`LicenseRef-MITNC-1.0`).

## Specification & Contributing

- [docs/PROTOCOL.md](./docs/PROTOCOL.md) — Exact cryptographic formats, encrypted sync bundle layout, and manual recovery without Fossils.
- [AGENTS.md](./AGENTS.md) — Engineering guidelines and minimalist code style rules.
