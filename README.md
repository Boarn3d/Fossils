# Fossils

Decentralized work timestamping, encrypted sync, and proof publishing built on Git.

Fossils runs as a standalone Python 3.12+ CLI with zero third-party runtime dependencies. It computes canonical Go `dirhash` (`Hash1` / `h1:`) digests directly from Git object trees, signs digests with OpenSSH Ed25519, anchors proofs via OpenTimestamps, syncs encrypted Git bundles with `age`, and publishes standalone proofs to independent Git branches with zero private history leakage.

## Requirements (Linux)

- Python 3.12+
- `git`
- `openssh-client` (`ssh-keygen`)
- `age` (for `epush` / `epull` encrypted sync)
- `ots` (OpenTimestamps client, for `stamp`, `export`, and on-chain verification)

## Development Setup & Tests

```sh
pip install -e ".[dev]"
ruff check src tests
pytest -m "not live_ots"
```

## Quick Configuration (`git config --local`)

```sh
git config --local fossils.workBranch main
git config --local fossils.signingKey ~/.ssh/id_ed25519
git config --local --add fossils.trustedFingerprint "SHA256:..."
git config --local fossils.remote vault
git config --local fossils.remoteBranch main
git config --local --add fossils.ageRecipient "age1..."
git config --local --add fossils.ageIdentity ~/.config/fossils/age.key
git config --local fossils.chunkSizeMiB 32
git config --local fossils.publishRemote vault
git config --local fossils.publishBranch proofs
```

## Commands

| Command | Description |
| --- | --- |
| `fossils --version` | Print Fossils version |
| `fossils status` | Read-only offline check of tools, trusted fingerprints, formal/pending proofs, and sync state |
| `fossils stamp [<commit>]` / `fossils stamp --update` | Upgrade and admit pending OTS receipts, and optionally create a new timestamp request (default `HEAD`) |
| `fossils epush [--full [--force] \| --delta]` | Encrypt work + formal records Git bundles with `age` and push to the encrypted remote (fast-forward by default; `--full --force` replaces rewritten work history with lease check) |
| `fossils epull [<remote>]` | Fetch, decrypt, verify, and merge work + formal records from the encrypted remote |
| `fossils publish <version> [--remote <r>] [--branch <b>]`<br>`fossils publish --all [--remote <r>] [--branch <b>]` | Strictly verify and publish formal proofs to an independent public Git branch |
| `fossils export <version> <dir>` | Offline-verify and export `work/`, `proof/`, and standalone `VERIFY.md` |
| `fossils verify <proof_dir> [<work_dir> \| --work <work_dir>]` | Independently verify a proof directory (and optionally match a `work/` directory's Go `dirhash`) |

`<version>` accepts a Git commit revision or `h1:<base64>`.

## License

[MIT + NO CLAUDE License (MITNC-1.0)](./LICENSE) (`LicenseRef-MITNC-1.0`).
