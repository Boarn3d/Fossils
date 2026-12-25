# Fossils Deployment Scenarios & Topologies

Fossils does not force a single hosting mode. Instead, it separates your repository into **three orthogonal channels** that you can enable, omit, or route to different remotes and branches independently:

| Channel | Mechanism | What moves | Optional? |
| --- | --- | --- | --- |
| **1. Plain Git source** | Regular `git push` / `git pull` | Plaintext source tree & Git commit history (never `refs/fossils/records`) | Yes |
| **2. Encrypted sync** | `[sync]` → `fossils epush` / `epull` | `age`-encrypted `base.age` + `delta/*.age` covering `work_branch` **and** `refs/fossils/records` | Yes (`age` not needed if omitted) |
| **3. Proof disclosure** | `[publish]` → `fossils publish`, or offline `fossils export` | Cryptographic receipts (`digest.merkle-v1`, `author.pub`, `work.sig`, `signed.ots`) + `VERIFY.md` — **zero** work contents or private history | Yes |

*(A fourth orthogonal choice—how Bitcoin timestamps are verified: default 3-of-4 public API quorum, your own Bitcoin Core RPC node, or external `ots` CLI—works identically across every topology below. See [GUIDE.md](./GUIDE.md#3-ots--bitcoin-verification-modes).)*

---

## Quick-Reference Scenario Matrix

| # | Scenario | Plain Source (`git push`) | Encrypted Sync (`[sync]`) | Proofs (`[publish]` / `export`) | Needs `age`? | What the cloud sees | Best for |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **1** | **Local-Only (No Git Remotes)** | None | None | Local `export` only | No | No Git remote (only blinded OTS commitments to calendars) | Local work, cold USB archives, one-off legal or submission packages |
| **2** | **Proof-Only Cloud Ledger** | None | None | Public or private `proofs` repo/branch | No | Proof hashes, pubkey, signatures, OTS receipts only — **no source, no ciphertext** | Large media/datasets or local-NAS workflows that want durable online timestamp witnesses without uploading work or ciphertext |
| **3** | **Open Source (Single Public Repo)** | Public `origin/main` | None | Same repo `origin/proofs` (+ Release tarballs) | No | Public code + public proofs | Open-source software (e.g. Fossils itself), open science, public datasets |
| **4** | **Open Source + Encrypted Multi-Device Vault** | Public `origin/main` | Extra `vault` (private or public) | Public `origin/proofs` | Yes | Public repo sees code + chosen proofs; `vault` holds encrypted full history + **all** local `refs/fossils/records` | Multi-machine open-source maintainers syncing unpublished draft stamps (`git push` never syncs `refs/fossils/records`) |
| **5** | **Private Source + Separate Public Proofs** | Private `origin/main` | None | Separate public `proofs` repo | No | Private host sees source; public host sees proofs only | Commercial R&D or lab teams already using a private Git host who want public existence witnesses |
| **6** | **Private Source + Private Proofs** | Private `origin/main` | None | Same private repo `origin/proofs` (or private audit repo) | No | Everything stays inside private host | Internal corporate compliance, lab notebooks, pre-publication staging |
| **7** | **Single Public Repo: Encrypted Vault + Public Proofs** | None | Public `vault/main` | **Same** public repo `vault/proofs` | Yes | Encrypted bundles (`main`) + public plaintext proofs (`proofs`) | Minimalist solo setup using one free public repository for both zero-knowledge backup and public witnessing |
| **8** | **Private Encrypted Vault + Separate Public Proofs** | None | Private `vault/main` | Separate public `proofs` repo | Yes | Private host sees ciphertext only; public host sees proofs only (zero ciphertext metadata in public) | High-sensitivity unpublished papers, novels, patents, investigative work |
| **9** | **Private Encrypted Vault + Private Proofs** | None | Private `vault/main` | **Same** private repo `vault/proofs` | Yes | Encrypted bundles (`main`) + plaintext proofs (`proofs`) inside private repo | Organizational audits where reviewers verify `proofs` against delivered files without holding the `age` decryption key |
| **10** | **Stealth Encrypted Vault (Zero Published Proofs)** | None | Private or public `vault/main` | None (`export [--only]` on demand) | Yes | Encrypted bundles only — not even proof publication timing is exposed | Trade secrets, stealth projects, anonymous drafts disclosed only when needed |

> **Selective disclosure (`fossils export --only`)** and **third-party verification (`fossils verify --require-signer`)** work identically on top of every row above—including standalone re-export without a Git repository.

---

## Configuration Recipes

Only add the sections your scenario needs to `.git/fossils/config.toml`.

### Scenario 2: Proof-Only Cloud Ledger (No Source, No Ciphertext in the Cloud)

Keep all work strictly local (or backed up via NAS/Syncthing/offline drives) and push only lightweight proofs to a cloud repository:

```sh
git remote add proofs git@github.com:you/my-project-proofs.git
```

```toml
[keys]
signing_key = "~/.ssh/fossils_ed25519"

[publish]
remote = "proofs"
branch = "proofs"
```

> **Bonus — Shared Personal Proof Registry:** Multiple local projects can point `[publish]` to the **same** public `proofs` repo and branch. Because proofs are content-addressed (`proofs/merkle-v1/<hash>/<proof-id>/`) and merged as an append-only G-Set, independent projects never collide. Just make sure all signing keys used across those projects are listed in `[keys].trusted_fingerprints` so `fossils fsck` can trust every proof in the shared branch.

---

### Scenario 3: Open Source (Public Source + Same-Repo Public Proofs)

Push source normally with `git push origin main`, and publish selected release proofs to an orphan `proofs` branch on the same repository:

```toml
[keys]
signing_key = "~/.ssh/fossils_ed25519"

[publish]
remote = "origin"
branch = "proofs"
```

Optional release workflow: `fossils stamp v1.0.0` → `fossils stamp --update` → `fossils publish v1.0.0` → `fossils export v1.0.0 /tmp/v1.0.0` and attach the exported `proof/` + `VERIFY.md` tarball to the GitHub Release.

---

### Scenario 4: Open Source + Extra Encrypted Vault (Multi-Device `records` Sync)

Plain `git push origin main` never uploads hidden `refs/fossils/records`. Adding an encrypted `vault` remote lets you keep `origin` clean while syncing all local stamps (including unpublished intermediate milestones) across machines:

```sh
git remote add origin git@github.com:you/project.git        # public plain code + proofs branch
git remote add vault  git@github.com:you/project-vault.git  # dedicated encrypted vault
```

```toml
[keys]
signing_key = "~/.ssh/fossils_ed25519"
age_identities = ["~/.config/fossils/age.key"]

[sync]
work_branch = "main"
remote = "vault"
remote_branch = "main"

[publish]
remote = "origin"
branch = "proofs"
```

---

### Scenario 7 & 9: Single Repo Holding Both Encrypted Vault & Proofs Branch

`[publish]` is explicitly allowed to target the **same repository** as `[sync].remote`, as long as it uses a **different branch** (e.g. `main` for encrypted bundles, `proofs` for the orphan proof branch):

```sh
git remote add vault git@github.com:you/my-vault.git  # public (Scenario 7) or private (Scenario 9)
```

```toml
[keys]
signing_key = "~/.ssh/fossils_ed25519"
age_identities = ["~/.config/fossils/age.key"]

[sync]
work_branch = "main"
remote = "vault"
remote_branch = "main"

[publish]
remote = "vault"
branch = "proofs"
```

---

### Scenario 8: Private Encrypted Vault + Separate Public Proofs Repo

Keep even ciphertext sizes and push cadence hidden inside a private repo while publishing chosen existence proofs to a separate public repo:

```sh
git remote add vault  git@github.com:you/private-vault.git   # private
git remote add proofs git@github.com:you/public-proofs.git   # public
```

```toml
[keys]
signing_key = "~/.ssh/fossils_ed25519"
age_identities = ["~/.config/fossils/age.key"]

[sync]
work_branch = "main"
remote = "vault"
remote_branch = "main"

[publish]
remote = "proofs"
branch = "proofs"
```

---

### Scenario 10: Stealth Encrypted Vault (No Public Proofs)

Omit `[publish]` completely. All verified proofs remain encrypted inside `vault` (within `refs/fossils/records`) and are never exposed until you explicitly run `fossils export <version> <dir> [--only ...]`:

```toml
[keys]
signing_key = "~/.ssh/fossils_ed25519"
age_identities = ["~/.config/fossils/age.key"]

[sync]
work_branch = "main"
remote = "vault"
remote_branch = "main"
```

---

## Guardrails & Common Pitfalls

1. **Never point `[sync]` at a plain-source branch (`origin/main`).**
   `epush` writes an outer encrypted repository layout (`base.age` + `delta/*.age`) to `[sync].remote_branch`. Always give `[sync]` a dedicated `vault` repository (or a dedicated branch never pushed to with plain `git push`).
2. **Never point `[publish]` at `[sync].remote_branch` or your local `work_branch`.**
   Fossils enforces this fail-closed (`ConfigError`) so proofs can never overwrite encrypted bundles or working branches. Always dedicate an orphan branch such as `proofs`.
3. **Plain `git push` does not back up `refs/fossils/records`.**
   If you do not use `[sync]`, remember that local `refs/fossils/records` (including normalized `snapshots/` and unpublished proofs) lives only on your machine until you either `publish` proofs, `export` evidence bundles, or add an encrypted `[sync]` vault.
4. **Public vault hides content, not metadata.**
   Hosting `[sync]` on a public repository (Scenario 7) protects work contents, filenames, and commit messages with `age` AEAD, but observers can still see ciphertext size growth and push timestamps. If that metadata is sensitive, place `[sync]` in a private repository (Scenarios 8–10) or keep work local and use Proof-Only Cloud (Scenario 2). For full details, see [SECURITY.md](./SECURITY.md).
