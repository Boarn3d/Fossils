# Frequently Asked Questions (FAQ)

This FAQ focuses on **real-world pitfalls, cross-platform behavior, and non-obvious design choices**—the things that surprise users when they first use Fossils across Linux, macOS, and Windows.

For step-by-step setup and the full command/config reference, see [docs/GUIDE.md](./GUIDE.md). For deployment recipes, see [docs/SCENARIOS.md](./SCENARIOS.md).

## What should I avoid while Fossils is running?

Avoid simultaneous writes to the same repository. See the [GUIDE's repository operation advice](./GUIDE.md#keep-repository-operations-sequential) for examples and recovery checks.

---

## 1. Cross-Platform & Line Endings (Linux / macOS / Windows)

### Why does `verify` fail with a digest mismatch or `CRLF line endings detected` when the files look identical?

`merkle-v1` hashes **exact raw file bytes** and intentionally never normalizes line endings (`LF` vs. `CRLF` are different byte sequences). Across Linux and Windows, two things silently rewrite `\n` to `\r\n`:

1. **Git for Windows' default `core.autocrlf=true`**, which converts text files to CRLF on checkout;
2. **Text editors** saving an LF file with CRLF line endings.

**How to avoid and fix it:**

- **Always use `fossils export <version> <dir>`** to prepare evidence bundles for third parties instead of manually copying or zipping your working directory. `fossils export` reads the exact committed bytes straight from Git, bypassing both your working tree and `core.autocrlf`.
- **Cloning a published `proofs` branch**: Newly published `proofs` branches include a root `.gitattributes` (`* -text`) so plain `git clone --branch proofs <url>` preserves exact LF bytes even under `core.autocrlf=true`. For older `proofs` branches or public source repos, clone with `git clone -c core.autocrlf=false`.
- **Cross-platform repositories**: Commit a `.gitattributes` file (for example `* text=auto eol=lf`) so Git keeps line endings consistent across Linux and Windows.

### Why does `git clone --branch proofs` fail on Windows with exit `128` / "Filename too long"?

Published proof paths have the form `proofs/merkle-v1/<64-hex>/<64-hex>/digest.merkle-v1` (~164 characters). Combined with a deep parent directory on Windows, the total path can exceed Windows' legacy 260-character `MAX_PATH` limit when Git's `core.longpaths` is disabled.

Clone with:

```sh
git clone -c core.longpaths=true --branch proofs <url>
```

(Or enable it globally once: `git config --global core.longpaths true`.)

### Why does Fossils reject filenames with `:`, Windows reserved names (`CON`, `NUL`, `LPT1`), case-folding collisions, or symlinks?

Because snapshots must be **deterministically verifiable and exportable on every OS**:

- `:` triggers NTFS Alternate Data Streams on Windows; `CON`/`PRN`/`AUX`/`NUL`/`COM1`–`COM9`/`LPT1`–`LPT9` are reserved Win32 device names;
- `README.md` and `readme.md` (or a file `foo` and directory `FOO/`) collide on case-insensitive filesystems (Windows NTFS, default macOS APFS);
- Symlinks and Git submodules point outside the snapshot's self-contained bytes and could escape the verified directory.

### Is macOS supported?

**CI-verified, without hands-on hardware testing.** Fossils uses standard POSIX APIs with zero macOS-specific forks, and the full offline test suite passes on GitHub Actions `macos-latest` (Apple Silicon), so it is expected to work normally on macOS. However, the maintainer does not own a Mac and cannot perform hands-on manual testing—minor platform-specific edge cases (for example on older macOS releases, Intel Macs, or interactive terminal workflows) may still surface. Bug reports are welcome.

**Watch out for Finder, archive tools, and iCloud.** Because `merkle-v1` binds strictly to exact relative paths and raw file bytes, macOS desktop features can silently alter directories outside Git:

- **Finder** creates and modifies hidden `.DS_Store` files simply when browsing a folder; Finder's "Compress" injects `__MACOSX/` and `._*` AppleDouble entries; BSD `tar` writes `._*` files unless `COPYFILE_DISABLE=1` is set.
- **iCloud Desktop & Documents** can evict local files into `.filename.icloud` stubs when "Optimize Mac Storage" is enabled.
- **APFS / HFS+ Unicode**: Modern APFS preserves NFC/NFD bytes on creation but treats NFC and NFD spellings as equivalent on lookup (and older HFS+ or certain tools may decompose filenames to NFD).

In practice: add `.DS_Store` and `._*` to `.gitignore`, run verification from Terminal rather than browsing exported `work/` folders in Finder, and always verify a restored copy of whatever backup format you choose.

---

## 2. Timestamping, Keys & Public Fingerprints (`stamp` / `publish`)

### How does Fossils differ from `git commit -S` + OpenTimestamps Git integration (or stamping a tarball with `ots`)?

- **Untouched Git history**: Signing and timestamping commits directly binds proofs to commit objects and ancestry, so `amend`, `rebase`, or `squash` breaks or drops them. Fossils hashes the committed file tree out-of-band and archives confirmed snapshots under `refs/fossils/records`, so proofs survive history rewrites.
- **Selective file-level disclosure**: Stamping a Git commit or tarball requires revealing the entire snapshot (and often Git metadata) to verify anything. Fossils' `merkle-v1` tree lets you later prove a single file existed in the snapshot via `fossils export --only`, without exposing the remaining files or filenames.
- **Zero-leakage publishing & optional encrypted sync**: Publish standalone proofs without filenames (`publish`), and optionally back up private work and proofs across devices with `age` (`epush` / `epull`)—or use timestamping alone without configuring sync.

### How long does `fossils stamp` stay `pending` before confirming?

OpenTimestamps calendars batch submissions into periodic Bitcoin transactions, and Bitcoin blocks arrive roughly every 10 minutes on average. Confirmation typically takes **10 minutes to 1–2 hours**. Re-run `fossils stamp --update` later; once a calendar returns a complete Bitcoin attestation and verification passes, Fossils admits the proof into `refs/fossils/records` and removes the local pending entry.

### Since `author.pub` is already inside every proof, why do I still need to publish my key fingerprint?

`author.pub` only proves that *some* Ed25519 private key signed the digest—anyone can generate a throwaway key pair and forge a matching proof under their own key. Publishing your `SHA256:...` fingerprint on an independent channel (GitHub profile, website, PGP/DNS record, release notes) is what binds that key to **you**. Third parties can then enforce it with:

```sh
fossils verify ./proof ./work --require-signer SHA256:<your-fingerprint>
```

### Does Fossils support passphrase-protected SSH signing keys? Will it hang in CI or background scripts?

Yes:
- In an interactive terminal (`isatty`), `fossils stamp` falls back to prompting for your passphrase when `ssh-keygen -Y sign` requires it.
- In non-interactive environments (CI, cron, piped stdin), Fossils forces askpass failure so `ssh-keygen` fails fast instead of hanging.
- Read-only commands like `fossils status` read the companion `.pub` file (or derive offline without prompting) and never ask for a passphrase.

### Why didn't re-stamping the same commit create a second proof—yet rotating to a new key did?

Stamping is **idempotent per `(snapshot digest, signing key)`**: re-stamping the same snapshot with the same key avoids duplicate OTS submissions. Switching to a new signing key (key rotation) or having a second author co-sign the same snapshot appends an additional independent proof under `proofs/merkle-v1/<M>/<proof-id>/`. By default `fossils export` selects the earliest confirmed block height; pass `--signer SHA256:...` to select a specific signer's proof.

When rotating keys, **keep the retired key's `SHA256:...` fingerprint in `[keys].trusted_fingerprints`**. Because `refs/fossils/records` is append-only and verified fail-closed, removing an old fingerprint causes `fsck`, `epull`, `publish`, and `export` (even with `--signer <new-key>` on snapshots carrying the old proof) to reject the untrusted historical proof with exit `3`.

### Why did `chmod +x` change the Git commit/tree OID without changing the `merkle-v1` digest?

By design, `merkle-v1` binds **relative file paths and exact file bytes**, intentionally ignoring executable mode bits (`100644` vs. `100755`) so Windows and POSIX produce identical digests. Multiple commits whose contents are identical except for file mode share the same `merkle-v1` digest, and both `fossils status` and `fossils search` align them consistently.

### Can I use Fossils for timestamping and verification without installing `age` or using encrypted sync?

Yes. The three channels—**timestamping** (`stamp` / `export` / `verify`), **encrypted sync** (`epush` / `epull`), and **public proof publishing** (`publish`)—are completely orthogonal. If you never use `epush` / `epull`, leave `[sync]` unconfigured; you do not even need `age` installed.

### After `fossils publish`, GitHub shows a "Compare & pull request" banner for the `proofs` branch. Should I merge it?

**No—never merge `proofs` into your code/work branch.** The `proofs` branch is an independent orphan branch containing only `.gitattributes`, `README.md`, `VERIFY.md`, and `proofs/`. GitHub automatically shows a PR prompt whenever any new branch is pushed; simply ignore it.

---

## 3. Evidence, Export & Offline Lookup (`export` / `verify` / `search`)

### Do I have to use `fossils export` to preserve evidence, or can I use my own backup format?

**No—`fossils export` is a convenience, not a requirement.** Fossils commits strictly to a snapshot's exact relative paths and raw bytes (snapshot-only commitment), independent of how that static snapshot is produced, archived, or stored. Any backup format or medium you trust (`.zip`, `.tar`, `.img`, optical disc, another backup tool, or another VCS) can be paired with `proof/` later for both full verification and standalone selective disclosure (`fossils export --work <work_dir> --proof <proof_dir> <dest> --only ...`), as long as it faithfully reproduces the exact same paths and bytes.

When pulling a snapshot out of a Git repository, `fossils export <version> <dir>` is still handy because it:
1. Extracts the **exact bytes locked in `refs/fossils/records`** (immune to `core.autocrlf`, local edits, untracked files, or editor reformatting);
2. Packages `work/`, `proof/`, and a self-contained `VERIFY.md` atomically;
3. Fails closed if `<dir>` is non-empty (it accepts a non-existent path or an existing empty directory, and restores that empty directory if committing fails).

Whichever backup format or storage medium you choose, operating systems, sync services, and archive utilities can silently add, rename, or alter files (for example macOS Finder `.DS_Store`, `._*` AppleDouble files, `__MACOSX/`, iCloud placeholders, or Windows `CRLF`). **Test verifying a copy recovered from your backup right away** to confirm its fidelity, and keep `proof/` separate from the committed file tree.

### Why do `fossils publish` and `fossils export` reject `HEAD`, `main`, or `HEAD~1`?

Moving refs are error-prone: you might think `HEAD` points to `v1.0` when you actually made another commit. Requiring a **pinned selector**—an exact Git tag, an 8+ character Git commit hex prefix, or an 8+ character `merkle-v1` digest hex prefix—ensures you explicitly name the exact snapshot you intend to publish or hand to a third party.

### I amended or rebased my commit history (or deleted a branch). Are my old proofs lost?

No. When a proof is admitted into `refs/fossils/records`, Fossils permanently stores the normalized work tree under `refs/fossils/records:snapshots/merkle-v1/<M>`. Even if the original Git commit is later amended, rebased, or unreachable from `main`, you can still export both `work/` and `proof/` using the 8+ character digest hex prefix `<M>`.

### I only have a plain Git repo and a separate `proofs/` folder. How do I find which proof belongs to which commit?

Use `fossils search`:

```sh
fossils search ./public-proofs              # batch reverse-match all proofs against repo history
fossils search ./public-proofs --csv map.csv # export mapping to UTF-8 LF CSV (or `-` for stdout)
fossils search v1.0 --proofs ./public-proofs # forward lookup from a commit/tag
```

Note the sharp responsibility split: **`fossils search` is offline, read-only lookup and does NOT cryptographically verify signatures or Bitcoin timestamps.** Always run `fossils verify` to validate authenticity.

### Why doesn't `fossils search --csv` add a leading `'` to commit subjects starting with `=`, `+`, `-`, or `@`?

`fossils search --csv` is a faithful RFC 4180 CLI/pipeline data export (including `--csv -` for stdout piping). Mutating values with spreadsheet-specific prefixes would silently corrupt real commit subjects, tags, and paths. If you open a CSV from an untrusted repository in Excel or Calc, import columns as plain text.

### If Fossils stops being maintained in 10 years, can my proofs still be verified and my encrypted backups recovered?

Yes—**"your evidence outlives this tool"** is a core design invariant:
- Every exported bundle and published `proofs` branch ships a standalone `VERIFY.md` using only standard Python 3, `ssh-keygen`, and official `ots` (zero Fossils code required).
- Encrypted backups use standard `git bundle` + `age`; [docs/PROTOCOL.md §4.1](./PROTOCOL.md) includes a standalone `git` + `age` recovery script tested in CI on every commit.

---

## 4. Encrypted Sync & Multi-Device (`epush` / `epull`)

### Why does `fossils status` say `Sync: not synced` right after I ran `git push`?

`Sync` in `fossils status` tracks **Fossils' `age`-encrypted sync channel** (`epush` / `epull` against `refs/fossils/remote/work` and `refs/fossils/remote/records`), not plain `git push` to a normal Git remote.

### Why didn't my `pending` timestamps show up on another device after `epush` + `epull`?

By design, `epush` syncs only `[sync].work_branch` and confirmed `refs/fossils/records`. It **never** syncs uncommitted changes, untracked files, `.git/fossils/pending/`, `.git/fossils/config.toml`, or private keys. Run `fossils stamp --update` on the stamping device to admit pending receipts into `refs/fossils/records` before `epush`.

### Why did `fossils epush --full` still reject my amended/rebased branch?

`--full` means "rebuild a fresh standalone `base.age`" (for example after rotating `age` keys or compacting many deltas). It still requires fast-forward ancestry to protect against accidental history loss. If you intentionally rewrote history, pass `fossils epush --full --force` (which still uses Git CAS `--force-with-lease` so it will not clobber a concurrent push from another device).

### Why did `epush` refuse a delta after I added or removed an `age` key?

Incremental `delta/*.age` packages decrypt on top of `base.age`, so every device must be able to decrypt `base.age` too. After changing `[keys].age_recipients` or `[keys].age_identities`, run `fossils epush --full` once so `base.age` is re-encrypted for the updated recipient set.

### Why did `epull` leave my `HEAD` on another branch (or report `records: deferred` / exit `4`)?

- **Different active branch**: If you are checked out on a branch other than `[sync].work_branch`, `epull` updates `refs/fossils/remote/work` and refuses to yank your `HEAD` away. Switch to `[sync].work_branch` and merge, or inspect `refs/fossils/remote/work`. (On a fresh unborn repository—even if initialized as `master`—`epull` automatically checks out `[sync].work_branch`, unless the working tree has untracked/dirty files.)
- **Dirty worktree (`epull --strict`, exit `4`)**: Commit or stash local changes first. If `--strict` detects a dirty worktree before checkout or fast-forward, it stops before updating your work branch, worktree, or `refs/fossils/records`.
- **`records: deferred` (default `epull` without `--strict`)**: Remote work is still fetched into `refs/fossils/remote/work` (and applied automatically when your work branch is clean and checked out), while formal records verification failed (most commonly a missing device fingerprint in `[keys].trusted_fingerprints` or unreachable Bitcoin verification). Fix the cause and re-run `fossils epull --strict`.

### Why does Fossils reject Git LFS pointers and remotes with split fetch/push URLs?

- **Git LFS pointers**: LFS stores file contents outside Git objects, which would break self-contained encrypted bundles and content-addressed snapshots. Commit the actual files as regular Git blobs instead.
- **Split fetch/push URLs on `[sync].remote`**: Rejected fail-closed so encrypted sync can never fetch from one repository and accidentally push to another (such as a plaintext public remote).

### Can one repository both `git push` plaintext to a public remote and `fossils epush` encrypted to a private remote?

Yes—configure a separate Git remote alias for each channel (see [docs/SCENARIOS.md](./SCENARIOS.md)). `fossils publish` also checks normalized URLs and refuses to publish onto your configured encrypted sync branch.

### How do I push to private remotes or use multiple Git accounts for `sync` and `publish`?

- **HTTPS**: use your system Git credential helper (e.g. Git Credential Manager / macOS Keychain). If `origin`, `[sync]`, and `[publish]` belong to different accounts on the same host, put **only the username** in the URL (e.g. `https://account-b@github.com/account-b/vault.git`)—never write passwords or tokens into `.git/fossils/config.toml`.
- **SSH**: set `[sync].ssh_key` and/or `[publish].ssh_key` to a dedicated SSH transport key (or repository-scoped Deploy Key); Fossils passes `-o IdentitiesOnly=yes -o BatchMode=yes` so keys never collide across accounts. Standard `~/.ssh/config` `Host` aliases also work if `ssh_key` is unset. Keep transport `ssh_key` separate from `[keys].signing_key` (proof signing only).

See [docs/GUIDE.md](./GUIDE.md#remote-authentication--multiple-git-accounts) for full HTTPS and SSH configuration examples.

---

## 5. Trust & Legal Boundaries

### Do I need to run a Bitcoin full node? Is the default 3-of-4 public API quorum safe?

No—Fossils works out of the box without running a Bitcoin node. By default, it queries four independent public Bitcoin block APIs, requires at least 3 to agree on the block header, and verifies the 80-byte Proof-of-Work header locally (any disagreement fails closed). For **zero third-party trust**, point `[ots].verify_mode = "bitcoin_rpc"` at your own Bitcoin Core node (see [docs/GUIDE.md §3](./GUIDE.md#3-ots--bitcoin-verification-modes)).

### Does passing `fossils verify` legally prove authorship or copyright?

No. A verified proof establishes two cryptographic facts: (1) those exact snapshot bytes—and a valid Ed25519 signature over their Merkle root—were anchored into a specific Bitcoin block height (whose miner-declared header timestamp is subject to Bitcoin's ~2-hour consensus precision rather than exact wall-clock precision); and (2) whoever created the signature controlled the matching private key. Real-world authorship and legal ownership still depend on binding that public key fingerprint to your identity and surrounding evidence. See [docs/SECURITY.md](./SECURITY.md) for the complete threat model.
