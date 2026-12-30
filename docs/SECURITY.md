# Fossils Security Model & Boundaries

This document describes what Fossils enforces cryptographically and at the network/process boundary, alongside the non-obvious limits where users must make deliberate architectural trade-offs.

For wire/storage formats and manual disaster recovery, see [docs/PROTOCOL.md](./PROTOCOL.md). For sync state transitions, see [docs/dev/SYNC_MATRIX.md](./dev/SYNC_MATRIX.md).

---

## 1. Threat Model at a Glance

| Threat | How Fossils Defends Against It |
| --- | --- |
| **Proof forgery or backdating** | RFC 6962-style `merkle-v1` root + OpenSSH Ed25519 signature (`fossils-v2`) + Bitcoin OpenTimestamps (`signed.ots`). The earliest reported Bitcoin block is strictly verified and unverified earlier heights are rejected (default `native` verifies every Bitcoin attestation branch; optional `cli` delegates to `ots verify` plus an `ots info` earlier-height check). |
| **Silent proof stripping across devices** | `refs/fossils/records` is a grow-only G-Set verified across full history (`validate_records_history`); pulling or pushing a history that drops admitted proofs fails closed. |
| **Ciphertext eavesdropping / tampering on sync remote** | `age` AEAD encryption over Git bundles (`base.age`, `delta/*.age`). The inner `base.age` also seals `refs/fossils/recipients` so recipient-set drift is detected without leaking outer metadata. |
| **Work leakage on public proof branch** | `publish` builds an isolated tree via Git plumbing (`hash-object` / `mktree` / `commit-tree`) containing only `.gitattributes`, `README.md`, `VERIFY.md`, and `proofs/`—never work files, snapshots, `inclusion.json`, or private Git history. |
| **Host Git config / hook / ignore interference** | Isolated Git env (`GIT_TERMINAL_PROMPT=0`, `GIT_NO_REPLACE_OBJECTS=1`, stripped `GIT_*` overrides), `--no-overwrite-ignore`, `--no-squash`, post-condition checks, and explicit refusal of Git LFS pointer stubs and shallow clones. |
| **Malicious HTTP/OTS server or network MITM** | Zero-`shell=True` subprocesses, minimal HTTPS-only `urllib` opener (TLS ≥ 1.2, zero 3xx redirects, no `file://`/`ftp://`), strict OTS calendar whitelist, bounded wire parser, response byte/time caps, 3-of-4 independent public API quorum, and terminal control-character sanitization. |

---

## 2. Non-Obvious Cryptographic & Operational Boundaries

These are properties users often assume a timestamping or encrypted-backup tool provides, which cannot be guaranteed by cryptography alone:

1. **Existence and signature ≠ legal authorship (and Bitcoin header time precision)**
   A verified proof anchors those exact work bytes (at exact paths) and a signature from a specific Ed25519 key to a Bitcoin block height `H`. A Bitcoin block header's declared timestamp `T` is chosen by the miner within consensus rules (strictly greater than the median timestamp of the previous 11 blocks, and at most ~2 hours ahead of network-adjusted time), so `T` is a consensus-bounded header time rather than an exact wall clock, and freshly mined blocks remain subject to short-range reorganization until buried under deeper confirmations. Proving real-world identity, independent creation, originality, or legal copyright ownership requires external evidence linking you to the public key.

2. **Selective disclosure proves *inclusion*, not *completeness***
   `fossils export --only` proves that each disclosed file existed with those exact bytes and path inside the timestamped snapshot, while hiding undisclosed filenames and contents. It still reveals `tree_size`, sorted leaf indices, and Merkle audit-path sibling hashes, and it **cannot** prove that you disclosed every file in a directory or omitted no context. Proving complete context requires verifying the full snapshot.

3. **Multi-calendar OTS anchoring & backend verification scope**
   `fossils stamp` submits a locally salted commitment (`SHA256(SHA256(signed_bytes) || 16B_nonce)`) concurrently to multiple OpenTimestamps calendar pools and merges all pending branches into one `.ots` tree. Different calendars often anchor into different Bitcoin blocks (e.g. blocks `N`, `N+1`, `N+2`). Both OTS backends enforce the core anti-backdating invariant during `verify_strict`: the reported `min(height)` is strictly verified and any unverified Bitcoin attestation at an earlier height (`< min(height)`) is rejected, while later branches remain preserved as redundant witnesses.
   - **Default `native` backend**: Verifies **every** Bitcoin attestation branch in the tree (rejecting the entire proof if any earlier or later branch fails) and returns the verified block header timestamp.
   - **Optional `cli` backend (`[ots].backend = "cli"`)**: Delegates to upstream `ots verify` (which stops after verifying the earliest valid Bitcoin block) paired with an `ots info` cross-check that rejects any unverified earlier branch (`< min(height)`). Higher unvisited branches (`> min(height)`) are not independently verified by upstream `ots`, and `block_time` is omitted.

4. **Public API quorum vs. local Bitcoin Core RPC**
   - **Default (`public_quorum`, 3-of-4)**: Queries 4 independent public Bitcoin APIs (`mempool.space`, `blockstream.info`, `mempool.emzy.de`, `blockcypher.com`), verifies each returned 80-byte raw block header's double-SHA-256 hash and `nBits` PoW target locally, and fails closed immediately on **any** disagreement between responding sources.
   - **Important nuance**: Validating a single 80-byte header locally proves structural integrity and PoW against its own `nBits`, not the cumulative work of the entire chain. Protection against a difficulty-downgrade fake header rests on TLS + 3-of-4 independent operators not colluding or being simultaneously MITMed.
   - **Highest trust (`bitcoin_rpc`)**: Point `[ots].verify_mode = "bitcoin_rpc"` at your own Bitcoin Core full node (localhost, SSH port-forward, LAN, or Tailscale/WireGuard) to eliminate third-party trust and block-height query leakage completely.

5. **Tamper-evidence ≠ rollback freshness or availability**
   Digests, signatures, and G-Set merge rules detect tampering and silent proof deletion during normal sync, but a single untrusted remote can still roll back the entire repository to an older valid snapshot without cryptographic contradiction if all local devices are lost. Defend against remote rollback by keeping multiple independent remotes or devices, or comparing `fossils fsck --remote` (`latest_work` commit dates and proof counts) against a separate `publish` branch.

6. **Removing an `age` key does not revoke past ciphertext**
   Running `fossils epush --full` after removing a compromised or retired `age` recipient re-encrypts the new `base.age` so future backups exclude that key, but anyone who already copied earlier ciphertext from the remote or host backups can still decrypt those historical snapshots.

7. **Atomicity boundaries vs. hardware power-loss durability**
   Fossils separates three distinct guarantees:
   - **Verify-before-apply**: Authoritative local state (`refs/heads/<work_branch>`, working tree, `refs/fossils/records`) is not modified when verification or worktree precondition checks fail (e.g. `epull --strict`).
   - **Per-object atomic updates**: Individual Git ref moves use compare-and-swap (`old_oid`), and `pending/` / `export` / cache swaps use staged directory renames.
   - **No cross-object transaction or explicit `fsync`**: Updating working-tree files, `refs/heads/<work_branch>`, and `refs/fossils/records` is not a single multi-object ACID transaction (a concurrent external Git lock on `refs/fossils/records` during apply reports the partial state and retries idempotently; see `E19` in [docs/dev/SYNC_MATRIX.md](./dev/SYNC_MATRIX.md)), and Fossils does not issue explicit `fsync` barriers or override Git's `core.fsync`. Sudden hardware power-loss durability depends on the host OS, filesystem, and Git settings.

---

## 3. Network & Client Hardening

Fossils' built-in pure-Python HTTP client ([src/fossils/ots/verifier.py](../src/fossils/ots/verifier.py), [src/fossils/ots/backend_native.py](../src/fossils/ots/backend_native.py)) is intentionally minimal and fail-closed:

- **Zero shell invocation**: Every external command (`git`, `age`, `ssh-keygen`, optional `ots` CLI) uses argv lists with `shell=False`. Network responses are never passed to subprocesses or filesystem paths.
- **Minimal `urllib` opener**: Constructed from a strict handler allowlist—no `FileHandler`, `FTPHandler`, `DataHandler`, `HTTPCookieProcessor`, or automatic `~/.netrc` credential loading. `HTTPHandler` is omitted entirely for HTTPS-only callers (public Bitcoin APIs and production OTS calendars).
- **TLS & redirects**: Enforces `TLSv1.2+` with system CA and hostname verification. Every HTTP 3xx redirect is rejected outright (`_NoRedirectHandler`), preventing calendar-whitelist bypass and SSRF pivots.
- **Strict URL parsing**: Rejects non-ASCII characters, whitespace, control characters, backslashes (`\`), missing hostnames, invalid/out-of-range ports, embedded credentials, and unexpected query/fragment strings before opening any socket.
- **Calendar whitelist**: `stamp` and `upgrade` refuse to contact any `PendingAttestation` URI outside configured `[ots].calendars` (plus official upstream `*.calendar.{opentimestamps.org,eternitywall.com,catallaxy.com}` only when default official pools are configured).
- **Resource bounds**: Enforces strict response byte caps (`64 KiB` for Bitcoin APIs/RPC; `1 MiB` for `.ots` payloads), OTS tree depth/node caps, and a wall-clock read deadline to defeat Slowloris drip-feeds. `urllib` does not auto-decompress `gzip`/`deflate`, avoiding decompression bombs.
- **Private RPC protection**: `BitcoinCoreRpcVerifier` always bypasses system `HTTP_PROXY` (`ProxyHandler({})`) so RPC Basic Auth credentials never leak to external proxies and local/SSH-tunnel/LAN/Tailscale links route directly. Plaintext `http://` RPC URLs are restricted in code to loopback, RFC 1918 private LANs, Tailscale/CGNAT (`100.64.0.0/10`), IPv6 ULA (`fc00::/7`), and internal/Tailscale hostnames (single-label names, `.local`, `.lan`, `.home.arpa`, `.ts.net`); public hosts require `https://`.
- **Error hygiene**: Remote error text and caught network exceptions pass through credential redaction (`redact_url`), terminal control-character escaping (blocking ANSI/OSC escape injection), and length truncation before reaching `stderr`.

---

## 4. Network & Metadata Privacy

**Encrypted sync data scope**: `epush` / `epull` include only the configured `[sync].work_branch` Git history and admitted `refs/fossils/records` (formal proofs + normalized snapshots). Uncommitted working-tree edits, untracked files, other Git branches, unconfirmed `.git/fossils/pending/` requests, `.git/fossils/config.toml`, signing/decryption private keys, and external Git LFS objects are never included (Git LFS pointers are rejected fail-closed by `stamp`, `verify`, and `epush`).

| Channel | What External Parties Can See | What Remains Hidden | How to Tighten |
| --- | --- | --- | --- |
| **Encrypted sync remote** | Ciphertext sizes, `.part` counts, push timestamps/frequency, outer commit history, account/IP metadata | Work contents, filenames, private commit messages, inner Git history, recipient list | Use a self-hosted remote or VPN/SSH proxy; Fossils does not pad traffic |
| **Public proofs branch** | `digest.merkle-v1`, `author.pub`, `work.sig`, `signed.ots` (enables candidate verification and cross-record key linkage) | Work contents, `snapshots/`, `inclusion.json`, filenames, private Git history | Publish only selected versions or use separate signing keys per project |
| **OTS public calendars** | Outbound IP, request timestamp, `User-Agent: fossils`, and correlation between `stamp` and `upgrade` for the same salted commitment | Work contents, raw Merkle root, and cross-stamp document linkage (protected by 16-byte local random nonce) | Route via `HTTPS_PROXY` (e.g. trusted VPN or local Tor HTTP tunnel) |
| **Public Bitcoin APIs (default)** | Outbound IP querying a specific Bitcoin block height across the configured API providers (plus system DNS & TLS SNI) | Work contents, digests, signatures, and proof IDs | Switch to `[ots].verify_mode = "bitcoin_rpc"` with your own Bitcoin Core node |
