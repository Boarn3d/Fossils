# Fossils Public Proofs (`fossils-v2`)

This branch stores standalone cryptographic existence proofs generated in the
`fossils-v2` format. It contains only public proofs and verification instructions —
no private work snapshots, filenames, commit histories, or encryption keys.

## Directory Layout

```text
.gitattributes                            Disables Git line-ending conversion (* -text)
README.md                                 This guide
VERIFY.md                                 Independent verification instructions
proofs/merkle-v1/<M>/<proof-id>/
├── digest.merkle-v1                      Merkle root (RFC 6962 variant): merkle-v1:<base64>\n
├── author.pub                            Normalized OpenSSH Ed25519 public key
├── work.sig                              Detached OpenSSH signature (namespace fossils-v2)
└── signed.ots                            Complete OpenTimestamps Bitcoin proof
```

## Locating a Proof

Each proof directory is keyed by `<M>`, the 64-character lowercase hexadecimal
encoding of the 32-byte `merkle-v1` Merkle Tree root of the work snapshot. A
single `<M>` may contain one or more independent `<proof-id>` subdirectories.

See [`VERIFY.md`](./VERIFY.md) to verify a proof and match it against either a
complete snapshot or selectively disclosed files using only standard tools
(`python3`, `ssh-keygen`, and `ots`).
