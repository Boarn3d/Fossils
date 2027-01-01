# Fossils edge cases

Start with the [FAQ](../FAQ.md) for common errors and the [guide](../GUIDE.md) for setup. The cases below explain surprising results when Git, SSH, filesystem tools or other programs interpret the same input differently.

## SSH offers another key

Suppose `[sync].ssh_key` points to `~/.ssh/id_sync`, and a matching `Host *` block in `~/.ssh/config` specifies `IdentityFile ~/.ssh/id_personal`. Both keys can be candidates. A sync can succeed with the personal key even if the deploy key has been revoked.

OpenSSH [adds matching identity files together](https://man.openbsd.org/ssh_config.5#IdentityFile). `IdentitiesOnly=yes` prevents the agent from offering unrelated identities. It still allows identities configured for the host, including those inherited from wildcard blocks.

To inspect the effective configuration, substitute the same key, user, host alias and port as the remote. [`ssh -G`](https://man.openbsd.org/ssh.1#G) prints configuration and exits before authentication.

```sh
ssh -G -i ~/.ssh/id_sync -o IdentitiesOnly=yes -o BatchMode=yes git@github.com
```

Look for every `identityfile` line. If accounts overlap, narrow the matching SSH rules. If you manage keys through host aliases, leave `ssh_key` unset and use the alias in the remote URL. Check the server's authentication log where available to confirm which key it accepted.

## SSH rejects a path or uses an unexpected port

- **Path exists but Fossils rejects it.** OpenSSH can expand `%h`, `%u` and `${HOME}` inside an identity path after shell quoting. Doubling `%` can make [the initial file check for `ssh -i`](https://github.com/openssh/openssh-portable/blob/V_9_6_P1/ssh.c#L840-L849) fail before expansion. Fossils rejects any `%` or `${` in the configured or resolved transport key path. Check parent directories and symlink targets too. Use a literal path such as `~/.ssh/deploy sync`.
- **A custom port works in SSH but fails in Git.** Git uses [`ssh.variant`](https://git-scm.com/docs/git-config) to choose the arguments it passes. Plink expects `-P 2222` and OpenSSH expects `-p 2222`. Fossils sets `GIT_SSH_VARIANT=ssh` for Git subprocesses using a configured transport key. With `ssh_key` unset, check your environment's `GIT_SSH_VARIANT` and `git config --show-origin --get ssh.variant`.

## One name selects two targets

Git can resolve a short name by [trying several refs in order](https://git-scm.com/docs/gitrevisions). A tag named `origin/main` can hide the remote-tracking branch. Even `origin` alone can refer to `refs/remotes/origin/HEAD`.

| Intended target | Explicit command |
| --- | --- |
| Tag named `origin/main` | `fossils stamp refs/tags/origin/main` |
| Remote-tracking branch | `fossils stamp refs/remotes/origin/main` |
| Tag named `draft1` | `fossils search refs/tags/draft1` |
| Proof directory with that exact relative path | `fossils search ./refs/tags/draft1` |

`stamp` rejects competing tag, branch, remote and commit matches when their commit IDs differ. This also catches hexadecimal names as short as four characters. For a short commit ID collision, use a longer unique prefix. `search`, `export` and `publish` still require at least eight hex characters for commit or digest prefixes.

## Search prints literal escape sequences

An external proof directory name can contain a newline or a terminal instruction. A pending request ID also comes from a directory name. When quoting these values in a text report, `search` displays control characters as visible escapes such as `\x0a` and `\x1b`. This keeps a filename from inserting a second line that looks like a verification result.

For the original value, parse [JSON or CSV](./CLI_CONTRACT.md). Escape untrusted strings again if your program prints them to a terminal. A spreadsheet may interpret cells beginning with `=`, `+`, `-` or `@` as formulas. Import those columns as text. Fossils leaves the values intact so a pipeline can still use the original paths.

## A restored copy looks identical but fails verification

Compare a freshly exported `work/` with a restored copy. Include hidden files and check the exact spelling of each relative path before changing anything.

- Finder and archive utilities can add `.DS_Store`, AppleDouble files (`._*`) or a `__MACOSX/` tree. An ignore rule in Git has no effect on verification of an exported directory.
- A cloud placeholder may stand in for a file whose contents have yet to download. Make the whole copy available locally before verifying.
- The letter `é` can be encoded as one code point (`U+00E9`) or two (`U+0065 U+0301`). [APFS can look up either spelling](https://developer.apple.com/library/archive/documentation/FileManagement/Conceptual/APFS_Guide/FAQ/FAQ.html) while preserving the spelling used at creation. A tool that rewrites one form into the other changes the path bytes that Fossils hashes.

Keep the original evidence intact. Restore into a separate directory and run `fossils verify` against that copy. If the file contents differ, also check [line endings](../FAQ.md#1-cross-platform--line-endings-linux--macos--windows).

## Different Git trees share a digest

Running `chmod +x` and committing the mode change from `100644` to `100755` changes Git's tree ID. [`merkle-v1`](../PROTOCOL.md) hashes relative paths and file bytes and ignores the executable bit. Run `git diff --summary <old> <new>` to check for mode changes. Multiple commits in a single `search` result can therefore be correct.

## Strict pull advanced work before a lock conflict

If `epull --strict` exits with code `4` and reports that the work branch **was updated**, verification already succeeded. Another Git writer may have locked or changed `refs/fossils/records` between the work update and the records update. These operations finish separately.

Let the other writer finish. Check `git status` and `fossils status`, then rerun `fossils epull --strict` to complete the records update. Leave the other process's lock in place. See case `E19` in the [sync matrix](./SYNC_MATRIX.md).

## Bitcoin Core RPC works only through a proxy

Fossils connects directly to Bitcoin Core, bypassing `HTTP_PROXY` and `HTTPS_PROXY` to keep RPC credentials out of proxy requests. If a client that uses a proxy succeeds, check whether the node is reachable directly from the machine running Fossils.

For plaintext HTTP, Fossils checks the host in the URL. A public hostname can fail this check even if your DNS maps it to a private address. See [permitted hosts](../SECURITY.md#3-network--client-hardening) and the [SSH tunnel example](../GUIDE.md#3-ots--bitcoin-verification-modes).

## Fossils rejects a proof after ots verify succeeds

One receipt can contain attestations from several calendars. Suppose `ots verify` confirms block `850000`, but `ots info` also lists block `849999`. Success at the later height leaves the earlier claim unverified. Fossils rejects the receipt with `unverified Bitcoin block attestations: 849999`.

Run `ots info proof/signed.ots` on the same receipt and compare the listed heights with the earliest height that `ots verify` confirmed. Listing a height alone proves nothing about its validity. The default native backend checks every Bitcoin branch. The optional CLI backend can leave higher branches unchecked and omits the block time. See [verification scope](../SECURITY.md#2-non-obvious-cryptographic--operational-boundaries).
