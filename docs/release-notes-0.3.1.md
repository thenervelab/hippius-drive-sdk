# hippius-drive 0.3.1: Hippius Drive in hippius

This release adds `hipc-drive`, the `drive` extension of
[hippius](https://github.com/thenervelab/hippius-cli). With it installed, `hippius drive files ...`
and `hippius drive key ...` work with your Hippius Drive: end-to-end encrypted on your
machine, with JSON output and exit codes an agent or a script can rely on. It needs
`hippius` 0.29.0 or later, the first release of the host CLI under that name (up to 0.28.0
it was `hipc`, and there is no `hipc` alias). It carries everything listed for 0.3.0,
which was tagged before that rename and never published.

> **Draft, release gate:** publish this release only after `hippius` 0.29.0 and its
> Homebrew formula `thenervelab/tap/hippius` are out. Under an older `hipc`, `hipc-drive`
> answers `extension_incompatible` with the hint `brew upgrade thenervelab/tap/hippius`.
> Delete this note when publishing.

## Install

```sh
brew trust thenervelab/tap
brew install thenervelab/tap/hipc-drive   # depends on thenervelab/tap/hippius
```

The formula installs the frozen binary from this release and depends on `hippius`. (The
formula lands in `thenervelab/homebrew-tap` after this release is published.) Without
Homebrew, download the tarball for your platform below, check it against `SHA256SUMS`
(see [Verifying a download](https://github.com/thenervelab/hippius-drive-sdk/blob/main/docs/release.md#verifying-a-download)),
and keep `hipc-drive` and `_internal/` together; a symlink to `hipc-drive` on your
`PATH` works, a copy of the executable alone does not.

| Platform | Asset |
|---|---|
| Linux x86_64, glibc 2.35 or later (Ubuntu 22.04+, Debian 12+) | `hipc-drive-0.3.1-x86_64-unknown-linux-gnu.tar.gz` |
| Linux arm64, glibc 2.35 or later | `hipc-drive-0.3.1-aarch64-unknown-linux-gnu.tar.gz` |
| macOS, Apple silicon | `hipc-drive-0.3.1-aarch64-apple-darwin.tar.gz` |

## First run

```sh
# 1. Give hippius (0.29.0 or later) a token for Drive (paste one from the Hippius console).
hippius auth login --extension drive --paste

# 2. At a terminal, enroll a drive key. It asks for your master phrase, derives this
#    drive's key, and stores only that key, never the phrase.
hippius drive key import --drive LABEL --owner SS58

# 3. Use it (hippius dispatches `hippius drive ...` to hipc-drive).
hippius drive files list
hippius drive files upload ./report.pdf work/report.pdf
hippius drive files download work/report.pdf ./report.pdf
```

`key import` runs only at a terminal, and never when `CI` or `AI_AGENT` is set, so the
master phrase does not reach an agent's transcript. Keys live in
`~/.hippius/drive/<profile>/`, one file per drive, readable by you alone.

## What is in it

- `hipc-drive` and hippius's extension contract v1: `files list|get|search|upload|download|move|delete|create`
  and `key import|list|status|delete`, JSON on a pipe, one error object with a code from
  hippius's table, exit codes 0, 1 and 2, `--yes` before a delete or an overwrite, and a
  `--dry-run` that sends nothing.
- When hippius runs it, the token goes only to the two Hippius Drive hosts, with no proxy
  read from the environment and no redirect followed.
- SDK: `Client` and `AsyncClient` take `trust_env=False` to ignore proxy and CA settings
  in the environment, and the SDK pins `follow_redirects=False`.

Full list: [CHANGELOG.md](https://github.com/thenervelab/hippius-drive-sdk/blob/main/CHANGELOG.md),
sections 0.3.1 and 0.3.0.
Pull requests: [#53](https://github.com/thenervelab/hippius-drive-sdk/pull/53),
[#55](https://github.com/thenervelab/hippius-drive-sdk/pull/55),
[#56](https://github.com/thenervelab/hippius-drive-sdk/pull/56),
[#65](https://github.com/thenervelab/hippius-drive-sdk/pull/65).

## Known limits

- **The token is account-wide.** A drive key decrypts and signs for its own drive only,
  but the Drive token can still list, delete and unregister every drive of the account,
  until Hippius Drive scopes tokens to drives.
- **No shares in `hipc-drive` v1.** File shares, folder shares and invites need the
  master phrase; use the `hippius-drive` CLI or the SDK for them.
- **No Intel Mac build.** Two dependencies publish no x86_64 macOS wheel; Homebrew on an
  Intel Mac stops with an install-time error.
- **Downloads overwrite local files.** `files download` replaces a local file of the same
  name without asking; pick a fresh path when that matters.
