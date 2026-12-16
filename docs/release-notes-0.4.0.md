# hippius-drive 0.4.0

The first release of `hippius-drive`, the Drive extension of
[`hippius`](https://github.com/thenervelab/hippius-cli): `hippius drive files ...` and
`hippius drive key ...`, end-to-end encrypted on your machine. This repository is now
the Python SDK plus that one command line.

> Needs `hippius` 0.31.0 or later. An older `hippius`, or one on another extension
> contract, gets `extension_incompatible` asking you to run `hippius drive install`.

## Install

```bash
hippius drive install                          # asks first; --yes to skip the prompt
hippius drive key import --drive default       # at your terminal: asks for the master phrase
hippius drive files list
```

`hippius drive install` picks the newest release whose `hippius-drive-manifest.json`
speaks its contract, verifies `SHA256SUMS` with cosign and the tarball against it, and
unpacks it under `~/.hippius/extensions/drive/0.4.0/`.

| Platform | Asset |
|---|---|
| Linux x86_64, glibc 2.35 or later (Ubuntu 22.04+, Debian 12+) | `hippius-drive-0.4.0-x86_64-unknown-linux-gnu.tar.gz` |
| Linux arm64, glibc 2.35 or later | `hippius-drive-0.4.0-aarch64-unknown-linux-gnu.tar.gz` |
| macOS, Apple silicon | `hippius-drive-0.4.0-aarch64-apple-darwin.tar.gz` |

The release also carries `hippius-drive-manifest.json`
(`{"name":"drive","version":"0.4.0","contract":1,"min_host":"0.31.0"}`), `SHA256SUMS`
and `SHA256SUMS.sigstore.json`. To verify by hand:

```bash
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity https://github.com/thenervelab/hippius-drive-sdk/.github/workflows/release.yml@refs/tags/v0.4.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
shasum -a 256 -c --ignore-missing SHA256SUMS
```

Elsewhere (Windows, Intel macOS, older glibc), install the Python package, which brings
the same `hippius-drive` command:
`pip install "git+https://github.com/thenervelab/hippius-drive-sdk@v0.4.0"`. It is not on
PyPI until the repository owner adds the PyPI pending publisher (owner `thenervelab`,
repository `hippius-drive-sdk`, workflow `release.yml`, environment `pypi`).

## What is in it

- `files list|get|search|upload|download|move|delete|create` and
  `key import|list|status|delete`, in `hippius`'s grammar: JSON on a pipe, one
  `{"error": {...}}` object on stderr, exit codes 0, 1 and 2, `--yes` before a delete or
  an overwrite, `--dry-run` that sends nothing.
- A per-drive key store: `key import` keeps one folder key per drive under
  `~/.hippius/drive/<profile>/`, never the master phrase, and runs only at a terminal.
  The drives' owner is the account `hippius` is signed in as (`HIPPIUS_EXT_ACCOUNT`).
- Extension contract v1 with the `hippius` names: `HIPPIUS_EXT_CONTRACT`,
  `HIPPIUS_EXT_VERSION`, `HIPPIUS_EXT_HANDOFF`, `HIPPIUS_EXT_PROFILE`,
  `HIPPIUS_EXT_ACCOUNT`, the hidden `__hippius metadata` and `__hippius schema`, and
  `min_host` in the metadata.

## Breaking, for anyone who ran a development build

Nothing was released before 0.4.0, so there is no alias and no migration:

- `hipc-drive` is now `hippius-drive`, and its contract names are the `hippius` ones
  above.
- The old standalone `hippius-drive` command (`init`, `put`, `get`, `ls`, `sync`,
  `share ...`, `drives ...`), its `~/.config/hippius-drive/config.toml` and its
  `enc_mnemonic.json` support are gone. Standalone, the command reads only
  `HIPPIUS_TOKEN` and `HIPPIUS_SERVER_URL`.

## Not in it yet

Shares, folder shares, invites, joining a shared drive, and sync are in the Python SDK
but not yet in `hippius-drive`. A folder key decrypts and signs for its own drive only,
but the token can still list, delete and unregister every drive of the account until the
server binds tokens to drives.
