# Changelog

All notable changes to `hippius-drive` (the Python SDK and its `hippius-drive` command,
the Drive extension of `hippius`). Versions follow
[Semantic Versioning](https://semver.org/); the version lives in
`hippius_drive/_version.py`. Entries before 0.4.0 keep the names of their time
(`hipc-drive`, `HIPC_*`, `__hipc`, `min_hipc`).

## [Unreleased]

### Added

- **Downloads read hcfs stream v2** (`HCFSSTR2`), whose frames authenticate their index
  and whether they are last, so such a file cannot be cut short. The SDK still writes
  the v0 format, and no client writes v2 yet.

### Changed

- **Downloads are held to the reported size by default.** `files.get` and
  `files.get_bytes` raise the new `SizeMismatch` (a `DecryptError`) when the blob does
  not match `X-Size-Bytes`, including for a file whose recorded size is wrong.
  `verify_size=False` opts out; in `hippius-drive`, `files download
  --allow-size-mismatch` (also with `--recursive`), and a mismatch there reads "the
  download is truncated or inconsistent" with a hint naming the flag.

### Fixed

- **A download cut short at a frame boundary is refused.** The blob format does not
  authenticate its frame count, so a blob with trailing frames dropped and the count
  lowered decrypted to the first part of the file, and `files.get` reported success.
  `files.get` and `files.get_bytes` (sync and async) now hold the blob to the plaintext
  size in `X-Size-Bytes`: the frame count, every frame's length, and the total must
  match, or the download raises `SizeMismatch` and `get` leaves no `.part` file. A
  response without the header is not checked. This catches truncation by storage, a
  CDN, or a partial object, not a server that also lowers the size it reports
  ([docs/security.md](docs/security.md#truncation-at-a-frame-boundary)). File-share and
  folder-share downloads are not checked: their routes send no size header.
- A negative `X-Size-Bytes` is `InvalidResponse`, not a bare `ValueError`.
- `file_cipher.decrypt_stream` and `decrypt_bytes` take `expected_plaintext_size`.

### Tests

- `tests/vectors/file-v0.json` freezes today's encoder output (0 B, 1 B, one frame,
  one frame + 1 B, three frames) for a fixed key and nonce, so a change that stops old
  files decrypting fails.

### Release

- **The frozen binary must speak post-quantum TLS.** The release build fails unless the
  interpreter PyInstaller bundles links OpenSSL 3.5 or later (`packaging/openssl-floor.py`,
  which prints the version), the first that offers the hybrid X25519MLKEM768 key
  exchange by default. The smoke test runs the frozen binary against a local server that
  accepts only X25519MLKEM768 (`packaging/pq-tls-server.py`). `tests/test_pq_tls.py`
  (marker `pq`, skipped below OpenSSL 3.5) shows the SDK's client completes that
  handshake and an X25519-only client is refused; CI requires OpenSSL 3.5 on its py3.13
  Linux and macOS legs so those tests run there. `release-build.yml` repeats the release's
  build and smoke test on pull requests that touch packaging (x86_64 Linux), weekly and on
  demand (every target); it is not a required check.

## 0.4.0

The first release of the Drive extension: one command line, named `hippius-drive`.
0.3.0 and 0.3.1 were never published, so nothing below has an alias, a fallback to an
old name, or a migration path
([#66](https://github.com/thenervelab/hippius-drive-sdk/issues/66)).

### Breaking

- **The extension is `hippius-drive`.** The console script, the frozen binary and the
  release assets (`hippius-drive-<version>-<target>.tar.gz`) are renamed from
  `hipc-drive`; the package moved from `hippius_drive.hipc` to `hippius_drive.ext`.
- **The old standalone `hippius-drive` command is gone**, with its own grammar (`init`,
  `auth login`, `put`, `get`, `ls`, `sync`, `share ...`, `folder-share ...`, `invite
  ...`, `drives ...`), its `~/.config/hippius-drive/config.toml` and its encrypted
  `enc_mnemonic.json`: `hippius_drive/cli.py`, `_config.py` and
  `hippius_drive.crypto.mnemonic_store` are deleted. The name now belongs to the
  extension. Shares, folder shares, invites, joining a drive and sync are in the SDK;
  they will return as extension commands later.
- **Contract v1 names** (the contract number stays 1): `HIPC_CONTRACT`, `HIPC_VERSION`,
  `HIPC_HANDOFF` and `HIPC_PROFILE` are `HIPPIUS_EXT_CONTRACT`, `HIPPIUS_EXT_VERSION`,
  `HIPPIUS_EXT_HANDOFF` and `HIPPIUS_EXT_PROFILE`; the hidden group `__hipc` is
  `__hippius`; `min_hipc` is `min_host` in the metadata and in the
  `extension_incompatible` details.
- **`hippius` 0.31.0 or later** (`MIN_HOST`), the first that installs and dispatches to
  `hippius-drive`. `extension_incompatible` asks the user to run `hippius drive install`
  (after upgrading `hippius` when it is the older side); `details.upgrade` is that
  command. No Homebrew formula is named anywhere.
- **Standalone settings are environment only:** the token from `HIPPIUS_TOKEN`, the
  Drive server from `HIPPIUS_SERVER_URL`. No config file is read, so a handoff refusal's
  `details.source` is always `HIPPIUS_SERVER_URL`.
- `key import` no longer reads `HIPPIUS_ACCOUNT_SS58` or a configured account.

### Added

- `HIPPIUS_EXT_ACCOUNT`: the account `hippius` is signed in as. `key import` uses it when
  `--owner` is absent, and refuses a `--owner` that names another account (`usage`).
- `hippius-drive-manifest.json` on each GitHub release,
  `{"name":"drive","version":"0.4.0","contract":1,"min_host":"0.31.0"}`, written by
  `release.yml` from `_version.py` and `hippius_drive/ext/env.py` and listed in the signed
  `SHA256SUMS`, so `hippius drive install` can pick a compatible release without a
  download.

### Changed

- The extension's tree walks, download checks and compare-and-swap replace moved out of
  the deleted standalone command into `hippius_drive/ext/paths.py` and
  `hippius_drive/ext/revisions.py`, and the phrase-file reader into `ext/keystore.py`.
  Refusals keep their wording, except that a download refusal says "move it" (the
  extension's verb) instead of "mv it".
- Removed as dead: `hippius_drive.ext.failure.forget_secrets` (tests only), and the
  branches of the moved helpers that only the standalone command reached.
- `click` is the only command-line dependency; `tomli` is no longer needed.
- The coverage floor is 98.5% compared at two decimals (was 98% on a rounded total):
  the suite measures 99.07% on Linux and 98.77% on Windows once the standalone command
  and its tests are gone.
- The `pyproject.toml` comment on the `freeze` group now says what release.yml installs:
  the runtime dependencies plus that group.

### Documentation

- `docs/cli.md` is the `hippius-drive` reference; README, AGENTS.md, `llms.txt`, the
  quickstart, `docs/security.md` and `docs/release.md` describe one command line,
  `hippius drive install`, and the PyPI state: the publish job needs the repository
  owner to add a pending publisher on PyPI first.

## 0.3.1 - never released

0.3.0 was tagged before the rename below and never published. 0.3.1 was prepared but
never tagged or published either; 0.4.0 is the first release of everything listed under
0.3.0 and 0.3.1.

### Changed

- **`hipc-drive` needs `hippius` 0.29.0 or later.** The host CLI was renamed from `hipc`
  to `hippius` in 0.29.0 (named `hipc` up to 0.28.0, with no alias left), so `MIN_HIPC`
  is 0.29.0 and the commands are `hippius drive files ...` and `hippius drive key ...`.
  An older `hipc`, or a CLI on an older contract, answers `extension_incompatible`
  naming the `thenervelab/tap/hippius` formula (`brew upgrade thenervelab/tap/hippius`;
  install it with `brew trust thenervelab/tap`, then
  `brew install thenervelab/tap/hippius`). Hints and messages name `hippius`.
  ([#64](https://github.com/thenervelab/hippius-drive-sdk/issues/64))
- Unchanged: the extension is still `hipc-drive` (formula `thenervelab/tap/hipc-drive`),
  and its contract names stay: `HIPC_CONTRACT`, `HIPC_VERSION`, `HIPC_HANDOFF`,
  `HIPC_PROFILE`, the `__hipc` group, and `min_hipc` in the metadata and in the
  `extension_incompatible` details.

## 0.3.0

### Added

- **`hipc-drive`**, a second console script that serves `hipc drive files ...` and
  `hipc drive key ...` under hipc's extension contract v1
  ([#55](https://github.com/thenervelab/hippius-drive-sdk/pull/55)). `hippius-drive` is
  unchanged.
  - Leaves: `files list|get|search|upload|download|move|delete|create`, and
    `key import|list|status|delete`. The hidden `__hipc metadata` and `__hipc schema`
    describe the extension to hipc with no network and no credentials.
  - JSON and error contract: `--output auto|text|json` (`auto` is JSON on a pipe, or when
    `CI` or `AI_AGENT` is set); on failure, one `{"error": {...}}` object on stderr with
    a code from hipc's table; exit codes 0, 1 and 2 only. Token, phrase, folder key and
    share fragments are scrubbed from every message and `--debug` traceback.
  - Guards: `--yes` before a delete or an overwrite, `--dry-run` that sends nothing, and
    `key import` only at a terminal (never under `CI` or `AI_AGENT`).
  - Per-drive key store: `key import --drive LABEL` writes one folder key per drive to
    `~/.hippius/drive/<profile>/<folder_hash>.key` (0600 in a 0700 directory, opened with
    `O_NOFOLLOW`, checked on the descriptor). The master phrase is never stored. The
    key store's owner, mode and symlink guards are POSIX-only; no Windows binary ships.
  - Handoff rules (`HIPC_HANDOFF=1`): the token comes only from `HIPPIUS_TOKEN` with the
    expected `HIPPIUS_TOKEN_ORIGIN`, goes only to the two Drive hosts, with proxies and
    redirects off. A foreign Drive URL is refused, and a tokenless dispatch answers `auth`
    with a hint to run `hipc auth login --extension drive --paste`
    ([#56](https://github.com/thenervelab/hippius-drive-sdk/pull/56)).
  - `HIPC_CONTRACT` other than 1, or a `hipc` older than 0.21.0, answers
    `extension_incompatible` with the `brew upgrade` to run.
- **`hipc-drive key import --owner SS58`** names the drive owner's account
  ([#56](https://github.com/thenervelab/hippius-drive-sdk/pull/56)). It is not
  `--account`, which hipc owns as a global flag.
- **Frozen release binaries** of `hipc-drive` on the GitHub release
  ([#53](https://github.com/thenervelab/hippius-drive-sdk/pull/53)): PyInstaller
  one-directory builds for x86_64 and aarch64 Linux (glibc 2.35 or later) and Apple
  silicon macOS, with `SHA256SUMS` and a cosign keyless signature. These are what
  `brew install thenervelab/tap/hipc-drive` installs. There is no Intel macOS build. See
  [docs/release.md](docs/release.md).
- **SDK `trust_env` keyword**: `Client`, `AsyncClient`, both transports and both region
  probes take a keyword-only `trust_env: bool = True`
  ([#55](https://github.com/thenervelab/hippius-drive-sdk/pull/55)). The default keeps
  httpx's behaviour of reading proxies, CA bundles and `.netrc` from the environment.
- **`hipc-drive --debug` request lines**, as `hipc` prints them: `debug: GET URL` and
  `debug: -> STATUS (N ms)` on stderr for each request, in every mode, with query values
  and share or invite paths as `<redacted>` and no header, token or body. The SDK side is
  a keyword-only `debug_log` callback on `Client`, `AsyncClient` and both transports
  ([#58](https://github.com/thenervelab/hippius-drive-sdk/pull/58)). A text-mode
  `--dry-run` line with no path no longer ends in spaces. Upload-session routes are now
  `redact_url` too, so a session id is kept out of transport errors and debug lines.

### Changed

- Every httpx client the SDK builds passes `follow_redirects=False` explicitly
  ([#55](https://github.com/thenervelab/hippius-drive-sdk/pull/55)). This was already
  httpx's default, so behaviour does not change; it no longer depends on that default.
