# Changelog

All notable changes to `hippius-drive` (the Python SDK, the `hippius-drive` CLI and the
`hipc-drive` extension). Versions follow [Semantic Versioning](https://semver.org/); the
version lives in `hippius_drive/_version.py`.

## [Unreleased]

## 0.3.1 - 2026-12-15

0.3.0 was tagged before the rename below and never published; 0.3.1 is the first
release of everything listed under 0.3.0.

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
