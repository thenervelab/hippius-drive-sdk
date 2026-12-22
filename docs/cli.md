# `hippius-drive`: the Drive extension of `hippius`

`hippius-drive` is the one command line in this package. It speaks the dialect of
[`hippius`](https://github.com/thenervelab/hippius-cli) (its `TENETS.md`) and the
extension contract v1: `hippius drive files ...` and `hippius drive key ...` run it.
It also runs on its own, with the same grammar (`hippius-drive files list`). It is
built only on the public `Client`; a test forbids it a private SDK import or a
subprocess.

## Install

With `hippius` 0.31.0 or later:

```bash
hippius drive install          # asks first; --yes to skip the prompt, --dry-run to see the plan
```

`hippius` downloads the frozen binary of the newest release whose
`hippius-drive-manifest.json` speaks its contract, checks it against `SHA256SUMS` (and
the cosign signature), and unpacks it under `~/.hippius/extensions/drive/<version>/`.
Running it again upgrades. The binaries cover Linux x86_64 and arm64 with glibc 2.35 or
later, and macOS on Apple silicon. Elsewhere, install the Python package, which brings
the same command as a console script (see the README for the install line).

## Commands

```bash
hippius drive key import --drive default                    # at a terminal: asks for the master phrase
hippius drive key list                                       # enrolled drives; never the key
hippius drive key status [--drive L]                         # drive, account, token present
hippius drive key delete --drive L --yes                     # removes the local key only
hippius drive files list [PREFIX] [--limit N] [--page-token T] [--all]
hippius drive files get PATH
hippius drive files search QUERY
hippius drive files upload LOCAL REMOTE [--recursive] [--overwrite --yes]
hippius drive files download REMOTE LOCAL [--recursive] [--allow-size-mismatch]
hippius drive files move FROM TO
hippius drive files delete PATH... --yes
hippius drive files create PATH... --directory               # empty directories
```

Run standalone, each line starts with `hippius-drive` instead of `hippius drive`.

Every `files` command takes `--drive LABEL`; with one drive enrolled it may be left
out. Global flags work anywhere on the line: `--output auto|text|json`, `--json`,
`--yes`, `--dry-run`, `--no-input`, `--quiet`, `--debug`. `hippius` takes its own
global flags out of the words it forwards and puts these back once, right after the
program name or after the command words; every command takes them in either place, and
`--no-input` and `--quiet` are accepted even where there is nothing to ask or to quieten.

## Behaviour

- **Output.** `auto` is JSON when stdout is not a terminal, `CI` is set, or `AI_AGENT`
  is set and not `0`/`false`/`no`/`off`. A success is the resource itself; a page is
  `{"items": [...], "next_page_token": ...}`; `--all` is one array. A failure is one
  `{"error": {...}}` object on stderr with every field (`code`, `message`,
  `request_id`, `hint`, `retryable`, `side_effects`, `http_status`, `retry_after_ms`,
  `details`), and the exit code is 0, 1 or 2 only. `code` is from `hippius`'s table,
  plus `extension_incompatible`.
- **Guards.** `files delete`, `files upload --overwrite` and `key delete` need `--yes`
  (else `confirmation_required`, exit 2, nothing sent); a person at a terminal is asked
  instead. `--dry-run` prints `{"dry_run": true, "plan": [...], "confirmation": ...}`
  and sends nothing.
- **Debug.** `--debug` prints, in every mode, a `debug: GET https://host/path` line on
  stderr for each request and a `debug: -> 200 (41 ms)` line for each response: query
  values and share or invite paths show as `<redacted>`, and no header, token or body
  is printed. An unexpected failure adds a scrubbed traceback.
- **Keys.** `key import` derives one folder key per `--drive` from the master phrase
  and writes `~/.hippius/drive/<profile>/<folder_hash>.key` (0600, in a 0700
  directory; `HIPPIUS_EXT_PROFILE`, else `default`). The phrase is not stored. The
  drives' owner is the account `hippius` is signed in as (`HIPPIUS_EXT_ACCOUNT`);
  `--owner SS58` names it when that is not set, and a `--owner` that differs from it
  is refused (`usage`). It is not `--account`, which is `hippius`'s own flag. `key
  import` runs only when stdin and stderr are terminals and neither `CI` nor
  `AI_AGENT` is set, so the phrase never reaches an agent's transcript (`--phrase-file
  -` is refused for the same reason; a phrase file must be a regular file only its
  owner can read). A key file that is a symlink, another user's, or readable by others
  is refused, and so is a store directory others can read; those owner, mode and
  symlink checks are POSIX-only (no Windows binary ships). Profile names that Windows
  reserves (`CON`, `NUL`, `COM1`, ...) or that end in `.` are refused.
- **Trees.** `files upload --recursive` lists the remote side first and refuses, before
  sending a byte, a tree that would replace a file without `--overwrite`, a name the
  drive cannot store, or two local names that map to one remote path. Symlinks and
  Windows junctions are skipped and named in a note. `files download --recursive`
  refuses, file by file, a name this disk cannot hold (Windows device names and
  characters, names that differ only in case on macOS and Windows, a file that is also
  a directory) and stops at any path that would land outside the destination.
- **Downloads** replace a local file of the same name without asking; pick a fresh
  path when that matters. A file that does not match the size the Drive server reports
  (cut short in storage or transit, or a wrong recorded size) fails with `internal`,
  the message "the download is truncated or inconsistent", and nothing written.
  `--allow-size-mismatch` accepts it anyway; it also accepts a file cut short.
- **After a write.** Once anything may have landed, a failure is never `side_effects:
  none` or exit 2: a multi-file command prints what it did on stdout and exits 1
  `partial_failure`.
- **Limit.** A folder key decrypts and signs for its own drive only, but the token can
  still list, delete and unregister every drive of the account until the server binds
  tokens to drives. Shares, folder shares, invites, joining a drive and sync are not in
  this command yet; use the Python SDK for them.

## Handoff from `hippius`

When `hippius` runs it, it sets `HIPPIUS_EXT_HANDOFF=1`, `HIPPIUS_EXT_CONTRACT`,
`HIPPIUS_EXT_VERSION`, `HIPPIUS_EXT_PROFILE` and `HIPPIUS_EXT_ACCOUNT`, and the token
comes from `HIPPIUS_TOKEN` only.

- `hippius` runs it with no token when its profile holds none: `key import`, `key
  list`, `key status` (`token_present: false`), `key delete`, any `--dry-run`, `--help`
  and `__hippius` still work, and a command that reaches the server fails `auth` (exit
  1). A missing or refused token asks the user to run `hippius auth login --extension
  drive --paste`.
- A handed-over token's `HIPPIUS_TOKEN_ORIGIN` must say `https://api.hippius.com`
  (unset is refused, `auth`). It goes only to `https://eu-central-1-arion.hippius.com`
  or `https://us-east-1-arion.hippius.com`: another server in `HIPPIUS_SERVER_URL` is
  refused with `usage`, naming its host without any user info, path or query, and
  `details` `{"host", "source": "HIPPIUS_SERVER_URL"}`. No proxy or CA setting is read
  from the environment and no redirect is followed.
- An `HIPPIUS_EXT_CONTRACT` other than 1, or an `HIPPIUS_EXT_VERSION` older than
  `min_host` (0.31.0), is `extension_incompatible` (exit 2). A pre-release of 0.31.0
  counts as 0.31.0. The hint asks the user to run `hippius drive install`, after
  upgrading `hippius` when it is the older side; `details` carries `extension`,
  `binary`, `contract`, `min_host` and `upgrade`.

Standalone (no handoff), the token comes from `HIPPIUS_TOKEN` and the Drive server from
`HIPPIUS_SERVER_URL` (the nearest region when unset). No config file is read.

## Machine interface

`hippius-drive __hippius metadata` and `hippius-drive __hippius schema` print JSON
without the network or credentials.

- `metadata`: `{"contract": 1, "name": "drive", "version", "min_host", "groups":
  ["files", "key"], "about"}`.
- `schema`: read from the parser: each command's `path` (without `drive`, which
  `hippius` adds), `about`, `effect` (`read`, `write`, `delete`), `confirmation`,
  `args` and `flags`, plus the global flags and the error table.

Each release also carries `hippius-drive-manifest.json`, `{"name": "drive", "version",
"contract", "min_host"}`, so `hippius drive install` can pick a compatible release
without downloading a tarball. Its hash is in the signed `SHA256SUMS`.
