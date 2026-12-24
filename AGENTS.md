# AGENTS.md

Instruction set for agents using or changing this repository. Point an agent
at this file when the task is "talk to Hippius Drive" or "change the Python
SDK". Humans: the same facts live in [README.md](README.md),
[docs/quickstart.md](docs/quickstart.md), [docs/cli.md](docs/cli.md), and
[docs/security.md](docs/security.md); this file is the operational subset.

Distribution name: `hippius-drive`. Not on PyPI yet: `release.yml` has a trusted-publishing
job, which publishes once the repository owner adds a pending publisher on PyPI (owner
`thenervelab`, repository `hippius-drive-sdk`, workflow `release.yml`, environment `pypi`).
Until then install with
`pip install "git+https://github.com/thenervelab/hippius-drive-sdk"`. Import:
`hippius_drive`. Python 3.10–3.13.

The package has one command line, `hippius-drive`: the Drive extension of `hippius`
(`hippius drive files ...`, `hippius drive key ...`). `hippius drive install` installs its
frozen binary from this repository's GitHub releases.

---

## Using the SDK

### Credentials (the usual 403)

You need **three** things, and they are not interchangeable:

| Thing | Where it comes from | What it does |
|---|---|---|
| API token | [Hippius console](https://console.hippius.com) | Bearer auth |
| Account SS58 | The same console account the token belongs to | Server namespace |
| Recovery phrase | Generated locally; never sent anywhere | Encryption and signing keys |

The server resolves the token to an address and refuses any request naming a
different one. **The phrase does not produce the account address**, with one
exception: an access-key account, whose address is the sr25519 key of that
access key. `hippius_drive.auth.login(access_key)` (the `login` extra) signs
in with it and returns the token and that address together. A 403 on
the first call almost always means token and `account_ss58` were paired from
different accounts.

`Client(token=..., identity=...)` does **not** read `HIPPIUS_TOKEN` or friends.
Those environment variables are `hippius-drive`'s. Pass credentials in code.

### Minimal library use

```python
from pathlib import Path
from hippius_drive import Client, Identity
from hippius_drive.crypto import kdf

phrase = kdf.generate_master_mnemonic()  # 24 words; show once, store offline

identity = Identity.from_master(phrase, "default", account_ss58=account)

with Client(token=token, identity=identity) as client:
    client.folders.register()  # upsert; a second device is also 200
    result = client.files.put(Path("report.pdf"), "work/report.pdf")
    file_id = client.files.file_id("work/report.pdf")
    client.files.get(file_id, Path("out.pdf"))
```

Public names are re-exported from the package root. Prefer
`from hippius_drive import Client, Identity, ...`. `__all__` is the contract;
a test fails if a name in it is missing. `hippius_drive.crypto` is an intended
subpackage (KDF, mnemonic blob, hashes, file cipher, share links) even though it
is not in `__all__` — the quickstart imports it.

### Task map

| Want | Call |
|---|---|
| Register this folder | `client.folders.register()` — server upserts; 200 even on a second device |
| List registered folders | `client.folders.list()` |
| Delete a folder and every file in it | `client.folders.unregister()` — irreversible |
| Upload a new file | `client.files.put(path, "dir/name.ext")` |
| Upload bytes | `client.files.put_bytes(data, "dir/name.ext")` |
| Replace an existing file | `entry = client.files.lookup(path)`, then `put(..., base_revision_id=entry.revision_id, revision_seq=entry.revision_seq + 1)`; command `files upload --overwrite --yes` |
| Create empty directories | `client.folders.make_dirs(["docs", "docs/2026"])`; command `files create --directory` |
| Download to disk | `client.files.get(file_id, dest)` |
| Download to memory | `client.files.get_bytes(file_id)` — not for large files |
| Path → id, no network | `client.files.file_id("dir/name.ext")` |
| Every file in this folder | `client.files.iter_state()` (pages on `has_more`) |
| One page of a directory level | `client.files.browse("work")` — server default 50 entries, max 200 |
| A whole directory level | `client.files.iter_browse("work")` (pages on `has_more`) |
| Search every folder on the account | `client.files.search(SearchFilters(q="report"))` — max 200 per page; `q` under 3 chars returns no hits |
| Rename without re-upload | `client.files.rename([RenameSpec(old, new, revision_id)])` |
| Delete one | `client.files.delete(file_id)` |
| Delete many (≤1000) | `client.files.delete_many(ids)` — inspect `errors` |
| Quota preflight | `client.can_upload(n)` — advisory; a refusal can still succeed on write |
| Account totals | `client.summary.user()` — can lag a just-finished upload by ~1s |
| Mint a file-share link | `client.shares.create(path_or_bytes, FileShareSpec(filename))` — URL fragment is a fresh key |
| Open a file share | `client.shares.open(share_url)` — anonymous; password links need `password=` |
| List / revoke file shares | `client.shares.list()` / `client.shares.revoke(token)` |
| A file share's switches | `row.settings` on `client.shares.list()`; change with `client.shares.update_settings(token, comments=True)` — on needs a paid Drive plan (`PaidPlanRequired`) |
| A file share's views | `client.shares.insights(token)` — free plan: counts + `locked`; names: `client.shares.viewer_names(stats, share_url)` |
| Read a file share's comments | `client.shares.comments(share_url)` — decrypted; `text=None` when one will not open; trust `owner`, not `name` (`name_claimed`) |
| Comment / delete a comment | `client.shares.post_comment(share_url, text)` (anonymous) / `client.shares.delete_comment(token, id)` |
| Comment under a name | `post_comment(share_url, text, author=CommentAuthor(name, viewer_secret))` — keep one 32-byte secret: it is what the owner's insights count you by |
| Tag someone (@mention) | `who = client.shares.mention_candidates(share_url)`, then `post_comment(share_url, "@Ada hi", mentions=[ada])` — the `@name` must be in the text; `comments()` sets `mentions_me` |
| Reaction counts | `client.shares.reactions(token)` |
| React / take it back | `client.shares.react(token, emoji)` / `unreact(token, emoji)` — `emoji` in `hippius_drive.REACTIONS`; `react_at(token, emoji, at_ms)` sends it at a video moment (never retried) |
| Reaction moments | `client.shares.reaction_moments(token)` — needs `share_reaction_moments` |
| Block a commenter on your link | `client.shares.block_author(token, comment_id)` / `unblock_author(token, comment_id)` — unblock through a comment of theirs still on the link |
| Clear your link's "new" counts | `client.shares.mark_insights_seen(token)` — `insights()` does not; needs `share_listing_counts` |
| Rebuild your share's URL | `client.shares.recover_url(token, master_phrase)` — needs the owner wrap the console stores |
| Mint a folder-share link | `client.folder_shares.create(FolderShareSpec(prefix, name))` — `#s=` (or `#sp=` with a password): a link secret; the server keeps the drive key sealed under it |
| Revoke a folder share | `client.folder_shares.revoke(token_or_hash)` — list returns `token_hash` only |
| Invite someone to this drive | `client.drives.create_invite(InviteSpec(folder_mnemonic, role="writer"))` — a `#i=` link when the server advertises `drive_invite_link_envelopes`, else `#k=` |
| Join a drive | `client.drives.accept(url, member_master, member_ss58=account)` — `#k=` or `#i=`, whole drive or one folder (`accepted.path_prefix`) |
| Act in a granted folder | `Identity.for_folder_grant(accepted.folder_mnemonic, owner_ss58=..., folder_hash=..., role=...)` — never `for_shared_drive` for a folder invite |
| List joined drives | `client.drives.memberships(member_master, member_ss58=account)` — folder grants follow, with `path_prefix` set |
| Act as a member | `Identity.for_shared_drive(phrase, owner_ss58=..., folder_hash=..., role=...)` then `Client(token=member_token, identity=that)` |
| Leave a drive | `member_client.drives.leave(member_account)` — always sends `?owner=` the drive owner |
| Install the command | `hippius drive install` — the signed frozen binary, under `~/.hippius/extensions/drive/<version>/` |
| Drive files from `hippius` / an agent | `hippius drive files list\|get\|search\|upload\|download\|move\|delete\|create` — JSON on a pipe, one error object, exit 0/1/2 ([docs/cli.md](docs/cli.md)) |
| Enroll a drive key for `hippius-drive` | `hippius drive key import --drive LABEL` at a terminal only; the owner is `HIPPIUS_EXT_ACCOUNT` (the account `hippius` is signed in as), else `--owner SS58`; writes `~/.hippius/drive/<profile>/<folder_hash>.key`, never the phrase |
| What `hippius` reads about the extension | `hippius-drive __hippius metadata` / `__hippius schema` — no network, no credentials |

`put` picks the wire path by ciphertext size: a blob that fits one 8 MiB
transport chunk is a single request; anything larger is a resumable session.
Callers do not choose.

### Replacing a file

Writes are optimistic-concurrency. A new file omits `base_revision_id`. A
replacement **must** send both the revision you believe is current and
`revision_seq = current + 1`. The SDK will not guess: guessing either 400s or
clobbers a concurrent write.

```python
wanted = client.files.file_id("work/report.pdf")
entry = next(f for f in client.files.iter_state() if f.file_id == wanted)
client.files.put(
    Path("report-v2.pdf"),
    "work/report.pdf",
    base_revision_id=entry.revision_id,
    revision_seq=entry.revision_seq + 1,
)
```

A lost race raises `Conflict` with `current_revision_id` / `current_revision_seq`.
Re-read, re-classify, retry. That is expected during sync, not a defect.

### Paths and ids

- Relative POSIX only: `work/report.pdf`. No leading `/`, no `\`, no empty /
  `.` / `..` segments. Invalid input is `ValueError` before any request.
- The SDK NFC-normalises before hashing. `file_id` is `hex(BLAKE3(NFC path))`.
- The desktop client hashes raw OS bytes. A macOS-created file with an
  accented name can carry an NFD id this will not reproduce — find those
  through `files.state()` / `iter_state()`, not `file_id()`.
- `browse` and `search` only see rows that carry a plaintext `relative_path`.
  Older rows still appear in `state()`.

### Async

`AsyncClient` is the same surface with `async`/`await`. A parity test requires
the two clients to put the same bytes on the wire; pick one for concurrency,
not behaviour.

`Client` probes `/health` on each region in `REGIONS` order (EU, then US) and
uses the first that answers, falling back to EU if every probe fails. That is
preference order, not latency. `AsyncClient` cannot probe in the constructor
(no running loop): pass `server_url`, or
`server_url=await pick_region_async()` from `hippius_drive._transport` (it
returns a URL, not a transport). With no `server_url`, async defaults to EU.

### Errors

Catch `DriveError`. Service, transport, and decrypt failures are subclasses
carrying `code`, `message`, `status`, and `retryable`. Invalid caller input
is `ValueError`, raised locally.

| Exception | When |
|---|---|
| `Unauthorized` | 401 — token missing, malformed, or rejected |
| `Forbidden` | 403 — token resolves to a different account than the request names |
| `MemberLimitReached` | 403 `drive_member_limit_reached` — a `Forbidden` subclass; the drive is full, the invite stays live, retry later. Carries `member_limit` |
| `PaidPlanRequired` | 403 `paid_plan_required` — a `Forbidden` subclass; turning on share insights, comments or reactions on the Free Drive plan. Upgrade, then retry |
| `QuotaExceeded` | 402 — over plan/credits; may carry `balance_cents` / `required_cents` |
| `NotFound` | 404 — no such file, folder, share, or session. An empty 404 is still `NotFound` |
| `Gone` | 410 — invite revoked, expired, or exhausted |
| `Conflict` | 409 — stale `base_revision_id` |
| `PayloadTooLarge` | 413 — a multipart field exceeded its cap |
| `RateLimited` | 429 — back off; may carry `retry_after` |
| `ServerError` | 5xx — retryable. `code == "billing_unavailable"`: the plan source did not answer |
| `TransportError` | no HTTP response (DNS/TLS/connect/timeout) |
| `DecryptError` | blob malformed or tag fails; not retryable |
| `SizeMismatch` | a `DecryptError`: blob does not match `X-Size-Bytes` (cut short, or a wrong recorded size); `verify_size=False` / `--allow-size-mismatch` skips the check |
| `InvalidRequest` | 400 |
| `InvalidResponse` | body is not something this SDK can parse |

The transport already retries connect failures, read timeouts, and 502/503/504
with capped backoff. It never retries a 4xx and never replays a body it has
already streamed. Batch delete and rename answer **200** even when individual
entries fail — inspect `errors` / `failures`.

### The `hippius-drive` command

The Drive extension of `hippius`, in `hippius`'s grammar: `hippius drive files ...` and
`hippius drive key ...` run it, and it runs standalone with the same words. Built only on
the public `Client`; a test forbids a private SDK import or a subprocess. Full reference:
[docs/cli.md](docs/cli.md).

Standalone, it reads `HIPPIUS_TOKEN` and `HIPPIUS_SERVER_URL` and nothing else: no config
file, no flag for either. Under `hippius` (`HIPPIUS_EXT_HANDOFF=1`) the token is
`HIPPIUS_TOKEN` with `HIPPIUS_TOKEN_ORIGIN` `https://api.hippius.com`, and `hippius` also
sets `HIPPIUS_EXT_CONTRACT`, `HIPPIUS_EXT_VERSION`, `HIPPIUS_EXT_PROFILE` and
`HIPPIUS_EXT_ACCOUNT`.

Shares, folder shares, invites, joining a drive and sync are SDK-only for now.

A member client's `account_ss58` is the drive **owner**. The bearer token is
the member's. Do not recompute `folder_hash` from a label the member chose;
use the hash from the invite or the membership row.

### Not in v1 — do not invent these

The two-way sync engine (three-tree state), recovery bindings, mnemonic-blob
**server** endpoints, admin endpoints, and S3-gateway variants are out of scope.
The `crypto/` module implements the console's Argon2id sealed mnemonic blob, plus
the share-link, owner-wrap, and grant formats the console and desktop client
already use. It does not read the desktop app's `enc_mnemonic.json`.

### Security rules for agents

- Never log, commit, or echo a recovery phrase, folder mnemonic, unlock
  password, share URL, invite URL, or grant blob. `key import` reads the phrase at
  a terminal only and never stores or prints it; keep that property.
- The phrase is the only way to decrypt an owned folder. Losing it loses the
  data, including files members uploaded into a shared drive. It cannot be
  rotated without orphaning everything already stored.
- A folder-share link minted here is `#s=` / `#sp=`: a link secret, not the
  drive key. Opening it fetches the drive file key from the server, so anyone
  who opens it holds that key. Older `#k=` / `#p=` links carry the key itself;
  the server no longer mints them (`link_envelope_required`). A shared-drive
  invite gives the member the drive file key too, not the owner's master
  phrase.
- File **contents** are encrypted on the machine (XChaCha20-Poly1305 frames).
  Paths, names, sizes, and timestamps are visible to the server. Use opaque
  names for anything sensitive. Full model: [docs/security.md](docs/security.md).
- Do not "helpfully" derive `account_ss58` from the phrase. On a member client
  the wire address is the owner's, passed in explicitly.

---

## Working in this repository

### Commands

```bash
uv sync --all-groups
uv run pytest                 # unit/property/respx; coverage floor in pyproject; skips e2e
uv run ruff check .
uv run ruff format --check .
uv run ty check
uv run pip-audit               # Python 3.11+ only; CI audits on 3.13
uv run pytest -m e2e --no-cov # live; needs HIPPIUS_TEST_TOKEN,
                              # HIPPIUS_TEST_ACCOUNT_SS58, HIPPIUS_TEST_MNEMONIC
```

`addopts` already excludes `e2e` and enables coverage. A live run must pass
`--no-cov` or the floor fails because that job does not exercise the whole
package. Use a throwaway account: e2e creates and deletes real files, and the
phrase is real key material. Each run registers a unique `sdk-e2e-<uuid>`
folder and unregisters it afterwards.

CI (`.github/workflows/ci.yml`): ruff + format + ty + pytest on py3.10–3.13
across Ubuntu/macOS/Windows (printing each leg's OpenSSL; the py3.13 Linux and macOS
legs must have OpenSSL >= 3.5, so the `pq` handshake tests run there), `pip-audit`,
`zizmor` on workflows, then e2e when secrets are present. Fork PRs skip e2e. The required
check is the `ci` job. `.github/workflows/release-build.yml` repeats `release.yml`'s
frozen build and smoke test (keep the two in step): on a pull request that touches the
release workflow, `packaging/`, `pyproject.toml` or `uv.lock` (x86_64 Linux only), weekly,
and on demand (every target). It is deliberately not a required check.

### Layout

| Path | Role |
|---|---|
| `hippius_drive/__init__.py` | Public re-exports (`__all__` is the API) |
| `client.py` | `Client` / `AsyncClient`: `folders`, `files`, `summary`, `shares`, `folder_shares`, `drives` |
| `auth.py` | Access-key sign-in to the Hippius API (`login`, `login_async`); needs the `login` extra |
| `crypto/wallet.py` | The sr25519 and secp256k1 keys an access key stands for; imported only by `auth` |
| `identity.py` | Account + per-folder keys; member role; ToS / rename signing text |
| `models.py` | Pydantic wire types; byte fields as JSON int arrays |
| `errors.py` | `DriveError` tree, including `Gone` |
| `crypto/` | Hashes, KDF, framed cipher, mnemonic-at-rest, share links, folder-link envelopes, owner wrap, grants, share comments |
| `_links.py` | Share and invite specs, URL finish, grant open. Re-exported specs are public |
| `_share_insights.py` | File-share settings, insights, comments: bodies, capability checks, decrypt |
| `_namespaces.py` | Sync and async namespace objects. Not subclasses of each other |
| `_ops.py` | One `Op` (request + parser) per endpoint |
| `_wire.py` | Sans-I/O requests and envelope parsing |
| `_transport.py` | httpx adapters, region probe, retry policy |
| `_upload.py` / `_session.py` | Encrypt + single-shot / chunked upload |
| `ext/` | `hippius-drive`: the `hippius` extension (contract v1). `cli.py` commands and metadata, `state.py` run/credentials/output, `failure.py` the error object, `env.py` mode, contract and handoff, `keystore.py` per-drive keys and the phrase file, `trees.py` recursive transfers, `paths.py` tree walks and download targets, `revisions.py` compare-and-swap replace, `schema.py` `__hippius schema` |
| `tests/` | Mirrors the package; `tests/e2e/` is the live suite |
| `tests/vectors/` | Handshake with hcfs (`hcfs-vectors-v1.json`, not present yet); frozen v0 file-cipher fixtures (`file-v0.json`); stream v2 known answers (`file-v2.json`) |

Modules named `_foo` are private. Callers (and `ext/`) stay on the public surface. The other documented private helper is
`pick_region_async` in `_transport`; pass its URL as `server_url=`, do not
inject it as `transport=`.

### Invariants — do not break these

1. **hcfs is the oracle.** Wire bytes, crypto, path rules, and error mapping
   come from the Rust client. Do not invent a friendlier format, reword the
   ToS/rename declaration strings, or change KDF / folder-hash derivation:
   any of those orphans stored data.
2. **Public API is `__all__`, plus `hippius_drive.crypto`.** New caller-facing
   types are re-exported from the package root and added to `__all__`. Prefer
   that import path in docs and examples. Do not hide `crypto/` — generating
   and unlocking a phrase has no other public entry point.
3. **One operation, two clients.** Logic lives in `_ops` / `_upload` /
   `_session`. `Client` and `AsyncClient` differ only in whether they await.
   `tests/test_client_parity.py` is the check.
4. **The command tracks the library.** If a command needs a private helper, the
   public API is missing it (`tests/ext/test_contract.py` holds `ext/` to that rule and
   forbids a subprocess).
5. **Version lives in `hippius_drive/_version.py` only.** Hatch reads it;
   `User-Agent` is `hippius-drive/{version}`; `tests/test_package.py` checks
   the installed distribution matches. Do not also put a static version in
   `pyproject.toml`.
6. **Models are `extra="ignore"`.** The server adds fields without a version
   bump. Refusing unknown keys breaks on a deploy this repo did not make.
7. **Page on `has_more`, never on `total_count`.** The total is a maintained
   counter that can lag a write. Advance `offset` by the rows a page returned,
   never by the `limit` requested: `/browse` and `/search_files` coerce
   `limit` down to 200.
8. **Do not guess `revision_seq`.**
9. **Warnings are errors** (`filterwarnings = ["error"]` in pytest).
10. **`hippius-drive` speaks `hippius`'s contract.** Error codes come only from
   `ext/failure.py::ERRORS`; exit codes are 0, 1, 2; a handed-over token
   (`HIPPIUS_EXT_HANDOFF=1`) goes only to the two Drive hosts with `trust_env=False`.
   `hippius` may hand over no token: only leaves that reach the server may need one.
   A leaf added without a `LEAVES` entry fails the schema test; the snapshot
   `tests/ext/schema.snapshot.json` is regenerated by deleting it. The contract number
   (`CONTRACT`) and `MIN_HOST` live in `ext/env.py`; the release manifest is built from
   them, so a change there is a change to what `hippius drive install` picks.

Share comment vectors: `tests/vectors/share-comments-vectors.json` is the
console's `src/lib/files/share/insights/share-comments-vectors.json`, copied
byte-identical (the desktop replays the same file). Update it by copying, not
editing; `tests/crypto/test_comments.py` replays it.

Known-answer vectors: `tests/vectors/hcfs-vectors-v1.json` is produced by
hcfs (`HCFS_WRITE_VECTORS=1 cargo test -p hcfs-client --test export_sdk_vectors`)
and copied here byte-identical. Until that file exists, `tests/test_vectors.py`
skips at module level. Schema and pinned interim values:
[tests/vectors/README.md](tests/vectors/README.md). If the exporter lands with
different field names, fix the replay in the same PR that commits the file.

### Style

- Formatter/linter: ruff (line length 100, Google docstrings). Types: ty,
  `error-on-warning`.
- Small functions, few positional args (ruff pylint cap is 5; click command
  parameters in `ext/cli.py` are exempt). No relative imports.
- Comments explain invariants and tradeoffs, not what the code already says.
- Behaviour changes need tests next to the change. Do not weaken the coverage
  floor to land a branch; add the test in the same commit.
- New dependencies: pin exact versions (`==`), then `uv run pip-audit`.
  GitHub Actions: pin to SHA with a version comment;
  `persist-credentials: false` on checkout.

### What not to do

- Do not add v1-excluded features (two-way sync, recovery, admin, S3-gateway) unless
  the task explicitly is that work.
- Do not SS58-encode a key and call it `account_ss58`.
- Do not log phrases, tokens, or folder keys in tests beyond the already-public
  BIP-39 fixtures (`abandon`…`art` and friends).
- Do not treat a 200 from `delete_many` / `rename` as "every entry succeeded".
- Do not "fix" desktop NFD ids by hashing NFC and hoping — look the row up.
- Do not rewrite tests to match a behaviour change that is actually a bug.
