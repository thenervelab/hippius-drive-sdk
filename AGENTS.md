# AGENTS.md

Instruction set for agents using or changing this repository. Point an agent
at this file when the task is "talk to Hippius Drive" or "change the Python
SDK". Humans: the same facts live in [README.md](README.md),
[docs/quickstart.md](docs/quickstart.md), [docs/cli.md](docs/cli.md), and
[docs/security.md](docs/security.md); this file is the operational subset.

Distribution name: `hippius-drive`, not published on PyPI: install with
`pip install "git+https://github.com/thenervelab/hippius-drive-sdk"`. Import:
`hippius_drive`. Python 3.10–3.13.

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
in with it and returns the token and that address together; the CLI is
`hippius-drive auth login --phrase-file FILE`. A 403 on
the first call almost always means token and `account_ss58` were paired from
different accounts.

`Client(token=..., identity=...)` does **not** read `HIPPIUS_TOKEN` or friends.
Those environment variables are CLI-only. Pass credentials in code, or use the
`hippius-drive` command.

### Minimal library use

```python
from pathlib import Path
from hippius_drive import Client, Identity
from hippius_drive.crypto import kdf, mnemonic_store

phrase = kdf.generate_master_mnemonic()  # 24 words; show once, store offline
mnemonic_store.save(Path("enc_mnemonic.json"), phrase, password)
# later: phrase = mnemonic_store.load(Path("enc_mnemonic.json"), password)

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
subpackage (KDF, mnemonic store/blob, hashes, file cipher) even though it is
not in `__all__` — the CLI and the quickstart both import it.

### Task map

| Want | Call |
|---|---|
| Register this folder | `client.folders.register()` — server upserts; 200 even on a second device |
| List registered folders | `client.folders.list()` |
| Delete a folder and every file in it | `client.folders.unregister()` — irreversible |
| Upload a new file | `client.files.put(path, "dir/name.ext")` |
| Upload bytes | `client.files.put_bytes(data, "dir/name.ext")` |
| Replace an existing file | `entry = client.files.lookup(path)`, then `put(..., base_revision_id=entry.revision_id, revision_seq=entry.revision_seq + 1)`; CLI `put --overwrite` |
| Create empty directories | `client.folders.make_dirs(["docs", "docs/2026"])`; CLI `mkdir` |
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
| Drive files from `hippius` / an agent | `hipc-drive files list\|get\|search\|upload\|download\|move\|delete\|create` — JSON on a pipe, one error object, exit 0/1/2 ([docs/cli.md](docs/cli.md#hipc-drive-the-hippius-extension)) |
| Enroll a drive key for `hipc-drive` | `hipc-drive key import --drive LABEL [--owner SS58]` at a terminal only (`--owner`, not `--account`: `hippius` owns that flag); writes `~/.hippius/drive/<profile>/<folder_hash>.key`, never the phrase |
| What `hippius` reads about the extension | `hipc-drive __hipc metadata` / `__hipc schema` — no network, no credentials |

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
| `InvalidRequest` | 400 |
| `InvalidResponse` | body is not something this SDK can parse |

The transport already retries connect failures, read timeouts, and 502/503/504
with capped backoff. It never retries a 4xx and never replays a body it has
already streamed. Batch delete and rename answer **200** even when individual
entries fail — inspect `errors` / `failures`.

### CLI

Installed as `hippius-drive`. Built only on the public `Client` (plus
`_config`); a test forbids new private imports. Anything the CLI can do is
reachable from the library.

Resolution order: flags, then environment, then
`~/.config/hippius-drive/config.toml`.

| Flag | Environment |
|---|---|
| `--token` | `HIPPIUS_TOKEN` |
| `--account` | `HIPPIUS_ACCOUNT_SS58` |
| `--server` | `HIPPIUS_SERVER_URL` |
| `--mnemonic-file` | `HIPPIUS_MNEMONIC_FILE` |
| `--label` | `HIPPIUS_FOLDER_LABEL` |
| — | `HIPPIUS_PASSWORD` (prompted on a TTY otherwise) |

```bash
hippius-drive auth login --phrase-file F    # access key -> token + account in config (0600)
hippius-drive init                          # prints the phrase once
hippius-drive init --phrase-file F          # import; never printed
hippius-drive whoami                        # first check on a 403
hippius-drive register
hippius-drive put report.pdf work/report.pdf
hippius-drive put -r ./reports work/reports # a tree; existing files refused (exit 3)
hippius-drive sync ./reports work/reports   # one way: new/changed only; --delete to prune
hippius-drive get work/report.pdf out.pdf   # path or 64-char file id
hippius-drive get -r work/reports ./reports
hippius-drive ls work
hippius-drive ls --all                      # includes rows with no plaintext path
hippius-drive mv work/a.pdf archive/a.pdf   # looks up the revision for you
hippius-drive rm work/a.pdf
hippius-drive share put report.pdf --name report.pdf
hippius-drive share settings TOKEN --comments on   # paid Drive plan
hippius-drive share insights TOKEN
hippius-drive share comments --url-file F         # or HIPPIUS_SHARE_URL; TOKEN alone for your own console link
hippius-drive share comment-post "text" --url-file F   # TEXT - reads stdin; #p= password only via HIPPIUS_SHARE_PASSWORD
hippius-drive share comment-post "@Ada hi" --name Grace --mention Ada --url-file F   # viewer-secret beside the mnemonic file
hippius-drive share reactions TOKEN
hippius-drive share react 🔥 TOKEN [--at-ms 98000]   # unreact EMOJI TOKEN takes it back
hippius-drive share moments TOKEN
hippius-drive share block TOKEN COMMENT_ID          # unblock TOKEN COMMENT_ID
hippius-drive share seen TOKEN                      # new views/comments start again from 0
hippius-drive folder-share put --prefix work --name Work
hippius-drive invite put --role writer --days 7
hippius-drive drives join --invite-file F   # or HIPPIUS_INVITE_URL; never the URL in argv
hippius-drive drives
hippius-drive drives leave OWNER_SS58 FOLDER_HASH
```

Replacing via CLI: `put --overwrite` (compare-and-swap on the revision it
reads; a lost race and a plain put onto an existing path both exit 3), or
explicit `--base-revision` and `--revision-seq`. Share and
invite commands print the URL once; that URL is the key. Failures print one
line and exit 1 — no traceback (exit 3 for a `put`, `put -r` or `sync` conflict). Full flag list: [docs/cli.md](docs/cli.md).

A member client's `account_ss58` is the drive **owner**. The bearer token is
the member's. Do not recompute `folder_hash` from a label the member chose;
use the hash from the invite or the membership row.

### Not in v1 — do not invent these

The two-way sync engine (three-tree state; the CLI `sync` is one-way and
stateless), recovery bindings, mnemonic-blob **server** endpoints, admin
endpoints, and S3-gateway variants are out of scope. The `crypto/` module does
implement both local mnemonic-at-rest formats (`enc_mnemonic.json` and the
console Argon2id sealed blob), plus the share-link, owner-wrap, and grant
formats the console and desktop client already use.

### Security rules for agents

- Never log, commit, or echo a recovery phrase, folder mnemonic, unlock
  password, share URL, invite URL, or grant blob. `init --mnemonic` does not
  print the phrase; keep that property. `share put` and `invite put` print the
  URL because that is the key the recipient needs.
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
uv run pytest                 # unit/property/respx; coverage floor 98%; skips e2e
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
across Ubuntu/macOS/Windows, `pip-audit`, `zizmor` on workflows, then e2e when
secrets are present. Fork PRs skip e2e. The required check is the `ci` job.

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
| `_config.py` | CLI settings: flags, then env, then config file |
| `cli.py` | Reference consumer of the public client |
| `hipc/` | `hipc-drive`: the `hippius` extension (contract v1). `cli.py` commands, `state.py` run/credentials/output, `failure.py` the error object, `env.py` mode and handoff, `keystore.py` per-drive keys, `trees.py` recursive transfers, `schema.py` `__hipc schema` |
| `tests/` | Mirrors the package; `tests/e2e/` is the live suite |
| `tests/vectors/` | Handshake with hcfs; file not present yet |

Modules named `_foo` are private. Callers (and the CLI, except `_config`) stay
on the public surface. The other documented private helper is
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
4. **CLI tracks the library.** If a command needs a private helper, the
   public API is missing it (`tests/test_cli.py::test_the_cli_only_imports_the_public_surface`;
   `tests/hipc/test_contract.py` holds `hipc/` to the same rule and forbids a subprocess).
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
10. **`hipc-drive` speaks `hippius`'s contract.** Error codes come only from
   `hipc/failure.py::ERRORS`; exit codes are 0, 1, 2; a handed-over token
   (`HIPC_HANDOFF=1`) goes only to the two Drive hosts with `trust_env=False`.
   `hippius` may hand over no token: only leaves that reach the server may need one.
   A leaf added without a `LEAVES` entry fails the schema test; the snapshot
   `tests/hipc/schema.snapshot.json` is regenerated by deleting it.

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
- Small functions, few positional args (ruff pylint cap is 5; CLI flags are
  exempt). No relative imports.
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
