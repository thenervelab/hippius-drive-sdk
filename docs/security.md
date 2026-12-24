# Security model

What this SDK protects, what it does not, and why.

This has not been independently audited. It reimplements formats defined by the
Rust client, so it inherits that design's properties rather than choosing them.

## What protects your file contents

Every file is encrypted before it leaves your machine with **XChaCha20-Poly1305**,
in 256 KiB frames. Each frame is authenticated, and the decoder verifies a
frame's tag before handing you a single byte of it — so a tampered frame, or a
download cut off inside a frame, fails rather than producing partial plaintext.

Each file gets a fresh 24-byte random base nonce; per-frame nonces derive from
it by XORing the frame index into the low 8 bytes. At 192 bits, random nonces do
not collide in practice.

The key is 32 bytes derived from your recovery phrase:

```
folder_mnemonic = BIP-39(SHA-256(master_seed[:32] || label))
key             = folder_mnemonic.to_seed("")[:32]
```

One key per folder label, derived deterministically, so any device with the
phrase reaches the same files. **The server never receives the phrase or the
key.**

### Truncation at a frame boundary

The blob format (v0, shared with the Rust client, the console, desktop and
mobile) does not authenticate its header's frame count, and no frame is marked
as the last. A blob with its trailing frames dropped and the count lowered to
match decrypts cleanly to the first part of the file.

`files.get` and `files.get_bytes` (sync and async) therefore check the blob
against the plaintext size the server reports in `X-Size-Bytes`: the frame count
must match that size before anything is decrypted, every frame must have the
length the encoder writes for it, and the total must equal the size. A mismatch
is `SizeMismatch` (a `DecryptError`), and `get` leaves no `.part` file and keeps any existing file
at the destination. This catches a blob truncated by the storage layer, a CDN,
or a partial object.

It does **not** catch a malicious or compromised Drive API that cuts the blob
and lowers the size it reports to match: the size comes from the same server as
the blob. Closing that needs a format change in which the end of the stream is
authenticated, and every client that reads these files has to read the new
format before any of them writes it. That is a cross-client change, not one
this SDK can make alone. The Rust client's crypto crate already reads such a
format (stream v2, which starts `HCFSSTR2`); no client writes it yet, and this
SDK does not read it yet.

`verify_size=False` (in `hippius-drive`, `files download --allow-size-mismatch`)
turns the check off, for a file whose recorded size is known
to be wrong (the size is the uploader's declaration; the server does not tie it
to the plaintext). With it off, a cut-short blob is accepted again. A download
without an `X-Size-Bytes` header, or one that is negative (`InvalidResponse`), is
not checked. File-share and folder-share downloads (`shares.open`,
`folder_shares.get`) are **not checked**: their blob routes send no size header.

## Transport

The SDK's TLS is your interpreter's OpenSSL. OpenSSL 3.5 and newer offer the
post-quantum hybrid key exchange `X25519MLKEM768` by default, and the Hippius
edge accepts it. An interpreter linked to an older OpenSSL agrees on a classical
key exchange and says nothing: the connection works, but a recording of it could
be decrypted by a future quantum computer. Check yours with:

```
python -c "import ssl; print(ssl.OPENSSL_VERSION)"
```

The released `hippius-drive` binary bundles OpenSSL 3.5 or newer; the release
build fails otherwise. This covers the connection to the server's edge, not what
happens behind it, and a proxy that intercepts TLS decides the key exchange of
your leg itself.

## What the server can see

Encryption hides file *contents*. It does not hide everything, and the gap is
larger than people usually assume.

| The server sees | Why |
|---|---|
| **Plaintext file paths and names** | Sent as `relative_path` and `file_name` so `browse` and `search` work server-side |
| Exact plaintext size of every file | `size_bytes` drives the quota gate and the summaries |
| Upload and modification times | Row metadata |
| Number of files, their revisions, and every change | Ordinary storage bookkeeping |
| `path_hash` = `BLAKE3(path)` | The file's identifier |
| `salted_hash` = `BLAKE3(account_address ‖ plaintext)` | Lets a client tell whether content changed without the nonce |
| Which client family uploaded | The `source` field, for analytics |

Two consequences worth being explicit about:

**Paths are not secret.** `encrypted_path` is also sent, but the plaintext path
travels beside it because the server has to index it. If a filename would
disclose something — a person's name, a diagnosis, a company being acquired —
encryption does not cover you. Use opaque names for anything sensitive.

**`path_hash` is unsalted.** It is a plain BLAKE3 of the path, identical across
all accounts, so anyone holding one can confirm a *guessed* path. `salted_hash`
is salted with the account address, so content fingerprints cannot be correlated
across accounts — but within one account, two files with identical contents are
visibly identical.

Traffic analysis is not addressed: file sizes and timing are visible to anyone
watching the connection, TLS notwithstanding.

## Your recovery phrase

The phrase is the whole security boundary.

- **Anyone who has it can decrypt every file** that account has ever stored,
  including files written before the phrase leaked.
- **Losing it loses the data.** There is no recovery path; nobody can reset it.
- **It cannot be rotated.** Deriving new keys orphans everything already
  encrypted under the old ones. There is no re-encryption flow in v1.

That last point means the phrase has no forward secrecy: a phrase compromised
today exposes everything stored in the past as well as the future.

### At rest

One format is implemented here, the console's sealed blob:

| | KDF | Cipher |
|---|---|---|
| Sealed blob (console) | Argon2id, 128 MiB, t=3, p=1 | XChaCha20-Poly1305, account address as AAD |

It derives from a password you choose, so **that password is what stands
between an attacker with the blob and your files**. A blob written with weaker
parameters still opens, since the parameters travel with it — this SDK reads
what it is given rather than assuming. The parameters are also under an
attacker's control if the blob is, so the opener caps them and rejects
anything larger instead of hanging: Argon2id at 256 MiB, 16 passes and 8 lanes,
and only `argon2id`. The desktop app's `enc_mnemonic.json` (PBKDF2, AES-256-GCM)
is not read or written by this SDK since 0.4.0.

The sealed blob binds the account address as associated data, so a server
swapping one account's blob for another's fails the tag check instead of
silently installing the wrong seed.

## Authentication and authorisation

Your API token authenticates you; the server resolves it to an account address
and refuses any request naming a different one. The token is a bearer
credential — anyone holding it can act as you.

Uploads carry an Ed25519 signature, but over a narrower scope than it looks:

```
"I here by declare that the file with hash {ciphertext_hash} that i am
uploading is in par with the ToS of the provider"
```

It covers **the ciphertext hash only** — not the size, paths, or revision
fields. Those are metadata the server accepts on trust once the token matches.
Integrity of file content is enforced by the server recomputing BLAKE3 over the
blob it received.

The signing key is not bound to your account: the server reads `signing_key` out
of the manifest and verifies the signature against it. Account binding comes
entirely from the bearer token. A practical consequence is that the recovery
phrase and the account are independent — useful for testing, and the reason the
interop suite can generate a throwaway phrase per run.

## A note on key reuse

The Ed25519 signing seed and the XChaCha20-Poly1305 key are **the same 32
bytes**. Ed25519 consumes only a seed and the AEAD is a separate primitive, so
this does not break either, and it is what the Rust client does — compatibility
requires matching it.

It is still not a pattern to copy into new designs. Separate keys for separate
purposes costs nothing and removes a class of cross-protocol argument you would
otherwise have to make carefully.

## Share links

A file-share URL is a decryption key for that one copy. The server stores the
ciphertext and the encrypted filename. The `#k=` fragment, or the password that
unwraps a `#p=` fragment, is what opens it. Anyone who receives the URL can
read the file until the share is revoked or it expires. Revocation stops new
downloads; it does not reach a copy someone already saved.

A folder-share link carries a random link secret (`#s=`, or `#sp=` wrapped
under a password), not the drive key. At mint time the SDK seals the drive's
file key under a key derived from that secret and the server stores the
result. Opening the link proves the secret to the server and gets the sealed
key back, so whoever opens it holds the drive's file key, the key to every
file in the drive; the token only limits which paths the server will serve.
Revoking the link deletes the sealed key, so a link nobody opened before it was
revoked yields nothing. Older `#k=` / `#p=` folder links carry the key itself
and keep working; the server no longer mints them.

Treat both URLs as secrets. Do not put them in logs, tickets, or shell history
you share.

File-share comments and the names viewers post them under are encrypted under
a key derived from the link's key (HKDF-SHA256, AES-256-GCM, the token in the
AAD), the same format the console uses. The server stores the ciphertext and
cannot read it. It does see when each comment was posted, the video moment it
points at, which comment a reply answers, whether it is anonymous, and the
reaction counts. Anyone holding the link can read every comment on it.
Mentions are sealed inside the comment, so the server does not learn who
was tagged.

A named comment also sends a viewer id: an HMAC-SHA256 of the link's token
under a 32-byte secret the poster keeps (the caller of `post_comment` holds it). The server stores a per-link pseudonym of it, so
your named comments on one link count as one viewer in the owner's insights,
and ids on two links cannot be joined without the secret. The name is sent
twice, both times encrypted: inside the comment, and on its own for the
owner's viewer list.

## Shared drives

Joining a drive gives the member that drive's file key, sealed into the
member's grant. A `#k=` invite carries the key in its fragment, so anyone who
ever held the URL holds the key, and revoking the invite does not take it back.
A `#i=` invite carries a link secret instead: the server releases the key,
sealed under that secret, only to a signed-in account that could still accept
the invite. The member can decrypt the files
in the drive. The owner's master recovery phrase stays with the owner. A member
token cannot register or unregister the folder, and a reader cannot upload.

Paths and content fingerprints are salted with the owner's account address, so
a member's uploads land in the owner's namespace. The owner pays for those
bytes. Losing the owner's phrase loses the drive, including files members wrote.
Removing a member stops their future requests; it does not rotate the file key,
so a member who copied the phrase can still decrypt ciphertext they kept.

## Reporting a vulnerability

Please report privately rather than opening a public issue: use GitHub's
[security advisory](https://github.com/thenervelab/hippius-drive-sdk/security/advisories/new)
form on this repository.
