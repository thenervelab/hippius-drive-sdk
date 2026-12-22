# Release artifacts

A `v*` tag runs `.github/workflows/release.yml`, which publishes two things:

1. **PyPI** (`verify`, `publish`): the sdist and wheel of `hippius-drive`. `publish`
   waits for `binaries`, so a version whose frozen build fails never reaches PyPI.
   Trusted publishing needs a one-time owner action on PyPI before the first upload: add
   a pending publisher for the project `hippius-drive` with owner `thenervelab`,
   repository `hippius-drive-sdk`, workflow `release.yml` and environment `pypi`. Until
   that exists, `publish` fails and the package is not on PyPI; the GitHub release does
   not depend on it.
2. **GitHub release** (`binaries`, `sign`, `github-release`): the frozen `hippius-drive`
   binary, which `hippius drive install` downloads, verifies and unpacks. It is the
   `drive` extension of [hippius](https://github.com/thenervelab/hippius-cli), and it also
   runs on its own. Only a final release tag (`vX.Y.Z`) builds binaries; a PEP 440
   pre-release tag (`v1.2.0rc1`) publishes to PyPI alone.

## Release checklist

1. **Versions are independent.** `hippius` knows only the contract number; this release
   declares the oldest `hippius` it runs under as `MIN_HOST` in `hippius_drive/ext/env.py`
   (0.31.0, the first `hippius` that installs and dispatches to `hippius-drive`). A drive
   release never needs a `hippius` release unless it raises `MIN_HOST` or the contract;
   then the `hippius` release goes first.
2. `hippius_drive/_version.py` and the `CHANGELOG.md` section say the new version.
3. The `ci` check on `main` is green, the conformance kit included.
4. Draft the GitHub release notes in `docs/release-notes-<version>.md`.
5. **Never re-run `v0.3.0`.** It was tagged at `efbda2f`, before the renames, and both of
   its release runs failed. 0.3.1 was never tagged; 0.4.0 is the first release of the
   extension.

## Assets on the GitHub release

| Asset | What it is |
|---|---|
| `hippius-drive-<version>-x86_64-unknown-linux-gnu.tar.gz` | Linux x86_64, glibc 2.35 or later |
| `hippius-drive-<version>-aarch64-unknown-linux-gnu.tar.gz` | Linux arm64, glibc 2.35 or later |
| `hippius-drive-<version>-aarch64-apple-darwin.tar.gz` | macOS, Apple silicon |
| `hippius-drive-manifest.json` | `{"name":"drive","version":"X.Y.Z","contract":1,"min_host":"0.31.0"}`, which `hippius drive install` reads to pick a compatible release |
| `SHA256SUMS` | `sha256sum` lines for the three tarballs and the manifest |
| `SHA256SUMS.sigstore.json` | cosign keyless signature bundle for `SHA256SUMS` |

Target names are the Rust target triples hippius's own assets use. The Linux targets are
`-gnu`, not hippius's `-musl`: a PyInstaller bundle carries CPython and the native wheels
(cryptography, pynacl, argon2-cffi, blake3, pydantic-core), which link glibc. The
bundle holds the runtime dependencies only: `hippius-drive` never signs in with an access
key, so the `login` extra (coincurve, sr25519, pycryptodome) is not in it.

There is no Intel macOS build: cryptography 50 and argon2-cffi-bindings 26 publish no
x86_64 macOS wheel. The build installs with `--no-build-package` for both, so a target
without their wheel fails instead of compiling them from source.

Each tarball holds one directory:

```text
hippius-drive-<version>-<target>/
  hippius-drive      # the executable
  _internal/      # CPython, the SDK and its dependencies
  LICENSE
```

`hippius-drive` loads `_internal/` from beside its resolved path. The two must stay
together; a symlink to `hippius-drive` works, a copy of the executable alone does not.

## How it is built

`packaging/hippius-drive.spec` is a PyInstaller one-directory build (PyInstaller pinned in
the `freeze` dependency group). One directory rather than one file, because a onefile
binary unpacks itself to a temporary directory on every start. The spec's `ENTRY` line
names the console entry point the binary runs; it is the only line to change when the
entry point moves.

Each target builds on its own architecture (PyInstaller does not cross-compile).
Linux builds on `ubuntu-24.04` and `ubuntu-24.04-arm` runners inside a digest-pinned
`ubuntu:22.04` container, with uv-managed CPython 3.13, so the bundle needs at most
glibc 2.35; `packaging/glibc-floor.sh` fails the build if any bundled library needs
newer. macOS builds on `macos-15` with python.org CPython 3.13.
`packaging/package.sh` writes the tarball reproducibly (sorted members, owner 0:0, the
commit's time). `packaging/smoke.sh` unpacks it into an empty directory and runs
`hippius-drive --help`, `hippius-drive __hippius metadata` (contract 1, name `drive`, the
release version), and an offline `files list` against `https://127.0.0.1:9` with a key
file written as `key import` writes it (which loads httpx, certifi's CA bundle and the
key store's checks, then must fail with `unavailable`), all in an empty
environment.

Post-quantum TLS: the binary gets its TLS from the OpenSSL PyInstaller bundles with
the build interpreter, and OpenSSL 3.5 is the first to offer the hybrid
X25519MLKEM768 key exchange by default. Right after Install,
`packaging/openssl-floor.py 3.5` prints the interpreter's OpenSSL and fails the build
below 3.5. The smoke test then starts `packaging/pq-tls-server.py`, a local HTTPS
server that accepts X25519MLKEM768 and no other group (on the build interpreter, via
`SMOKE_PQ_PYTHON`), and the frozen binary's `files list` must complete the handshake
with it (`SSL_CERT_FILE` trusts its throwaway certificate). `tests/test_pq_tls.py`
(marker `pq`) checks the same for the library, and that a client offering only X25519
is refused; it skips below OpenSSL 3.5. If the floor fails, pin a CPython build that
bundles OpenSSL 3.5 or later rather than lowering it.

release.yml runs only on a tag, so `.github/workflows/release-build.yml` repeats its
install, floor, freeze, package and smoke steps without the upload: on a pull request
that changes the release workflow, `packaging/`, `pyproject.toml` or `uv.lock` (x86_64
Linux only), every Monday, and by hand (`gh workflow run release-build.yml`, every
target). It is not a required check: a path-filtered required check would stay pending
on every other pull request. Ordinary CI prints each test leg's OpenSSL and requires 3.5
on the py3.13 Linux and macOS legs, where `tests/test_pq_tls.py` then runs.

`verify` writes `hippius-drive-manifest.json` from `_version.py`,
`CONTRACT` and `MIN_HOST` (`hippius_drive.ext.cli.manifest_json`) and checks its version
against the tag; `sign` lists it in `SHA256SUMS`.

To build locally:

```sh
uv sync --frozen --no-default-groups --group freeze
uv run --no-sync python packaging/openssl-floor.py 3.5
uv run --no-sync pyinstaller --noconfirm --clean packaging/hippius-drive.spec
packaging/package.sh dist/hippius-drive 0.4.0 x86_64-unknown-linux-gnu release
SMOKE_PQ_PYTHON=.venv/bin/python \
  packaging/smoke.sh release/hippius-drive-0.4.0-x86_64-unknown-linux-gnu.tar.gz 0.4.0
```

## When `github-release` fails part-way

`gh release create` makes the release as a draft, uploads the assets, then publishes
it. If the job fails before publishing, delete the draft release (not the tag), then
re-run the failed jobs. Against a release that already exists, the job uploads only the
missing assets, skips one whose SHA-256 digest already matches, and fails on one that
differs rather than replace it: delete that asset by hand if replacing it is intended.

## Verifying a download

```sh
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity https://github.com/thenervelab/hippius-drive-sdk/.github/workflows/release.yml@refs/tags/vX.Y.Z \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
shasum -a 256 -c --ignore-missing SHA256SUMS
```

## How `hippius drive install` consumes them

This repository publishes; hippius-cli installs. `hippius drive install` reads
`hippius-drive-manifest.json` of the newest releases, takes the newest whose `contract`
equals its own and whose `min_host` it meets, verifies `SHA256SUMS` with cosign against
the signer above, checks the tarball's line, and unpacks the tarball's top directory
under `~/.hippius/extensions/drive/<version>/`, pointing `current` at it. There is no
Homebrew formula for the extension.

## The conformance kit in CI

hippius-cli owns hippius's extension conformance kit (`extensions/conformance/` in
[hippius-cli](https://github.com/thenervelab/hippius-cli)); this repository runs it. The
`conformance` job in `.github/workflows/ci.yml` checks out hippius-cli at the commit in
`HIPPIUS_CLI_REF`, installs the runtime dependencies only (as the frozen binary), and runs
`check.py .venv/bin/hippius-drive` on Linux and macOS. The `ci` check fails when it does.

`HIPPIUS_CLI_REF` is a full commit SHA, never a branch or tag name, so a change to the kit
reaches this repository only through a reviewed bump. To bump it:

1. Pick the ref. Once a `hippius` release holds the kit, use the commit of the release tag
   that matches `MIN_HOST` in `hippius_drive/ext/env.py` (the oldest `hippius` this extension
   supports); until then, a commit of hippius-cli's `main`:

   ```sh
   gh api repos/thenervelab/hippius-cli/commits/v0.31.0 --jq .sha   # a release tag
   gh api repos/thenervelab/hippius-cli/commits/main --jq .sha      # main
   ```

2. Run that kit locally against the entry point:

   ```sh
   git -C ../hippius-cli fetch origin && git -C ../hippius-cli checkout <sha>
   uv sync --frozen --no-default-groups
   python3 ../hippius-cli/extensions/conformance/check.py .venv/bin/hippius-drive
   ```

3. Replace the SHA in `HIPPIUS_CLI_REF` (and the comment beside it naming the branch or
   tag and date) in one commit, with any fix the new kit asks for.
