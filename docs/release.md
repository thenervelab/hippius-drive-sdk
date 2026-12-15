# Release artifacts

A `v*` tag runs `.github/workflows/release.yml`, which publishes two things:

1. **PyPI** (`verify`, `publish`): the sdist and wheel of `hippius-drive`. `publish`
   waits for `binaries`, so a version whose frozen build fails never reaches PyPI.
2. **GitHub release** (`binaries`, `sign`, `github-release`): the frozen `hipc-drive`
   binary, which the Homebrew formula `thenervelab/tap/hipc-drive` installs. It is the
   `drive` extension of [hippius](https://github.com/thenervelab/hippius-cli), and it also
   runs on its own. Only a final release tag (`vX.Y.Z`) builds binaries; a PEP 440
   pre-release tag (`v1.2.0rc1`) publishes to PyPI alone.

## Release checklist

1. **`hippius` first.** `hipc-drive` refuses a `hippius` older than `MIN_HIPC` in
   `hippius_drive/hipc/env.py` (`extension_incompatible`). Push the `v*` tag only after
   that `hippius` release is published, with its Homebrew formula
   `thenervelab/tap/hippius`, so the `thenervelab/tap/hipc-drive` formula never depends
   on a `hippius` that does not exist. `MIN_HIPC` is 0.29.0, the first release of the
   host CLI named `hippius` (up to 0.28.0 it was `hipc`, and no `hipc` alias remains).
2. `hippius_drive/_version.py` and the `CHANGELOG.md` section say the new version.
3. The `ci` check on `main` is green, the conformance kit included.
4. Draft the GitHub release notes in `docs/release-notes-<version>.md`.
5. **Never re-run `v0.3.0`.** It was tagged at `efbda2f`, before the rename (`MIN_HIPC`
   0.21.0), and both of its release runs failed. This code releases as 0.3.1, once
   `hippius` 0.29.0 and the `thenervelab/tap/hippius` formula exist.

## Assets on the GitHub release

| Asset | What it is |
|---|---|
| `hipc-drive-<version>-x86_64-unknown-linux-gnu.tar.gz` | Linux x86_64, glibc 2.35 or later |
| `hipc-drive-<version>-aarch64-unknown-linux-gnu.tar.gz` | Linux arm64, glibc 2.35 or later |
| `hipc-drive-<version>-aarch64-apple-darwin.tar.gz` | macOS, Apple silicon |
| `SHA256SUMS` | `sha256sum` lines for the three tarballs |
| `SHA256SUMS.sigstore.json` | cosign keyless signature bundle for `SHA256SUMS` |

Target names are the Rust target triples hippius's own assets use. The Linux targets are
`-gnu`, not hippius's `-musl`: a PyInstaller bundle carries CPython and the native wheels
(cryptography, pynacl, argon2-cffi, blake3, pydantic-core), which link glibc. The
bundle holds the runtime dependencies only: `hipc-drive` never signs in with an access
key, so the `login` extra (coincurve, sr25519, pycryptodome) is not in it.

There is no Intel macOS build: cryptography 50 and argon2-cffi-bindings 26 publish no
x86_64 macOS wheel. The build installs with `--no-build-package` for both, so a target
without their wheel fails instead of compiling them from source.

Each tarball holds one directory:

```text
hipc-drive-<version>-<target>/
  hipc-drive      # the executable
  _internal/      # CPython, the SDK and its dependencies
  LICENSE
```

`hipc-drive` loads `_internal/` from beside its resolved path. The two must stay
together; a symlink to `hipc-drive` works, a copy of the executable alone does not.

## How it is built

`packaging/hipc-drive.spec` is a PyInstaller one-directory build (PyInstaller pinned in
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
`hipc-drive --help`, `hipc-drive __hipc metadata` (contract 1, name `drive`, the
release version), and an offline `files list` against `https://127.0.0.1:9` with a key
file written as `key import` writes it (which loads httpx, certifi's CA bundle and the
key store's checks, then must fail with `transport_error`), all in an empty
environment.

To build locally:

```sh
uv sync --frozen --no-default-groups --group freeze
uv run --no-sync pyinstaller --noconfirm --clean packaging/hipc-drive.spec
packaging/package.sh dist/hipc-drive 0.3.1 x86_64-unknown-linux-gnu release
packaging/smoke.sh release/hipc-drive-0.3.1-x86_64-unknown-linux-gnu.tar.gz 0.3.1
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

## How the Homebrew formula consumes them

This repository does not push to the tap. hippius-cli owns formula generation, as it
does for `hippius`: it reads this release's `SHA256SUMS`, and writes
`Formula/hipc-drive.rb` in `thenervelab/homebrew-tap` with one `url` and `sha256` per
target from it. The formula's shape:

```ruby
class HipcDrive < Formula
  desc "Hippius Drive files for the hippius CLI, encrypted and signed on this machine"
  homepage "https://github.com/thenervelab/hippius-drive-sdk"
  license "MIT"
  depends_on "thenervelab/tap/hippius"

  on_macos do
    # No Intel macOS tarball: an Intel Mac gets an install-time error, not a broken binary.
    depends_on arch: :arm64
    url "https://github.com/thenervelab/hippius-drive-sdk/releases/download/vX.Y.Z/hipc-drive-X.Y.Z-aarch64-apple-darwin.tar.gz"
    sha256 "<its line in SHA256SUMS>"
  end
  # on_linux: on_arm aarch64-unknown-linux-gnu, on_intel x86_64-unknown-linux-gnu

  def install
    # Homebrew unpacks into the tarball's single top directory.
    libexec.install "hipc-drive", "_internal"
    bin.install_symlink libexec/"hipc-drive"
  end

  test do
    system bin/"hipc-drive", "--help"
  end
end
```

`bin/hipc-drive` is a symlink into `libexec`, where `_internal/` sits beside the real
executable. hippius finds the extension at `$(brew --prefix)/bin/hipc-drive`.

## The conformance kit in CI

hippius-cli owns hippius's extension conformance kit (`extensions/conformance/` in
[hippius-cli](https://github.com/thenervelab/hippius-cli)); this repository runs it. The
`conformance` job in `.github/workflows/ci.yml` checks out hippius-cli at the commit in
`HIPPIUS_CLI_REF`, installs the runtime dependencies only (as the frozen binary), and runs
`check.py .venv/bin/hipc-drive` on Linux and macOS. The `ci` check fails when it does.

`HIPPIUS_CLI_REF` is a full commit SHA, never a branch or tag name, so a change to the kit
reaches this repository only through a reviewed bump. To bump it:

1. Pick the ref. Once a `hippius` release holds the kit, use the commit of the release tag
   that matches `MIN_HIPC` in `hippius_drive/hipc/env.py` (the oldest `hippius` this extension
   supports); until then, a commit of hippius-cli's `main`:

   ```sh
   gh api repos/thenervelab/hippius-cli/commits/v0.29.0 --jq .sha   # a release tag
   gh api repos/thenervelab/hippius-cli/commits/main --jq .sha      # main
   ```

2. Run that kit locally against the entry point:

   ```sh
   git -C ../hippius-cli fetch origin && git -C ../hippius-cli checkout <sha>
   uv sync --frozen --no-default-groups
   python3 ../hippius-cli/extensions/conformance/check.py .venv/bin/hipc-drive
   ```

3. Replace the SHA in `HIPPIUS_CLI_REF` (and the comment beside it naming the branch or
   tag and date) in one commit, with any fix the new kit asks for.
