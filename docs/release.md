# Release artifacts

A `v*` tag runs `.github/workflows/release.yml`, which publishes two things:

1. **PyPI** (`verify`, `publish`): the sdist and wheel of `hippius-drive`, unchanged.
2. **GitHub release** (`binaries`, `sign`, `github-release`): the frozen `hipc-drive`
   binary, which the Homebrew formula `thenervelab/tap/hipc-drive` installs. It is the
   `drive` extension of [hipc](https://github.com/thenervelab/hippius-cli), and it also
   runs on its own.

## Assets on the GitHub release

| Asset | What it is |
|---|---|
| `hipc-drive-<version>-x86_64-unknown-linux-gnu.tar.gz` | Linux x86_64, glibc 2.35 or later |
| `hipc-drive-<version>-aarch64-unknown-linux-gnu.tar.gz` | Linux arm64, glibc 2.35 or later |
| `hipc-drive-<version>-aarch64-apple-darwin.tar.gz` | macOS, Apple silicon |
| `hipc-drive-<version>-x86_64-apple-darwin.tar.gz` | macOS, Intel |
| `SHA256SUMS` | `sha256sum` lines for the four tarballs |
| `SHA256SUMS.sigstore.json` | cosign keyless signature bundle for `SHA256SUMS` |

Target names are the Rust target triples hipc's own assets use. The Linux targets are
`-gnu`, not hipc's `-musl`: a PyInstaller bundle carries CPython and the native wheels
(cryptography, pynacl, argon2-cffi, blake3, pydantic-core, and the `login` extra's
coincurve, sr25519, pycryptodome), which link glibc.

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

Each target builds on its own architecture (PyInstaller does not cross-compile):
`ubuntu-22.04`, `ubuntu-22.04-arm`, `macos-15`, `macos-15-intel`, with python.org
CPython 3.13. Linux builds on Ubuntu 22.04 so the bundle needs at most glibc 2.35;
`packaging/glibc-floor.sh` fails the build if any bundled library needs newer.
`packaging/package.sh` writes the tarball reproducibly (sorted members, owner 0:0, the
commit's time). `packaging/smoke.sh` unpacks it into an empty directory and runs
`hipc-drive --help`, and `hipc-drive __hipc metadata` once the entry point speaks the
extension contract, in an empty environment.

To build locally:

```sh
uv sync --frozen --no-default-groups --group freeze --extra login
uv run --no-sync pyinstaller --noconfirm --clean packaging/hipc-drive.spec
packaging/package.sh dist/hipc-drive 0.2.0 x86_64-unknown-linux-gnu release
packaging/smoke.sh release/hipc-drive-0.2.0-x86_64-unknown-linux-gnu.tar.gz 0.2.0
```

## Verifying a download

```sh
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity https://github.com/thenervelab/hippius-drive-sdk/.github/workflows/release.yml@refs/tags/vX.Y.Z \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
shasum -a 256 -c --ignore-missing SHA256SUMS
```

## How the Homebrew formula consumes them

This repository does not push to the tap. hippius-cli owns formula generation, as it
does for `hipc`: it reads this release's `SHA256SUMS`, and writes
`Formula/hipc-drive.rb` in `thenervelab/homebrew-tap` with one `url` and `sha256` per
target from it. The formula's shape:

```ruby
class HipcDrive < Formula
  desc "Hippius Drive extension for hipc"
  homepage "https://github.com/thenervelab/hippius-drive-sdk"
  license "MIT"
  depends_on "thenervelab/tap/hipc"

  on_macos do
    on_arm do
      url "https://github.com/thenervelab/hippius-drive-sdk/releases/download/vX.Y.Z/hipc-drive-X.Y.Z-aarch64-apple-darwin.tar.gz"
      sha256 "<its line in SHA256SUMS>"
    end
    # on_intel: x86_64-apple-darwin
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
executable. hipc finds the extension at `$(brew --prefix)/bin/hipc-drive`.
