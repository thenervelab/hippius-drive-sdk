#!/usr/bin/env bash
# Smoke-tests a release tarball the way a user gets it: unpacked into an empty directory,
# run with an empty environment apart from PATH and HOME, so a bundle that leans on the
# build machine's Python or site-packages fails here rather than on a user's machine.
#
# Checks, all offline:
# - `--help` exits 0 and names hipc-drive;
# - `auth login` with a public BIP-39 test phrase against https://127.0.0.1:9 (nothing
#   listens there) gets as far as the network: deriving the keys imports the login extra
#   (sr25519, coincurve and its own cffi runtime, pycryptodome's keccak), and building the
#   httpx client loads certifi's cacert.pem. A module PyInstaller left out shows up as
#   "needs the login extra" or a traceback instead of a transport error;
# - when the bundle speaks the hipc extension contract (packaging/hipc-drive.spec's ENTRY
#   is hippius_drive.hipc_cli), `__hipc metadata` prints contract 1, name drive and the
#   release version, with no network or credentials.
#
# Usage: packaging/smoke.sh <tarball> <version>
set -euo pipefail

die() {
  echo "smoke: $*" >&2
  exit 1
}

[[ $# == 2 ]] || {
  echo "usage: smoke.sh <tarball> <version>" >&2
  exit 2
}
tarball="$1"
version="$2"
root="$(cd "$(dirname "$0")/.." && pwd)"

work="$(mktemp -d "${TMPDIR:-/tmp}/hipc-drive-smoke.XXXXXX")"
trap 'rm -rf "$work"' EXIT
tar -xzf "$tarball" -C "$work"
top="$(basename "$tarball" .tar.gz)"
exe="$work/$top/hipc-drive"
[[ -x "$exe" ]] || die "$tarball has no $top/hipc-drive"

# The empty HOME also proves --help and metadata read no config or key file.
run() {
  env -i PATH=/usr/bin:/bin HOME="$work/home" "$exe" "$@"
}
mkdir -p "$work/home"

help="$(run --help)" || die "--help exited non-zero"
grep -q 'hipc-drive' <<<"$help" || die "--help does not name hipc-drive"
echo "smoke: --help ok"

# The all-"abandon" phrase is the published BIP-39 test vector; it holds no account.
phrase="abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
set +e
login_err="$(printf '%s\n' "$phrase" |
  run auth login --phrase-file - --api https://127.0.0.1:9 2>&1 >/dev/null)"
login_status=$?
set -e
if [[ $login_status == 0 ]] || grep -Eq 'login extra|Traceback' <<<"$login_err" ||
  ! grep -q 'transport_error' <<<"$login_err"; then
  printf '%s\n' "$login_err" >&2
  die "offline auth login did not reach the network (exit $login_status)"
fi
echo "smoke: offline auth login reached the network as expected"

if grep -Eq '^ENTRY = "hippius_drive\.hipc_cli:' "$root/packaging/hipc-drive.spec"; then
  meta="$(run __hipc metadata)" || die "__hipc metadata exited non-zero"
  python3 - "$version" "$meta" <<'PY' || die "__hipc metadata is not the contract document"
import json, sys
want, doc = sys.argv[1], json.loads(sys.argv[2])
assert doc["contract"] == 1, doc
assert doc["name"] == "drive", doc
assert doc["version"] == want, (doc["version"], want)
PY
  echo "smoke: __hipc metadata ok"
else
  echo "smoke: entry is not hippius_drive.hipc_cli, so __hipc metadata is not checked"
fi
