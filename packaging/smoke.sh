#!/usr/bin/env bash
# Smoke-tests a release tarball the way a user gets it: unpacked into an empty directory,
# run with an empty environment apart from PATH and HOME, so a bundle that leans on the
# build machine's Python or site-packages fails here rather than on a user's machine.
#
# Checks, all offline:
# - `--help` exits 0 and names hipc-drive;
# - for the hipc extension entry (packaging/hipc-drive.spec's ENTRY is
#   hippius_drive.hipc.cli): `__hipc metadata` prints contract 1, name drive and the
#   release version, with no network or credentials; and `files list`, with a key file
#   written here for the public BIP-39 test phrase, against https://127.0.0.1:9 (nothing
#   listens there) passes the key store's checks and gets as far as the network, which
#   loads httpx and certifi's cacert.pem: it must fail with the `unavailable` error object;
# - for the older hippius-drive entry: `auth login` with that phrase against the same
#   port gets as far as the network: deriving the keys imports the login extra
#   (sr25519, coincurve and its own cffi runtime, pycryptodome's keccak). A module
#   PyInstaller left out shows up as "needs the login extra" or a traceback instead.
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

if grep -Eq '^ENTRY = "hippius_drive\.hipc\.cli:' "$root/packaging/hipc-drive.spec"; then
  meta="$(run __hipc metadata)" || die "__hipc metadata exited non-zero"
  python3 - "$version" "$meta" <<'PY' || die "__hipc metadata is not the contract document"
import json, sys
want, doc = sys.argv[1], json.loads(sys.argv[2])
assert doc["contract"] == 1, doc
assert doc["name"] == "drive", doc
assert doc["version"] == want, (doc["version"], want)
PY
  echo "smoke: __hipc metadata ok"

  # A key file as `key import` writes it: 0600 in a 0700 store, named by the folder hash.
  python3 - "$work/home" "$phrase" <<'PY' || die "cannot write the smoke key file"
import hashlib, json, os, sys
home, phrase = sys.argv[1], sys.argv[2]
label = "default"
folder = hashlib.sha256(label.encode()).hexdigest()[:16]
store = os.path.join(home, ".hippius", "drive", "default")
os.makedirs(store, mode=0o700)
for level in (os.path.dirname(os.path.dirname(store)), os.path.dirname(store), store):
    os.chmod(level, 0o700)
path = os.path.join(store, folder + ".key")
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, "w") as out:
    json.dump({"label": label, "folder_hash": folder,
               "account_ss58": "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY",
               "folder_mnemonic": phrase}, out)
PY
  set +e
  list_err="$(env -i PATH=/usr/bin:/bin HOME="$work/home" HIPPIUS_TOKEN=smoke \
    HIPPIUS_SERVER_URL=https://127.0.0.1:9 "$exe" files list --json 2>&1 >/dev/null)"
  list_status=$?
  set -e
  if [[ $list_status != 1 ]] || ! grep -q '"code": "unavailable"' <<<"$list_err"; then
    printf '%s\n' "$list_err" >&2
    die "offline files list did not reach the network (exit $list_status)"
  fi
  echo "smoke: offline files list reached the network as expected"
else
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
fi
