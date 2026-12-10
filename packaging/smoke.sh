#!/usr/bin/env bash
# Smoke-tests a release tarball the way a user gets it: unpacked into an empty directory,
# run with an empty environment apart from PATH and HOME, so a bundle that leans on the
# build machine's Python or site-packages fails here rather than on a user's machine.
#
# Checks: `--help` exits 0 and names hipc-drive; when the bundle speaks the hipc extension
# contract (packaging/hipc-drive.spec's ENTRY is hippius_drive.hipc_cli), `__hipc metadata`
# prints contract 1, name drive and the release version, with no network or credentials.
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
