#!/usr/bin/env bash
# Packs the PyInstaller one-directory bundle into the release tarball
# hippius-drive-<version>-<target>.tar.gz, the same bytes from the same bundle on any run.
#
# The archive holds one top directory, hippius-drive-<version>-<target>/, with the executable
# `hippius-drive`, its `_internal/` directory and LICENSE. The executable finds `_internal/`
# beside its resolved path, so the two must stay together: `hippius drive install` unpacks
# the whole directory under ~/.hippius/extensions/drive/<version>/.
#
# Members are sorted by name, owned by 0:0, dated SOURCE_DATE_EPOCH (the commit's time
# unless the caller sets it), and gzip stores no name and no time.
#
# Usage: packaging/package.sh <bundle dir> <version> <target> <out dir>
#
# GNU tar is required, as `gtar` (the macOS runner image has it) or as `tar`.
set -euo pipefail

die() {
  echo "package: $*" >&2
  exit 1
}

[[ $# == 4 ]] || {
  echo "usage: package.sh <bundle dir> <version> <target> <out dir>" >&2
  exit 2
}
bundle="$1"
version="$2"
target="$3"
out="$4"
root="$(cd "$(dirname "$0")/.." && pwd)"

[[ -x "$bundle/hippius-drive" && -d "$bundle/_internal" ]] ||
  die "$bundle is not a hippius-drive bundle (no hippius-drive executable or _internal/)"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "not a version: $version"
[[ "$target" =~ ^((x86_64|aarch64)-unknown-linux-gnu|aarch64-apple-darwin)$ ]] ||
  die "not a release target: $target"

if [[ -z "${SOURCE_DATE_EPOCH:-}" ]]; then
  SOURCE_DATE_EPOCH="$(git -C "$root" log -1 --format=%ct)"
fi
[[ "$SOURCE_DATE_EPOCH" =~ ^[0-9]+$ ]] || die "SOURCE_DATE_EPOCH is not a number of seconds"

gnutar=""
for candidate in gtar tar; do
  if "$candidate" --version 2>/dev/null | grep -q 'GNU tar'; then
    gnutar="$candidate"
    break
  fi
done
[[ -n "$gnutar" ]] || die "GNU tar is required, as gtar or tar"

name="hippius-drive-${version}-${target}"
stage="$(mktemp -d "${TMPDIR:-/tmp}/hippius-drive-package.XXXXXX")"
trap 'rm -rf "$stage"' EXIT
cp -R "$bundle" "$stage/$name"
cp "$root/LICENSE" "$stage/$name/LICENSE"
# Group and other get read (and execute where the owner has it); nothing is writable but
# by the owner, whatever umask the runner had.
chmod -R u+rw,go-w,go+rX "$stage/$name"

mkdir -p "$out"
"$gnutar" --create --format=gnu --sort=name --mtime="@$SOURCE_DATE_EPOCH" \
  --owner=0 --group=0 --numeric-owner --file=- -C "$stage" "$name" |
  gzip -9 -n >"$out/$name.tar.gz"
echo "$out/$name.tar.gz"
