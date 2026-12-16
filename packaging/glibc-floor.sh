#!/usr/bin/env bash
# Prints the newest GLIBC_x.y symbol version any ELF file in a bundle needs, which is the
# oldest glibc the bundle runs on, and fails when that is newer than the given ceiling.
# Linux only; objdump comes with binutils.
#
# Usage: packaging/glibc-floor.sh <bundle dir> <max glibc, e.g. 2.35>
set -euo pipefail

[[ $# == 2 ]] || {
  echo "usage: glibc-floor.sh <bundle dir> <max glibc>" >&2
  exit 2
}
bundle="$1"
max="$2"
command -v objdump >/dev/null || {
  echo "glibc-floor: objdump not found (install binutils)" >&2
  exit 1
}

floor="$(
  find "$bundle" -type f \( -name '*.so' -o -name '*.so.*' -o -name hippius-drive \) -print0 |
    xargs -0 objdump -T 2>/dev/null |
    grep -o 'GLIBC_[0-9][0-9.]*' | sed 's/^GLIBC_//' | sort -uV | tail -n 1 || true
)"
[[ -n "$floor" ]] || {
  echo "glibc-floor: no GLIBC symbol versions found in $bundle" >&2
  exit 1
}
echo "glibc floor: $floor (ceiling $max)"
if [[ "$(printf '%s\n%s\n' "$floor" "$max" | sort -V | tail -n 1)" != "$max" ]]; then
  echo "glibc-floor: the bundle needs glibc $floor, newer than $max" >&2
  exit 1
fi
