#!/usr/bin/env bash
# Smoke-tests a release tarball the way a user gets it: unpacked into an empty directory,
# run with an empty environment apart from PATH and HOME, so a bundle that leans on the
# build machine's Python or site-packages fails here rather than on a user's machine.
#
# Checks, all offline:
# - `--help` exits 0 and names hippius-drive;
# - `__hippius metadata` prints contract 1, name drive and the release version, with no
#   network or credentials;
# - `files list`, with a key file
#   written here for the public BIP-39 test phrase, against https://127.0.0.1:9 (nothing
#   listens there) passes the key store's checks and gets as far as the network, which
#   loads httpx and certifi's cacert.pem: it must fail with the `unavailable` error object;
# - with SMOKE_PQ_PYTHON set (an interpreter linked against OpenSSL 3.5+, with
#   `cryptography`), `files list` against packaging/pq-tls-server.py, which accepts only the
#   X25519MLKEM768 key exchange: the bundled OpenSSL must complete that handshake (exit 0),
#   and the same binary limited to X25519 (OPENSSL_CONF) must be refused (`unavailable`),
#   which shows the server enforces its group list. Unset, this is skipped.
#
# Usage: [SMOKE_PQ_PYTHON=python] packaging/smoke.sh <tarball> <version>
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

work="$(mktemp -d "${TMPDIR:-/tmp}/hippius-drive-smoke.XXXXXX")"
trap 'rm -rf "$work"' EXIT
tar -xzf "$tarball" -C "$work"
top="$(basename "$tarball" .tar.gz)"
exe="$work/$top/hippius-drive"
[[ -x "$exe" ]] || die "$tarball has no $top/hippius-drive"

# The empty HOME also proves --help and metadata read no config or key file.
run() {
  env -i PATH=/usr/bin:/bin HOME="$work/home" "$exe" "$@"
}
mkdir -p "$work/home"

help="$(run --help)" || die "--help exited non-zero"
grep -q 'hippius-drive' <<<"$help" || die "--help does not name hippius-drive"
echo "smoke: --help ok"

# The all-"abandon" phrase is the published BIP-39 test vector; it holds no account.
phrase="abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

grep -Eq '^ENTRY = "hippius_drive\.ext\.cli:' "$root/packaging/hippius-drive.spec" ||
  die "packaging/hippius-drive.spec does not freeze hippius_drive.ext.cli"

meta="$(run __hippius metadata)" || die "__hippius metadata exited non-zero"
python3 - "$version" "$meta" <<'PY' || die "__hippius metadata is not the contract document"
import json, sys
want, doc = sys.argv[1], json.loads(sys.argv[2])
assert doc["contract"] == 1, doc
assert doc["name"] == "drive", doc
assert doc["version"] == want, (doc["version"], want)
assert doc["min_host"], doc
PY
echo "smoke: __hippius metadata ok"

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

if [[ -z "${SMOKE_PQ_PYTHON:-}" ]]; then
  echo "smoke: SMOKE_PQ_PYTHON unset; post-quantum handshake not checked"
  exit 0
fi
pq="$work/pq"
mkdir -p "$pq"
"$SMOKE_PQ_PYTHON" "$root/packaging/pq-tls-server.py" conf "$pq/pq.cnf" X25519MLKEM768
OPENSSL_CONF="$pq/pq.cnf" "$SMOKE_PQ_PYTHON" "$root/packaging/pq-tls-server.py" serve "$pq" \
  >"$pq/port" 2>"$pq/server.log" &
server=$!
trap 'kill "$server" 2>/dev/null || true; rm -rf "$work"' EXIT
# Up to 60 s: on a fresh macos-15 runner the server took about 30 s to start (the first
# import of `cryptography`).
for _ in $(seq 1 600); do
  [[ -s "$pq/port" ]] && break
  kill -0 "$server" 2>/dev/null || { cat "$pq/server.log" >&2; die "the X25519MLKEM768-only server did not start"; }
  sleep 0.1
done
port="$(awk '/^port /{print $2}' "$pq/port")"
[[ -n "$port" ]] || { cat "$pq/server.log" >&2; die "the X25519MLKEM768-only server printed no port"; }
pq_list() {
  env -i PATH=/usr/bin:/bin HOME="$work/home" HIPPIUS_TOKEN=smoke "$@" \
    SSL_CERT_FILE="$pq/cert.pem" HIPPIUS_SERVER_URL="https://127.0.0.1:$port" \
    "$exe" files list --json 2>&1 >/dev/null
}
# The server answers with a /health body, which reads as an empty listing: exit 0.
set +e
pq_err="$(pq_list)"
pq_status=$?
set -e
if [[ $pq_status != 0 ]]; then
  printf '%s\n' "$pq_err" >&2
  die "files list did not complete an X25519MLKEM768-only TLS handshake (exit $pq_status)"
fi
echo "smoke: X25519MLKEM768-only TLS handshake ok"

# Negative control: the same binary limited to X25519 must be refused. Otherwise the
# server is not enforcing its group list (its OPENSSL_CONF was ignored) and the check
# above proves nothing.
"$SMOKE_PQ_PYTHON" "$root/packaging/pq-tls-server.py" conf "$pq/x25519.cnf" X25519
set +e
x_err="$(pq_list OPENSSL_CONF="$pq/x25519.cnf")"
x_status=$?
set -e
if [[ $x_status != 1 ]] || ! grep -q '"code": "unavailable"' <<<"$x_err"; then
  printf '%s\n' "$x_err" >&2
  die "an X25519-only client was not refused (exit $x_status): the server does not enforce X25519MLKEM768"
fi
echo "smoke: X25519-only client refused, as it must be"
