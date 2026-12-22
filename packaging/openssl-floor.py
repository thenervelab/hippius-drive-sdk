"""Refuse an interpreter whose OpenSSL cannot negotiate X25519MLKEM768.

The frozen ``hippius-drive`` bundles the OpenSSL of the interpreter PyInstaller
runs under, and httpx gets its TLS from it. OpenSSL 3.5 is the first that offers
the post-quantum hybrid X25519MLKEM768 by default; an older one would ship a
binary whose key exchange a future quantum computer could break retroactively.

Usage: python packaging/openssl-floor.py [MAJOR.MINOR]   (default 3.5)
"""

import ssl
import sys

DEFAULT_FLOOR = "3.5"


def main() -> None:
    """Print the interpreter's OpenSSL and exit 1 when it is below the floor."""
    floor = tuple(int(part) for part in (sys.argv[1:] or [DEFAULT_FLOOR])[0].split("."))
    have = ssl.OPENSSL_VERSION_INFO[: len(floor)]
    print(f"{sys.executable}: Python {sys.version.split()[0]}, {ssl.OPENSSL_VERSION}")
    if have < floor:
        wanted = ".".join(map(str, floor))
        sys.exit(f"::error::{ssl.OPENSSL_VERSION} is older than OpenSSL {wanted}")


if __name__ == "__main__":
    main()
