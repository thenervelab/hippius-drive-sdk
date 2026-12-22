"""A local HTTPS server that accepts only the X25519MLKEM768 key exchange.

Proves a client negotiates post-quantum hybrid key exchange: the handshake
completes only if the client offers X25519MLKEM768, so a finished request is the
proof. Python's ssl module (3.13) has no API to set the server's groups, so the
server runs with ``OPENSSL_CONF`` pointing at a config whose ``system_default``
section sets ``Groups = X25519MLKEM768``. The client keeps its own defaults.

Needs an interpreter linked against OpenSSL 3.5 or later, and ``cryptography``
for the throwaway certificate.

Usage::

    python pq-tls-server.py conf FILE GROUP   # write a config limited to GROUP
    OPENSSL_CONF=FILE python pq-tls-server.py serve DIR

``serve`` refuses to start unless ``OPENSSL_CONF`` names a config limited to
X25519MLKEM768. It writes ``DIR/cert.pem`` (the certificate to trust, for
``127.0.0.1``), then prints ``port N`` on stdout once it is listening. Every
request gets the JSON a Drive ``/health`` returns. Runs until killed.
"""

from __future__ import annotations

import datetime
import http.server
import ipaddress
import json
import os
import ssl
import sys
from pathlib import Path

PQ_GROUP = "X25519MLKEM768"
MIN_OPENSSL = (3, 5)
HEALTH = {"status": "healthy", "version": "pq-tls-server", "capabilities": []}


def write_openssl_conf(path: Path, group: str) -> None:
    """Write an OpenSSL config that limits every TLS context to ``group``."""
    path.write_text(
        "openssl_conf = openssl_init\n"
        "[openssl_init]\n"
        "ssl_conf = ssl_sect\n"
        "[ssl_sect]\n"
        "system_default = system_default_sect\n"
        "[system_default_sect]\n"
        f"Groups = {group}\n"
        "MinProtocol = TLSv1.3\n"
    )


def _write_cert(directory: Path) -> tuple[Path, Path]:
    from cryptography import x509  # noqa: PLC0415 - only the server needs it
    from cryptography.hazmat.primitives import hashes, serialization  # noqa: PLC0415
    from cryptography.hazmat.primitives.asymmetric import ec  # noqa: PLC0415
    from cryptography.x509.oid import NameOID  # noqa: PLC0415

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path = directory / "cert.pem"
    key_path = directory / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


class _Health(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = json.dumps(HEALTH).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        return


def _serve(directory: Path) -> None:
    if ssl.OPENSSL_VERSION_INFO < MIN_OPENSSL:
        sys.exit(f"pq-tls-server: {ssl.OPENSSL_VERSION} has no {PQ_GROUP}; needs OpenSSL 3.5+")
    cert, key = _write_cert(directory)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Health)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    print(f"port {server.server_address[1]}", flush=True)
    server.serve_forever()


def main() -> None:
    """Write a config, or serve under one."""
    match sys.argv[1:]:
        case ["conf", path, group]:
            write_openssl_conf(Path(path), group)
        case ["serve", directory]:
            conf = os.environ.get("OPENSSL_CONF", "")
            if f"Groups = {PQ_GROUP}\n" not in (Path(conf).read_text() if conf else ""):
                sys.exit(f"pq-tls-server: OPENSSL_CONF must limit Groups to {PQ_GROUP}")
            _serve(Path(directory))
        case _:
            sys.exit("usage: pq-tls-server.py conf FILE GROUP | serve DIR")


if __name__ == "__main__":
    main()
