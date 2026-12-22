"""The SDK's TLS client negotiates post-quantum hybrid key exchange (X25519MLKEM768).

httpx uses the interpreter's ``ssl`` module, so this is a property of the OpenSSL
the interpreter links: 3.5 and later offer X25519MLKEM768 by default. The server
(``packaging/pq-tls-server.py``) accepts that group and nothing else, so a
completed request is the proof. A client limited to X25519 must be refused, or
the server is not restricting anything and the first test proves nothing.

Skips when the local OpenSSL is older than 3.5. The release workflow refuses to
freeze such an interpreter, and ``packaging/smoke.sh`` runs the same handshake
against the frozen binary.
"""

import os
import queue
import ssl
import subprocess
import sys
import textwrap
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import IO

import pytest

from hippius_drive.client import AsyncClient, Client
from hippius_drive.identity import Identity

SERVER = Path(__file__).parent.parent / "packaging" / "pq-tls-server.py"
MASTER = " ".join(["abandon"] * 23 + ["art"])
SS58 = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"
STARTUP_SECONDS = 90

pytestmark = [
    pytest.mark.pq,
    pytest.mark.skipif(
        ssl.OPENSSL_VERSION_INFO < (3, 5),
        reason=f"{ssl.OPENSSL_VERSION} has no X25519MLKEM768 (needs OpenSSL 3.5 or later)",
    ),
]


def _conf(tmp: Path, group: str) -> Path:
    path = tmp / f"openssl-{group}.cnf"
    subprocess.run(  # noqa: S603 - our own script, fixed arguments
        [sys.executable, str(SERVER), "conf", str(path), group], check=True
    )
    return path


@pytest.fixture
def pq_server(tmp_path: Path) -> Iterator[tuple[str, Path]]:
    """Start the X25519MLKEM768-only server; yield its URL and the cert to trust."""
    conf = _conf(tmp_path, "X25519MLKEM768")
    env = {"OPENSSL_CONF": str(conf), "PATH": "", "SYSTEMROOT": _systemroot()}
    proc = subprocess.Popen(  # noqa: S603
        [sys.executable, str(SERVER), "serve", str(tmp_path)],
        env=env,
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert proc.stdout is not None
        line = _read_line(proc.stdout, STARTUP_SECONDS)
        assert line.startswith("port "), f"server did not start: {line!r}"
        yield f"https://127.0.0.1:{line.split()[1]}", tmp_path / "cert.pem"
    finally:
        proc.kill()
        proc.wait(timeout=STARTUP_SECONDS)
        if proc.stdout is not None:
            proc.stdout.close()


def _read_line(stream: IO[str], seconds: float) -> str:
    """Read one line, or return "" after ``seconds`` (a pipe has no portable timeout)."""
    lines: queue.Queue[str] = queue.Queue()
    threading.Thread(target=lambda: lines.put(stream.readline()), daemon=True).start()
    try:
        return lines.get(timeout=seconds)
    except queue.Empty:
        return ""


def _systemroot() -> str:
    # Windows cannot start Python, or seed its RNG, without SYSTEMROOT.
    return os.environ.get("SYSTEMROOT", "")


def _identity() -> Identity:
    return Identity.from_master(MASTER, "default", account_ss58=SS58)


def test_the_sdk_client_completes_a_hybrid_only_handshake(
    pq_server: tuple[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    url, cert = pq_server
    monkeypatch.setenv("SSL_CERT_FILE", str(cert))
    with Client(token="tok", identity=_identity(), server_url=url) as client:
        assert client.health().version == "pq-tls-server"


@pytest.mark.anyio
async def test_the_async_client_completes_a_hybrid_only_handshake(
    pq_server: tuple[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    url, cert = pq_server
    monkeypatch.setenv("SSL_CERT_FILE", str(cert))
    async with AsyncClient(token="tok", identity=_identity(), server_url=url) as client:
        assert (await client.health()).version == "pq-tls-server"


def test_a_client_offering_only_x25519_is_refused(
    pq_server: tuple[str, Path], tmp_path: Path
) -> None:
    # A separate process: OPENSSL_CONF is read once, when OpenSSL initialises.
    url, cert = pq_server
    client_conf = _conf(tmp_path, "X25519")
    script = textwrap.dedent(
        f"""
        from hippius_drive import errors
        from hippius_drive.client import Client
        from hippius_drive.identity import Identity
        identity = Identity.from_master({MASTER!r}, "default", account_ss58={SS58!r})
        try:
            with Client(token="tok", identity=identity, server_url={url!r}) as client:
                client.health()
        except errors.TransportError as exc:
            print("refused:", exc.message)
        else:
            print("connected")
        """
    )
    env = {
        "OPENSSL_CONF": str(client_conf),
        "SSL_CERT_FILE": str(cert),
        "PATH": "",
        "SYSTEMROOT": _systemroot(),
    }
    done = subprocess.run(  # noqa: S603
        [sys.executable, "-c", script],
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=True,
    )
    assert done.stdout.startswith("refused:"), done.stdout + done.stderr
