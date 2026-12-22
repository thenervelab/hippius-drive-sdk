"""Downloads are held to the plaintext size the server reports (``X-Size-Bytes``).

A storage node, CDN, or partial object that serves only the first frames of a
blob, with ``chunk_count`` lowered to match, used to come back as a shorter file
and a success. These run the S1 proof of concept through the client.
"""

from pathlib import Path

import httpx
import pytest
import respx

from hippius_drive import errors
from hippius_drive._transport import AsyncTransport, Transport
from hippius_drive.client import AsyncClient, Client
from hippius_drive.crypto import file_cipher
from hippius_drive.identity import Identity
from tests.crypto.file_vectors import pattern
from tests.crypto.test_file_truncation import truncate

BASE = "https://example.test"
MASTER = " ".join(["abandon"] * 23 + ["art"])
SS58 = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"
FOLDER = "37a8eec1ce19687d"
SIZE = 3 * file_cipher.CHUNK_SIZE + 100
PLAINTEXT = pattern(SIZE)


@pytest.fixture
def identity() -> Identity:
    return Identity.from_master(MASTER, "default", account_ss58=SS58)


@pytest.fixture
def client(identity: Identity) -> Client:
    return Client(token="tok", identity=identity, transport=Transport(BASE, "tok"))


def serve(identity: Identity, *, keep: int | None, size: str | None) -> str:
    """Mock the download route with the whole blob, or its first ``keep`` frames."""
    blob = file_cipher.encrypt_bytes(PLAINTEXT, identity.encryption_key)
    if keep is not None:
        blob = truncate(blob, keep)
    headers = {"X-Revision-Seq": "1"}
    if size is not None:
        headers["X-Size-Bytes"] = size
    file_id = "ab" * 32
    respx.get(f"{BASE}/download/{SS58}/{FOLDER}/{file_id}").mock(
        return_value=httpx.Response(200, content=blob, headers=headers)
    )
    return file_id


@respx.mock
@pytest.mark.parametrize("keep", [1, 3])
def test_get_refuses_a_short_body_and_leaves_nothing_behind(
    client: Client, identity: Identity, tmp_path: Path, keep: int
) -> None:
    file_id = serve(identity, keep=keep, size=str(SIZE))
    dest = tmp_path / "a.bin"
    with pytest.raises(errors.SizeMismatch, match="chunk_count"):
        client.files.get(file_id, dest)
    assert not dest.exists()
    assert not dest.with_name("a.bin.part").exists()


@respx.mock
def test_get_keeps_an_existing_file_when_the_body_is_short(
    client: Client, identity: Identity, tmp_path: Path
) -> None:
    file_id = serve(identity, keep=1, size=str(SIZE))
    dest = tmp_path / "a.bin"
    dest.write_bytes(b"previous")
    with pytest.raises(errors.DecryptError):
        client.files.get(file_id, dest)
    assert dest.read_bytes() == b"previous"
    assert not dest.with_name("a.bin.part").exists()


@respx.mock
def test_get_bytes_refuses_a_short_body(client: Client, identity: Identity) -> None:
    file_id = serve(identity, keep=2, size=str(SIZE))
    with pytest.raises(errors.DecryptError, match="chunk_count"):
        client.files.get_bytes(file_id)


@respx.mock
def test_without_x_size_bytes_the_download_still_works(
    client: Client, identity: Identity, tmp_path: Path
) -> None:
    file_id = serve(identity, keep=None, size=None)
    dest = tmp_path / "a.bin"
    info = client.files.get(file_id, dest)
    assert dest.read_bytes() == PLAINTEXT
    assert info.size_bytes == 0
    assert client.files.get_bytes(file_id) == PLAINTEXT


@respx.mock
def test_a_whole_body_matching_x_size_bytes_downloads(
    client: Client, identity: Identity, tmp_path: Path
) -> None:
    file_id = serve(identity, keep=None, size=str(SIZE))
    assert client.files.get(file_id, tmp_path / "a.bin").size_bytes == SIZE
    assert (tmp_path / "a.bin").read_bytes() == PLAINTEXT


@respx.mock
def test_a_wrong_declared_size_is_refused_by_default(client: Client, identity: Identity) -> None:
    file_id = serve(identity, keep=None, size=str(SIZE + 1))
    with pytest.raises(errors.DecryptError, match="frame 3 is"):
        client.files.get_bytes(file_id)


@respx.mock
def test_verify_size_false_is_the_escape_hatch(
    client: Client, identity: Identity, tmp_path: Path
) -> None:
    # For a row whose size_bytes is known to be wrong. It also lets a cut-short
    # blob through, which is exactly why it is not the default.
    file_id = serve(identity, keep=None, size=str(SIZE + 1))
    assert client.files.get_bytes(file_id, verify_size=False) == PLAINTEXT
    info = client.files.get(file_id, tmp_path / "a.bin", verify_size=False)
    assert info.size_bytes == SIZE + 1
    assert (tmp_path / "a.bin").read_bytes() == PLAINTEXT


@respx.mock
@pytest.mark.anyio
async def test_async_get_refuses_a_short_body_and_leaves_nothing_behind(
    identity: Identity, tmp_path: Path
) -> None:
    file_id = serve(identity, keep=1, size=str(SIZE))
    dest = tmp_path / "a.bin"
    async with AsyncClient(
        token="tok", identity=identity, transport=AsyncTransport(BASE, "tok")
    ) as client:
        with pytest.raises(errors.DecryptError, match="chunk_count"):
            await client.files.get(file_id, dest)
        with pytest.raises(errors.DecryptError, match="chunk_count"):
            await client.files.get_bytes(file_id)
    assert not dest.exists()
    assert not dest.with_name("a.bin.part").exists()


@respx.mock
@pytest.mark.anyio
async def test_async_without_x_size_bytes_and_with_the_escape_hatch(
    identity: Identity, tmp_path: Path
) -> None:
    file_id = serve(identity, keep=None, size=None)
    async with AsyncClient(
        token="tok", identity=identity, transport=AsyncTransport(BASE, "tok")
    ) as client:
        assert await client.files.get_bytes(file_id) == PLAINTEXT
        await client.files.get(file_id, tmp_path / "a.bin")
        assert (tmp_path / "a.bin").read_bytes() == PLAINTEXT
    with respx.mock:
        file_id = serve(identity, keep=None, size=str(SIZE + 1))
        async with AsyncClient(
            token="tok", identity=identity, transport=AsyncTransport(BASE, "tok")
        ) as client:
            assert await client.files.get_bytes(file_id, verify_size=False) == PLAINTEXT
            await client.files.get(file_id, tmp_path / "b.bin", verify_size=False)
    assert (tmp_path / "b.bin").read_bytes() == PLAINTEXT


@respx.mock
@pytest.mark.anyio
async def test_async_a_wrong_last_frame_is_refused(identity: Identity, tmp_path: Path) -> None:
    file_id = serve(identity, keep=None, size=str(SIZE - 1))
    dest = tmp_path / "a.bin"
    async with AsyncClient(
        token="tok", identity=identity, transport=AsyncTransport(BASE, "tok")
    ) as client:
        with pytest.raises(errors.SizeMismatch, match="frame 3 is"):
            await client.files.get(file_id, dest)
        with pytest.raises(errors.SizeMismatch, match="frame 3 is"):
            await client.files.get_bytes(file_id)
    assert not dest.exists()
    assert not dest.with_name("a.bin.part").exists()


@respx.mock
def test_a_negative_x_size_bytes_is_an_invalid_response(
    client: Client, identity: Identity, tmp_path: Path
) -> None:
    file_id = serve(identity, keep=None, size="-5")
    with pytest.raises(errors.InvalidResponse, match="negative"):
        client.files.get(file_id, tmp_path / "a.bin")
    with pytest.raises(errors.InvalidResponse, match="negative"):
        client.files.get_bytes(file_id)
    assert not (tmp_path / "a.bin").exists()
    assert not (tmp_path / "a.bin.part").exists()


@respx.mock
@pytest.mark.anyio
async def test_async_a_negative_x_size_bytes_is_an_invalid_response(
    identity: Identity, tmp_path: Path
) -> None:
    file_id = serve(identity, keep=None, size="-5")
    async with AsyncClient(
        token="tok", identity=identity, transport=AsyncTransport(BASE, "tok")
    ) as client:
        with pytest.raises(errors.InvalidResponse, match="negative"):
            await client.files.get(file_id, tmp_path / "a.bin")
        with pytest.raises(errors.InvalidResponse, match="negative"):
            await client.files.get_bytes(file_id)
    assert not (tmp_path / "a.bin.part").exists()
