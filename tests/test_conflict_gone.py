"""``Conflict.is_gone``: the server's answers for an upload whose base file is gone."""

from __future__ import annotations

import httpx
import pytest
import respx

from hippius_drive import errors
from hippius_drive._transport import Transport
from hippius_drive.client import Client
from hippius_drive.identity import Identity

BASE = "https://example.test"
MASTER = " ".join(["abandon"] * 23 + ["art"])
SS58 = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"


@pytest.fixture
def client() -> Client:
    identity = Identity.from_master(MASTER, "default", account_ss58=SS58)
    return Client(token="tok", identity=identity, transport=Transport(BASE, "tok"))


def conflict_response(fields: dict[str, object]) -> httpx.Response:
    return httpx.Response(409, json={"Conflict": fields})


@pytest.mark.parametrize(
    ("code", "revision", "gone"),
    [
        ("conflict", bytes(32), True),
        ("target_gone", None, True),
        ("conflict", bytes([9]) * 32, False),
        ("conflict", None, False),
    ],
)
def test_is_gone_matches_the_409_shape(code: str, revision: bytes | None, gone: bool) -> None:
    error = errors.Conflict(code, "m", 409, current_revision_id=revision)
    assert error.is_gone is gone


@respx.mock
def test_an_all_zero_revision_from_the_wire_is_a_gone_file(client: Client) -> None:
    route = respx.post(f"{BASE}/upload").mock(
        return_value=conflict_response(
            {
                "error": "conflict",
                "message": "file was deleted",
                "current_revision_id": [0] * 32,
                "current_revision_seq": 0,
            }
        )
    )
    with pytest.raises(errors.Conflict) as exc:
        client.files.put_bytes(b"x", "a.bin", base_revision_id=bytes(32), revision_seq=2)
    assert exc.value.code == "conflict"
    assert exc.value.current_revision_id == bytes(32)
    assert exc.value.current_revision_seq == 0
    assert exc.value.is_gone is True
    assert route.call_count == 1


@respx.mock
def test_a_terminal_target_gone_conflict_is_a_gone_file(client: Client) -> None:
    respx.post(f"{BASE}/upload").mock(
        return_value=conflict_response({"error": "target_gone", "message": "file was moved"})
    )
    with pytest.raises(errors.Conflict) as exc:
        client.files.put_bytes(b"x", "a.bin", base_revision_id=bytes([0] * 32), revision_seq=1)
    assert exc.value.code == "target_gone"
    assert exc.value.is_gone is True


@respx.mock
def test_a_live_revision_conflict_is_not_a_gone_file(client: Client) -> None:
    respx.post(f"{BASE}/upload").mock(
        return_value=conflict_response(
            {
                "error": "conflict",
                "message": "stale",
                "current_revision_id": [7] * 32,
                "current_revision_seq": 3,
            }
        )
    )
    with pytest.raises(errors.Conflict) as exc:
        client.files.put_bytes(b"x", "a.bin", base_revision_id=bytes(32), revision_seq=2)
    assert exc.value.is_gone is False
