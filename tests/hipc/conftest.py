"""Fixtures for ``hipc-drive``: a private home, one enrolled drive, a runner."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner, Result

from hippius_drive import _config
from hippius_drive.crypto import hashes, kdf
from hippius_drive.hipc import keystore
from hippius_drive.hipc.cli import main
from hippius_drive.hipc.failure import forget_secrets

BASE = "https://example.test"
MASTER = " ".join(["abandon"] * 23 + ["art"])
SS58 = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"
LABEL = "default"
FOLDER = kdf.folder_hash(LABEL)
TOKEN = "tok-abcdef-123456"

# Every variable the command reads, unset, so the shell running the tests cannot leak in.
_CLEARED = (
    "CI",
    "AI_AGENT",
    "HIPC_HANDOFF",
    "HIPC_CONTRACT",
    "HIPC_VERSION",
    "HIPC_PROFILE",
    "HIPPIUS_TOKEN",
    "HIPPIUS_TOKEN_ORIGIN",
    "HIPPIUS_SERVER_URL",
    "HIPPIUS_ACCOUNT_SS58",
    "HIPPIUS_PASSWORD",
    "HIPPIUS_MNEMONIC_FILE",
    "HIPPIUS_FOLDER_LABEL",
)

FILE_JSON: dict[str, Any] = {
    "path_hash": list(hashes.path_hash("a.bin")),
    "salted_hash": [7] * 32,
    "size_bytes": 1024,
    "revision_seq": 1,
    "revision_id": [9] * 32,
    "encrypted_path": [],
    "file_name": "a.bin",
    "relative_path": "a.bin",
    "created_at": 1,
    "updated_at": 2,
}


def file_json(path: str, **extra: Any) -> dict[str, Any]:
    """A listing row for ``path``."""
    return {
        **FILE_JSON,
        "path_hash": list(hashes.path_hash(path)),
        "file_name": path.rsplit("/", 1)[-1],
        "relative_path": path,
        **extra,
    }


@pytest.fixture(autouse=True)
def _isolated(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[None]:
    """No real config file, no backoff waits, no secrets carried between tests."""
    monkeypatch.setattr(_config, "CONFIG_PATH", tmp_path / "no-config.toml")
    monkeypatch.setattr("hippius_drive._transport._jittered", lambda _delay: 0.0)
    forget_secrets()
    yield
    forget_secrets()


@pytest.fixture
def home(tmp_path: Path) -> Path:
    path = tmp_path / "home"
    path.mkdir(mode=0o700)
    return path


@pytest.fixture
def env(home: Path) -> dict[str, str | None]:
    """A standalone run: token and server from the environment, one drive enrolled."""
    values: dict[str, str | None] = dict.fromkeys(_CLEARED)
    values.update(
        {
            "HOME": str(home),
            "USERPROFILE": str(home),
            "HIPPIUS_TOKEN": TOKEN,
            "HIPPIUS_SERVER_URL": BASE,
        }
    )
    return values


@pytest.fixture
def enrolled(env: dict[str, str | None]) -> Path:
    """Enroll the drive ``default`` of the test account; returns its key file."""
    return enroll(env, LABEL)


def enroll(env: dict[str, str | None], label: str) -> Path:
    root = Path(str(env["HOME"])) / ".hippius" / "drive" / (env.get("HIPC_PROFILE") or "default")
    folder = kdf.derive_folder_mnemonic(MASTER, label)
    return keystore.write(root, keystore.DriveKey(label, kdf.folder_hash(label), SS58, folder))


def invoke(args: list[str], env: dict[str, str | None], **kwargs: Any) -> Result:
    return CliRunner().invoke(main, args, env=env, catch_exceptions=False, **kwargs)


def error_of(result: Result) -> dict[str, Any]:
    """The one error object on stderr; stdout must be empty."""
    body = json.loads(result.stderr)
    assert set(body) == {"error"}
    fields = {
        "code",
        "message",
        "request_id",
        "hint",
        "retryable",
        "side_effects",
        "http_status",
        "retry_after_ms",
        "details",
    }
    assert set(body["error"]) == fields
    return body["error"]


def document_of(result: Result) -> Any:
    assert result.exit_code == 0, result.stderr
    return json.loads(result.stdout)
