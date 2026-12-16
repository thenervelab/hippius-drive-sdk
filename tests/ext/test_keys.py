"""``hippius-drive key ...`` and the per-drive key store."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

from hippius_drive.crypto import kdf
from hippius_drive.ext import keystore
from hippius_drive.ext.failure import ExtError
from tests.ext.conftest import LABEL, MASTER, SS58, document_of, enroll, error_of, invoke

POSIX_ONLY = pytest.mark.skipif(os.name != "posix", reason="POSIX owner and mode checks")


def store_dir(env: dict[str, str | None]) -> Path:
    return (
        Path(str(env["HOME"]))
        / ".hippius"
        / "drive"
        / (env.get("HIPPIUS_EXT_PROFILE") or "default")
    )


@pytest.fixture
def terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pretend a person is at the terminal: stdin and stderr are TTYs."""
    monkeypatch.setattr("hippius_drive.ext.cli._require_terminal", lambda _run: None)


def handed(env: dict[str, str | None], account: str) -> None:
    """A run ``hippius`` started, signed in as ``account``; no token is needed to import."""
    env.update(
        {"HIPPIUS_EXT_HANDOFF": "1", "HIPPIUS_SERVER_URL": None, "HIPPIUS_EXT_ACCOUNT": account}
    )


def phrase_file(tmp_path: Path) -> Path:
    path = tmp_path / "phrase.txt"
    path.write_text(MASTER + "\n")
    path.chmod(0o600)
    return path


# --- import -----------------------------------------------------------------------------


@pytest.mark.usefixtures("terminal")
def test_import_enrolls_each_drive_and_never_stores_the_phrase(
    env: dict[str, str | None], tmp_path: Path
) -> None:
    args = [
        "key",
        "import",
        "--phrase-file",
        str(phrase_file(tmp_path)),
        "--drive",
        "default",
        "--drive",
        "work",
    ]
    result = invoke([*args, "--owner", SS58], env)
    doc = document_of(result)
    assert [row["label"] for row in doc["imported"]] == ["default", "work"]
    assert MASTER not in result.stdout + result.stderr
    for row in doc["imported"]:
        path = Path(row["key_file"])
        assert path.name == f"{kdf.folder_hash(row['label'])}.key"
        body = json.loads(path.read_text())
        assert body["folder_mnemonic"] == kdf.derive_folder_mnemonic(MASTER, row["label"])
        assert body["folder_mnemonic"] not in result.stdout
        assert MASTER not in path.read_text()
        if os.name == "posix":
            assert path.stat().st_mode & 0o777 == 0o600
            assert path.parent.stat().st_mode & 0o777 == 0o700


@pytest.mark.usefixtures("terminal")
def test_import_prompts_for_the_phrase_hidden(env: dict[str, str | None]) -> None:
    handed(env, SS58)
    result = invoke(
        ["--output", "text", "key", "import", "--drive", "default"], env, input=MASTER + "\n"
    )
    assert result.exit_code == 0, result.stderr
    assert "enrolled  default" in result.stdout
    assert MASTER not in result.stdout


@pytest.mark.usefixtures("terminal")
def test_import_refuses_a_bad_phrase(env: dict[str, str | None]) -> None:
    args = ["--output", "text", "key", "import", "--drive", "d", "--owner", SS58]
    result = invoke(args, env, input="not a phrase at all\n")
    assert result.exit_code == 2
    assert "not a valid recovery phrase" in result.stderr
    assert "not a phrase at all" not in result.stderr


@pytest.mark.usefixtures("terminal")
def test_import_needs_an_account(env: dict[str, str | None]) -> None:
    error = error_of(invoke(["key", "import", "--drive", "d"], env, input=MASTER + "\n"))
    assert "--owner" in error["hint"]


@pytest.mark.usefixtures("terminal")
def test_import_ignores_the_old_account_variable(env: dict[str, str | None]) -> None:
    env["HIPPIUS_ACCOUNT_SS58"] = SS58
    error = error_of(invoke(["key", "import", "--drive", "d"], env, input=MASTER + "\n"))
    assert error["message"] == "no account is given"


@pytest.mark.usefixtures("terminal")
def test_import_takes_the_handed_account_when_owner_is_absent(
    env: dict[str, str | None], tmp_path: Path
) -> None:
    handed(env, SS58)
    args = ["key", "import", "--drive", "d", "--phrase-file", str(phrase_file(tmp_path))]
    doc = document_of(invoke(args, env))
    assert doc["imported"][0]["account_ss58"] == SS58


@pytest.mark.usefixtures("terminal")
def test_import_accepts_an_owner_equal_to_the_handed_account(
    env: dict[str, str | None], tmp_path: Path
) -> None:
    handed(env, f" {SS58} ")
    args = ["key", "import", "--drive", "d", "--owner", SS58]
    doc = document_of(invoke([*args, "--phrase-file", str(phrase_file(tmp_path))], env))
    assert doc["imported"][0]["account_ss58"] == SS58


@pytest.mark.usefixtures("terminal")
def test_import_refuses_an_owner_other_than_the_handed_account(
    env: dict[str, str | None], tmp_path: Path
) -> None:
    other = "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty"
    handed(env, SS58)
    args = ["key", "import", "--drive", "d", "--owner", other]
    result = invoke([*args, "--phrase-file", str(phrase_file(tmp_path))], env)
    error = error_of(result)
    assert (result.exit_code, error["code"]) == (2, "usage")
    assert error["message"] == f"`--owner` names {other}, but hippius is signed in as {SS58}"
    assert not store_dir(env).exists()


@pytest.mark.usefixtures("terminal")
def test_import_refuses_a_malformed_handed_account(env: dict[str, str | None]) -> None:
    handed(env, "not-an-account")
    error = error_of(invoke(["key", "import", "--drive", "d"], env, input=MASTER + "\n"))
    assert (error["code"], error["message"]) == (
        "usage",
        "HIPPIUS_EXT_ACCOUNT is not an SS58 address",
    )
    assert "HIPPIUS_EXT_ACCOUNT" in error["hint"]


@pytest.mark.usefixtures("terminal")
@pytest.mark.parametrize("stray", [SS58, "not-an-account"])
def test_the_account_variable_is_ignored_outside_a_handoff(
    env: dict[str, str | None], tmp_path: Path, stray: str
) -> None:
    other = "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty"
    env["HIPPIUS_EXT_ACCOUNT"] = stray
    args = ["key", "import", "--drive", "d", "--owner", other]
    doc = document_of(invoke([*args, "--phrase-file", str(phrase_file(tmp_path))], env))
    assert doc["imported"][0]["account_ss58"] == other
    error = error_of(invoke(["key", "import", "--drive", "e"], env, input=MASTER + "\n"))
    assert error["message"] == "no account is given"


@pytest.mark.usefixtures("terminal")
def test_import_in_json_mode_needs_a_phrase_file(env: dict[str, str | None]) -> None:
    error = error_of(
        invoke(["key", "import", "--drive", "d", "--owner", SS58], env, input=MASTER + "\n")
    )
    assert "--phrase-file" in error["hint"]


@pytest.mark.usefixtures("terminal")
def test_import_refuses_a_malformed_account(env: dict[str, str | None]) -> None:
    assert (
        error_of(invoke(["key", "import", "--drive", "d", "--owner", "x/../y"], env))["code"]
        == "usage"
    )


@pytest.mark.usefixtures("terminal", "enrolled")
def test_import_refuses_a_drive_already_enrolled(env: dict[str, str | None]) -> None:
    error = error_of(invoke(["key", "import", "--drive", LABEL, "--owner", SS58], env))
    assert "key delete --drive default --yes" in error["hint"]


@pytest.mark.usefixtures("terminal")
def test_import_refuses_an_empty_label(env: dict[str, str | None]) -> None:
    assert (
        error_of(invoke(["key", "import", "--drive", " ", "--owner", SS58], env))["code"] == "usage"
    )


@pytest.mark.usefixtures("terminal")
def test_import_dry_run_reads_no_phrase(env: dict[str, str | None]) -> None:
    doc = document_of(
        invoke(["key", "import", "--drive", "work", "--owner", SS58, "--dry-run"], env)
    )
    assert doc["plan"][0]["action"] == "import_key"
    assert doc["plan"][0]["path"].endswith(f"{kdf.folder_hash('work')}.key")
    assert not store_dir(env).exists()


def test_import_refuses_when_nobody_is_at_a_terminal(env: dict[str, str | None]) -> None:
    result = invoke(["key", "import", "--drive", "d", "--owner", SS58], env, input=MASTER + "\n")
    assert result.exit_code == 2
    error = error_of(result)
    assert error["code"] == "usage"
    assert "terminal" in error["message"]
    assert not store_dir(env).exists()


@pytest.mark.parametrize("variable", ["CI", "AI_AGENT"])
def test_import_refuses_under_automation_even_at_a_terminal(
    env: dict[str, str | None], monkeypatch: pytest.MonkeyPatch, variable: str
) -> None:
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(sys.stderr, "isatty", lambda: True, raising=False)
    env[variable] = "1"
    assert (
        error_of(invoke(["key", "import", "--drive", "d", "--owner", SS58], env))["code"] == "usage"
    )


# --- list, status, delete ---------------------------------------------------------------


def test_list_shows_every_enrolled_drive(env: dict[str, str | None]) -> None:
    assert document_of(invoke(["key", "list"], env)) == {"items": [], "next_page_token": None}
    enroll(env, "work")
    enroll(env, LABEL)
    doc = document_of(invoke(["key", "list"], env))
    assert [row["label"] for row in doc["items"]] == sorted(["work", LABEL], key=kdf.folder_hash)
    assert all("folder_mnemonic" not in row for row in doc["items"])
    text = invoke(["key", "list", "--output", "text"], env)
    assert SS58 in text.stdout


@pytest.mark.usefixtures("enrolled")
def test_status_of_the_only_drive(env: dict[str, str | None]) -> None:
    doc = document_of(invoke(["key", "status"], env))
    assert doc["label"] == LABEL
    assert doc["account_ss58"] == SS58
    assert doc["key_present"] is True
    assert doc["token_present"] is True
    assert doc["profile"] == "default"
    assert doc["handoff"] is False
    assert "unlocked" not in doc


def test_status_with_nothing_enrolled(env: dict[str, str | None]) -> None:
    env["HIPPIUS_TOKEN"] = None
    doc = document_of(invoke(["key", "status"], env))
    assert (doc["key_present"], doc["label"], doc["token_present"]) == (False, None, False)


def test_status_of_a_named_drive_that_is_not_enrolled(env: dict[str, str | None]) -> None:
    doc = document_of(invoke(["key", "status", "--drive", "work"], env))
    assert (doc["key_present"], doc["folder_hash"]) == (False, kdf.folder_hash("work"))


@pytest.mark.usefixtures("enrolled")
def test_status_with_several_drives_needs_one_named(env: dict[str, str | None]) -> None:
    enroll(env, "work")
    assert error_of(invoke(["key", "status"], env))["hint"] == "pass `--drive LABEL`"


@pytest.mark.usefixtures("enrolled")
def test_delete_needs_yes(env: dict[str, str | None], enrolled: Path) -> None:
    error = error_of(invoke(["key", "delete", "--drive", LABEL], env))
    assert error["code"] == "confirmation_required"
    assert enrolled.exists()


def test_delete_removes_the_key_file(env: dict[str, str | None], enrolled: Path) -> None:
    doc = document_of(invoke(["key", "delete", "--drive", LABEL, "--yes"], env))
    assert doc["deleted"]["label"] == LABEL
    assert not enrolled.exists()


def test_delete_dry_run_keeps_the_file(env: dict[str, str | None], enrolled: Path) -> None:
    result = invoke(["key", "delete", "--drive", LABEL, "--dry-run", "--output", "text"], env)
    assert "a real run needs --yes" in result.stdout
    assert enrolled.exists()


def test_delete_of_a_drive_not_enrolled_is_not_found(env: dict[str, str | None]) -> None:
    error = error_of(invoke(["key", "delete", "--drive", "nope", "--yes"], env))
    assert (error["code"], error["http_status"]) == ("not_found", None)


# --- the store's guards -----------------------------------------------------------------


def test_profile_comes_from_the_ext_profile(env: dict[str, str | None]) -> None:
    env["HIPPIUS_EXT_PROFILE"] = "work"
    enroll(env, LABEL)
    assert "/drive/work/" in document_of(invoke(["key", "list"], env))["items"][0][
        "key_file"
    ].replace("\\", "/")


@pytest.mark.parametrize("name", ["..", "../x", "a/b", "-x", "x" * 65])
def test_a_profile_that_could_leave_the_store_is_refused(
    env: dict[str, str | None], name: str
) -> None:
    env["HIPPIUS_EXT_PROFILE"] = name
    assert error_of(invoke(["key", "list"], env))["code"] == "usage"


def test_a_label_never_names_a_file(tmp_path: Path) -> None:
    path = keystore.key_path(tmp_path, "../../etc/passwd")
    assert path.parent == tmp_path
    assert path.name == f"{kdf.folder_hash('../../etc/passwd')}.key"


@POSIX_ONLY
def test_a_key_file_others_can_read_is_refused(env: dict[str, str | None], enrolled: Path) -> None:
    enrolled.chmod(0o644)
    error = error_of(invoke(["key", "list"], env))
    assert error["hint"] == f"run `chmod 600 {enrolled}`"


@POSIX_ONLY
def test_a_store_others_can_write_is_refused(env: dict[str, str | None], enrolled: Path) -> None:
    enrolled.parent.chmod(0o777)
    try:
        assert "chmod 700" in error_of(invoke(["key", "list"], env))["hint"]
    finally:
        enrolled.parent.chmod(0o700)


@POSIX_ONLY
def test_a_symlinked_key_file_is_refused(
    env: dict[str, str | None], enrolled: Path, tmp_path: Path
) -> None:
    real = tmp_path / "elsewhere.key"
    real.write_bytes(enrolled.read_bytes())
    real.chmod(0o600)
    enrolled.unlink()
    enrolled.symlink_to(real)
    assert error_of(invoke(["files", "list"], env))["code"] == "usage"


@POSIX_ONLY
def test_a_symlinked_store_is_refused(env: dict[str, str | None], tmp_path: Path) -> None:
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir(mode=0o700)
    root = store_dir(env)
    root.parent.mkdir(parents=True, mode=0o700)
    root.symlink_to(elsewhere)
    assert "is not a directory" in error_of(invoke(["key", "list"], env))["message"]


@POSIX_ONLY
def test_another_users_key_file_is_refused(
    env: dict[str, str | None], enrolled: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    del enrolled
    assert sys.platform != "win32"  # narrows os.geteuid for the type checker
    real = os.geteuid()
    calls = iter([real, real, real + 1])  # parent, store, then the file
    monkeypatch.setattr(keystore.os, "geteuid", lambda: next(calls, real))
    assert "another user" in error_of(invoke(["key", "list"], env))["message"]


@POSIX_ONLY
def test_another_users_store_is_refused(
    env: dict[str, str | None], enrolled: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    del enrolled
    monkeypatch.setattr(keystore.os, "geteuid", lambda: -1)
    assert "another user" in error_of(invoke(["key", "list"], env))["message"]


@pytest.mark.parametrize(
    "body",
    [
        b"\xff not utf-8",
        b"[]",
        b'{"label": "default"}',
        json.dumps(
            {"label": "x", "folder_hash": "0" * 16, "account_ss58": SS58, "folder_mnemonic": "a"}
        ).encode(),
        json.dumps(
            {
                "label": LABEL,
                "folder_hash": kdf.folder_hash(LABEL),
                "account_ss58": "bad",
                "folder_mnemonic": "a",
            }
        ).encode(),
        json.dumps(
            {
                "label": LABEL,
                "folder_hash": kdf.folder_hash(LABEL),
                "account_ss58": SS58,
                "folder_mnemonic": "a b",
            }
        ).encode(),
    ],
)
def test_a_malformed_key_file_is_refused(
    env: dict[str, str | None], enrolled: Path, body: bytes
) -> None:
    enrolled.write_bytes(body)
    error = error_of(invoke(["key", "list"], env))
    assert "malformed" in error["message"]


def test_an_oversized_key_file_is_refused(
    env: dict[str, str | None], enrolled: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(keystore, "MAX_KEY_FILE", 10)
    assert "larger than 1 MiB" in error_of(invoke(["key", "list"], env))["message"]


def test_a_key_file_that_is_a_directory_is_refused(
    env: dict[str, str | None], enrolled: Path
) -> None:
    enrolled.unlink()
    enrolled.mkdir()
    assert error_of(invoke(["key", "list"], env))["code"] == "usage"


def test_a_key_file_for_another_label_is_refused(
    env: dict[str, str | None], enrolled: Path
) -> None:
    body = json.loads(enrolled.read_text())
    body["label"] = "other"
    target = enrolled.with_name(f"{kdf.folder_hash('work')}.key")
    target.write_text(json.dumps(body))
    target.chmod(0o600)
    assert error_of(invoke(["files", "list", "--drive", "work"], env))["code"] == "usage"


def test_a_store_that_cannot_be_created_is_refused(
    env: dict[str, str | None], tmp_path: Path
) -> None:
    blocker = tmp_path / "file-home"
    blocker.write_text("x")
    with pytest.raises(ExtError, match="cannot create"):
        keystore.write(
            blocker / "drive" / "p", keystore.DriveKey(LABEL, kdf.folder_hash(LABEL), SS58, "x")
        )


@POSIX_ONLY
def test_a_store_that_cannot_be_written_is_refused(tmp_path: Path) -> None:
    root = tmp_path / "a" / "b" / "c"
    root.mkdir(parents=True, mode=0o700)
    root.parent.chmod(0o700)
    root.chmod(0o500)
    try:
        with pytest.raises(ExtError, match="cannot write"):
            keystore.write(root, keystore.DriveKey(LABEL, kdf.folder_hash(LABEL), SS58, "x"))
    finally:
        root.chmod(0o700)


def test_a_failed_write_leaves_no_temporary_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "a" / "b" / "c"

    def fail(*_args: object) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(keystore.os, "replace", fail)
    with pytest.raises(OSError, match="disk full"):
        keystore.write(root, keystore.DriveKey(LABEL, kdf.folder_hash(LABEL), SS58, "x"))
    assert list(root.iterdir()) == []


def test_an_unreadable_store_entry_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ExtError, match="cannot read"):
        keystore.read(tmp_path / "missing" / "x.key")


def test_other_files_in_the_store_are_ignored(env: dict[str, str | None], enrolled: Path) -> None:
    (enrolled.parent / "notes.txt").write_text("x")
    (enrolled.parent / "NOTHEX.key").write_text("x")
    assert len(document_of(invoke(["key", "list"], env))["items"]) == 1


def test_a_missing_key_file_open_is_usage(tmp_path: Path) -> None:
    root = tmp_path / "s"
    root.mkdir(mode=0o700)
    with pytest.raises(ExtError, match="cannot open"):
        keystore.read(root / "0000000000000000.key")
