"""``hippius`` dispatches: with or without a token (amendment A), global flags re-emitted (B)."""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.ext.conftest import (
    LABEL,
    MASTER,
    SS58,
    TOKEN,
    document_of,
    enroll,
    error_of,
    invoke,
)

LOGIN = "ask the user to run `hippius auth login --extension drive --paste`"


def handed(env: dict[str, str | None], *, token: bool) -> dict[str, str | None]:
    """The environment ``hippius`` 0.31.0 sets; with no slot token it sets no token variable."""
    env.update(
        {
            "HIPPIUS_EXT_HANDOFF": "1",
            "HIPPIUS_EXT_CONTRACT": "1",
            "HIPPIUS_EXT_VERSION": "0.31.0",
            "HIPPIUS_EXT_PROFILE": "default",
            "HIPPIUS_SERVER_URL": None,
            "HIPPIUS_TOKEN": TOKEN if token else None,
            "HIPPIUS_TOKEN_ORIGIN": "https://api.hippius.com" if token else None,
        }
    )
    return env


def local_file(tmp_path: Path) -> str:
    path = tmp_path / "local.bin"
    path.write_bytes(b"x")
    return str(path)


# Every leaf in a form that needs no server: a dry run, or a key command.
def tokenless(tmp_path: Path) -> list[list[str]]:
    return [
        ["key", "list"],
        ["key", "status"],
        ["key", "delete", "--drive", LABEL, "--dry-run"],
        ["files", "list", "--dry-run"],
        ["files", "get", "a.bin", "--dry-run"],
        ["files", "search", "report", "--dry-run"],
        ["files", "upload", local_file(tmp_path), "a.bin", "--dry-run"],
        ["files", "download", "a.bin", str(tmp_path / "out"), "--dry-run"],
        ["files", "move", "a.bin", "b.bin", "--dry-run"],
        ["files", "delete", "a.bin", "--dry-run"],
        ["files", "create", "docs", "--directory", "--dry-run"],
    ]


# The same leaves for real: each needs the token.
def networked(tmp_path: Path) -> list[list[str]]:
    return [
        ["files", "list"],
        ["files", "get", "a.bin"],
        ["files", "search", "report"],
        ["files", "upload", local_file(tmp_path), "a.bin"],
        ["files", "upload", local_file(tmp_path), "a.bin", "--overwrite", "--yes"],
        ["files", "download", "a.bin", str(tmp_path / "out")],
        ["files", "move", "a.bin", "b.bin"],
        ["files", "delete", "a.bin", "--yes"],
        ["files", "create", "docs", "--directory"],
    ]


# --- amendment A: no token handed over -------------------------------------------------


@pytest.mark.usefixtures("enrolled")
def test_leaves_that_need_no_token_run_without_one(
    env: dict[str, str | None], tmp_path: Path
) -> None:
    env = handed(env, token=False)
    for args in tokenless(tmp_path):
        document_of(invoke(args, env))
    for args in (["--help"], ["files", "list", "--help"], ["key", "import", "--help"]):
        assert invoke(args, env).exit_code == 0
    for args in (["__hippius", "metadata"], ["__hippius", "schema"]):
        document_of(invoke(args, env))
    document_of(invoke(["key", "delete", "--drive", LABEL, "--yes"], env))
    assert document_of(invoke(["key", "list"], env)) == {"items": [], "next_page_token": None}


@pytest.mark.usefixtures("enrolled")
def test_leaves_that_need_a_token_ask_for_a_sign_in(
    env: dict[str, str | None], tmp_path: Path
) -> None:
    env = handed(env, token=False)
    for args in networked(tmp_path):
        result = invoke(args, env)
        assert result.exit_code == 1, args
        error = error_of(result)
        assert (error["code"], error["hint"]) == ("auth", LOGIN), args
        assert error["side_effects"] == "none"
        assert result.stdout == ""


@pytest.mark.parametrize("variable", ["HIPPIUS_TOKEN", "HIPPIUS_TOKEN_ORIGIN"])
def test_an_empty_handed_token_is_no_token(env: dict[str, str | None], variable: str) -> None:
    """hippius may set the variables empty rather than unset; the message is still "no token"."""
    env = handed(env, token=False)
    env[variable] = ""
    error = error_of(invoke(["files", "list"], env))
    assert (error["code"], error["message"]) == ("auth", "hippius handed over no token")


def test_key_import_runs_without_a_token(
    env: dict[str, str | None], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("hippius_drive.ext.cli._require_terminal", lambda _run: None)
    env = handed(env, token=False)
    phrase = tmp_path / "phrase.txt"
    phrase.write_text(MASTER + "\n")
    phrase.chmod(0o600)
    base = ["key", "import", "--drive", LABEL, "--owner", SS58]
    assert document_of(invoke([*base, "--dry-run"], env))["dry_run"] is True
    doc = document_of(invoke([*base, "--phrase-file", str(phrase)], env))
    assert doc["imported"][0]["account_ss58"] == SS58


@pytest.mark.usefixtures("enrolled")
@pytest.mark.parametrize(
    ("token", "origin", "present"),
    [
        (TOKEN, "https://api.hippius.com", True),
        (None, None, False),
        ("", "", False),
        (TOKEN, None, False),
        (TOKEN, "https://staging.example", False),
    ],
)
def test_key_status_says_whether_a_usable_token_was_handed_over(
    env: dict[str, str | None], token: str | None, origin: str | None, present: bool
) -> None:
    env = handed(env, token=False)
    env.update({"HIPPIUS_TOKEN": token, "HIPPIUS_TOKEN_ORIGIN": origin})
    doc = document_of(invoke(["key", "status"], env))
    assert (doc["handoff"], doc["token_present"], doc["key_present"]) == (True, present, True)
    assert TOKEN not in str(doc)


def test_key_import_has_owner_and_no_account_flag(env: dict[str, str | None]) -> None:
    """hippius owns `--account` as a global flag, so the owner is `--owner`."""
    shown = invoke(["key", "import", "--help"], env).stdout
    assert "--owner SS58" in shown
    assert "--account" not in shown
    result = invoke(["key", "import", "--drive", LABEL, "--account", SS58], env)
    assert result.exit_code == 2
    assert error_of(result)["code"] == "usage"


# --- amendment B: hippius's global flags, after the program name or after the leaf words ----


@pytest.mark.usefixtures("enrolled")
@pytest.mark.parametrize(
    "where", ["before", "after"], ids=["after-program-name", "after-leaf-words"]
)
def test_every_reemitted_flag_works_in_both_places(
    env: dict[str, str | None], tmp_path: Path, where: str
) -> None:
    env = handed(env, token=False)
    flags = ["--output", "json", "--yes", "--dry-run", "--no-input", "--quiet", "--debug"]
    for args in tokenless(tmp_path):
        leaf = [word for word in args if word != "--dry-run"]
        line = [*flags, *leaf] if where == "before" else [*leaf, *flags]
        result = invoke(line, env)
        assert result.exit_code == 0, (line, result.stderr)
        assert result.stderr == ""
        document_of(result)


@pytest.mark.usefixtures("enrolled")
@pytest.mark.parametrize(
    "line",
    [
        ["--output", "text", "files", "list", "--dry-run"],
        ["files", "list", "--dry-run", "--output", "text"],
        ["--output=text", "files", "list", "--dry-run"],
    ],
)
def test_text_output_is_honoured_in_both_places(
    env: dict[str, str | None], line: list[str]
) -> None:
    result = invoke(line, handed(env, token=False))
    assert result.exit_code == 0
    assert not result.stdout.lstrip().startswith("{")


@pytest.mark.usefixtures("enrolled")
@pytest.mark.parametrize("where", ["before", "after"])
def test_no_input_and_quiet_are_accepted_by_every_leaf(
    env: dict[str, str | None], tmp_path: Path, where: str
) -> None:
    """Even where there is nothing to ask or to quieten, the flags are no-ops, not errors."""
    env = handed(env, token=False)
    extra = ["--no-input", "--quiet"]
    lines = [*tokenless(tmp_path), ["__hippius", "metadata"], ["__hippius", "schema"]]
    for args in lines:
        line = [*extra, *args] if where == "before" else [*args, *extra]
        assert invoke(line, env).exit_code == 0, line
    for args in networked(tmp_path):
        line = [*extra, *args] if where == "before" else [*args, *extra]
        assert error_of(invoke(line, env))["code"] == "auth", line


@pytest.mark.usefixtures("enrolled")
def test_yes_after_the_leaf_words_confirms(env: dict[str, str | None]) -> None:
    env = handed(env, token=True)
    without = error_of(invoke(["key", "delete", "--drive", LABEL], env))
    assert without["code"] == "confirmation_required"
    store = Path(str(env["HOME"])) / ".hippius" / "drive" / "default"
    for line in (
        ["--yes", "key", "delete", "--drive", LABEL],
        ["key", "delete", "--drive", LABEL, "--output", "json", "--yes"],
    ):
        document_of(invoke(line, env))
        assert not any(store.glob("*.key"))
        enroll(env, LABEL)
