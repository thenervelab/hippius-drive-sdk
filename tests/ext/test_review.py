"""Failure honesty after a write, handoff hints, argv messages, store and profile guards."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import click
import httpx
import pytest
import respx

from hippius_drive import errors
from hippius_drive.client import FileOps
from hippius_drive.ext import env as ext_env
from hippius_drive.ext import failure
from hippius_drive.ext.cli import _read_phrase
from hippius_drive.ext.state import Run
from tests.ext.conftest import (
    BASE,
    FOLDER,
    MASTER,
    SS58,
    TOKEN,
    document_of,
    error_of,
    invoke,
)

POSIX_ONLY = pytest.mark.skipif(os.name != "posix", reason="POSIX owner and mode checks")
UPLOADED = {"Success": {"upload_id": "u", "timestamp": 1, "revision_id": [2] * 32}}
OK = httpx.Response(200, json={"Success": {"status": "ok"}})


def tree(tmp_path: Path, *names: str) -> Path:
    root = tmp_path / "tree"
    root.mkdir()
    for name in names:
        (root / name).write_bytes(name.encode())
    return root


def empty_state() -> None:
    respx.get(f"{BASE}/get_state/{SS58}/{FOLDER}").mock(
        return_value=httpx.Response(200, json={"Success": {"files": [], "has_more": False}})
    )


def fail_on_call(monkeypatch: pytest.MonkeyPatch, number: int, exc: BaseException) -> None:
    """Make ``FileOps.put`` raise ``exc`` on its ``number``-th call, as a chmod-0 file would."""
    real = FileOps.put
    calls = {"n": 0}

    def put(self: FileOps, *args: Any, **kwargs: Any) -> Any:
        calls["n"] += 1
        if calls["n"] == number:
            raise exc
        return real(self, *args, **kwargs)

    monkeypatch.setattr(FileOps, "put", put)


# --- 1, 2: a failure after a write keeps the report and says partial -------------------


@pytest.mark.usefixtures("enrolled")
@pytest.mark.parametrize(
    "exc",
    [PermissionError(13, "Permission denied", "b.txt"), KeyboardInterrupt(), RuntimeError("x")],
)
@respx.mock
def test_a_local_failure_after_an_upload_is_partial_with_the_report(
    env: dict[str, str | None], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, exc: BaseException
) -> None:
    empty_state()
    respx.post(f"{BASE}/upload").mock(return_value=httpx.Response(200, json=UPLOADED))
    fail_on_call(monkeypatch, 2, exc)
    result = invoke(
        ["files", "upload", str(tree(tmp_path, "a.txt", "b.txt")), "w", "--recursive"], env
    )
    assert result.exit_code == 1
    error = error_of(result)
    assert (error["code"], error["side_effects"], error["retryable"]) == (
        "partial_failure",
        "partial",
        False,
    )
    assert [row["path"] for row in json.loads(result.stdout)["uploaded"]] == ["w/a.txt"]


@pytest.mark.usefixtures("enrolled")
def test_a_local_failure_before_any_write_keeps_exit_2(
    env: dict[str, str | None], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def unreadable(*_args: Any) -> Any:
        raise PermissionError(13, "Permission denied", "a.txt")

    monkeypatch.setattr("hippius_drive.ext.paths.list_remote", unreadable)
    result = invoke(["files", "upload", str(tree(tmp_path, "a.txt")), "w", "--recursive"], env)
    error = error_of(result)
    assert (result.exit_code, error["code"], error["side_effects"]) == (2, "usage", "none")
    assert result.stdout == ""


@pytest.mark.usefixtures("enrolled")
@pytest.mark.parametrize(
    ("exc", "code"),
    [
        (KeyboardInterrupt(), "internal"),
        (OSError(5, "Input/output error", "a.txt"), "partial_failure"),
    ],
)
@respx.mock
def test_a_failure_inside_the_only_write_may_have_landed(
    env: dict[str, str | None],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    exc: BaseException,
    code: str,
) -> None:
    empty_state()
    fail_on_call(monkeypatch, 1, exc)
    local = tree(tmp_path, "a.txt") / "a.txt"
    result = invoke(["files", "upload", str(local), "w/a.txt"], env)
    error = error_of(result)
    assert (result.exit_code, error["code"], error["side_effects"]) == (1, code, "partial")
    assert error["retryable"] is False


def test_a_local_error_with_no_file_name_does_not_say_none() -> None:
    error = run_state().error_for(OSError(28, "No space left on device"))
    assert error.message == "cannot use a local file: No space left on device"
    assert "None" not in error.message


@pytest.mark.usefixtures("enrolled")
@respx.mock
def test_an_upload_whose_only_file_raced_says_none(
    env: dict[str, str | None], tmp_path: Path
) -> None:
    empty_state()
    respx.post(f"{BASE}/upload").mock(
        return_value=httpx.Response(
            409,
            json={
                "Conflict": {
                    "error": "conflict",
                    "message": "m",
                    "current_revision_id": [5] * 32,
                    "current_revision_seq": 1,
                }
            },
        )
    )
    error = error_of(
        invoke(["files", "upload", str(tree(tmp_path, "a.txt")), "w", "--recursive"], env)
    )
    assert (error["code"], error["side_effects"]) == ("partial_failure", "none")


@pytest.mark.usefixtures("enrolled")
@respx.mock
def test_files_create_failing_after_a_batch_is_partial(
    env: dict[str, str | None], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("hippius_drive.ext.cli.MAX_FOLDER_ENTRIES_BATCH", 1)
    respx.post(f"{BASE}/register_folder_entries").mock(
        side_effect=[OK, httpx.Response(503, json={"Error": {"error": "down", "message": "m"}})]
    )
    result = invoke(["files", "create", "a", "b", "--directory"], env)
    error = error_of(result)
    assert (error["code"], error["side_effects"]) == ("partial_failure", "partial")
    assert json.loads(result.stdout) == {"created": ["a"]}


@pytest.mark.usefixtures("enrolled")
@respx.mock
def test_files_create_failing_first_keeps_its_code(env: dict[str, str | None]) -> None:
    respx.post(f"{BASE}/register_folder_entries").mock(
        return_value=httpx.Response(403, json={"Error": {"error": "forbidden", "message": "m"}})
    )
    assert error_of(invoke(["files", "create", "a", "--directory"], env))["code"] == "permission"


@pytest.mark.usefixtures("enrolled")
@respx.mock
def test_delete_many_interrupted_after_a_batch_is_partial(
    env: dict[str, str | None], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("hippius_drive.ext.cli.MAX_BATCH_DELETE", 1)
    answers = iter([httpx.Response(200, json={"Success": {"deleted": []}})])

    def answer(_request: httpx.Request) -> httpx.Response:
        for response in answers:
            return response
        raise KeyboardInterrupt

    respx.post(f"{BASE}/delete_files").mock(side_effect=answer)
    error = error_of(invoke(["files", "delete", "a", "b", "--yes"], env))
    assert (error["code"], error["side_effects"]) == ("partial_failure", "partial")
    assert error["details"]["cause"]["message"] == "the command was interrupted"


def run_state(written: int = 0) -> Run:
    return Run(flags=ext_env.Globals(), json=True, environ={}, written=written)


@pytest.mark.parametrize(
    "exc",
    [
        OSError(5, "I/O error", "x"),
        click.ClickException("bad"),
        click.UsageError("bad"),
        click.Abort(),
        RuntimeError("x"),
    ],
)
def test_after_a_write_no_failure_says_none_or_exits_2(exc: Exception) -> None:
    error = run_state(written=1).error_for(exc)
    assert error.side_effects == "partial"
    assert error.exit_code == 1
    assert error.retryable is False


def test_after_a_write_a_drive_failure_keeps_its_code() -> None:
    error = run_state(written=1).error_for(errors.ServerError("e", "m", 500))
    assert (error.code, error.side_effects) == ("internal", "partial")


def test_an_ext_error_after_a_write_is_left_as_it_is() -> None:
    error = failure.ExtError("conflict", "x")
    assert run_state(written=1).error_for(error) is error


def test_an_interrupt_with_no_prompt_open_says_so() -> None:
    assert run_state().error_for(click.Abort()).message == "the command was interrupted"


@pytest.mark.parametrize("answer", ["", "\x03"])
def test_a_phrase_prompt_closed_unanswered_is_usage(
    env: dict[str, str | None], monkeypatch: pytest.MonkeyPatch, answer: str
) -> None:
    monkeypatch.setattr("hippius_drive.ext.cli._require_terminal", lambda _run: None)
    if answer:
        monkeypatch.setattr("click.prompt", _interrupt)
    args = ["--output", "text", "key", "import", "--drive", "d", "--owner", SS58]
    result = invoke(args, env, input=answer)
    assert result.exit_code == 2
    assert "error: the prompt was not answered" in result.stderr


def _interrupt(*_args: Any, **_kwargs: Any) -> str:
    raise KeyboardInterrupt


@pytest.mark.usefixtures("enrolled")
@pytest.mark.parametrize("answer", ["", "n\n"])
def test_a_confirmation_closed_or_declined_sends_nothing(
    env: dict[str, str | None], monkeypatch: pytest.MonkeyPatch, answer: str
) -> None:
    monkeypatch.setattr("hippius_drive.ext.state.Run.can_prompt", lambda _self: True)
    result = invoke(["--output", "text", "files", "delete", "w/a.txt"], env, input=answer)
    assert result.exit_code == 2
    assert "error: the prompt to delete" in result.stderr
    assert "hint: pass `--yes` to confirm" in result.stderr


def test_an_unexpected_value_error_is_internal_not_usage() -> None:
    assert run_state().error_for(ValueError("x")).code == "internal"


@pytest.mark.usefixtures("enrolled")
def test_an_http_server_url_is_usage(env: dict[str, str | None]) -> None:
    env["HIPPIUS_SERVER_URL"] = "http://example.test"
    error = error_of(invoke(["files", "list"], env))
    assert (error["code"], error["hint"]) == (
        "usage",
        "set HIPPIUS_SERVER_URL to an https URL, or unset it",
    )


# --- 3, 9: the phrase -------------------------------------------------------------------


def test_import_refuses_a_phrase_file_on_stdin(
    env: dict[str, str | None], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("hippius_drive.ext.cli._require_terminal", lambda _run: None)
    error = error_of(
        invoke(["key", "import", "--drive", "d", "--owner", SS58, "--phrase-file", "-"], env)
    )
    assert (error["code"], "--phrase-file -" in error["message"]) == ("usage", True)


def test_both_spellings_of_the_phrase_are_scrubbed(tmp_path: Path) -> None:
    messy = "  " + MASTER.replace(" ", "   ", 3) + "  "
    path = tmp_path / "p.txt"
    path.write_text(messy)
    path.chmod(0o600)
    phrase = _read_phrase(run_state(), path)
    assert phrase == MASTER
    stripped = messy.strip()
    assert failure.scrub(f"a {stripped} b {MASTER} c") == "a <redacted> b <redacted> c"


# --- 4, 5: handoff ----------------------------------------------------------------------


def handoff(env: dict[str, str | None], **extra: str | None) -> dict[str, str | None]:
    env.update(
        {
            "HIPPIUS_EXT_HANDOFF": "1",
            "HIPPIUS_EXT_CONTRACT": "1",
            "HIPPIUS_EXT_VERSION": "0.31.0",
            "HIPPIUS_TOKEN_ORIGIN": "https://api.hippius.com",
            "HIPPIUS_SERVER_URL": None,
        }
    )
    env.update(extra)
    return env


@pytest.mark.usefixtures("enrolled")
def test_handoff_without_a_token_origin_fails_closed(env: dict[str, str | None]) -> None:
    error = error_of(invoke(["files", "list"], handoff(env, HIPPIUS_TOKEN_ORIGIN=None)))
    assert error["code"] == "auth"
    assert "named no origin" in error["message"]
    assert error["hint"] == failure.LOGIN_HINT


@pytest.mark.usefixtures("enrolled")
def test_handoff_without_a_token_asks_the_user_to_log_in(env: dict[str, str | None]) -> None:
    error = error_of(invoke(["files", "list"], handoff(env, HIPPIUS_TOKEN=None)))
    assert error["hint"] == "ask the user to run `hippius auth login --extension drive --paste`"


@pytest.mark.usefixtures("enrolled")
@respx.mock
def test_a_refused_token_under_handoff_names_the_hippius_login(
    env: dict[str, str | None], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("hippius_drive.ext.state.Run.server_url", lambda _self: BASE)
    respx.get(f"{BASE}/browse/{SS58}/{FOLDER}").mock(
        return_value=httpx.Response(401, json={"Error": {"error": "unauthorized", "message": "m"}})
    )
    error = error_of(invoke(["files", "list"], handoff(env)))
    assert (error["code"], error["hint"]) == ("auth", failure.LOGIN_HINT)


def test_a_403_hint_names_the_key_file_not_a_variable() -> None:
    error = failure.from_drive_error(errors.Forbidden("forbidden", "m", 403), wrote=False)
    assert error.hint is not None
    assert "HIPPIUS_ACCOUNT_SS58" not in error.hint
    assert "key status" in error.hint
    standalone = failure.from_drive_error(errors.Unauthorized("u", "m", 401), wrote=False)
    assert standalone.hint == "the token was refused: set HIPPIUS_TOKEN to a current token"
    assert TOKEN not in str(standalone.document())


# --- 6, 7: the store's directories and profile names ------------------------------------


@POSIX_ONLY
@pytest.mark.parametrize(("level", "mode"), [(3, 0o770), (2, 0o750), (1, 0o705)])
def test_every_store_level_is_checked(
    env: dict[str, str | None], enrolled: Path, level: int, mode: int
) -> None:
    directory = enrolled.parents[level - 1]
    directory.chmod(mode)
    try:
        error = error_of(invoke(["key", "list"], env))
        assert error["hint"] == f"run `chmod 700 {directory}`"
    finally:
        directory.chmod(0o700)


@POSIX_ONLY
def test_hippius_directory_may_be_readable_by_others(
    env: dict[str, str | None], enrolled: Path
) -> None:
    enrolled.parents[2].chmod(0o755)
    assert document_of(invoke(["key", "list"], env))["items"]


@pytest.mark.parametrize("name", ["CON", "nul", "Com1", "lpt9.txt", "aux.x", "work."])
def test_windows_reserved_profile_names_are_refused(env: dict[str, str | None], name: str) -> None:
    env["HIPPIUS_EXT_PROFILE"] = name
    assert error_of(invoke(["key", "list"], env))["code"] == "usage"


@pytest.mark.parametrize("name", ["console", "com10", "default", "a.b"])
def test_ordinary_profile_names_are_kept(env: dict[str, str | None], name: str) -> None:
    env["HIPPIUS_EXT_PROFILE"] = name
    assert invoke(["key", "list"], env).exit_code == 0


# --- 8: argv messages -------------------------------------------------------------------


def test_a_group_with_no_command_says_which(env: dict[str, str | None]) -> None:
    error = error_of(invoke(["files"], env))
    assert error["message"] == "`hippius-drive files` needs a command"
    assert error["hint"] == "run `hippius-drive files --help`"


def test_a_missing_option_is_named(env: dict[str, str | None]) -> None:
    error = error_of(invoke(["key", "delete"], env))
    assert error["message"] == "`hippius-drive key delete` needs `--drive`"


def test_a_missing_argument_is_named(env: dict[str, str | None]) -> None:
    assert (
        error_of(invoke(["files", "get"], env))["message"]
        == "`hippius-drive files get` needs `PATH`"
    )
