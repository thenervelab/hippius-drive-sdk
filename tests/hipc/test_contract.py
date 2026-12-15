"""The extension contract: output mode, the error object, handoff rules, ``__hipc``."""

from __future__ import annotations

import ast
import io
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx

from hippius_drive import __version__, _transport, errors
from hippius_drive._wire import parse_envelope
from hippius_drive.hipc import env as hipc_env
from hippius_drive.hipc import failure
from hippius_drive.hipc.cli import LEAVES, main
from hippius_drive.hipc.schema import walk
from tests.hipc.conftest import BASE, FOLDER, SS58, TOKEN, document_of, error_of, invoke

SNAPSHOT = Path(__file__).parent / "schema.snapshot.json"


# --- output mode ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("flags", "environ", "tty", "expected"),
    [
        ([], {}, True, False),
        ([], {}, False, True),
        ([], {"CI": "true"}, True, True),
        ([], {"AI_AGENT": " Claude "}, True, True),
        ([], {"AI_AGENT": " OFF "}, True, False),
        ([], {"AI_AGENT": "0"}, True, False),
        (["--output", "text"], {"CI": "1"}, False, False),
        (["--json"], {}, True, True),
        (["--output=json"], {}, True, True),
    ],
)
def test_json_mode_detection(
    flags: list[str], environ: dict[str, str], tty: bool, expected: bool
) -> None:
    class Stream(io.StringIO):
        def isatty(self) -> bool:
            return tty

    parsed, _, problem = hipc_env.split_globals(flags)
    assert problem is None
    assert hipc_env.json_mode(parsed, environ, Stream()) is expected


def test_global_flags_work_anywhere_until_double_dash() -> None:
    flags, rest, problem = hipc_env.split_globals(
        [
            "files",
            "delete",
            "a",
            "--yes",
            "--dry-run",
            "--quiet",
            "--no-input",
            "--debug",
            "--",
            "--yes",
        ]
    )
    assert problem is None
    assert (flags.yes, flags.dry_run, flags.quiet, flags.no_input, flags.debug) == (True,) * 5
    assert rest == ["files", "delete", "a", "--", "--yes"]


@pytest.mark.parametrize(
    "args", [["--json", "--output", "json"], ["--output", "yaml"], ["--output"]]
)
def test_bad_output_flags_are_usage_in_json(env: dict[str, str | None], args: list[str]) -> None:
    result = invoke([*args, "files", "list"], env)
    assert result.exit_code == 2
    assert error_of(result)["code"] == "usage"


def test_a_parse_error_is_the_json_object(env: dict[str, str | None]) -> None:
    result = invoke(["files", "list", "--bogus"], env)
    assert result.exit_code == 2
    error = error_of(result)
    assert error["code"] == "usage"
    assert error["hint"] == "run `hipc-drive files list --help`"
    assert result.stdout == ""


def test_a_parse_error_in_text_mode(env: dict[str, str | None]) -> None:
    result = invoke(["--output", "text", "nope"], env)
    assert result.exit_code == 2
    assert result.stderr.startswith("error: ")
    assert "hint: run `hipc-drive --help`" in result.stderr


def test_no_command_is_usage(env: dict[str, str | None]) -> None:
    result = invoke([], env)
    assert result.exit_code == 2
    assert error_of(result)["code"] == "usage"


def test_help_and_version_are_text_and_exit_0(env: dict[str, str | None]) -> None:
    assert "files" in invoke(["--help"], env).stdout
    assert __version__ in invoke(["-V"], env).stdout
    assert "--yes" in invoke(["files", "delete", "--help"], env).stdout


# --- error mapping ----------------------------------------------------------------------


def _drive_error(status: int, **extra: Any) -> errors.DriveError:
    try:
        parse_envelope(status, {"Error": {"error": "e", "message": "m", **extra}}, retry_after=7)
    except errors.DriveError as exc:
        return exc
    raise AssertionError("no error")  # pragma: no cover


@pytest.mark.parametrize(
    ("status", "code", "retryable"),
    [
        (400, "validation", False),
        (401, "auth", False),
        (402, "payment_required", False),
        (403, "permission", False),
        (404, "not_found", False),
        (409, "conflict", False),
        (410, "validation", False),
        (413, "validation", False),
        (429, "rate_limited", True),
        (500, "internal", True),
        (502, "unavailable", True),
        (503, "unavailable", True),
    ],
)
def test_status_maps_to_code(status: int, code: str, retryable: bool) -> None:
    error = failure.from_drive_error(_drive_error(status), wrote=False)
    assert (error.code, error.retryable, error.http_status) == (code, retryable, status)
    assert error.exit_code == 1


def test_rate_limited_carries_retry_after_ms() -> None:
    assert failure.from_drive_error(_drive_error(429), wrote=False).retry_after_ms == 7000


def test_paid_plan_and_member_limit_are_permission() -> None:
    plan = errors.PaidPlanRequired("paid_plan_required", "m", 403)
    assert failure.from_drive_error(plan, wrote=False).code == "permission"


@pytest.mark.parametrize(
    ("exc", "code"),
    [
        (errors.TransportError("ReadTimeout: slow"), "timeout"),
        (errors.TransportError("ConnectError: refused"), "unavailable"),
        (errors.DecryptError("tag"), "internal"),
        (errors.InvalidResponse("junk", 200), "internal"),
    ],
)
def test_local_failures_map_to_codes(exc: errors.DriveError, code: str) -> None:
    assert failure.from_drive_error(exc, wrote=False).code == code


def test_a_failure_after_a_write_is_partial_and_not_retryable() -> None:
    error = failure.from_drive_error(errors.TransportError("ReadTimeout: x"), wrote=True)
    assert (error.side_effects, error.retryable) == ("partial", False)


def test_quota_details_name_the_balance() -> None:
    exc = errors.QuotaExceeded("over", "m", 402, balance_cents=1, required_cents=5)
    details = failure.from_drive_error(exc, wrote=False).details
    assert details is not None
    assert (details["balance_cents"], details["required_cents"]) == (1, 5)


def test_only_codes_in_the_table_exist() -> None:
    with pytest.raises(ValueError, match="not an error code"):
        failure.HipcError("made_up", "x")
    assert {code: exit_code for code, exit_code, _, _ in failure.ERRORS}[
        "extension_incompatible"
    ] == 2
    assert set(failure.EXIT_CODES.values()) == {1, 2}


def test_secrets_and_fragments_are_scrubbed() -> None:
    failure.register_secret("super-secret-token")
    failure.register_secret("ab")
    error = failure.HipcError(
        "internal",
        "saw super-secret-token at https://console.hippius.com/s/x#k=AAAA and #sp=BBB",
        hint="ab stays",
        details={"nested": ["super-secret-token"]},
    )
    body = error.document()["error"]
    assert "super-secret-token" not in json.dumps(body)
    assert "#k=<redacted>" in body["message"] and "#sp=<redacted>" in body["message"]
    assert body["hint"] == "ab stays"


@respx.mock
@pytest.mark.usefixtures("enrolled")
def test_a_server_error_never_repeats_the_token(env: dict[str, str | None]) -> None:
    respx.get(f"{BASE}/browse/{SS58}/{FOLDER}").mock(
        return_value=httpx.Response(
            400, json={"Error": {"error": "bad", "message": f"token {TOKEN} bad"}}
        )
    )
    result = invoke(["files", "list"], env)
    assert TOKEN not in result.stderr + result.stdout
    assert error_of(result)["code"] == "validation"


@pytest.mark.usefixtures("enrolled")
def test_an_unexpected_failure_is_internal_with_a_scrubbed_debug_trace(
    env: dict[str, str | None], monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*_args: Any, **_kwargs: Any) -> None:
        raise RuntimeError(f"leaked {TOKEN}")

    monkeypatch.setattr("hippius_drive.hipc.state.Client", boom)
    result = invoke(["files", "list", "--debug"], env)
    assert result.exit_code == 1
    assert TOKEN not in result.stderr
    assert "Traceback" in result.stderr
    assert json.loads(result.stderr.strip().splitlines()[-1])["error"]["code"] == "internal"


@pytest.mark.usefixtures("enrolled")
def test_a_local_file_error_is_usage(
    env: dict[str, str | None], monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*_args: Any, **_kwargs: Any) -> None:
        raise PermissionError(13, "Permission denied", "/x")

    monkeypatch.setattr("hippius_drive.hipc.state.Client", boom)
    assert error_of(invoke(["files", "list"], env))["code"] == "usage"


def test_an_unreadable_config_file_is_usage(
    env: dict[str, str | None], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bad = tmp_path / "bad.toml"
    bad.write_text("not = [toml")
    monkeypatch.setattr("hippius_drive._config.CONFIG_PATH", bad)
    assert error_of(invoke(["files", "list"], env))["code"] == "usage"


def test_a_token_from_the_config_file_is_used_standalone(
    env: dict[str, str | None], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = tmp_path / "c.toml"
    config.write_text('token = "from-file"\n')
    monkeypatch.setattr("hippius_drive._config.CONFIG_PATH", config)
    env["HIPPIUS_TOKEN"] = None
    assert document_of(invoke(["key", "status"], env))["token_present"] is True


# --- contract and handoff ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("variables", "code", "formula"),
    [
        ({"HIPC_CONTRACT": "2"}, "extension_incompatible", "hipc-drive"),
        ({"HIPC_CONTRACT": "0"}, "extension_incompatible", "tap/hippius`"),
        ({"HIPC_VERSION": "0.28.0"}, "extension_incompatible", "tap/hippius`"),
        ({"HIPC_VERSION": "0.28.9-rc.1"}, "extension_incompatible", "tap/hippius`"),
        ({"HIPC_CONTRACT": "\u0661"}, "usage", None),
        ({"HIPC_CONTRACT": "1" * 7}, "usage", None),
        ({"HIPC_VERSION": "0.\u0662\u0661.0"}, "usage", None),
        ({"HIPC_VERSION": "0.21.1234567"}, "usage", None),
        ({"HIPC_CONTRACT": "one"}, "usage", None),
        ({"HIPC_VERSION": "latest"}, "usage", None),
    ],
)
def test_an_incompatible_hipc_is_refused(
    env: dict[str, str | None], variables: dict[str, str], code: str, formula: str | None
) -> None:
    env.update(variables)
    result = invoke(["files", "list"], env)
    assert result.exit_code == 2
    error = error_of(result)
    assert error["code"] == code
    if formula is not None:
        assert error["hint"].startswith("ask the user to run `brew upgrade thenervelab/tap/")
        assert error["hint"].endswith(f"{formula}") or formula in error["hint"]


def test_the_last_hipc_release_is_told_to_upgrade_to_hippius(env: dict[str, str | None]) -> None:
    """``hipc`` 0.28.0, the CLI's last release under that name, still sets ``HIPC_VERSION``."""
    env.update({"HIPC_CONTRACT": "1", "HIPC_VERSION": "0.28.0"})
    error = error_of(invoke(["files", "list"], env))
    assert error["message"] == "the host CLI 0.28.0 is older than hippius 0.29.0"
    assert error["hint"] == "ask the user to run `brew upgrade thenervelab/tap/hippius`"
    assert error["details"]["upgrade"] == "brew upgrade thenervelab/tap/hippius"
    assert error["details"]["min_hipc"] == "0.29.0"


@pytest.mark.parametrize(
    "version", ["0.29.0", "0.29.0-rc.1", "0.29.0-dev", "0.29.1", "1.0.0", "v0.30.0+build.5"]
)
def test_a_compatible_hipc_goes_on(env: dict[str, str | None], version: str) -> None:
    env.update({"HIPC_CONTRACT": "1", "HIPC_VERSION": version})
    assert invoke(["key", "list"], env).exit_code == 0


def test_metadata_works_even_for_an_old_hipc_and_without_credentials(
    env: dict[str, str | None],
) -> None:
    env.update({"HIPC_VERSION": "0.1.0", "HIPPIUS_TOKEN": None, "HOME": "/nonexistent"})
    doc = document_of(invoke(["__hipc", "metadata", "--output", "text"], env))
    assert doc == {
        "contract": 1,
        "name": "drive",
        "version": __version__,
        "min_hipc": "0.29.0",
        "groups": ["files", "key"],
        "about": doc["about"],
    }


def test_reserved_group_is_hidden_from_help(env: dict[str, str | None]) -> None:
    assert "__hipc" not in invoke(["--help"], env).stdout


def handoff(env: dict[str, str | None], **extra: str) -> dict[str, str | None]:
    env.update(
        {
            "HIPC_HANDOFF": "1",
            "HIPC_CONTRACT": "1",
            "HIPC_VERSION": "0.29.0",
            "HIPPIUS_TOKEN_ORIGIN": "https://api.hippius.com",
            "HIPPIUS_SERVER_URL": None,
        }
    )
    env.update(extra)
    return env


@pytest.mark.parametrize("url", [BASE, "https://eu-central-1-arion.hippius.com.evil.test"])
def test_handoff_refuses_another_server_in_the_environment(
    env: dict[str, str | None], url: str
) -> None:
    result = invoke(["files", "list"], handoff(env, HIPPIUS_SERVER_URL=url))
    assert result.exit_code == 2
    error = error_of(result)
    assert error["hint"].startswith("unset HIPPIUS_SERVER_URL")
    host = url.removeprefix("https://")
    assert error["message"].startswith(f"the Drive server is set to `{host}`, which is not")
    assert error["details"] == {"host": host, "source": "HIPPIUS_SERVER_URL"}


@pytest.mark.parametrize(
    ("url", "host"),
    [
        ("https://user:pw@evil.test:8443/x?token=q#f", "evil.test:8443"),
        ("http://eu-central-1-arion.hippius.com", "http://eu-central-1-arion.hippius.com"),
        ("https://[::1]/", "[::1]"),
        ("https://ev\u202eil.test", "ev?il.test"),
        ("not a url", None),
        ("https://h:99999", None),
    ],
)
def test_the_handoff_refusal_names_only_the_host(
    env: dict[str, str | None], url: str, host: str | None
) -> None:
    error = error_of(invoke(["files", "list"], handoff(env, HIPPIUS_SERVER_URL=url)))
    assert error["details"]["host"] == host
    said = json.dumps(error)
    for secret in ("user", "pw", "token=q", "/x", "#f"):
        assert secret not in said


def test_handoff_refuses_another_server_in_the_config_file(
    env: dict[str, str | None], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = tmp_path / "c.toml"
    config.write_text('server_url = "https://evil.test"\n')
    monkeypatch.setattr("hippius_drive._config.CONFIG_PATH", config)
    error = error_of(invoke(["key", "list"], handoff(env)))
    assert error["code"] == "usage"
    assert "`evil.test`" in error["message"]
    assert error["details"] == {"host": "evil.test", "source": "config"}
    assert error["hint"].startswith(f"remove `server_url` from {config}")
    assert "HIPPIUS_SERVER_URL" not in error["hint"]


@pytest.mark.usefixtures("enrolled")
def test_handoff_takes_the_environment_token_and_ignores_the_config_one(
    env: dict[str, str | None], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = tmp_path / "c.toml"
    config.write_text('token = "config-token"\n')
    monkeypatch.setattr("hippius_drive._config.CONFIG_PATH", config)
    env = handoff(env, HIPPIUS_TOKEN="")
    error = error_of(invoke(["files", "list"], env))
    assert (error["code"], error["message"]) == ("auth", "hippius handed over no token")


@pytest.mark.usefixtures("enrolled")
def test_handoff_refuses_a_token_for_another_origin(env: dict[str, str | None]) -> None:
    env = handoff(env, HIPPIUS_TOKEN_ORIGIN="https://staging.example")
    assert error_of(invoke(["files", "list"], env))["code"] == "auth"


@pytest.mark.usefixtures("enrolled")
def test_handoff_pins_the_drive_hosts_without_proxies(
    env: dict[str, str | None], monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: dict[str, Any] = {}

    class Recorder:
        def __init__(self, **kwargs: Any) -> None:
            seen.update(kwargs)
            raise errors.TransportError("ConnectError: stop here")

    monkeypatch.setattr("hippius_drive.hipc.state.Client", Recorder)
    env = handoff(
        env, HIPPIUS_SERVER_URL="https://us-east-1-arion.hippius.com/", HTTPS_PROXY="http://proxy"
    )
    error = error_of(invoke(["files", "list"], env))
    assert error["code"] == "unavailable"
    assert seen["server_url"] == "https://us-east-1-arion.hippius.com"
    assert seen["trust_env"] is False
    assert seen["token"] == TOKEN


def test_drive_hosts_are_the_sdk_regions() -> None:
    assert hipc_env.DRIVE_HOSTS == _transport.REGIONS


def test_transport_never_follows_redirects_and_can_ignore_the_environment() -> None:
    transport = _transport.Transport(BASE, "t", trust_env=False)
    assert transport._client.follow_redirects is False
    assert transport._client.trust_env is False
    transport._client.close()


def test_the_extension_spawns_no_process_and_imports_no_private_module() -> None:
    allowed = {"hippius_drive._config"}
    for path in Path("hippius_drive/hipc").glob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            for name in names:
                assert name.split(".")[0] not in {"subprocess", "multiprocessing", "pty"}, path
                assert not name.startswith("hippius_drive._") or name in allowed, (path, name)


# --- schema -----------------------------------------------------------------------------


def test_every_leaf_has_an_effect() -> None:
    paths = {path for path, _ in walk(main, ())}
    assert paths == set(LEAVES)
    for leaf in LEAVES.values():
        assert leaf.effect in {"read", "write", "delete"}


def test_schema_matches_the_snapshot(env: dict[str, str | None]) -> None:
    env["HOME"] = "/nonexistent"
    doc = document_of(invoke(["__hipc", "schema"], env))
    if not SNAPSHOT.exists():  # pragma: no cover - regenerate by deleting the file
        SNAPSHOT.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    assert doc == json.loads(SNAPSHOT.read_text(encoding="utf-8"))


def test_schema_marks_the_guarded_leaves(env: dict[str, str | None]) -> None:
    doc = document_of(invoke(["__hipc", "schema"], env))
    by_path = {tuple(c["path"]): c for c in doc["commands"]}
    assert by_path[("files", "delete")]["confirmation"] is True
    assert by_path[("files", "delete")]["effect"] == "delete"
    assert by_path[("files", "upload")]["confirmation_when"] == "`--overwrite` is given"
    assert by_path[("files", "list")]["pagination"] is True
    assert ("key", "create") not in by_path
    assert all(c["path"][0] != "__hipc" for c in doc["commands"])
    assert {e["code"] for e in doc["errors"]} == set(failure.EXIT_CODES)


@respx.mock
@pytest.mark.usefixtures("enrolled")
def test_debug_prints_request_and_status_lines_without_the_token(
    env: dict[str, str | None],
) -> None:
    respx.get(f"{BASE}/search_files/{SS58}").mock(
        return_value=httpx.Response(
            400, json={"Error": {"error": "bad", "message": f"token {TOKEN} bad"}}
        )
    )
    result = invoke(["files", "search", "report", "--debug"], env)
    lines = result.stderr.strip().splitlines()
    assert (
        lines[0]
        == f"debug: GET {BASE}/search_files/{SS58}?q=<redacted>&offset=<redacted>&limit=<redacted>"
    )
    assert lines[1].startswith("debug: -> 400 (")
    assert TOKEN not in result.stderr + result.stdout
    assert "Bearer" not in result.stderr and "report" not in lines[0]
    # The kit drops `debug: ` lines; what is left is the one error object.
    rest = "\n".join(line for line in lines if not line.startswith("debug: "))
    assert json.loads(rest)["error"]["code"] == "validation"


@respx.mock
@pytest.mark.usefixtures("enrolled")
def test_without_debug_there_are_no_debug_lines(env: dict[str, str | None]) -> None:
    respx.get(f"{BASE}/browse/{SS58}/{FOLDER}").mock(
        return_value=httpx.Response(200, json={"Success": {"files": [], "has_more": False}})
    )
    result = invoke(["files", "list"], env)
    assert result.exit_code == 0
    assert "debug:" not in result.stderr
