"""``hippius-drive files ...``: every leaf, its JSON document, and its guards."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx

from hippius_drive.crypto import file_cipher, hashes, kdf
from hippius_drive.identity import Identity
from tests.ext.conftest import (
    BASE,
    FILE_JSON,
    FOLDER,
    MASTER,
    SS58,
    document_of,
    enroll,
    error_of,
    file_json,
    invoke,
)
from tests.helpers import manifest_from

pytestmark = pytest.mark.usefixtures("enrolled")

UPLOADED = {"Success": {"upload_id": "u", "timestamp": 1, "revision_id": [2] * 32}}


def key() -> bytes:
    return Identity.from_master(MASTER, "default", account_ss58=SS58).encryption_key


def browse(
    *rows: dict[str, Any], folders: list[dict[str, Any]] | None = None, more: bool = False
) -> respx.Route:
    body = {"folders": folders or [], "files": list(rows), "has_more": more}
    return respx.get(f"{BASE}/browse/{SS58}/{FOLDER}").mock(
        return_value=httpx.Response(200, json={"Success": body})
    )


def conflict(revision: list[int] | None = None) -> httpx.Response:
    body: dict[str, Any] = {"error": "conflict", "message": "Sync required."}
    if revision is not None:
        body["current_revision_id"] = revision
        body["current_revision_seq"] = 4
    return httpx.Response(409, json={"Conflict": body})


def local_file(tmp_path: Path, name: str = "a.bin", data: bytes = b"hello") -> Path:
    path = tmp_path / name
    path.write_bytes(data)
    return path


# --- list -------------------------------------------------------------------------------


@respx.mock
def test_list_prints_one_page_with_folders_first(env: dict[str, str | None]) -> None:
    route = browse(FILE_JSON, folders=[{"name": "docs", "file_count": 2, "total_bytes": 9}])
    doc = document_of(invoke(["files", "list"], env))
    assert doc["next_page_token"] is None
    assert [item["kind"] for item in doc["items"]] == ["dir", "file"]
    assert doc["items"][0]["path"] == "docs"
    row = doc["items"][1]
    assert row["path"] == "a.bin"
    assert row["revision_id"] == bytes([9] * 32).hex()
    assert row["file_id"] == hashes.path_hash("a.bin").hex()
    assert route.calls.last.request.url.params["limit"] == "100"


@respx.mock
def test_list_names_the_next_page_by_the_rows_returned(env: dict[str, str | None]) -> None:
    route = browse(file_json("w/a"), file_json("w/b"), more=True)
    result = invoke(["files", "list", "w/", "--limit", "5", "--page-token", "10"], env)
    doc = document_of(result)
    assert doc["next_page_token"] == "12"
    params = route.calls.last.request.url.params
    assert (params["path"], params["offset"], params["limit"]) == ("w", "10", "5")


@respx.mock
def test_list_all_follows_every_page_into_one_array(env: dict[str, str | None]) -> None:
    pages = iter(
        [
            {"folders": [], "files": [file_json("a")], "has_more": True},
            {"folders": [], "files": [file_json("b")], "has_more": False},
        ]
    )
    respx.get(f"{BASE}/browse/{SS58}/{FOLDER}").mock(
        side_effect=lambda _request: httpx.Response(200, json={"Success": next(pages)})
    )
    doc = document_of(invoke(["files", "list", "--all"], env))
    assert [row["path"] for row in doc] == ["a", "b"]


def test_list_all_refuses_a_page_token(env: dict[str, str | None]) -> None:
    result = invoke(["files", "list", "--all", "--page-token", "5"], env)
    assert result.exit_code == 2
    assert error_of(result)["code"] == "usage"


def test_list_refuses_a_page_token_that_is_not_one(env: dict[str, str | None]) -> None:
    result = invoke(["files", "list", "--page-token", "abc"], env)
    assert result.exit_code == 2
    assert "next_page_token" in error_of(result)["message"]


@respx.mock
def test_list_all_stops_past_the_page_cap(
    env: dict[str, str | None], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("hippius_drive.ext.cli.MAX_PAGES", 2)
    browse(FILE_JSON, more=True)
    result = invoke(["files", "list", "--all"], env)
    assert result.exit_code == 1
    assert error_of(result)["code"] == "internal"
    assert result.stdout == ""


@respx.mock
def test_list_in_text_mode_prints_lines_and_the_next_page_note(env: dict[str, str | None]) -> None:
    browse(file_json("a\x1b[2Jb"), folders=[{"name": "docs"}], more=True)
    result = invoke(["--output", "text", "files", "list"], env)
    assert result.exit_code == 0
    assert "dir" in result.stdout and "docs/" in result.stdout
    assert "\x1b" not in result.stdout
    assert "--page-token 2" in result.stderr


def test_list_refuses_a_bad_prefix(env: dict[str, str | None]) -> None:
    result = invoke(["files", "list", "../up"], env)
    assert result.exit_code == 2
    assert error_of(result)["code"] == "usage"


def test_list_root_slash_is_the_root(env: dict[str, str | None]) -> None:
    doc = document_of(invoke(["files", "list", "/", "--dry-run"], env))
    assert doc == {"dry_run": True, "plan": [{"action": "list", "path": ""}], "confirmation": False}


# --- get --------------------------------------------------------------------------------


@respx.mock
def test_get_reads_one_file(env: dict[str, str | None]) -> None:
    browse(FILE_JSON)
    doc = document_of(invoke(["files", "get", "a.bin"], env))
    assert doc["path"] == "a.bin"
    assert doc["size_bytes"] == 1024


@respx.mock
def test_get_of_a_missing_file_is_not_found(env: dict[str, str | None]) -> None:
    browse()
    result = invoke(["files", "get", "w/none"], env)
    assert result.exit_code == 1
    error = error_of(result)
    assert error["code"] == "not_found"
    assert error["hint"] == "run `hippius-drive files list w` to see what exists"


@respx.mock
def test_get_in_text_mode_prints_pairs(env: dict[str, str | None]) -> None:
    browse(FILE_JSON)
    result = invoke(["files", "get", "a.bin", "--output", "text"], env)
    assert "path           a.bin" in result.stdout
    assert "uploaded_by    -" in result.stdout


def test_get_dry_run_sends_nothing(env: dict[str, str | None]) -> None:
    doc = document_of(invoke(["files", "get", "a.bin", "--dry-run"], env))
    assert doc["plan"] == [{"action": "get", "path": "a.bin"}]


# --- search -----------------------------------------------------------------------------


@respx.mock
def test_search_pages_across_drives(env: dict[str, str | None]) -> None:
    hit = {**FILE_JSON, "folder_label": "Docs", "folder_hash": "ff"}
    route = respx.get(f"{BASE}/search_files/{SS58}").mock(
        return_value=httpx.Response(200, json={"Success": {"files": [hit], "has_more": True}})
    )
    doc = document_of(invoke(["files", "search", "report", "--page-token", "4"], env))
    assert doc["items"][0]["folder_label"] == "Docs"
    assert doc["next_page_token"] == "5"
    assert route.calls.last.request.url.params["q"] == "report"


@respx.mock
def test_search_text_mode_lines(env: dict[str, str | None]) -> None:
    respx.get(f"{BASE}/search_files/{SS58}").mock(
        return_value=httpx.Response(
            200, json={"Success": {"files": [FILE_JSON], "has_more": False}}
        )
    )
    result = invoke(["--output=text", "files", "search", "report"], env)
    assert "-  a.bin" in result.stdout


def test_a_text_dry_run_without_a_path_has_no_trailing_spaces(
    env: dict[str, str | None],
) -> None:
    result = invoke(["--output=text", "files", "search", "report", "--dry-run"], env)
    assert result.exit_code == 0, result.stderr
    assert result.stdout == "would search\n"


@pytest.mark.parametrize("term", ["ab", "  a "])
def test_search_refuses_a_short_term(env: dict[str, str | None], term: str) -> None:
    result = invoke(["files", "search", term], env)
    assert result.exit_code == 2
    assert error_of(result)["code"] == "usage"


def test_search_dry_run(env: dict[str, str | None]) -> None:
    doc = document_of(invoke(["files", "search", "report", "--dry-run"], env))
    assert doc["plan"] == [{"action": "search", "query": "report"}]


# --- upload -----------------------------------------------------------------------------


@respx.mock
def test_upload_creates_a_new_file(env: dict[str, str | None], tmp_path: Path) -> None:
    upload = respx.post(f"{BASE}/upload").mock(return_value=httpx.Response(200, json=UPLOADED))
    doc = document_of(invoke(["files", "upload", str(local_file(tmp_path)), "a.bin"], env))
    assert doc == {
        "path": "a.bin",
        "file_id": hashes.path_hash("a.bin").hex(),
        "revision_id": bytes([2] * 32).hex(),
        "size_bytes": 5,
        "replaced": False,
    }
    assert manifest_from(upload.calls.last.request).get("base_revision_id") is None


@respx.mock
def test_upload_onto_an_existing_file_is_a_conflict(
    env: dict[str, str | None], tmp_path: Path
) -> None:
    respx.post(f"{BASE}/upload").mock(return_value=conflict([5] * 32))
    result = invoke(["files", "upload", str(local_file(tmp_path)), "a.bin"], env)
    assert result.exit_code == 1
    error = error_of(result)
    assert (error["code"], error["http_status"], error["side_effects"]) == ("conflict", 409, "none")
    assert "--overwrite --yes" in error["hint"]


@respx.mock
def test_upload_session_conflict_keeps_the_server_words(
    env: dict[str, str | None], tmp_path: Path
) -> None:
    respx.post(f"{BASE}/upload").mock(return_value=conflict())
    error = error_of(invoke(["files", "upload", str(local_file(tmp_path)), "a.bin"], env))
    assert error["code"] == "conflict"
    assert error["details"]["current_revision_id"] is None


def test_upload_overwrite_needs_yes_and_sends_nothing(
    env: dict[str, str | None], tmp_path: Path
) -> None:
    with respx.mock(assert_all_called=False) as mock:
        result = invoke(["files", "upload", str(local_file(tmp_path)), "a.bin", "--overwrite"], env)
        assert not mock.calls
    assert result.exit_code == 2
    error = error_of(result)
    assert error["code"] == "confirmation_required"
    assert error["hint"] == "pass `--yes` to confirm"


@respx.mock
def test_upload_overwrite_quotes_the_revision_it_read(
    env: dict[str, str | None], tmp_path: Path
) -> None:
    browse({**FILE_JSON, "revision_seq": 4, "revision_id": [8] * 32})
    upload = respx.post(f"{BASE}/upload").mock(return_value=httpx.Response(200, json=UPLOADED))
    args = ["files", "upload", str(local_file(tmp_path)), "a.bin", "--overwrite", "--yes"]
    doc = document_of(invoke(args, env))
    assert doc["replaced"] is True
    manifest = manifest_from(upload.calls.last.request)
    assert (manifest["base_revision_id"], manifest["revision_seq"]) == ([8] * 32, 5)


@respx.mock
def test_upload_overwrite_that_loses_a_race_is_a_conflict(
    env: dict[str, str | None], tmp_path: Path
) -> None:
    browse(FILE_JSON)
    respx.post(f"{BASE}/upload").mock(return_value=conflict([5] * 32))
    args = ["files", "upload", str(local_file(tmp_path)), "a.bin", "--overwrite", "--yes"]
    result = invoke(args, env)
    assert error_of(result)["code"] == "conflict"
    assert "changed since it was read" in error_of(result)["message"]


@respx.mock
def test_upload_overwrite_refuses_an_nfd_row(env: dict[str, str | None], tmp_path: Path) -> None:
    browse({**FILE_JSON, "path_hash": [1] * 32})
    args = ["files", "upload", str(local_file(tmp_path)), "a.bin", "--overwrite", "--yes"]
    error = error_of(invoke(args, env))
    assert error["code"] == "conflict"
    assert "another id" in error["message"]


def test_upload_dry_run_plans_without_a_token(env: dict[str, str | None], tmp_path: Path) -> None:
    env["HIPPIUS_TOKEN"] = None
    args = ["files", "upload", str(local_file(tmp_path)), "a.bin", "--overwrite", "--dry-run"]
    doc = document_of(invoke(args, env))
    assert doc == {
        "dry_run": True,
        "plan": [{"action": "upload", "path": "a.bin", "bytes": 5, "overwrite": True}],
        "confirmation": True,
    }


def test_upload_of_a_directory_needs_recursive(env: dict[str, str | None], tmp_path: Path) -> None:
    result = invoke(["files", "upload", str(tmp_path), "x"], env)
    assert result.exit_code == 2
    assert "--recursive" in error_of(result)["hint"]


def test_upload_of_a_missing_local_file_is_usage(
    env: dict[str, str | None], tmp_path: Path
) -> None:
    result = invoke(["files", "upload", str(tmp_path / "nope"), "x"], env)
    assert result.exit_code == 2
    error = error_of(result)
    assert error["code"] == "usage"
    assert error["hint"] == "run `hippius-drive files upload --help`"


def test_upload_prompts_a_person_and_a_no_sends_nothing(
    env: dict[str, str | None], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("hippius_drive.ext.state.Run.can_prompt", lambda _self: True)
    args = [
        "--output",
        "text",
        "files",
        "upload",
        str(local_file(tmp_path)),
        "a.bin",
        "--overwrite",
    ]
    result = invoke(args, env, input="n\n")
    assert result.exit_code == 2
    assert "was not answered yes" in result.stderr


@respx.mock
def test_upload_prompt_answered_yes_goes_ahead(
    env: dict[str, str | None], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("hippius_drive.ext.state.Run.can_prompt", lambda _self: True)
    browse()
    respx.post(f"{BASE}/upload").mock(return_value=httpx.Response(200, json=UPLOADED))
    args = [
        "--output",
        "text",
        "files",
        "upload",
        str(local_file(tmp_path)),
        "a.bin",
        "--overwrite",
    ]
    result = invoke(args, env, input="y\n")
    assert result.exit_code == 0, result.stderr
    assert "replaced       no" in result.stdout


# --- upload --recursive -----------------------------------------------------------------


def tree(tmp_path: Path) -> Path:
    root = tmp_path / "tree"
    (root / "sub").mkdir(parents=True)
    (root / "empty").mkdir()
    (root / "a.txt").write_bytes(b"a")
    (root / "sub" / "b.txt").write_bytes(b"bb")
    return root


def state(*rows: dict[str, Any]) -> respx.Route:
    return respx.get(f"{BASE}/get_state/{SS58}/{FOLDER}").mock(
        return_value=httpx.Response(200, json={"Success": {"files": list(rows), "has_more": False}})
    )


def test_upload_recursive_dry_run_lists_every_file(
    env: dict[str, str | None], tmp_path: Path
) -> None:
    doc = document_of(
        invoke(["files", "upload", str(tree(tmp_path)), "w", "--recursive", "--dry-run"], env)
    )
    assert doc["plan"] == [
        {"action": "upload", "path": "w/a.txt", "bytes": 1, "overwrite": False},
        {"action": "upload", "path": "w/sub/b.txt", "bytes": 2, "overwrite": False},
        {"action": "create_dir", "path": "w/empty"},
    ]
    assert doc["confirmation"] is False


@respx.mock
def test_upload_recursive_uploads_and_creates_empty_dirs(
    env: dict[str, str | None], tmp_path: Path
) -> None:
    state()
    respx.post(f"{BASE}/upload").mock(return_value=httpx.Response(200, json=UPLOADED))
    dirs = respx.post(f"{BASE}/register_folder_entries").mock(
        return_value=httpx.Response(200, json={"Success": {"status": "ok"}})
    )
    doc = document_of(invoke(["files", "upload", str(tree(tmp_path)), "w", "--recursive"], env))
    assert [row["path"] for row in doc["uploaded"]] == ["w/a.txt", "w/sub/b.txt"]
    assert doc["created_dirs"] == ["w/empty"]
    assert dirs.called


@respx.mock
def test_upload_recursive_refuses_to_replace_before_sending(
    env: dict[str, str | None], tmp_path: Path
) -> None:
    state(file_json("w/a.txt"))
    upload = respx.post(f"{BASE}/upload")
    result = invoke(["files", "upload", str(tree(tmp_path)), "w", "--recursive"], env)
    error = error_of(result)
    assert error["code"] == "conflict"
    assert error["details"] == {"existing": ["w/a.txt"]}
    assert not upload.called


@respx.mock
def test_upload_recursive_overwrite_replaces(env: dict[str, str | None], tmp_path: Path) -> None:
    state(file_json("w/a.txt"))
    respx.post(f"{BASE}/upload").mock(return_value=httpx.Response(200, json=UPLOADED))
    respx.post(f"{BASE}/register_folder_entries").mock(
        return_value=httpx.Response(200, json={"Success": {"status": "ok"}})
    )
    args = [
        "--output",
        "text",
        "files",
        "upload",
        str(tree(tmp_path)),
        "w",
        "--recursive",
        "--overwrite",
        "--yes",
    ]
    result = invoke(args, env)
    assert result.exit_code == 0, result.stderr
    assert "replaced  w/a.txt" in result.stdout
    assert "uploaded  w/sub/b.txt" in result.stdout


@respx.mock
def test_upload_recursive_race_is_a_partial_failure_with_the_report(
    env: dict[str, str | None], tmp_path: Path
) -> None:
    state()
    respx.post(f"{BASE}/upload").mock(
        side_effect=[conflict([5] * 32), httpx.Response(200, json=UPLOADED)]
    )
    respx.post(f"{BASE}/register_folder_entries").mock(
        return_value=httpx.Response(200, json={"Success": {"status": "ok"}})
    )
    result = invoke(["files", "upload", str(tree(tmp_path)), "w", "--recursive"], env)
    assert result.exit_code == 1
    error = error_of(result)
    assert (error["code"], error["side_effects"]) == ("partial_failure", "partial")
    report = json.loads(result.stdout)
    assert report["refused"] == [{"path": "w/a.txt", "reason": "changed since it was listed"}]
    assert [row["path"] for row in report["uploaded"]] == ["w/sub/b.txt"]


@respx.mock
def test_upload_recursive_failure_after_a_write_is_partial(
    env: dict[str, str | None], tmp_path: Path
) -> None:
    state()
    respx.post(f"{BASE}/upload").mock(
        side_effect=[
            httpx.Response(200, json=UPLOADED),
            httpx.Response(402, json={"error": "quota_exceeded", "message": "over"}),
        ]
    )
    result = invoke(["files", "upload", str(tree(tmp_path)), "w", "--recursive"], env)
    error = error_of(result)
    assert error["code"] == "partial_failure"
    assert error["details"]["cause"]["code"] == "payment_required"
    assert '"w/a.txt"' in result.stdout


@respx.mock
def test_upload_recursive_failure_before_any_write_keeps_its_code(
    env: dict[str, str | None], tmp_path: Path
) -> None:
    state()
    respx.post(f"{BASE}/upload").mock(
        return_value=httpx.Response(401, json={"Error": {"error": "unauthorized", "message": "no"}})
    )
    result = invoke(["files", "upload", str(tree(tmp_path)), "w", "--recursive"], env)
    assert error_of(result)["code"] == "auth"
    assert result.stdout == ""


@respx.mock
def test_upload_recursive_skips_an_nfd_row(env: dict[str, str | None], tmp_path: Path) -> None:
    state({**file_json("w/a.txt"), "path_hash": [1] * 32})
    respx.post(f"{BASE}/upload").mock(return_value=httpx.Response(200, json=UPLOADED))
    respx.post(f"{BASE}/register_folder_entries").mock(
        return_value=httpx.Response(200, json={"Success": {"status": "ok"}})
    )
    args = ["files", "upload", str(tree(tmp_path)), "w", "--recursive", "--overwrite", "--yes"]
    result = invoke(args, env)
    assert error_of(result)["code"] == "partial_failure"


def test_upload_recursive_takes_a_directory(env: dict[str, str | None], tmp_path: Path) -> None:
    result = invoke(["files", "upload", str(local_file(tmp_path)), "w", "--recursive"], env)
    assert error_of(result)["code"] == "usage"


def test_upload_recursive_overwrite_needs_yes(env: dict[str, str | None], tmp_path: Path) -> None:
    result = invoke(
        ["files", "upload", str(tree(tmp_path)), "w", "--recursive", "--overwrite"], env
    )
    assert error_of(result)["code"] == "confirmation_required"


@pytest.mark.skipif(not hasattr(Path, "symlink_to"), reason="no symlinks")
def test_upload_recursive_notes_a_skipped_symlink(
    env: dict[str, str | None], tmp_path: Path
) -> None:
    root = tree(tmp_path)
    try:
        (root / "link").symlink_to(root / "a.txt")
    except OSError:  # pragma: no cover - Windows without the privilege
        pytest.skip("cannot create a symlink here")
    result = invoke(
        ["--output", "text", "files", "upload", str(root), "w", "--recursive", "--dry-run"], env
    )
    assert "note: skipped" in result.stderr


# --- download ---------------------------------------------------------------------------


@respx.mock
def test_download_decrypts_to_the_local_path(env: dict[str, str | None], tmp_path: Path) -> None:
    file_id = hashes.path_hash("a.bin").hex()
    respx.get(f"{BASE}/download/{SS58}/{FOLDER}/{file_id}").mock(
        return_value=httpx.Response(
            200, content=file_cipher.encrypt_bytes(b"payload", key()), headers={"X-Size-Bytes": "7"}
        )
    )
    dest = tmp_path / "out.bin"
    doc = document_of(invoke(["files", "download", "a.bin", str(dest)], env))
    assert dest.read_bytes() == b"payload"
    assert doc["size_bytes"] == 7
    assert doc["file_id"] == file_id


@respx.mock
def test_download_takes_a_file_id(env: dict[str, str | None], tmp_path: Path) -> None:
    file_id = hashes.path_hash("a.bin").hex()
    respx.get(f"{BASE}/download/{SS58}/{FOLDER}/{file_id}").mock(
        return_value=httpx.Response(200, content=file_cipher.encrypt_bytes(b"x", key()))
    )
    assert invoke(["files", "download", file_id.upper(), str(tmp_path / "o")], env).exit_code == 0


@respx.mock
def test_download_of_a_missing_file_is_not_found(
    env: dict[str, str | None], tmp_path: Path
) -> None:
    file_id = hashes.path_hash("a.bin").hex()
    respx.get(f"{BASE}/download/{SS58}/{FOLDER}/{file_id}").mock(
        return_value=httpx.Response(404, json={"Error": {"error": "not_found", "message": "no"}})
    )
    error = error_of(invoke(["files", "download", "a.bin", str(tmp_path / "o")], env))
    assert (error["code"], error["http_status"]) == ("not_found", 404)


@respx.mock
def test_download_that_will_not_decrypt_is_internal(
    env: dict[str, str | None], tmp_path: Path
) -> None:
    file_id = hashes.path_hash("a.bin").hex()
    respx.get(f"{BASE}/download/{SS58}/{FOLDER}/{file_id}").mock(
        return_value=httpx.Response(200, content=b"\x00" * 64)
    )
    error = error_of(invoke(["files", "download", "a.bin", str(tmp_path / "o")], env))
    assert error["code"] == "internal"
    assert error["retryable"] is False


@respx.mock
def test_download_of_a_size_mismatch_says_so_and_names_the_flag(
    env: dict[str, str | None], tmp_path: Path
) -> None:
    file_id = hashes.path_hash("a.bin").hex()
    respx.get(f"{BASE}/download/{SS58}/{FOLDER}/{file_id}").mock(
        return_value=httpx.Response(
            200, content=file_cipher.encrypt_bytes(b"payload", key()), headers={"X-Size-Bytes": "9"}
        )
    )
    dest = tmp_path / "o"
    error = error_of(invoke(["files", "download", "a.bin", str(dest)], env))
    assert error["code"] == "internal"
    assert error["message"].startswith("the download is truncated or inconsistent")
    assert "with this key" not in error["message"]
    assert "--allow-size-mismatch" in error["hint"]
    assert not dest.exists()

    doc = document_of(
        invoke(["files", "download", "a.bin", str(dest), "--allow-size-mismatch"], env)
    )
    assert dest.read_bytes() == b"payload"
    assert doc["size_bytes"] == 9


@respx.mock
def test_download_recursive_passes_allow_size_mismatch(
    env: dict[str, str | None], tmp_path: Path
) -> None:
    state(file_json("w/a.txt"))
    respx.get(f"{BASE}/download/{SS58}/{FOLDER}/{hashes.path_hash('w/a.txt').hex()}").mock(
        return_value=httpx.Response(
            200, content=file_cipher.encrypt_bytes(b"a", key()), headers={"X-Size-Bytes": "5"}
        )
    )
    dest = tmp_path / "out"
    command = ["files", "download", "w", str(dest), "--recursive"]
    assert error_of(invoke(command, env))["code"] == "internal"
    document_of(invoke([*command, "--allow-size-mismatch"], env))
    assert (dest / "a.txt").read_bytes() == b"a"


def test_download_into_a_directory_is_usage(env: dict[str, str | None], tmp_path: Path) -> None:
    assert error_of(invoke(["files", "download", "a.bin", str(tmp_path)], env))["code"] == "usage"


def test_download_dry_run(env: dict[str, str | None], tmp_path: Path) -> None:
    doc = document_of(invoke(["files", "download", "a.bin", str(tmp_path / "o"), "--dry-run"], env))
    assert doc["plan"] == [{"action": "download", "path": "a.bin", "local": str(tmp_path / "o")}]


@respx.mock
def test_download_recursive_writes_the_tree(env: dict[str, str | None], tmp_path: Path) -> None:
    state(file_json("w/a.txt"), file_json("w/sub/b.txt"), file_json("other.txt"))
    for path, body in (("w/a.txt", b"a"), ("w/sub/b.txt", b"bb")):
        respx.get(f"{BASE}/download/{SS58}/{FOLDER}/{hashes.path_hash(path).hex()}").mock(
            return_value=httpx.Response(200, content=file_cipher.encrypt_bytes(body, key()))
        )
    dest = tmp_path / "out"
    doc = document_of(invoke(["files", "download", "w", str(dest), "--recursive"], env))
    assert [row["path"] for row in doc["downloaded"]] == ["w/a.txt", "w/sub/b.txt"]
    assert (dest / "sub" / "b.txt").read_bytes() == b"bb"


@respx.mock
def test_download_recursive_of_nothing_is_not_found(
    env: dict[str, str | None], tmp_path: Path
) -> None:
    state()
    error = error_of(invoke(["files", "download", "w", str(tmp_path / "o"), "--recursive"], env))
    assert error["code"] == "not_found"


@respx.mock
def test_download_recursive_failure_midway_is_partial(
    env: dict[str, str | None], tmp_path: Path
) -> None:
    state(file_json("w/a.txt"), file_json("w/b.txt"))
    respx.get(f"{BASE}/download/{SS58}/{FOLDER}/{hashes.path_hash('w/a.txt').hex()}").mock(
        return_value=httpx.Response(200, content=file_cipher.encrypt_bytes(b"a", key()))
    )
    respx.get(f"{BASE}/download/{SS58}/{FOLDER}/{hashes.path_hash('w/b.txt').hex()}").mock(
        return_value=httpx.Response(404, json={"Error": {"error": "not_found", "message": "gone"}})
    )
    result = invoke(
        ["--output", "text", "files", "download", "w", str(tmp_path / "o"), "--recursive"], env
    )
    assert result.exit_code == 1
    assert "wrote" in result.stdout
    assert result.stderr.startswith("error: part of the command failed")


@respx.mock
def test_download_recursive_failure_first_keeps_its_code(
    env: dict[str, str | None], tmp_path: Path
) -> None:
    state(file_json("w/a.txt"))
    respx.get(f"{BASE}/download/{SS58}/{FOLDER}/{hashes.path_hash('w/a.txt').hex()}").mock(
        return_value=httpx.Response(404, json={"Error": {"error": "not_found", "message": "gone"}})
    )
    error = error_of(invoke(["files", "download", "w", str(tmp_path / "o"), "--recursive"], env))
    assert error["code"] == "not_found"


@respx.mock
def test_download_recursive_reports_names_this_disk_refuses(
    env: dict[str, str | None], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state(file_json("w/a.txt"))
    monkeypatch.setattr(
        "hippius_drive.ext.paths.unwritable", lambda paths, prefix: {"w/a.txt": "bad name"}
    )
    result = invoke(["files", "download", "w", str(tmp_path / "o"), "--recursive"], env)
    error = error_of(result)
    assert (error["code"], error["side_effects"]) == ("partial_failure", "none")
    assert '"bad name"' in result.stdout


def test_download_recursive_into_a_file_is_usage(
    env: dict[str, str | None], tmp_path: Path
) -> None:
    target = local_file(tmp_path)
    assert (
        error_of(invoke(["files", "download", "w", str(target), "--recursive"], env))["code"]
        == "usage"
    )


def test_download_recursive_dry_run(env: dict[str, str | None], tmp_path: Path) -> None:
    doc = document_of(
        invoke(["files", "download", "w/", str(tmp_path / "o"), "--recursive", "--dry-run"], env)
    )
    assert doc["plan"][0]["recursive"] is True


# --- move -------------------------------------------------------------------------------


def renamed(**body: Any) -> httpx.Response:
    return httpx.Response(
        200, json={"Success": {"renamed_count": 1, "successes": [], "failures": [], **body}}
    )


@respx.mock
def test_move_quotes_the_revision_it_read(env: dict[str, str | None]) -> None:
    browse(FILE_JSON)
    success = {
        "old_path_hash": list(hashes.path_hash("a.bin")),
        "new_path_hash": list(hashes.path_hash("b.bin")),
        "new_revision_id": [3] * 32,
        "new_revision_seq": 2,
    }
    route = respx.post(f"{BASE}/rename_files").mock(return_value=renamed(successes=[success]))
    doc = document_of(invoke(["files", "move", "a.bin", "b.bin"], env))
    assert doc == {
        "from": "a.bin",
        "to": "b.bin",
        "file_id": hashes.path_hash("b.bin").hex(),
        "revision_id": bytes([3] * 32).hex(),
        "revision_seq": 2,
    }
    assert route.called


@respx.mock
def test_move_of_a_missing_file_is_not_found(env: dict[str, str | None]) -> None:
    browse()
    assert error_of(invoke(["files", "move", "a.bin", "b.bin"], env))["code"] == "not_found"


@pytest.mark.parametrize(
    ("reason", "code"),
    [
        ("target_exists", "conflict"),
        ("revision_mismatch", "conflict"),
        ("not_found", "not_found"),
        ("database_error", "internal"),
    ],
)
@respx.mock
def test_move_failure_reasons_map_to_codes(
    env: dict[str, str | None], reason: str, code: str
) -> None:
    browse(FILE_JSON)
    failure = {"old_path_hash": list(hashes.path_hash("a.bin")), "reason": reason}
    respx.post(f"{BASE}/rename_files").mock(return_value=renamed(failures=[failure]))
    assert error_of(invoke(["files", "move", "a.bin", "b.bin"], env))["code"] == code


@respx.mock
def test_move_with_no_result_is_internal(env: dict[str, str | None]) -> None:
    browse(FILE_JSON)
    respx.post(f"{BASE}/rename_files").mock(return_value=renamed())
    assert error_of(invoke(["files", "move", "a.bin", "b.bin"], env))["code"] == "internal"


def test_move_dry_run(env: dict[str, str | None]) -> None:
    doc = document_of(invoke(["files", "move", "a.bin", "b/c.bin", "--dry-run"], env))
    assert doc["plan"] == [{"action": "move", "from": "a.bin", "to": "b/c.bin"}]
    text = invoke(["files", "move", "a.bin", "b/c.bin", "--dry-run", "--output", "text"], env)
    assert "would move" in text.stdout and "a.bin -> b/c.bin" in text.stdout


# --- delete -----------------------------------------------------------------------------


def test_delete_needs_yes_and_sends_nothing(env: dict[str, str | None]) -> None:
    with respx.mock(assert_all_called=False) as mock:
        result = invoke(["files", "delete", "a.bin"], env)
        assert not mock.calls
    assert result.exit_code == 2
    assert error_of(result)["code"] == "confirmation_required"


def test_delete_with_no_token_is_auth_before_the_confirmation(env: dict[str, str | None]) -> None:
    env["HIPPIUS_TOKEN"] = None
    result = invoke(["files", "delete", "a.bin"], env)
    assert (result.exit_code, error_of(result)["code"]) == (1, "auth")


@respx.mock
def test_delete_one_file(env: dict[str, str | None]) -> None:
    file_id = hashes.path_hash("a.bin").hex()
    respx.delete(f"{BASE}/delete/{SS58}/{FOLDER}/{file_id}").mock(
        return_value=httpx.Response(200, json={"Success": {"status": "deleted"}})
    )
    doc = document_of(invoke(["files", "delete", "a.bin", "--yes"], env))
    assert doc == {
        "deleted": [{"path": "a.bin", "file_id": file_id, "status": "deleted"}],
        "failed": [],
    }


@respx.mock
def test_delete_of_a_missing_file_is_not_found(env: dict[str, str | None]) -> None:
    file_id = hashes.path_hash("a.bin").hex()
    respx.delete(f"{BASE}/delete/{SS58}/{FOLDER}/{file_id}").mock(
        return_value=httpx.Response(404, json={"Error": {"error": "not_found", "message": "no"}})
    )
    assert error_of(invoke(["files", "delete", "a.bin", "--yes"], env))["code"] == "not_found"


@respx.mock
def test_delete_many_in_one_batch(env: dict[str, str | None]) -> None:
    ids = [hashes.path_hash(p).hex() for p in ("a", "b", "c", "d")]
    deleted = [{"file_id": i, "status": "deleted"} for i in ids]
    respx.post(f"{BASE}/delete_files").mock(
        return_value=httpx.Response(
            200, json={"Success": {"deleted": deleted, "errors": [], "files_deleted": 4}}
        )
    )
    result = invoke(["--output", "text", "files", "delete", "a", "b", "c", "d", "--yes"], env)
    assert result.exit_code == 0
    assert result.stdout.count("deleted") == 4


@respx.mock
def test_delete_many_with_some_failures_is_partial(env: dict[str, str | None]) -> None:
    a, b = hashes.path_hash("a").hex(), hashes.path_hash("b").hex()
    body = {
        "deleted": [{"file_id": a, "status": "deleted"}],
        "errors": [{"file_id": b, "code": "conflict", "message": "moved"}],
        "files_deleted": 1,
    }
    respx.post(f"{BASE}/delete_files").mock(
        return_value=httpx.Response(200, json={"Success": body})
    )
    result = invoke(["files", "delete", "a", "b", "--yes"], env)
    error = error_of(result)
    assert (error["code"], error["side_effects"]) == ("partial_failure", "partial")
    assert error["details"]["cause"]["code"] == "conflict"


@pytest.mark.parametrize(
    ("codes", "expected"),
    [(["not_found", "not_found"], "not_found"), (["conflict", "nope"], "validation")],
)
@respx.mock
def test_delete_many_all_failed_keeps_one_code(
    env: dict[str, str | None], codes: list[str], expected: str
) -> None:
    ids = [hashes.path_hash(p).hex() for p in ("a", "b")]
    errors = [{"file_id": i, "code": c, "message": "m"} for i, c in zip(ids, codes, strict=True)]
    respx.post(f"{BASE}/delete_files").mock(
        return_value=httpx.Response(200, json={"Success": {"deleted": [], "errors": errors}})
    )
    result = invoke(["files", "delete", "a", "b", "--yes"], env)
    error = error_of(result)
    assert error["code"] == expected
    assert result.stdout == ""


@respx.mock
def test_delete_many_batch_failure_after_a_batch_is_partial(
    env: dict[str, str | None], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("hippius_drive.ext.cli.MAX_BATCH_DELETE", 1)
    a = hashes.path_hash("a").hex()
    respx.post(f"{BASE}/delete_files").mock(
        side_effect=[
            httpx.Response(
                200, json={"Success": {"deleted": [{"file_id": a, "status": "deleted"}]}}
            ),
            httpx.Response(500, json={"Error": {"error": "internal", "message": "boom"}}),
        ]
    )
    error = error_of(invoke(["files", "delete", "a", "b", "--yes"], env))
    assert error["code"] == "partial_failure"
    assert error["details"]["cause"]["side_effects"] == "partial"


@respx.mock
def test_delete_many_failing_first_keeps_its_code(env: dict[str, str | None]) -> None:
    respx.post(f"{BASE}/delete_files").mock(
        return_value=httpx.Response(403, json={"Error": {"error": "forbidden", "message": "no"}})
    )
    assert error_of(invoke(["files", "delete", "a", "b", "--yes"], env))["code"] == "permission"


def test_delete_dry_run_needs_no_yes(env: dict[str, str | None]) -> None:
    doc = document_of(invoke(["files", "delete", "a.bin", "--dry-run"], env))
    assert doc["confirmation"] is True
    assert doc["plan"][0]["action"] == "delete"


def test_delete_names_at_most_three_paths(env: dict[str, str | None]) -> None:
    error = error_of(invoke(["files", "delete", "a", "b", "c", "d", "e"], env))
    assert "and 2 more" in error["message"]


# --- create -----------------------------------------------------------------------------


@respx.mock
def test_create_directories(env: dict[str, str | None]) -> None:
    route = respx.post(f"{BASE}/register_folder_entries").mock(
        return_value=httpx.Response(200, json={"Success": {"status": "ok"}})
    )
    doc = document_of(invoke(["files", "create", "docs/", "docs/2026", "--directory"], env))
    assert doc == {"created": ["docs", "docs/2026"]}
    assert route.called
    text = invoke(["files", "create", "x", "--directory", "--output", "text"], env)
    assert "created  x/" in text.stdout


def test_create_without_directory_is_usage(env: dict[str, str | None]) -> None:
    error = error_of(invoke(["files", "create", "docs"], env))
    assert (error["code"], error["hint"]) == ("usage", "pass `--directory`")


def test_create_dry_run(env: dict[str, str | None]) -> None:
    doc = document_of(invoke(["files", "create", "docs", "--directory", "--dry-run"], env))
    assert doc["plan"] == [{"action": "create_dir", "path": "docs"}]


# --- drive selection --------------------------------------------------------------------


@respx.mock
def test_drive_flag_picks_one_of_several(env: dict[str, str | None]) -> None:
    enroll(env, "work")
    route = respx.get(f"{BASE}/browse/{SS58}/{hashes_folder('work')}").mock(
        return_value=httpx.Response(200, json={"Success": {"folders": [], "files": []}})
    )
    assert invoke(["files", "list", "--drive", "work"], env).exit_code == 0
    assert route.called


def hashes_folder(label: str) -> str:
    return kdf.folder_hash(label)


def test_several_drives_and_no_flag_is_usage(env: dict[str, str | None]) -> None:
    enroll(env, "work")
    error = error_of(invoke(["files", "list"], env))
    assert error["code"] == "usage"
    assert "`default`" in error["message"] and "`work`" in error["message"]
    assert error["hint"] == "pass `--drive LABEL`"


def test_a_drive_with_no_key_is_usage(env: dict[str, str | None]) -> None:
    error = error_of(invoke(["files", "list", "--drive", "nope"], env))
    assert error["code"] == "usage"
    assert "key import --drive nope" in error["hint"]
