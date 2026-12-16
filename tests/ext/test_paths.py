"""Tree walks, listings, download targets, compare-and-swap replaces, and the phrase file."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx

from hippius_drive.crypto import file_cipher, hashes
from hippius_drive.ext import keystore, paths
from hippius_drive.ext.failure import ExtError
from hippius_drive.identity import Identity
from tests.ext.conftest import BASE, FOLDER, MASTER, SS58, document_of, error_of, file_json, invoke
from tests.helpers import manifest_from

if sys.platform == "win32":
    import _winapi

UPLOADED = {"Success": {"upload_id": "u", "timestamp": 1, "revision_id": [2] * 32}}
posix_only = pytest.mark.skipif(os.name != "posix", reason="symlinks and file modes")


def key() -> bytes:
    return Identity.from_master(MASTER, "default", account_ss58=SS58).encryption_key


def state(*rows: dict[str, Any]) -> respx.Route:
    return respx.get(f"{BASE}/get_state/{SS58}/{FOLDER}").mock(
        return_value=httpx.Response(200, json={"Success": {"files": list(rows), "has_more": False}})
    )


def browse(*rows: dict[str, Any]) -> respx.Route:
    body = {"folders": [], "files": list(rows), "has_more": False}
    return respx.get(f"{BASE}/browse/{SS58}/{FOLDER}").mock(
        return_value=httpx.Response(200, json={"Success": body})
    )


def downloads(files: dict[str, bytes]) -> dict[str, respx.Route]:
    routes = {}
    for path, body in files.items():
        file_id = hashes.path_hash(path).hex()
        routes[path] = respx.get(f"{BASE}/download/{SS58}/{FOLDER}/{file_id}").mock(
            return_value=httpx.Response(200, content=file_cipher.encrypt_bytes(body, key()))
        )
    return routes


def conflict(revision: list[int] | None, code: str = "conflict") -> httpx.Response:
    body: dict[str, Any] = {"error": code, "message": "Sync required."}
    if revision is not None:
        body["current_revision_id"] = revision
        body["current_revision_seq"] = 4
    return httpx.Response(409, json={"Conflict": body})


def local(tmp_path: Path) -> str:
    path = tmp_path / "a.bin"
    path.write_bytes(b"hello")
    return str(path)


# --- walking a local tree ---------------------------------------------------------------


def test_two_local_names_for_one_remote_path_are_refused(tmp_path: Path) -> None:
    # Built by hand: macOS will not hold an NFC and an NFD name side by side.
    tree = paths.Tree(
        files=[(tmp_path / "café", "café"), (tmp_path / "café", "café")],
        empty_dirs=[],
        skipped=[],
    )
    with pytest.raises(ExtError, match="both map to"):
        paths.check_targets(tree)


@pytest.mark.usefixtures("enrolled")
def test_an_unstorable_name_is_refused_before_any_request(
    env: dict[str, str | None], tmp_path: Path
) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "zero\u200bwidth.txt").write_bytes(b"z")
    with respx.mock(assert_all_called=False) as mock:
        error = error_of(invoke(["files", "upload", str(src), "w", "--recursive"], env))
        assert not mock.calls
    assert (error["code"], error["side_effects"]) == ("usage", "none")
    assert "cannot be stored" in error["message"]


def test_an_unreadable_directory_stops_the_walk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def walk(_root: Path, onerror: Any) -> Any:
        onerror(PermissionError(13, "Permission denied", "src/private"))
        return iter(())

    monkeypatch.setattr(paths.os, "walk", walk)
    with pytest.raises(ExtError, match="cannot read src/private: Permission denied"):
        paths.walk_tree(tmp_path, "")


def test_the_root_of_a_prefixed_empty_tree_is_one_directory(tmp_path: Path) -> None:
    tree = paths.walk_tree(tmp_path, "w")
    assert (tree.files, tree.empty_dirs, tree.skipped) == ([], ["w"], [])


def test_a_windows_junction_is_skipped(tmp_path: Path) -> None:
    if sys.platform != "win32":
        pytest.skip("directory junctions exist only on Windows")
    target = tmp_path / "target"
    target.mkdir()
    (target / "x.txt").write_bytes(b"x")
    src = tmp_path / "src"
    src.mkdir()
    _winapi.CreateJunction(str(target), str(src / "j"))
    tree = paths.walk_tree(src, "")
    assert [str(p) for p, _ in tree.skipped] == [str(src / "j")]
    assert tree.files == []


# --- listing ----------------------------------------------------------------------------


@pytest.mark.usefixtures("enrolled")
@respx.mock
def test_a_row_with_no_stored_path_is_placed_by_its_id(
    env: dict[str, str | None], tmp_path: Path
) -> None:
    state({**file_json("w/a.txt"), "relative_path": None})
    upload = respx.post(f"{BASE}/upload").mock(return_value=httpx.Response(200, json=UPLOADED))
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.txt").write_bytes(b"alpha")
    error = error_of(invoke(["files", "upload", str(src), "w", "--recursive"], env))
    assert (error["code"], error["details"]) == ("conflict", {"existing": ["w/a.txt"]})
    assert upload.calls == []


# --- where a download lands -------------------------------------------------------------


@pytest.mark.usefixtures("enrolled")
@respx.mock
def test_a_file_that_is_also_a_directory_is_refused(
    env: dict[str, str | None], tmp_path: Path
) -> None:
    files = {"a": b"file", "a/b": b"bravo", "c": b"charlie"}
    state(*(file_json(path) for path in files))
    routes = downloads(files)
    dest = tmp_path / "out"
    result = invoke(["files", "download", "", str(dest), "--recursive"], env)
    assert error_of(result)["code"] == "partial_failure"
    assert '"reason": "is a local directory for a/b; move one to download it"' in result.stdout
    assert routes["a"].calls == []
    assert (dest / "a" / "b").read_bytes() == b"bravo"
    assert (dest / "c").read_bytes() == b"charlie"


@pytest.mark.skipif(sys.platform == "linux", reason="Linux disks are case-sensitive")
def test_names_that_differ_only_in_case_are_refused() -> None:  # pragma: no cover - not Linux
    refused = paths.unwritable(["docs/A.txt", "docs/a.txt", "docs/b.txt"], "docs")
    assert refused == {
        "docs/A.txt": "is one local file with docs/a.txt; move one to download it",
        "docs/a.txt": "is one local file with docs/A.txt; move one to download it",
    }


@pytest.mark.skipif(sys.platform != "linux", reason="macOS and Windows disks fold case")
def test_names_that_differ_only_in_case_are_written_on_linux() -> None:
    assert paths.unwritable(["A.txt", "a.txt"], "") == {}


@pytest.mark.skipif(sys.platform != "win32", reason="only Windows forbids these names")
def test_names_windows_cannot_hold_are_refused() -> None:  # pragma: no cover - Windows
    refused = paths.unwritable(["aux/a:b", "aux/con.txt", "aux/.../y", "aux/ok.txt"], "aux")
    assert refused == {
        "aux/a:b": "has ':', which a Windows file name cannot hold; move it to download it",
        "aux/con.txt": "has 'con.txt', a reserved Windows device name; move it to download it",
        "aux/.../y": "has '...', which Windows reads as no name; move it to download it",
    }


@pytest.mark.skipif(sys.platform == "win32", reason="Windows refuses these names")
def test_windows_names_are_written_elsewhere() -> None:
    assert paths.unwritable(["a:b", "con.txt"], "") == {}


@pytest.mark.parametrize("platform", ["win32", "darwin"])
def test_the_platform_decides_how_local_names_compare(
    monkeypatch: pytest.MonkeyPatch, platform: str
) -> None:
    monkeypatch.setattr(paths.sys, "platform", platform)
    refused = paths.unwritable(["X", "x", "d/a:b", "d/con.txt", "d/../y", "d/ok"], "d")
    assert "X" in refused
    assert "x" in refused
    assert ("d/a:b" in refused) is (platform == "win32")
    assert ("d/con.txt" in refused) is (platform == "win32")
    assert "d/ok" not in refused


@posix_only
@pytest.mark.usefixtures("enrolled")
@respx.mock
def test_a_path_that_leaves_the_destination_is_refused(
    env: dict[str, str | None], tmp_path: Path
) -> None:
    state(file_json("sub/x.txt"))
    download = respx.get(url__startswith=f"{BASE}/download/")
    dest = tmp_path / "out"
    dest.mkdir()
    (tmp_path / "elsewhere").mkdir()
    (dest / "sub").symlink_to(tmp_path / "elsewhere", target_is_directory=True)
    error = error_of(invoke(["files", "download", "", str(dest), "--recursive"], env))
    assert error["code"] == "usage"
    assert "lands outside" in error["message"]
    assert download.calls == []
    assert list((tmp_path / "elsewhere").iterdir()) == []


# --- replacing by compare-and-swap -----------------------------------------------------


@pytest.mark.usefixtures("enrolled")
@respx.mock
def test_overwrite_of_an_unlisted_row_quotes_the_revision_the_409_names(
    env: dict[str, str | None], tmp_path: Path
) -> None:
    browse()
    upload = respx.post(f"{BASE}/upload").mock(
        side_effect=[conflict([5] * 32), httpx.Response(200, json=UPLOADED)]
    )
    args = ["files", "upload", local(tmp_path), "a.bin", "--overwrite", "--yes"]
    assert document_of(invoke(args, env))["replaced"] is True
    manifest = manifest_from(upload.calls.last.request)
    assert (manifest["base_revision_id"], manifest["revision_seq"]) == ([5] * 32, 5)


@pytest.mark.usefixtures("enrolled")
@respx.mock
def test_overwrite_gives_up_after_the_second_conflict(
    env: dict[str, str | None], tmp_path: Path
) -> None:
    browse()
    upload = respx.post(f"{BASE}/upload").mock(return_value=conflict([5] * 32))
    args = ["files", "upload", local(tmp_path), "a.bin", "--overwrite", "--yes"]
    error = error_of(invoke(args, env))
    assert (error["code"], error["message"]) == (
        "conflict",
        "a.bin changed since it was read; rerun to replace the newer version",
    )
    assert len(upload.calls) == 2


@pytest.mark.usefixtures("enrolled")
@pytest.mark.parametrize(
    ("answer", "message"),
    [
        (conflict([0] * 32), "a.bin was moved or deleted since it was read"),
        (conflict(None, "target_gone"), "a.bin was moved or deleted since it was read"),
        (conflict(None), "a.bin: the server refused the upload"),
    ],
)
@respx.mock
def test_overwrite_of_a_listed_file_says_why_it_lost(
    env: dict[str, str | None], tmp_path: Path, answer: httpx.Response, message: str
) -> None:
    browse(file_json("a.bin"))
    respx.post(f"{BASE}/upload").mock(return_value=answer)
    args = ["files", "upload", local(tmp_path), "a.bin", "--overwrite", "--yes"]
    error = error_of(invoke(args, env))
    assert error["code"] == "conflict"
    assert error["message"].startswith(message)


# --- the phrase file --------------------------------------------------------------------


def test_a_phrase_must_come_from_a_regular_file(tmp_path: Path) -> None:
    # POSIX opens a directory and fstat refuses it; Windows refuses the open.
    with pytest.raises(ExtError, match=r"not a regular file|cannot read"):
        keystore.read_phrase_file(tmp_path)


@posix_only
def test_a_symlinked_phrase_file_is_not_followed(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.write_text(MASTER)
    real.chmod(0o600)
    link = tmp_path / "link"
    link.symlink_to(real)
    with pytest.raises(ExtError, match="cannot read"):
        keystore.read_phrase_file(link)


@posix_only
def test_a_phrase_file_others_can_read_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "phrase"
    path.write_text(MASTER)
    path.chmod(0o644)
    with pytest.raises(ExtError, match="readable by other users"):
        keystore.read_phrase_file(path)


def test_a_phrase_typed_as_the_file_name_is_not_echoed() -> None:
    with pytest.raises(ExtError) as caught:
        keystore.read_phrase_file(Path(MASTER))
    assert "the given path" in caught.value.message
    assert "abandon" not in caught.value.message
