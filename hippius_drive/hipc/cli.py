"""``hipc-drive``: Drive files and keys in ``hipc``'s grammar (``hipc drive files ...``).

The dialect is ``hipc``'s (TENETS.md sections 2 to 5 and 9): resource then
verb, a JSON document per success, one JSON error object per failure, exit
codes 0, 1 and 2, ``--yes`` before a delete or an overwrite, and ``--dry-run``
that sends nothing. The extension contract it speaks is v1: ``__hipc
metadata`` and ``__hipc schema`` describe it to ``hipc`` without the network.
"""

from __future__ import annotations

import json
import os
import sys
import traceback
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, NoReturn

import click

from hippius_drive import __version__, errors
from hippius_drive import cli as legacy
from hippius_drive.client import Client
from hippius_drive.crypto import hashes, kdf
from hippius_drive.hipc import env as hipc_env
from hippius_drive.hipc import keystore, schema, trees
from hippius_drive.hipc.failure import (
    HipcError,
    from_drive_error,
    register_secret,
    scrub,
    usage,
)
from hippius_drive.hipc.schema import Leaf
from hippius_drive.hipc.state import Run
from hippius_drive.models import (
    MAX_BATCH_DELETE,
    MAX_FOLDER_ENTRIES_BATCH,
    MAX_LISTING_PAGE_SIZE,
    MIN_SEARCH_QUERY_LENGTH,
    BrowseFolderEntry,
    RemoteFileEntry,
    RenameSpec,
    SearchFilters,
    SearchHit,
)

NAME = "drive"
BINARY = "hipc-drive"
GROUPS = ("files", "key")
ABOUT = "Hippius Drive files, end-to-end encrypted on this machine, and the keys that open them"

PAGE_SIZE = 100
"""Items per page when ``--limit`` is not given (TENETS.md section 6)."""

MAX_PAGES = 1000
"""``--all`` stops here with ``internal`` rather than print a list cut short."""

LEAVES: dict[tuple[str, ...], Leaf] = {}
"""What each leaf does to the server, for ``__hipc schema``. A test keeps it whole."""

_EPILOG = (
    "Global flags, anywhere on the line: --output auto|text|json, --json, --yes, "
    "--dry-run, --no-input, --quiet, --debug."
)


class Entry(click.Group):
    """The root group: reads the mode before parsing, and turns every failure into one object."""

    def main(
        self,
        args: Sequence[str] | None = None,
        prog_name: str | None = None,
        complete_var: str | None = None,
        standalone_mode: bool = True,
        windows_expand_args: bool = True,
        **extra: Any,
    ) -> NoReturn:
        """Run the command line and exit 0, 1 or 2.

        Args:
            args: The words after the program name; ``sys.argv[1:]`` by default.
            prog_name: The program name for help.
            complete_var: Unused; there is no shell completion.
            standalone_mode: Unused; this always exits.
            windows_expand_args: Unused.
            **extra: Unused.
        """
        del complete_var, standalone_mode, windows_expand_args, extra
        environ = dict(os.environ)
        flags, rest, problem = hipc_env.split_globals(list(sys.argv[1:] if args is None else args))
        run = Run(flags=flags, json=hipc_env.json_mode(flags, environ), environ=environ)
        sys.exit(self._execute(run, rest, problem, prog_name or BINARY))

    def _execute(self, run: Run, rest: list[str], problem: HipcError | None, prog: str) -> int:
        try:
            if problem is not None:
                raise problem
            outcome = click.Group.main(
                self, args=rest, prog_name=prog, standalone_mode=False, obj=run
            )
            return outcome if isinstance(outcome, int) else 0
        except Exception as exc:
            return _report(run, _as_error(run, exc))


def _as_error(run: Run, exc: Exception) -> HipcError:  # noqa: PLR0911 - one arm per kind
    if isinstance(exc, HipcError):
        return exc
    if isinstance(exc, errors.DriveError):
        return from_drive_error(exc, wrote=run.wrote)
    if isinstance(exc, click.UsageError):
        where = exc.ctx.command_path if exc.ctx is not None else BINARY
        message = exc.format_message() if exc.message else "a command is missing"
        return usage(message, f"run `{where} --help`")
    if isinstance(exc, click.Abort):
        return usage("the prompt was not answered", "pass the value as a flag or a variable")
    if isinstance(exc, click.ClickException):
        return usage(exc.format_message())
    if isinstance(exc, ValueError):
        return usage(str(exc))
    if isinstance(exc, OSError):
        return usage(f"cannot use `{exc.filename}`: {exc.strerror}")
    if run.flags.debug:
        click.echo(scrub("".join(traceback.format_exception(exc))), err=True)
    return HipcError("internal", f"unexpected failure: {type(exc).__name__}")


def _report(run: Run, error: HipcError) -> int:
    body = error.document()["error"]
    if run.json:
        click.echo(json.dumps(error.document()), err=True)
    else:
        click.echo(f"error: {body['message']}", err=True)
        if body["hint"]:
            click.echo(f"hint: {body['hint']}", err=True)
    return error.exit_code


def leaf(
    group: click.Group, name: str, info: Leaf
) -> Callable[[Callable[..., Any]], click.Command]:
    """Register a leaf command and what it does to the server.

    Args:
        group: The group it sits in.
        name: The verb.
        info: Its effect and confirmation.

    Returns:
        The decorator.
    """

    def wrap(function: Callable[..., Any]) -> click.Command:
        LEAVES[(group.name or "", name)] = info
        return group.command(name)(function)

    return wrap


_DRIVE = click.option(
    "--drive",
    "drive",
    metavar="LABEL",
    default=None,
    help="The enrolled drive to act on; the only one when omitted.",
)


def _paged(function: Callable[..., Any]) -> Callable[..., Any]:
    function = click.option(
        "--all", "follow_all", is_flag=True, help="Follow every page: one JSON array."
    )(function)
    function = click.option(
        "--page-token",
        metavar="TOKEN",
        default=None,
        help="The page to fetch, from a previous answer's next_page_token.",
    )(function)
    return click.option(
        "--limit",
        type=click.IntRange(1, MAX_LISTING_PAGE_SIZE),
        metavar="COUNT",
        default=None,
        help=f"Items per page, at most {MAX_LISTING_PAGE_SIZE}; {PAGE_SIZE} by default.",
    )(function)


@click.group(
    cls=Entry,
    name=BINARY,
    epilog=_EPILOG,
    context_settings={"help_option_names": ["-h", "--help"]},
)
@click.version_option(__version__, "-V", "--version", prog_name=BINARY)
@click.pass_context
def main(ctx: click.Context) -> None:
    """Hippius Drive files, encrypted on this machine, in hipc's grammar."""
    run: Run = ctx.obj
    if ctx.invoked_subcommand == "__hipc":
        return
    hipc_env.check_contract(run.environ)
    if run.handoff:
        hipc_env.check_handoff_server(run.config().server_url)


@main.group()
def files() -> None:
    """List, read, move, upload, download, and delete Drive files."""


@main.group()
def key() -> None:
    """Enroll the drive keys this machine holds; the master phrase is never stored."""


# --- files ------------------------------------------------------------------------------


@leaf(
    files,
    "list",
    Leaf("read", pagination=True, arg_help={"prefix": "The directory; the root when omitted"}),
)
@click.argument("prefix", default="")
@_paged
@_DRIVE
@click.pass_obj
def files_list(
    run: Run,
    prefix: str,
    limit: int | None,
    page_token: str | None,
    follow_all: bool,
    drive: str | None,
) -> None:
    """One directory of the drive, folders first."""
    prefix = _directory(prefix)
    offset = _start(page_token, follow_all)
    if run.flags.dry_run:
        run.plan([{"action": "list", "path": prefix}])
        return
    with run.client(drive) as client:

        def fetch(start: int, size: int) -> tuple[list[dict[str, Any]], bool]:
            page = client.files.browse(prefix, offset=start, limit=size)
            entries = [*page.folders, *page.files]
            return [_entry_row(prefix, entry) for entry in entries], page.has_more

        items, after = _collect(fetch, offset, limit or PAGE_SIZE, follow_all)
    _emit_list(run, items, after, follow_all, _list_line)


@leaf(files, "get", Leaf("read", arg_help={"path": "The file's path in the drive"}))
@click.argument("path")
@_DRIVE
@click.pass_obj
def files_get(run: Run, path: str, drive: str | None) -> None:
    """One file's metadata."""
    path = hashes.validate_stored_path(path)
    if run.flags.dry_run:
        run.plan([{"action": "get", "path": path}])
        return
    with run.client(drive) as client:
        entry = client.files.lookup(path)
    if entry is None:
        raise _no_file(path)
    run.emit(_file_row(entry), _pairs)


@leaf(files, "search", Leaf("read", pagination=True, arg_help={"query": "At least 3 characters"}))
@click.argument("query")
@_paged
@_DRIVE
@click.pass_obj
def files_search(
    run: Run,
    query: str,
    limit: int | None,
    page_token: str | None,
    follow_all: bool,
    drive: str | None,
) -> None:
    """Files whose names match QUERY, in every drive of the account."""
    term = query.strip()
    if len(term) < MIN_SEARCH_QUERY_LENGTH:
        raise usage(
            f"the search term needs at least {MIN_SEARCH_QUERY_LENGTH} characters",
            "pass a longer QUERY",
        )
    offset = _start(page_token, follow_all)
    if run.flags.dry_run:
        run.plan([{"action": "search", "query": term}])
        return
    with run.client(drive) as client:

        def fetch(start: int, size: int) -> tuple[list[dict[str, Any]], bool]:
            page = client.files.search(SearchFilters(q=term), offset=start, limit=size)
            return [_hit_row(hit) for hit in page.files], page.has_more

        items, after = _collect(fetch, offset, limit or PAGE_SIZE, follow_all)
    _emit_list(run, items, after, follow_all, _hit_line)


@leaf(
    files,
    "upload",
    Leaf(
        "write",
        confirmation=True,
        confirmation_when="`--overwrite` is given",
        arg_help={
            "local": "The file, or with --recursive the directory",
            "remote": "Where it goes",
        },
    ),
)
@click.argument("local", type=click.Path(exists=True, path_type=Path))
@click.argument("remote")
@click.option(
    "--overwrite", is_flag=True, help="Replace what is there, by compare-and-swap; needs --yes."
)
@click.option("--recursive", is_flag=True, help="LOCAL is a directory: upload every file under it.")
@_DRIVE
@click.pass_obj
def files_upload(
    run: Run, local: Path, remote: str, overwrite: bool, recursive: bool, drive: str | None
) -> None:
    """Encrypt LOCAL on this machine and upload it to REMOTE."""
    if recursive:
        trees.upload(run, local, remote, overwrite=overwrite, drive=drive)
        return
    if local.is_dir():
        raise usage(f"`{local}` is a directory", "pass `--recursive` to upload it")
    remote = hashes.validate_stored_path(remote)
    size = local.stat().st_size
    if run.flags.dry_run:
        step = {"action": "upload", "path": remote, "bytes": size, "overwrite": overwrite}
        run.plan([step], confirmation=overwrite)
        return
    run.token()
    if overwrite:
        run.confirm(f"replace `{remote}` if it exists")
    with run.client(drive) as client:
        result, replaced = (_replace if overwrite else _create)(run, client, local, remote)
        file_id = client.files.file_id(remote)
    document = {
        "path": remote,
        "file_id": file_id,
        "revision_id": result.revision_id.hex(),
        "size_bytes": size,
        "replaced": replaced,
    }
    run.emit(document, _pairs)


def _create(run: Run, client: Client, local: Path, remote: str) -> tuple[Any, bool]:
    try:
        with run.write():
            return client.files.put(local, remote), False
    except errors.Conflict as exc:
        if not legacy._names_a_revision(exc):
            raise
        raise HipcError(
            "conflict",
            f"`{remote}` already exists",
            hint="pass `--overwrite --yes` to replace it",
            http_status=exc.status,
        ) from exc


def _replace(run: Run, client: Client, local: Path, remote: str) -> tuple[Any, bool]:
    current = client.files.lookup(remote)
    if current is not None and current.file_id != client.files.file_id(remote):
        raise HipcError(
            "conflict",
            f"`{remote}` was stored by the desktop app under another id (an NFD name)",
            hint="replace it from the desktop app, or delete it with `hipc-drive files delete`",
        )
    try:
        with run.write():
            result, base = legacy._overwrite(client, local, remote, current)
    except legacy.ConflictExit as exc:
        raise HipcError(
            "conflict", exc.format_message(), hint="run the command again", http_status=409
        ) from exc
    return result, base is not None


@leaf(
    files,
    "download",
    Leaf(
        "read",
        arg_help={"remote": "A path, or a 64-character file id", "local": "Where to write it"},
    ),
)
@click.argument("remote")
@click.argument("local", type=click.Path(path_type=Path))
@click.option(
    "--recursive", is_flag=True, help="REMOTE is a directory: download every file under it."
)
@_DRIVE
@click.pass_obj
def files_download(run: Run, remote: str, local: Path, recursive: bool, drive: str | None) -> None:
    """Download REMOTE and decrypt it to LOCAL, replacing a file there."""
    if recursive:
        trees.download(run, remote, local, drive)
        return
    if local.is_dir():
        raise usage(f"`{local}` is a directory", "give the file path to write")
    file_id = _file_id(remote)
    if run.flags.dry_run:
        run.plan([{"action": "download", "path": remote, "local": str(local)}])
        return
    with run.client(drive) as client:
        try:
            info = client.files.get(file_id, local)
        except errors.NotFound as exc:
            raise _no_file(remote, exc.status) from exc
    revision = info.revision_id.hex() if info.revision_id is not None else None
    document = {
        "path": remote,
        "file_id": file_id,
        "local": str(local),
        "size_bytes": info.size_bytes,
        "revision_id": revision,
    }
    run.emit(document, _pairs)


@leaf(
    files,
    "move",
    Leaf("write", arg_help={"from_path": "Where the file is", "to_path": "Where it goes"}),
)
@click.argument("from_path", metavar="FROM")
@click.argument("to_path", metavar="TO")
@_DRIVE
@click.pass_obj
def files_move(run: Run, from_path: str, to_path: str, drive: str | None) -> None:
    """Move or rename a file without uploading it again."""
    source = hashes.validate_stored_path(from_path)
    target = hashes.validate_stored_path(to_path)
    if run.flags.dry_run:
        run.plan([{"action": "move", "from": source, "to": target}])
        return
    with run.client(drive) as client:
        entry = client.files.lookup(source)
        if entry is None:
            raise _no_file(source)
        with run.write():
            result = client.files.rename([RenameSpec(source, target, entry.revision_id)])
    if result.failures:
        raise _rename_failure(source, target, result.failures[0].reason)
    if not result.successes:
        raise HipcError("internal", "the Drive server answered the move with no result")
    moved = result.successes[0]
    document = {
        "from": source,
        "to": target,
        "file_id": moved.new_path_hash.hex(),
        "revision_id": moved.new_revision_id.hex(),
        "revision_seq": moved.new_revision_seq,
    }
    run.emit(document, _pairs)


def _rename_failure(source: str, target: str, reason: str) -> HipcError:
    if reason == "not_found":
        return _no_file(source)
    if reason == "target_exists":
        return HipcError(
            "conflict",
            f"`{target}` already exists",
            hint=f"run `hipc-drive files delete {target} --yes` first, or move to another path",
            details={"reason": reason},
        )
    if reason == "revision_mismatch":
        return HipcError(
            "conflict",
            f"`{source}` changed while it was being moved",
            hint="run the command again",
            details={"reason": reason},
        )
    return HipcError(
        "internal",
        f"the Drive server could not move `{source}`",
        retryable=True,
        details={"reason": reason},
    )


@leaf(
    files,
    "delete",
    Leaf("delete", confirmation=True, arg_help={"paths": "Paths, or 64-character file ids"}),
)
@click.argument("paths", nargs=-1, required=True)
@_DRIVE
@click.pass_obj
def files_delete(run: Run, paths: tuple[str, ...], drive: str | None) -> None:
    """Delete files; there is no undo. Needs --yes."""
    targets = {_file_id(path): path for path in paths}
    if run.flags.dry_run:
        steps = [{"action": "delete", "path": p, "file_id": i} for i, p in targets.items()]
        run.plan(steps, confirmation=True)
        return
    run.token()
    shown = ", ".join(f"`{path}`" for path in list(targets.values())[:3])
    more = f" and {len(targets) - 3} more" if len(targets) > 3 else ""  # noqa: PLR2004
    run.confirm(f"delete {shown}{more}")
    with run.client(drive) as client:
        if len(targets) == 1:
            report = _delete_one(run, client, targets)
        else:
            report = _delete_many(run, client, targets)
    run.emit(report, _delete_lines)


def _delete_one(run: Run, client: Client, targets: dict[str, str]) -> dict[str, Any]:
    ((file_id, path),) = targets.items()
    try:
        with run.write():
            result = client.files.delete(file_id)
    except errors.NotFound as exc:
        raise _no_file(path, exc.status) from exc
    return {"deleted": [{"path": path, "file_id": file_id, "status": result.status}], "failed": []}


def _delete_many(run: Run, client: Client, targets: dict[str, str]) -> dict[str, Any]:
    report: dict[str, Any] = {"deleted": [], "failed": []}
    ids = list(targets)
    try:
        for start in range(0, len(ids), MAX_BATCH_DELETE):
            with run.write():
                result = client.files.delete_many(ids[start : start + MAX_BATCH_DELETE])
            report["deleted"] += [
                {
                    "path": targets.get(d.file_id, d.file_id),
                    "file_id": d.file_id,
                    "status": d.status,
                }
                for d in result.deleted
            ]
            report["failed"] += [
                {
                    "path": targets.get(f.file_id, f.file_id),
                    "file_id": f.file_id,
                    "code": f.code,
                    "message": f.message,
                }
                for f in result.errors
            ]
    except errors.DriveError as exc:
        if run.written:
            raise trees.partial(run, report, from_drive_error(exc, wrote=True), "partial") from exc
        raise
    if report["failed"]:
        raise _delete_failure(run, report)
    return report


def _delete_failure(run: Run, report: dict[str, Any]) -> HipcError:
    codes = {row["code"] for row in report["failed"]}
    same = codes if len(codes) == 1 and codes <= {"conflict", "not_found"} else {"validation"}
    cause = HipcError(
        same.pop(),
        f"{len(report['failed'])} files were not deleted",
        details={"failed": report["failed"]},
    )
    if report["deleted"]:
        return trees.partial(run, report, cause, "partial")
    return cause


@leaf(
    files,
    "create",
    Leaf("write", arg_help={"paths": "Directory paths in the drive"}),
)
@click.argument("paths", nargs=-1, required=True)
@click.option(
    "--directory", is_flag=True, help="Create PATHs as empty directories (required in v1)."
)
@_DRIVE
@click.pass_obj
def files_create(run: Run, paths: tuple[str, ...], directory: bool, drive: str | None) -> None:
    """Create empty directories, so they list before a file is in them."""
    if not directory:
        raise usage("`files create` makes directories only", "pass `--directory`")
    clean = [hashes.validate_stored_path(path.removesuffix("/")) for path in paths]
    if run.flags.dry_run:
        run.plan([{"action": "create_dir", "path": path} for path in clean])
        return
    with run.client(drive) as client:
        for start in range(0, len(clean), MAX_FOLDER_ENTRIES_BATCH):
            with run.write():
                client.folders.make_dirs(clean[start : start + MAX_FOLDER_ENTRIES_BATCH])
    run.emit({"created": clean}, lambda doc: [f"created  {path}/" for path in doc["created"]])


# --- key --------------------------------------------------------------------------------


@leaf(key, "import", Leaf("write"))
@click.option(
    "--phrase-file",
    type=click.Path(path_type=Path),
    default=None,
    help="The master phrase in an owner-only file; asked for, hidden, when omitted.",
)
@click.option(
    "--drive",
    "drives",
    metavar="LABEL",
    multiple=True,
    required=True,
    help="A drive to enroll; repeat for several.",
)
@click.option(
    "--account",
    metavar="SS58",
    default=None,
    help="The account that owns the drives; the configured one when omitted.",
)
@click.pass_obj
def key_import(
    run: Run, phrase_file: Path | None, drives: tuple[str, ...], account: str | None
) -> None:
    """Enroll drives from the master phrase, at a terminal only; the phrase is not stored."""
    _require_terminal(run)
    owner = keystore.check_account(account or _configured_account(run))
    root = keystore.directory(run.environ)
    labels = list(dict.fromkeys(label.strip() for label in drives))
    if any(not label for label in labels):
        raise usage("a drive label is empty", "pass `--drive LABEL`")
    for label in labels:
        if keystore.find(root, label) is not None:
            raise usage(
                f"the drive `{label}` is already enrolled",
                f"run `hipc-drive key delete --drive {label} --yes` first",
            )
    if run.flags.dry_run:
        run.plan(
            [{"action": "import_key", "path": str(keystore.key_path(root, x))} for x in labels]
        )
        return
    if phrase_file is None and run.json:
        raise usage(
            "JSON output never prompts, so `key import` cannot ask for the phrase",
            "pass `--phrase-file FILE`, or `--output text` to be asked",
        )
    phrase = _read_phrase(phrase_file)
    rows = []
    for label in labels:
        folder = kdf.derive_folder_mnemonic(phrase, label)
        register_secret(folder)
        drive_key = keystore.DriveKey(label, kdf.folder_hash(label), owner, folder)
        rows.append(drive_key.row(keystore.write(root, drive_key)))
    run.emit(
        {"imported": rows},
        lambda doc: [f"enrolled  {r['label']}  {r['key_file']}" for r in doc["imported"]],
    )


def _configured_account(run: Run) -> str:
    account = run.config().account_ss58
    if not account:
        raise usage(
            "no account is given", "pass `--account SS58`, the account that owns the drives"
        )
    return account


def _read_phrase(phrase_file: Path | None) -> str:
    if phrase_file is None:
        phrase = str(click.prompt("Master phrase", hide_input=True, err=True)).strip()
    else:
        phrase = legacy._read_secret(phrase_file)
    register_secret(phrase)
    try:
        kdf.derive_folder_mnemonic(phrase, "")
    except ValueError as exc:
        raise usage(
            "that is not a valid recovery phrase", "check the words and their order"
        ) from exc
    return " ".join(phrase.split())


def _require_terminal(run: Run) -> None:
    """Refuse unless a person is at the terminal: the phrase must never reach a transcript."""
    person = sys.stdin.isatty() and sys.stderr.isatty() and not hipc_env.automation(run.environ)
    if not person:
        raise usage(
            "`key import` reads the master phrase, so it runs only at a terminal",
            "ask the user to run `hipc drive key import --drive LABEL` in their own terminal",
        )


@leaf(key, "list", Leaf("read"))
@click.pass_obj
def key_list(run: Run) -> None:
    """The drives this machine holds keys for."""
    rows = [
        drive_key.row(path)
        for path, drive_key in keystore.enrolled(keystore.directory(run.environ))
    ]
    _emit_list(
        run, rows, None, False, lambda r: f"{r['label']}  {r['folder_hash']}  {r['account_ss58']}"
    )


@leaf(key, "status", Leaf("read"))
@click.option(
    "--drive", "drive", metavar="LABEL", default=None, help="The drive; the only one when omitted."
)
@click.pass_obj
def key_status(run: Run, drive: str | None) -> None:
    """Which drive and account the files commands would use, and whether a token is set."""
    root = keystore.directory(run.environ)
    found = keystore.find(root, drive) if drive is not None else _only(root)
    document: dict[str, Any] = {
        "profile": keystore.profile(run.environ),
        "label": drive,
        "folder_hash": kdf.folder_hash(drive) if drive is not None else None,
        "account_ss58": None,
        "key_present": found is not None,
        "key_file": None,
        "token_present": _token_present(run),
        "handoff": run.handoff,
    }
    if found is not None:
        document.update(found[1].row(found[0]))
    run.emit(document, _pairs)


def _only(root: Path) -> tuple[Path, keystore.DriveKey] | None:
    held = keystore.enrolled(root)
    if len(held) > 1:
        labels = ", ".join(f"`{k.label}`" for _, k in held)
        raise usage(f"several drives are enrolled ({labels})", "pass `--drive LABEL`")
    return held[0] if held else None


def _token_present(run: Run) -> bool:
    try:
        run.token()
    except HipcError:
        return False
    return True


@leaf(key, "delete", Leaf("delete", confirmation=True))
@click.option(
    "--drive", "drive", metavar="LABEL", required=True, help="The drive whose key to remove."
)
@click.pass_obj
def key_delete(run: Run, drive: str) -> None:
    """Remove a drive's key from this machine; the drive and its files stay. Needs --yes."""
    root = keystore.directory(run.environ)
    found = keystore.find(root, drive)
    if found is None:
        raise keystore.missing(drive)
    path, drive_key = found
    if run.flags.dry_run:
        run.plan([{"action": "delete_key", "path": str(path)}], confirmation=True)
        return
    run.confirm(f"remove the key for the drive `{drive}` from this machine")
    path.unlink()
    run.emit(
        {"deleted": drive_key.row(path)}, lambda doc: [f"removed  {doc['deleted']['key_file']}"]
    )


# --- reserved machine interface ---------------------------------------------------------


@main.group("__hipc", hidden=True)
def reserved() -> None:
    """The machine interface hipc reads: no network, no credentials."""


@reserved.command("metadata")
def reserved_metadata() -> None:
    """Who this extension is and which hipc it needs."""
    click.echo(json.dumps(metadata()))


@reserved.command("schema")
def reserved_schema() -> None:
    """Every command, read from the parser."""
    click.echo(json.dumps(schema.document(main, LEAVES)))


def metadata() -> dict[str, Any]:
    """The ``__hipc metadata`` document.

    Returns:
        The document.
    """
    return {
        "contract": hipc_env.CONTRACT,
        "name": NAME,
        "version": __version__,
        "min_hipc": hipc_env.MIN_HIPC,
        "groups": list(GROUPS),
        "about": ABOUT,
    }


# --- helpers ----------------------------------------------------------------------------


def _directory(prefix: str) -> str:
    prefix = prefix.strip().strip("/") if prefix.strip() != "/" else ""
    return hashes.validate_stored_path(prefix) if prefix else ""


def _file_id(target: str) -> str:
    """A 64-character hex id as given, or the id of a path; checked, no network."""
    if len(target) == legacy.FILE_ID_HEX_LEN and all(c in "0123456789abcdefABCDEF" for c in target):
        return target.lower()
    return hashes.path_hash(hashes.validate_stored_path(target)).hex()


def _start(page_token: str | None, follow_all: bool) -> int:
    if page_token is None:
        return 0
    if follow_all:
        raise usage(
            "`--all` reads every page; it cannot start at `--page-token`", "drop `--page-token`"
        )
    if not page_token.isdigit():
        raise usage(
            "`--page-token` takes the next_page_token of an earlier page",
            "pass the next_page_token a previous answer printed",
        )
    return int(page_token)


def _collect(
    fetch: Callable[[int, int], tuple[list[dict[str, Any]], bool]],
    offset: int,
    size: int,
    follow_all: bool,
) -> tuple[list[dict[str, Any]], str | None]:
    """One page, or with ``--all`` every page; the offset moves by what came back."""
    items: list[dict[str, Any]] = []
    for _ in range(MAX_PAGES):
        rows, more = fetch(offset, size)
        items.extend(rows)
        offset += len(rows)
        after = str(offset) if more and rows else None
        if not follow_all or after is None:
            return items, after
    raise HipcError(
        "internal", f"the list runs past {MAX_PAGES} pages", hint="list a smaller directory"
    )


def _emit_list(
    run: Run,
    items: list[dict[str, Any]],
    after: str | None,
    follow_all: bool,
    line: Callable[[dict[str, Any]], str],
) -> None:
    document: Any = items if follow_all else {"items": items, "next_page_token": after}
    run.emit(document, lambda _: [line(item) for item in items])
    if after is not None:
        run.note(f"more items: pass `--page-token {after}`")


def _entry_row(prefix: str, entry: BrowseFolderEntry | RemoteFileEntry) -> dict[str, Any]:
    if isinstance(entry, RemoteFileEntry):
        return _file_row(entry)
    return {
        "kind": "dir",
        "path": f"{prefix}/{entry.name}" if prefix else entry.name,
        "name": entry.name,
        "file_count": entry.file_count,
        "total_bytes": entry.total_bytes,
    }


def _file_row(entry: RemoteFileEntry) -> dict[str, Any]:
    return {
        "kind": "file",
        "path": entry.relative_path,
        "name": entry.file_name,
        "file_id": entry.file_id,
        "size_bytes": entry.size_bytes,
        "revision_id": entry.revision_id.hex(),
        "revision_seq": entry.revision_seq,
        "created_at": entry.created_at,
        "updated_at": entry.updated_at,
        "uploaded_by": entry.uploaded_by,
        "uploaded_by_name": entry.uploaded_by_name,
    }


def _hit_row(hit: SearchHit) -> dict[str, Any]:
    return {**_file_row(hit), "folder_hash": hit.folder_hash, "folder_label": hit.folder_label}


def _list_line(row: dict[str, Any]) -> str:
    if row["kind"] == "dir":
        return f"dir   {row['total_bytes']:>12}  {row['path']}/"
    return f"file  {row['size_bytes']:>12}  {row['path'] or '-'}"


def _hit_line(row: dict[str, Any]) -> str:
    return f"{row['size_bytes']:>12}  {row['folder_label'] or '-'}  {row['path'] or '-'}"


def _pairs(document: dict[str, Any]) -> list[str]:
    def shown(value: Any) -> str:
        if value is None:
            return "-"
        if isinstance(value, bool):
            return "yes" if value else "no"
        return str(value)

    return [f"{name:<14} {shown(value)}" for name, value in document.items()]


def _delete_lines(report: dict[str, Any]) -> list[str]:
    lines = [f"deleted  {row['path']}" for row in report["deleted"]]
    return lines + [f"failed   {row['path']}  {row['code']}" for row in report["failed"]]


def _no_file(path: str, status: int | None = None) -> HipcError:
    parent = path.rpartition("/")[0]
    return HipcError(
        "not_found",
        f"no file at `{path}`",
        hint=f"run `hipc-drive files list {parent}`".rstrip() + " to see what exists",
        http_status=status,
    )


def run() -> NoReturn:
    """Console-script entry point for ``hipc-drive``."""
    main.main()


if __name__ == "__main__":  # pragma: no cover
    run()
