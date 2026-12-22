"""``files upload --recursive`` and ``files download --recursive``.

The walking, path checks and listing are in :mod:`hippius_drive.ext.paths`. Each command
prints one document on stdout, and ``partial_failure`` (exit 1, with that document) when
some files were left alone.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from hippius_drive import errors
from hippius_drive.client import Client
from hippius_drive.crypto import hashes
from hippius_drive.ext import paths
from hippius_drive.ext.failure import ExtError, usage
from hippius_drive.ext.revisions import RaceLostError, overwrite
from hippius_drive.ext.state import Run, TextLines, drive_path
from hippius_drive.models import MAX_FOLDER_ENTRIES_BATCH, RemoteFileEntry

_SHOWN_EXISTING = 100
"""How many taken paths a refusal names in ``details``."""


def upload(run: Run, local: Path, remote: str, *, overwrite: bool, drive: str | None) -> None:
    """Upload the directory ``local`` under ``remote``.

    Every target is listed first. Without ``--overwrite`` a tree that would
    replace anything is refused before a byte is sent.

    Args:
        run: The run.
        local: The local directory.
        remote: The remote directory; "" is the root.
        overwrite: Replace files that exist, by compare-and-swap.
        drive: The ``--drive`` value.
    """
    if not local.is_dir():
        raise usage(f"`{local}` is a file", "drop `--recursive` to upload one file")
    prefix = _prefix(remote)
    tree = paths.walk_tree(local, prefix)
    for path, _ in tree.skipped:
        run.note(f"skipped {path} (not a regular file or directory)")
    if run.flags.dry_run:
        _upload_plan(run, tree, overwrite)
        return
    run.token()
    if overwrite:
        run.confirm(f"upload `{local}` to `{prefix or '/'}`, replacing the files that exist there")
    report = _send_tree(run, tree, (prefix, overwrite), drive)
    if report["refused"]:
        cause = ExtError("conflict", f"{len(report['refused'])} files changed while uploading")
        raise partial(run, report, cause, upload_lines)
    run.emit(report, upload_lines)


def _prefix(remote: str) -> str:
    """The remote directory a tree goes under, without a trailing slash; "" is the root."""
    remote = remote.removesuffix("/")
    return drive_path(remote) if remote else ""


def _send_tree(run: Run, tree: Any, where: tuple[str, bool], drive: str | None) -> dict[str, Any]:
    """List the remote side, refuse a tree that would replace without ``--overwrite``, send."""
    prefix, overwrite = where
    report: dict[str, Any] = {
        "uploaded": [],
        "created_dirs": [],
        "skipped": [str(path) for path, _ in tree.skipped],
        "refused": [],
    }
    with run.client(drive) as client:
        listing = paths.list_remote(client, prefix)
        plan = [(path, target, _current(client, listing, target)) for path, target in tree.files]
        taken = [target for _, target, current in plan if current is not None]
        if taken and not overwrite:
            raise ExtError(
                "conflict",
                f"{len(taken)} files already exist under `{prefix or '/'}`",
                hint="pass `--overwrite --yes` to replace them",
                details={"existing": taken[:_SHOWN_EXISTING]},
            )
        try:
            for path, target, current in plan:
                _upload_one(run, client, (path, target), current, report)
            _make_dirs(run, client, tree.empty_dirs, report)
        except (Exception, KeyboardInterrupt) as exc:
            # A chmod-0 file, a full disk, Ctrl-C: once anything landed, keep the report.
            if run.wrote:
                raise partial(run, report, run.cause_of(exc), upload_lines) from exc
            raise
    return report


def _upload_plan(run: Run, tree: Any, overwrite: bool) -> None:
    steps = [_upload_step(path, target, overwrite) for path, target in tree.files]
    steps += [{"action": "create_dir", "path": d} for d in tree.empty_dirs]
    run.plan(steps, confirmation=overwrite)


def _upload_step(path: Path, target: str, overwrite: bool) -> dict[str, Any]:
    return {
        "action": "upload",
        "path": target,
        "bytes": path.stat().st_size,
        "overwrite": overwrite,
    }


def _current(client: Client, listing: Any, target: str) -> RemoteFileEntry | None:
    # By id first: it also places rows with no stored path. By path second:
    # a desktop row stored under an NFD id.
    by_id = listing.by_id.get(client.files.file_id(target))
    return by_id or listing.by_path.get(hashes.normalize_relative_path(target))


def _upload_one(
    run: Run,
    client: Client,
    pair: tuple[Path, str],
    current: RemoteFileEntry | None,
    report: dict[str, Any],
) -> None:
    """Upload one file; a race on this file is reported in ``refused`` and the rest go on."""
    local, target = pair
    if current is not None and current.file_id != client.files.file_id(target):
        report["refused"].append({"path": target, "reason": "stored under another id (NFD)"})
        return
    try:
        with run.write():
            if current is None:
                client.files.put(local, target)
            else:
                overwrite(client, local, target, current)
    except (errors.Conflict, RaceLostError):
        report["refused"].append({"path": target, "reason": "changed since it was listed"})
        return
    entry = {"path": target, "file_id": client.files.file_id(target), "replaced": bool(current)}
    report["uploaded"].append(entry)


def _make_dirs(run: Run, client: Client, paths: list[str], report: dict[str, Any]) -> None:
    for start in range(0, len(paths), MAX_FOLDER_ENTRIES_BATCH):
        batch = paths[start : start + MAX_FOLDER_ENTRIES_BATCH]
        with run.write():
            client.folders.make_dirs(batch)
        report["created_dirs"].extend(batch)


def download(
    run: Run, remote: str, dest: Path, drive: str | None, *, verify_size: bool = True
) -> None:
    """Download every listed file under ``remote`` into ``dest``, keeping relative paths.

    Args:
        run: The run.
        remote: The remote directory; "" is the root.
        dest: The local directory.
        drive: The ``--drive`` value.
        verify_size: False is ``--allow-size-mismatch``.
    """
    prefix = _prefix(remote)
    if dest.exists() and not dest.is_dir():
        raise usage(f"`{dest}` is a file", "give a directory to download into")
    if run.flags.dry_run:
        run.plan([{"action": "download", "path": prefix, "local": str(dest), "recursive": True}])
        return
    with run.client(drive) as client:
        listed = paths.list_remote(client, prefix).by_path
        if not listed:
            raise ExtError("not_found", f"no files under `{prefix or '/'}`")
        refused = paths.unwritable(listed, prefix)
        report: dict[str, Any] = {
            "downloaded": [],
            "refused": [{"path": p, "reason": r} for p, r in sorted(refused.items())],
        }
        try:
            _download_all(client, listed, refused, (prefix, dest.resolve(), verify_size), report)
        except (Exception, KeyboardInterrupt) as exc:
            if report["downloaded"]:
                raise partial(run, report, run.cause_of(exc), download_lines) from exc
            raise
    if report["refused"]:
        cause = ExtError("usage", f"{len(refused)} files cannot be written on this disk")
        raise partial(run, report, cause, download_lines)
    run.emit(report, download_lines)


def _download_all(
    client: Client,
    listed: dict[str, RemoteFileEntry],
    refused: dict[str, str],
    where: tuple[str, Path, bool],
    report: dict[str, Any],
) -> None:
    prefix, root, verify_size = where
    for path, entry in sorted(listed.items()):
        if path in refused:
            continue
        out = paths.inside(root, paths.below(prefix, path))
        info = client.files.get(entry.file_id, out, verify_size=verify_size)
        report["downloaded"].append(
            {"path": path, "local": str(out), "size_bytes": info.size_bytes}
        )


def partial(run: Run, report: dict[str, Any], cause: ExtError, lines: TextLines) -> ExtError:
    """Print what was done, and return the ``partial_failure`` that says what was not.

    ``side_effects`` is ``partial`` when a write may have landed in this run, and
    ``none`` otherwise (a download, or an upload whose every file was refused).

    Args:
        run: The run.
        report: What was done; printed on stdout so it is not lost.
        cause: Why it stopped or what was left alone.
        lines: The report's text-mode renderer.

    Returns:
        The error to raise.
    """
    run.emit(report, lines)
    return ExtError(
        "partial_failure",
        f"part of the command failed: {cause.message}",
        hint="stdout holds what was done; check it before running the command again",
        side_effects="partial" if run.wrote else "none",
        details={"cause": cause.document()["error"]},
    )


def upload_lines(report: dict[str, Any]) -> list[str]:
    """Text mode for an upload report.

    Args:
        report: The report.

    Returns:
        One line per file and a summary.
    """
    lines = [
        f"{'replaced' if row['replaced'] else 'uploaded'}  {row['path']}"
        for row in report["uploaded"]
    ]
    lines += [f"created   {path}/" for path in report["created_dirs"]]
    lines += [f"refused   {row['path']}  {row['reason']}" for row in report["refused"]]
    lines.append(
        f"uploaded {len(report['uploaded'])}, refused {len(report['refused'])}, "
        f"skipped {len(report['skipped'])}"
    )
    return lines


def download_lines(report: dict[str, Any]) -> list[str]:
    """Text mode for a download report.

    Args:
        report: The report.

    Returns:
        One line per file and a summary.
    """
    lines = [f"wrote     {row['local']}" for row in report["downloaded"]]
    lines += [f"refused   {row['path']}  {row['reason']}" for row in report["refused"]]
    lines.append(f"downloaded {len(report['downloaded'])}, refused {len(report['refused'])}")
    return lines
