"""Replacing a file by compare-and-swap on the revision a listing or lookup showed."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from hippius_drive import errors
from hippius_drive.client import Client
from hippius_drive.models import RemoteFileEntry


class RaceLostError(Exception):
    """A write lost to the server's current revision; the message says which and why."""


def overwrite(
    client: Client, local: Path, remote: str, current: RemoteFileEntry | None
) -> tuple[Any, bytes | None]:
    """Replace ``remote`` by compare-and-swap; returns the result and the replaced revision.

    The base is ``current``, the row a listing showed at that path. A path whose row the
    listing does not show (no stored path) or that someone created since answers the
    create with a 409 naming its current revision; that revision is quoted once more,
    still as a compare-and-swap. Anything after that is a race the caller has to look
    at. The caller has already refused a row stored under another id (an NFD name).

    Args:
        client: The client.
        local: The local file.
        remote: The path in the drive.
        current: The row at that path, or None.

    Returns:
        The upload result and the revision it replaced, or None for a new file.

    Raises:
        RaceLostError: When the race is lost.
    """
    base, seq = None, None
    if current is not None:
        base, seq = current.revision_id, current.revision_seq + 1
    try:
        return client.files.put(local, remote, base_revision_id=base, revision_seq=seq), base
    except errors.Conflict as exc:
        if base is not None or not names_a_revision(exc):
            raise RaceLostError(_conflict_message(remote, exc)) from exc
        base, seq = exc.current_revision_id, (exc.current_revision_seq or 0) + 1
    try:
        return client.files.put(local, remote, base_revision_id=base, revision_seq=seq), base
    except errors.Conflict as exc:
        raise RaceLostError(_conflict_message(remote, exc)) from exc


def names_a_revision(exc: errors.Conflict) -> bool:
    """True when the 409 reports a live row: a non-zero revision and its sequence.

    Args:
        exc: The conflict.

    Returns:
        Whether it names the row's current revision.
    """
    revision = exc.current_revision_id
    return revision is not None and any(revision) and exc.current_revision_seq is not None


def _says_gone(exc: errors.Conflict) -> bool:
    """True for hcfs's gone-file answers: ``target_gone``, or the all-zero revision.

    A 409 with no revision at all is not one of them: hcfs sends that when it
    could not re-read the row, which says nothing about the file being gone.
    """
    revision = exc.current_revision_id
    return exc.code == "target_gone" or (revision is not None and not any(revision))


def _conflict_message(remote: str, exc: errors.Conflict) -> str:
    # Only a replace gets here with a live revision: a create that meets one retries once.
    if names_a_revision(exc):
        return f"{remote} changed since it was read; rerun to replace the newer version"
    if _says_gone(exc):
        return f"{remote} was moved or deleted since it was read; check before uploading again"
    # Session-state 409s (a chunked upload already running, say) are not
    # about the file's revision at all.
    return f"{remote}: the server refused the upload: {exc}"
