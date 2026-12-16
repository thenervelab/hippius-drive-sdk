"""Local trees and remote listings: what ``--recursive`` uploads, and where downloads land.

Every check here runs before the first request, so a bad name deep in a tree is
refused up front instead of stopping a command halfway.
"""

from __future__ import annotations

import os
import stat
import sys
import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from hippius_drive.client import Client
from hippius_drive.crypto import hashes
from hippius_drive.ext.failure import usage
from hippius_drive.models import RemoteFileEntry

FILE_ID_HEX_LEN = 64
"""A file id is the hex of a 32-byte path hash."""


@dataclass(frozen=True)
class Tree:
    """A local directory as a tree upload sees it. Every remote path is valid and unique.

    Attributes:
        files: Each regular file and the remote path it goes to, in walk order.
        empty_dirs: Remote paths of directories with nothing to upload below them.
        skipped: Symlinks, junctions and other non-regular entries, with the
            remote path each would have had.
    """

    files: list[tuple[Path, str]]
    empty_dirs: list[str]
    skipped: list[tuple[Path, str]]


@dataclass(frozen=True)
class Listing:
    """The remote side of a tree command, from one ``/get_state`` walk.

    Attributes:
        by_id: Every file in the folder by ``file_id``, including rows with no
            stored path, which only an id can place.
        by_path: Files under the prefix by NFC path. Where the desktop app also
            stored a path under an NFD id, the row whose id this SDK computes
            wins, as in ``lookup``.
    """

    by_id: dict[str, RemoteFileEntry]
    by_path: dict[str, RemoteFileEntry]


def _raise(exc: OSError) -> None:
    raise usage(f"cannot read {exc.filename}: {exc.strerror}") from exc


def walk_tree(root: Path, prefix: str) -> Tree:
    """List what uploading ``root`` to ``prefix`` means; refuse names that cannot be stored.

    Symlinks and Windows junctions are skipped rather than followed:
    following one can leave the tree, upload a file twice under two names, or
    loop. A directory whose only content was skipped counts as empty. Only
    directories with nothing below them are listed as empty: the server shows
    ``a`` once ``a/b`` exists.

    Args:
        root: The local directory.
        prefix: The remote directory it goes under; "" is the root.

    Returns:
        The tree.
    """
    tree = Tree(files=[], empty_dirs=[], skipped=[])
    # os.walk swallows a directory it cannot list unless told otherwise.
    for here, dirnames, filenames in os.walk(root, onerror=_raise):
        base = Path(here)
        skipped = [base / n for n in dirnames + filenames if not _is_plain(base / n)]
        tree.skipped.extend((path, _target(root, prefix, path)) for path in sorted(skipped))
        dirnames[:] = sorted(n for n in dirnames if base / n not in skipped)
        kept = [base / n for n in sorted(filenames) if base / n not in skipped]
        tree.files.extend((path, _target(root, prefix, path)) for path in kept)
        if not dirnames and not kept and (base != root or prefix):
            tree.empty_dirs.append(_target(root, prefix, base))
    check_targets(tree)
    return tree


def _is_plain(path: Path) -> bool:
    """True for a real directory or regular file, never for a symlink or junction to one."""
    if path.is_symlink() or _is_junction(path):
        return False
    return path.is_dir() or path.is_file()


def _is_junction(path: Path) -> bool:
    """True for a Windows directory junction, which ``is_symlink`` does not report.

    A junction leads out of the tree or into a loop exactly as a symlink does,
    and needs no privilege to create. This is the check ``os.path.isjunction``
    makes on Python 3.12+, written out for 3.10 and 3.11.
    """
    if sys.platform != "win32":
        return False
    try:
        tag = os.lstat(path).st_reparse_tag
    except OSError:
        # Gone since the walk listed it: is_dir and is_file then say False too,
        # so it is skipped, as is_symlink would have it.
        return False
    return tag == stat.IO_REPARSE_TAG_MOUNT_POINT


def _target(root: Path, prefix: str, path: Path) -> str:
    """The remote path for ``path`` under ``root``; ``prefix`` itself for ``root``."""
    relative = path.relative_to(root).as_posix()
    if relative == ".":
        return prefix
    return f"{prefix}/{relative}" if prefix else relative


def check_targets(tree: Tree) -> None:
    """Refuse the tree if a remote path is invalid, or two local names share one.

    Two names can share a path when they differ only in Unicode normalisation,
    which the server stores as NFC.

    Args:
        tree: The tree.

    Raises:
        ExtError: ``usage``, naming the local file to rename.
    """
    seen: dict[str, Path] = {}
    for local, remote in [*tree.files, *((Path(d), d) for d in tree.empty_dirs)]:
        try:
            path = hashes.validate_stored_path(remote)
        except ValueError as exc:
            raise usage(f"{local} cannot be stored: {exc}; rename it") from exc
        if path in seen:
            raise usage(f"{seen[path]} and {local} both map to {path}; rename one")
        seen[path] = local


def list_remote(client: Client, prefix: str) -> Listing:
    """Every file of the drive by id, and those under ``prefix`` by NFC path.

    Args:
        client: The client.
        prefix: The remote directory; "" is the root.

    Returns:
        The listing.
    """
    under = f"{prefix}/" if prefix else ""
    listing = Listing(by_id={}, by_path={})
    for entry in client.files.iter_state():
        listing.by_id[entry.file_id] = entry
        if entry.relative_path is None:
            continue
        path = unicodedata.normalize("NFC", entry.relative_path)
        if path.startswith(under) and (
            path not in listing.by_path or entry.file_id == client.files.file_id(path)
        ):
            listing.by_path[path] = entry
    return listing


def below(prefix: str, path: str) -> str:
    """``path`` relative to the directory ``prefix`` ("" for the root).

    Args:
        prefix: The directory.
        path: A path under it.

    Returns:
        The relative path.
    """
    return path[len(prefix) + 1 :] if prefix else path


def unwritable(paths: Iterable[str], prefix: str) -> dict[str, str]:
    """Each listed path a recursive download must not write on this platform, with the reason.

    Checked before any download, so a bad name is reported per file and the
    rest still download. A path refused for one reason is not reported again
    for another.

    Args:
        paths: The remote paths.
        prefix: The remote directory they are under.

    Returns:
        The refused paths and why.
    """
    paths = sorted(paths)
    refused: dict[str, str] = {}
    for path in paths:
        reason = _windows_unsafe(below(prefix, path))
        if reason is not None:
            refused[path] = f"{reason}; move it to download it"
    for path, group in _local_clashes(paths).items():
        others = ", ".join(p for p in group if p != path)
        refused.setdefault(path, f"is one local file with {others}; move one to download it")
    # Only files that will be written make a local directory.
    written = [path for path in paths if path not in refused]
    for path, child in _file_dir_clashes(written).items():
        refused[path] = f"is a local directory for {child}; move one to download it"
    return refused


# Reserved device names: a file named one of these, with any extension, opens
# the device. Source: "Naming Files, Paths, and Namespaces" (Win32 docs,
# learn.microsoft.com/windows/win32/fileio/naming-a-file), which also lists
# the superscript-digit forms.
_WINDOWS_RESERVED = frozenset(
    ["CON", "PRN", "AUX", "NUL"]
    + [f"{port}{n}" for port in ("COM", "LPT") for n in "0123456789\u00b9\u00b2\u00b3"]
)
# Characters the same page forbids in a name. ``\`` and control characters
# never reach here: the server's path validator refuses them.
_WINDOWS_FORBIDDEN = frozenset('<>:"|?*')


def _windows_unsafe(relative: str) -> str | None:
    """Why ``relative`` cannot be written under its own name on Windows, or None.

    A colon is the worst case: ``a:b`` opens the alternate data stream ``b``
    of the file ``a``, so the content is hidden and ``a`` may be replaced.
    """
    if sys.platform != "win32":
        return None
    for segment in relative.split("/"):
        forbidden = "".join(sorted(_WINDOWS_FORBIDDEN.intersection(segment)))
        if forbidden:
            return f"has {forbidden!r}, which a Windows file name cannot hold"
        if not segment.rstrip(". "):
            return f"has {segment!r}, which Windows reads as no name"
        if segment.split(".")[0].rstrip(" ").upper() in _WINDOWS_RESERVED:
            return f"has {segment!r}, a reserved Windows device name"
    return None


def _file_dir_clashes(paths: Iterable[str]) -> dict[str, str]:
    """Map each file whose local name is also a directory of another file to one such file.

    Remote ``a`` next to ``a/b`` (or ``A`` next to ``a/b`` where the disk folds
    case) cannot both exist locally. Only the file is refused: the directory
    may hold many files, and the refusal names the clash so nothing is lost
    silently.
    """
    paths = list(paths)
    dirs: dict[str, str] = {}
    for path in paths:
        segments = path.split("/")
        for depth in range(1, len(segments)):
            dirs.setdefault(_local_name("/".join(segments[:depth])), path)
    return {path: dirs[_local_name(path)] for path in paths if _local_name(path) in dirs}


def _local_clashes(paths: Iterable[str]) -> dict[str, list[str]]:
    """Map each remote path that shares a local file with another to all paths sharing it.

    Remote paths are case-sensitive, so ``A.txt`` and ``a.txt`` can both
    exist. The default macOS and Windows disks fold case, and Windows also
    drops trailing dots and spaces (``x.`` is ``x``), so writing both would
    leave one file holding whichever came last. None of a clashing group is
    written: picking one would be a silent guess.

    The platform decides, not the destination disk: probing it would mean a
    test write. So a case-sensitive macOS volume gets a refusal it did not
    need, and a case-folding disk mounted on Linux gets no check.
    ``casefold`` also folds a little more than APFS or NTFS (``ß`` and
    ``ss``); that errs toward a refusal rather than a lost file. APFS also
    ignores Unicode normalisation, but the listing keys are NFC already.
    """
    groups: dict[str, list[str]] = {}
    for path in sorted(paths):
        groups.setdefault(_local_name(path), []).append(path)
    return {path: group for group in groups.values() if len(group) > 1 for path in group}


def _local_name(path: str) -> str:
    """``path`` as the default disk of this platform compares names."""
    if sys.platform == "win32":
        path = "/".join(part.rstrip(". ") for part in path.split("/"))
    if sys.platform in ("darwin", "win32"):
        return path.casefold()
    return path


def inside(root: Path, relative: str) -> Path:
    """``root / relative``, refused unless it resolves inside ``root``.

    A listed path comes from whoever wrote the row, which in a shared drive is
    any member. The server validates paths, but a name that is safe on the
    server (``C:/x`` on Windows, or a local symlink already under ``root``)
    can still point elsewhere once joined to a local path.

    Args:
        root: The resolved local directory.
        relative: The path below it.

    Returns:
        The resolved local path.

    Raises:
        ExtError: ``usage`` when it lands outside ``root``.
    """
    out = (root / relative).resolve()
    if not out.is_relative_to(root) or out == root:
        raise usage(f"refusing to write {relative!r}: it lands outside {root}")
    return out
