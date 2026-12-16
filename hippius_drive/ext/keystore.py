"""The per-drive key store: one folder key per enrolled drive, never the master phrase.

``~/.hippius/drive/<profile>/<folder_hash>.key`` holds ``label``,
``folder_hash``, ``account_ss58`` and ``folder_mnemonic`` as JSON. A drive
label never names a file: it is hashed first, so a label cannot reach outside
the directory. The store is guarded as ``hippius`` guards its config file
(TENETS.md section 8): directories 0700, files 0600, opened without following
a symlink, and checked on the open descriptor for owner, mode, type and size.

The owner, mode and symlink guards are POSIX-only: on Windows the store relies
on the profile directory's ACLs, and v1 ships no Windows binary. The name
checks (hashed file names, profile names) hold everywhere.

Holding a folder key lets this program decrypt and sign for that drive only.
The bearer token still reaches every drive of the account until the server
binds tokens to drives.
"""

from __future__ import annotations

import json
import os
import re
import stat
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from hippius_drive.crypto import kdf
from hippius_drive.ext.failure import ExtError, register_secret, usage

MAX_KEY_FILE = 1024 * 1024
"""A key file is a few hundred bytes; anything past this is not one."""

DEFAULT_PROFILE = "default"
KEY_SUFFIX = ".key"
IMPORT_HINT = "ask the user to run `hippius drive key import --drive {label}` at a terminal"

_PROFILE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
_FOLDER_HASH = re.compile(r"[0-9a-f]{16}")
_SS58 = re.compile(r"[1-9A-HJ-NP-Za-km-z]{46,48}")
_FIELDS = ("label", "folder_hash", "account_ss58", "folder_mnemonic")
_POSIX = os.name == "posix"
_WINDOWS_RESERVED = frozenset(
    ["CON", "PRN", "AUX", "NUL"] + [f"{port}{n}" for port in ("COM", "LPT") for n in "123456789"]
)


@dataclass(frozen=True)
class DriveKey:
    """One enrolled drive.

    Attributes:
        label: The drive's name, as the Drive apps show it.
        folder_hash: The server's id for the drive, derived from the label.
        account_ss58: The account that owns the drive.
        folder_mnemonic: The drive's own key. Never printed.
    """

    label: str
    folder_hash: str
    account_ss58: str
    folder_mnemonic: str = field(repr=False)

    def row(self, path: Path) -> dict[str, Any]:
        """The drive as a document: everything but the key.

        Args:
            path: The key file it was read from or written to.

        Returns:
            The row.
        """
        return {
            "label": self.label,
            "folder_hash": self.folder_hash,
            "account_ss58": self.account_ss58,
            "key_file": str(path),
        }


def profile(environ: Mapping[str, str]) -> str:
    """The ``hippius`` profile the keys belong to: ``HIPPIUS_EXT_PROFILE``, else ``default``.

    Args:
        environ: The environment.

    Returns:
        The profile name.

    Raises:
        ExtError: ``usage`` for a name that could leave the store directory.
    """
    name = environ.get("HIPPIUS_EXT_PROFILE", "").strip() or DEFAULT_PROFILE
    # A Windows device name (CON, NUL, COM1, with any extension) or a trailing dot opens
    # something other than a directory of that name there.
    reserved = name.split(".", 1)[0].upper() in _WINDOWS_RESERVED or name.endswith(".")
    if not _PROFILE.fullmatch(name) or reserved:
        raise usage(
            "HIPPIUS_EXT_PROFILE holds characters a profile name cannot",
            "use letters, digits, `.`, `_` and `-`",
        )
    return name


def directory(environ: Mapping[str, str]) -> Path:
    """Where this profile's keys live.

    Args:
        environ: The environment.

    Returns:
        ``~/.hippius/drive/<profile>``.
    """
    return Path.home() / ".hippius" / "drive" / profile(environ)


def check_account(account: str) -> str:
    """Refuse a value that is not shaped as an SS58 address.

    Args:
        account: The address.

    Returns:
        The address, trimmed.

    Raises:
        ExtError: ``usage`` otherwise.
    """
    account = account.strip()
    if not _SS58.fullmatch(account):
        raise usage(
            "the account is not an SS58 address",
            "pass the Hippius account the Drive belongs to, such as 5Grw...",
        )
    return account


def key_path(root: Path, label: str) -> Path:
    """The key file for ``label``: named by the folder hash, never by the label.

    Args:
        root: The store directory.
        label: The drive's label.

    Returns:
        The path.
    """
    return root / f"{kdf.folder_hash(label)}{KEY_SUFFIX}"


def write(root: Path, key: DriveKey) -> Path:
    """Write ``key`` atomically into a new owner-only file.

    Args:
        root: The store directory; created 0700 when missing.
        key: The drive key.

    Returns:
        The key file.

    Raises:
        ExtError: ``usage`` when the directory is unsafe or cannot be written.
    """
    _ensure_directory(root)
    path = key_path(root, key.label)
    body = json.dumps({name: getattr(key, name) for name in _FIELDS}, indent=2) + "\n"
    try:
        fd, tmp = tempfile.mkstemp(dir=root, prefix=".key-", suffix=".tmp")
    except OSError as exc:
        raise usage(f"cannot write in {root}: {exc.strerror}", f"check {root}") from exc
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(body)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    return path


def read(path: Path) -> DriveKey:
    """Open one key file and check it before trusting a byte of it.

    Args:
        path: The key file.

    Returns:
        The drive key; its folder key is registered as a secret.

    Raises:
        ExtError: ``usage`` when the file is unsafe or malformed.
    """
    _check_tree(path.parent)
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError as exc:
        raise usage(
            f"cannot open the key file {path}: {exc.strerror}",
            f"replace {path} with a regular file",
        ) from exc
    with os.fdopen(fd, "rb") as handle:
        _check_file(path, os.fstat(handle.fileno()))
        raw = handle.read(MAX_KEY_FILE + 1)
    if len(raw) > MAX_KEY_FILE:
        raise usage(f"the key file {path} is larger than 1 MiB", f"remove {path}")
    key = _parse(path, raw)
    register_secret(key.folder_mnemonic)
    return key


def enrolled(root: Path) -> list[tuple[Path, DriveKey]]:
    """Every enrolled drive in ``root``, by file name.

    Args:
        root: The store directory.

    Returns:
        ``(key file, key)`` pairs; empty when the directory does not exist.
    """
    if not os.path.lexists(root):
        return []
    _check_tree(root)
    found = []
    for path in sorted(root.iterdir()):
        stem = path.name.removesuffix(KEY_SUFFIX)
        if path.name.endswith(KEY_SUFFIX) and _FOLDER_HASH.fullmatch(stem):
            found.append((path, read(path)))
    return found


def find(root: Path, label: str) -> tuple[Path, DriveKey] | None:
    """The key for ``label``, or None when that drive is not enrolled.

    Args:
        root: The store directory.
        label: The drive's label.

    Returns:
        ``(key file, key)``, or None.
    """
    path = key_path(root, label)
    if not os.path.lexists(path):
        return None
    key = read(path)
    if key.label != label:
        raise usage(f"the key file {path} is for another drive", f"remove {path}")
    return path, key


def select(root: Path, label: str | None) -> tuple[Path, DriveKey]:
    """The drive a command acts on: ``--drive``, else the only enrolled one.

    Args:
        root: The store directory.
        label: The ``--drive`` value, or None.

    Returns:
        ``(key file, key)``.

    Raises:
        ExtError: ``usage`` when the drive is not enrolled, or several are and
            none was named.
    """
    if label is not None:
        found = find(root, label)
        if found is None:
            raise usage(f"no key for the drive `{label}`", IMPORT_HINT.format(label=label))
        return found
    keys = enrolled(root)
    if len(keys) == 1:
        return keys[0]
    if not keys:
        raise usage("no drive is enrolled", IMPORT_HINT.format(label="LABEL"))
    labels = ", ".join(f"`{key.label}`" for _, key in keys)
    raise usage(f"several drives are enrolled ({labels})", "pass `--drive LABEL`")


def _parse(path: Path, raw: bytes) -> DriveKey:
    malformed = usage(
        f"the key file {path} is malformed", f"remove {path} and import the key again"
    )
    try:
        body = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise malformed from exc
    if not isinstance(body, dict) or not all(isinstance(body.get(f), str) for f in _FIELDS):
        raise malformed
    key = DriveKey(**{name: body[name] for name in _FIELDS})
    stem = path.name.removesuffix(KEY_SUFFIX)
    if key.folder_hash != kdf.folder_hash(key.label) or key.folder_hash != stem:
        raise malformed
    if not _SS58.fullmatch(key.account_ss58):
        raise malformed
    try:
        kdf.folder_keys(key.folder_mnemonic)
    except ValueError as exc:
        raise malformed from exc
    return key


def _ensure_directory(root: Path) -> None:
    for level in (root.parent.parent, root.parent, root):
        if not os.path.lexists(level):
            try:
                level.mkdir(mode=0o700)
            except OSError as exc:
                raise usage(f"cannot create {level}: {exc.strerror}", f"check {level}") from exc
    _check_tree(root)


def _check_tree(root: Path) -> None:
    """Check ``~/.hippius``, ``drive/`` and the profile directory: any could be swapped.

    ``~/.hippius`` is ``hippius``'s directory, held to its rule (nobody else may write in
    it); ``drive/`` and the profile directory hold keys, so nobody else may even read.
    """
    _check_directory(root.parent.parent, private=False)
    _check_directory(root.parent, private=True)
    _check_directory(root, private=True)


def _check_directory(root: Path, *, private: bool) -> None:
    try:
        info = os.lstat(root)
    except OSError as exc:
        raise usage(f"cannot read {root}: {exc.strerror}", f"check {root}") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise usage(f"{root} is not a directory", f"replace {root} with a directory")
    if _POSIX and info.st_uid != os.geteuid():
        raise usage(f"{root} belongs to another user", f"remove {root}")
    if _POSIX and info.st_mode & (0o077 if private else 0o022):
        said = "read or enter" if private else "write in"
        raise usage(f"others can {said} {root}", f"run `chmod 700 {root}`")


def _check_file(path: Path, info: os.stat_result) -> None:
    if not stat.S_ISREG(info.st_mode):
        raise usage(f"the key file {path} is not a regular file", f"remove {path}")
    if info.st_size > MAX_KEY_FILE:
        raise usage(f"the key file {path} is larger than 1 MiB", f"remove {path}")
    if _POSIX and info.st_uid != os.geteuid():
        raise usage(f"the key file {path} belongs to another user", f"remove {path}")
    if _POSIX and info.st_mode & 0o077:
        raise usage(f"others can read the key file {path}", f"run `chmod 600 {path}`")


MAX_PHRASE_FILE = 64 * 1024
"""A phrase file is a line of words; anything past this is not read."""


def read_phrase_file(path: Path) -> str:
    """Read the master phrase from a file, never echoing it.

    The file is opened once, without following a symlink, and judged by what was
    opened: it must be a regular file, and on POSIX one other users cannot read.

    Args:
        path: The phrase file.

    Returns:
        Its text, stripped.

    Raises:
        ExtError: ``usage`` when the file cannot be read or is not private.
    """
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError as exc:
        # A path that is not there may be the phrase itself, typed where the file name
        # belongs; only an existing path is named in the error.
        shown = str(path) if os.path.lexists(path) else "the given path"
        raise usage(f"cannot read {shown}: {exc.strerror}") from exc
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode):
        os.close(fd)
        raise usage(f"{path} is not a regular file")
    if _POSIX and info.st_mode & 0o077:
        os.close(fd)
        raise usage(f"{path} is readable by other users; chmod 600 it first")
    with os.fdopen(fd, "r", encoding="utf-8") as handle:
        return handle.read(MAX_PHRASE_FILE).strip()


def missing(label: str) -> ExtError:
    """The error for a ``key delete`` of a drive that is not enrolled.

    Args:
        label: The drive's label.

    Returns:
        A ``not_found`` error.
    """
    return ExtError(
        "not_found", f"no key for the drive `{label}`", hint="run `hippius-drive key list`"
    )
