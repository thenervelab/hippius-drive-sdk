"""What ``hippius-drive`` reads before it parses a command: global flags, output mode, handoff.

The output mode is settled first, so even a malformed command line fails with
the JSON error object when the caller is a program (TENETS.md section 4).
"""

from __future__ import annotations

import re
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import TextIO
from urllib.parse import urlsplit

from hippius_drive.ext.failure import LOGIN_HINT, ExtError, usage

CONTRACT = 1
"""The extension contract this program speaks."""

MIN_HOST = "0.31.0"
"""The oldest ``hippius`` that dispatches to this extension: the first that knows its name."""

INSTALL = "hippius drive install"
"""The command that installs or upgrades this extension, and the fix for a contract mismatch."""

DRIVE_HOSTS = (
    "https://eu-central-1-arion.hippius.com",
    "https://us-east-1-arion.hippius.com",
)
"""The only servers a handed-over token goes to. A test pins them to the SDK's regions."""

TOKEN_ORIGIN = "https://api.hippius.com"  # noqa: S105 - an origin, not a token
"""The origin ``hippius`` hands a token over for."""

ENV_TOKEN = "HIPPIUS_TOKEN"  # noqa: S105 - the variable name, not a token
"""The variable that holds the bearer token, handed over or set by hand."""

ENV_SERVER = "HIPPIUS_SERVER_URL"
"""The variable that names the Drive server."""

ENV_ACCOUNT = "HIPPIUS_EXT_ACCOUNT"
"""The variable ``hippius`` sets to the account its token belongs to."""

_OFF = frozenset({"", "0", "false", "no", "off"})
_OUTPUTS = ("auto", "text", "json")
_SWITCHES = {
    "--yes": "yes",
    "--dry-run": "dry_run",
    "--no-input": "no_input",
    "--quiet": "quiet",
    "--debug": "debug",
}
_SEMVER = re.compile(
    r"v?([0-9]{1,6})\.([0-9]{1,6})\.([0-9]{1,6})(?:-[0-9A-Za-z.-]{1,64})?(?:\+[0-9A-Za-z.-]{1,64})?"
)
_MAX_CONTRACT_DIGITS = 6


@dataclass
class Globals:
    """The global flags, which work anywhere on the command line, as ``hippius``'s do.

    Attributes:
        output: ``auto``, ``text`` or ``json`` as given; ``--json`` sets ``json``.
        yes: Confirm a delete or an overwrite.
        dry_run: Print the plan and send nothing.
        no_input: Never prompt.
        quiet: Drop text-mode notes; never an error.
        debug: Print each request and status line, and a traceback for an unexpected failure.
    """

    output: str = "auto"
    yes: bool = False
    dry_run: bool = False
    no_input: bool = False
    quiet: bool = False
    debug: bool = False


def automation(environ: Mapping[str, str]) -> bool:
    """Whether ``CI`` is set, or ``AI_AGENT`` is set and not off (TENETS.md section 3).

    Args:
        environ: The environment.

    Returns:
        True when a program, not a person, runs the command.
    """
    if environ.get("CI"):
        return True
    return environ.get("AI_AGENT", "").strip().lower() not in _OFF


def split_globals(argv: Sequence[str]) -> tuple[Globals, list[str], ExtError | None]:
    """Take the global flags out of ``argv``, wherever they are, up to ``--``.

    Args:
        argv: The command line after the program name.

    Returns:
        The flags, the remaining words, and a ``usage`` error for a bad flag
        (reported only after the mode is known).
    """
    flags = Globals()
    rest: list[str] = []
    problem: ExtError | None = None
    given: set[str] = set()
    words = iter(argv)
    for word in words:
        if word == "--":
            rest.append(word)
            rest.extend(words)
            break
        name, _, value = word.partition("=")
        if name in _SWITCHES and not value:
            setattr(flags, _SWITCHES[name], True)
        elif word == "--json":
            given.add("--json")
            flags.output = "json"
        elif name == "--output":
            given.add("--output")
            chosen = value if "=" in word else next(words, None)
            problem = problem or _check_output(chosen)
            if chosen in _OUTPUTS:
                flags.output = chosen
        else:
            rest.append(word)
    if len(given) > 1:
        problem = problem or usage(
            "`--json` cannot be used with `--output`", "pass one of `--json` or `--output json`"
        )
    return flags, rest, problem


def _check_output(value: str | None) -> ExtError | None:
    if value in _OUTPUTS:
        return None
    shown = "nothing" if value is None else f"`{value}`"
    return usage(f"`--output` takes auto, text, or json, not {shown}", "pass `--output json`")


def json_mode(flags: Globals, environ: Mapping[str, str], stdout: TextIO | None = None) -> bool:
    """Whether output is JSON: the flag wins, else a pipe, ``CI``, or ``AI_AGENT`` say so.

    Args:
        flags: The global flags.
        environ: The environment.
        stdout: The stream results go to; ``sys.stdout`` by default.

    Returns:
        True for JSON.
    """
    if flags.output != "auto":
        return flags.output == "json"
    stream = stdout if stdout is not None else sys.stdout
    return not stream.isatty() or automation(environ)


def check_contract(environ: Mapping[str, str]) -> None:
    """Refuse a ``hippius`` that speaks another contract, or is older than :data:`MIN_HOST`.

    Args:
        environ: The environment ``hippius`` set.

    Raises:
        ExtError: ``extension_incompatible``, or ``usage`` for a malformed variable.
    """
    contract = environ.get("HIPPIUS_EXT_CONTRACT", "").strip()
    if contract:
        if not (
            contract.isascii() and contract.isdigit() and len(contract) <= _MAX_CONTRACT_DIGITS
        ):
            raise usage(
                "HIPPIUS_EXT_CONTRACT is not a contract number", "unset HIPPIUS_EXT_CONTRACT"
            )
        if int(contract) != CONTRACT:
            raise _incompatible(
                f"hippius speaks extension contract {int(contract)}; "
                f"hippius-drive speaks {CONTRACT}",
                host_too_old=int(contract) < CONTRACT,
            )
    version = environ.get("HIPPIUS_EXT_VERSION", "").strip()
    if version:
        given = _semver(version)
        if given is None:
            raise usage(
                f"HIPPIUS_EXT_VERSION `{version[:32]}` is not a version",
                "unset HIPPIUS_EXT_VERSION",
            )
        if given < _required(MIN_HOST):
            raise _incompatible(
                f"the host CLI {version} is older than hippius {MIN_HOST}", host_too_old=True
            )


def _incompatible(message: str, *, host_too_old: bool) -> ExtError:
    """The refusal; the fix is always the installer, after a host upgrade when it is too old."""
    if host_too_old:
        hint = f"ask the user to upgrade hippius to {MIN_HOST} or later, then run `{INSTALL}`"
    else:
        hint = f"ask the user to run `{INSTALL}`"
    return ExtError(
        "extension_incompatible",
        message,
        hint=hint,
        details={
            "extension": "drive",
            "binary": "hippius-drive",
            "contract": CONTRACT,
            "min_host": MIN_HOST,
            "upgrade": INSTALL,
        },
    )


def _semver(text: str) -> tuple[int, int, int] | None:
    """The release triple. A pre-release or build of a release counts as that release.

    So a development ``hippius`` 0.31.0-rc.1 may dispatch to an extension that needs 0.31.0;
    a 0.30.x of any kind may not.
    """
    match = _SEMVER.fullmatch(text.strip())
    if match is None:
        return None
    major, minor, patch = match.groups()
    return int(major), int(minor), int(patch)


def _required(text: str) -> tuple[int, int, int]:
    parsed = _semver(text)
    if parsed is None:  # pragma: no cover - MIN_HOST is a constant a test parses
        raise ValueError(text)
    return parsed


def handed_over(environ: Mapping[str, str]) -> bool:
    """Whether ``hippius`` started this run and handed its token over (``HIPPIUS_EXT_HANDOFF=1``).

    Args:
        environ: The environment.

    Returns:
        True for a handed-over run.
    """
    return environ.get("HIPPIUS_EXT_HANDOFF", "").strip() == "1"


def server_url(environ: Mapping[str, str]) -> str | None:
    """The Drive server ``HIPPIUS_SERVER_URL`` names, or None to probe the regions.

    Args:
        environ: The environment.

    Returns:
        The URL without a trailing slash, or None when unset or blank.
    """
    url = environ.get(ENV_SERVER, "").strip().rstrip("/")
    return url or None


def check_handoff_server(environ: Mapping[str, str]) -> None:
    """Refuse a handed-over run whose Drive server is not one of :data:`DRIVE_HOSTS`.

    The refusal names the host, without any user name, password, path or query
    the URL holds.

    Args:
        environ: The environment; ``HIPPIUS_SERVER_URL`` names the server.

    Raises:
        ExtError: ``usage``, naming the host and how to change it.
    """
    url = server_url(environ)
    if url is None or url in DRIVE_HOSTS:
        return
    host = _host_of(url)
    shown = f"`{host}`" if host else "a value that is not a URL"
    allowed = " or ".join(DRIVE_HOSTS)
    raise ExtError(
        "usage",
        f"the Drive server is set to {shown}, which is not a Hippius Drive host: a token "
        "hippius handed over goes only to the Hippius Drive servers",
        hint=f"unset {ENV_SERVER}, or set it to {allowed}",
        details={"host": host, "source": ENV_SERVER},
    )


def handed_account(environ: Mapping[str, str]) -> str | None:
    """The account ``hippius`` says its token belongs to (``HIPPIUS_EXT_ACCOUNT``), or None.

    Args:
        environ: The environment.

    Returns:
        The SS58 address as set, or None when unset or blank.
    """
    return environ.get(ENV_ACCOUNT, "").strip() or None


_HOST_CHARS = re.compile(r"[^a-z0-9.:\[\]-]")


def _host_of(url: str) -> str | None:
    """The host and port of ``url``, without user info, path or query, or None."""
    try:
        parts = urlsplit(url.strip())
        host, port = parts.hostname, parts.port
    except ValueError:
        return None
    if not host:
        return None
    host = _HOST_CHARS.sub("?", host)
    named = f"[{host}]" if ":" in host else host
    if parts.scheme != "https" and any(f"//{host}" in drive for drive in DRIVE_HOSTS):
        named = f"{parts.scheme}://{named}"
    return f"{named}:{port}" if port is not None else named


def handoff_token(environ: Mapping[str, str]) -> str:
    """The token ``hippius`` handed over, checked to belong to the production API origin.

    Args:
        environ: The environment ``hippius`` set.

    Returns:
        The token from ``HIPPIUS_TOKEN``.

    Raises:
        ExtError: ``auth`` for a missing token or one for another origin (TENETS.md section 8).
    """
    token = environ.get(ENV_TOKEN, "").strip()
    if not token:
        # hippius dispatches with no token when its profile holds none (amendment A): only the
        # leaves that reach the server need one, and the user signs in, not the agent.
        raise ExtError("auth", "hippius handed over no token", hint=LOGIN_HINT)
    origin = environ.get("HIPPIUS_TOKEN_ORIGIN", "").strip().rstrip("/")
    if origin != TOKEN_ORIGIN:
        # Unset fails closed too: only hippius's word that the token is production's lets it out.
        said = "named no origin for it" if not origin else "said it is for another origin"
        raise ExtError(
            "auth",
            f"hippius handed over a token and {said}; Drive takes tokens for {TOKEN_ORIGIN}",
            hint=LOGIN_HINT,
        )
    return token
