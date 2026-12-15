"""One run of ``hipc-drive``: its settings, its credentials, and how it prints.

Every command reaches the token, the key, the client, the confirmation and
stdout through :class:`Run`, so the order TENETS.md section 5 fixes (argv,
dry run, token, confirmation) is kept in one place.
"""

from __future__ import annotations

import json
import sys
import traceback
import unicodedata
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any

import click

from hippius_drive import _config, errors
from hippius_drive._config import Config
from hippius_drive.client import Client
from hippius_drive.crypto import hashes
from hippius_drive.hipc import env as hipc_env
from hippius_drive.hipc import keystore
from hippius_drive.hipc.failure import HipcError, from_drive_error, register_secret, scrub, usage
from hippius_drive.identity import Identity

TextLines = Callable[[Any], list[str]]
"""Renders a result document as the lines text mode prints."""

_HTTP_ERROR = 400
_SERVER_ERROR = 500
_BIDI_CONTROLS = frozenset("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")


@dataclass
class Run:
    """The state of one invocation.

    Attributes:
        flags: The global flags.
        json: Whether output is JSON.
        environ: The environment the run started with.
        written: Writes the server accepted so far.
        uncertain: A write failed after it was sent, so it may have landed.
    """

    flags: hipc_env.Globals
    json: bool
    environ: Mapping[str, str]
    written: int = 0
    uncertain: bool = False
    _config: Config | None = field(default=None, repr=False)

    @property
    def handoff(self) -> bool:
        """Whether ``hippius`` started this run and handed its token over."""
        return hipc_env.handed_over(self.environ)

    @property
    def wrote(self) -> bool:
        """Whether a write may have landed: one did, or one failed after it was sent."""
        return self.written > 0 or self.uncertain

    def config(self) -> Config:
        """The settings: environment, then ``~/.config/hippius-drive/config.toml``.

        Returns:
            The resolved settings.

        Raises:
            HipcError: ``usage`` when the config file cannot be read.
        """
        if self._config is None:
            try:
                self._config = _config.load(environ=dict(self.environ))
            except _config.ConfigError as exc:
                raise usage(str(exc), f"fix or move {_config.CONFIG_PATH}") from exc
        return self._config

    def can_prompt(self) -> bool:
        """Whether a person may be asked: text mode, terminals, no automation, no ``--no-input``.

        Returns:
            True when a prompt may be shown.
        """
        if self.json or self.flags.no_input or hipc_env.automation(self.environ):
            return False
        return all(stream.isatty() for stream in (sys.stdin, sys.stdout, sys.stderr))

    def token(self) -> str:
        """The bearer token; checked against the handoff rules when ``hippius`` handed it over.

        Returns:
            The token.

        Raises:
            HipcError: ``auth`` when there is none.
        """
        if self.handoff:
            token = hipc_env.handoff_token(self.environ)
        else:
            token = self.config().token or ""
            if not token.strip():
                raise HipcError(
                    "auth",
                    "no API token is configured",
                    hint=f"run this through `hippius`, or set {_config.ENV_TOKEN}",
                )
        register_secret(token)
        return token

    def drive(self, label: str | None) -> keystore.DriveKey:
        """The enrolled drive a command acts on: ``--drive``, else the only one.

        Args:
            label: The ``--drive`` value, or None.

        Returns:
            Its key, from the store.
        """
        return keystore.select(keystore.directory(self.environ), label)[1]

    def client(self, label: str | None) -> Client:
        """A client for one enrolled drive, with its folder key and its account.

        Under a handoff the token goes only to the Drive hosts (checked before
        dispatch), httpx reads no proxy or CA setting from the environment,
        and redirects are never followed.

        Args:
            label: The ``--drive`` value, or None for the only enrolled drive.

        Returns:
            The client; use it as a context manager.
        """
        token = self.token()
        key = self.drive(label)
        identity = Identity.from_folder_mnemonic(
            key.folder_mnemonic, key.label, account_ss58=key.account_ss58
        )
        try:
            return Client(
                token=token,
                identity=identity,
                server_url=self.server_url(),
                trust_env=not self.handoff,
                debug_log=self.debug_line if self.flags.debug else None,
            )
        except ValueError as exc:
            # The one local check the client makes here: the server must be https.
            raise usage(
                f"the Drive server URL is not usable: {exc}",
                "set HIPPIUS_SERVER_URL to an https URL, or unset it",
            ) from exc

    def debug_line(self, line: str) -> None:
        """A ``--debug`` request or status line on stderr, in every mode, scrubbed.

        Args:
            line: The line, without its ``debug:`` prefix.
        """
        click.echo(f"debug: {printable(scrub(line))}", err=True)

    def server_url(self) -> str | None:
        """The Drive server: the settings' one, or None to probe the regions.

        Returns:
            The URL, or None.
        """
        url = self.config().server_url
        return url.strip().rstrip("/") if url else None

    def confirm(self, action: str) -> None:
        """Go on only with ``--yes``, or a yes from a person at a terminal (TENETS.md section 5).

        Args:
            action: What the command will do, as ``delete `a.txt```.

        Raises:
            HipcError: ``confirmation_required`` otherwise. Nothing was sent.
        """
        if self.flags.yes:
            return
        if not self.can_prompt():
            raise HipcError(
                "confirmation_required",
                f"this would {action}, and `--yes` was not passed",
                hint="pass `--yes` to confirm",
            )
        declined = HipcError(
            "confirmation_required",
            f"the prompt to {action} was not answered yes",
            hint="pass `--yes` to confirm",
        )
        answer = self.ask(
            f"this will {action}; continue? [y/N]",
            unanswered=declined,
            default="",
            show_default=False,
        )
        if answer.strip().lower() not in ("y", "yes"):
            raise declined

    def ask(self, text: str, *, unanswered: HipcError | None = None, **kwargs: Any) -> str:
        """Prompt on stderr; an end of input or Ctrl-C at the prompt is not an answer.

        Args:
            text: The question.
            unanswered: The error when nobody answers; a ``usage`` error by default.
            **kwargs: Passed to ``click.prompt``.

        Returns:
            The answer.

        Raises:
            HipcError: ``unanswered``, when the prompt is closed without an answer.
        """
        try:
            return str(click.prompt(text, err=True, **kwargs))
        except (click.Abort, KeyboardInterrupt, EOFError) as exc:
            # End the prompt's line, so the error starts one of its own.
            click.echo(err=True)
            error = unanswered or usage(
                "the prompt was not answered", "pass the value as a flag instead"
            )
            raise error from exc

    def error_for(self, exc: BaseException) -> HipcError:
        """The error object for any failure, honest about what may already have been written.

        Once a write may have landed, no failure says ``side_effects: none`` or exits 2:
        exit 2 promises nothing was sent (TENETS.md section 4).

        Args:
            exc: The failure.

        Returns:
            The error to print.
        """
        error = self.cause_of(exc)
        if isinstance(exc, HipcError) or not self.wrote:
            return error
        error.side_effects = "partial"
        error.retryable = False
        if error.exit_code == 1:
            return error
        return HipcError(
            "partial_failure",
            f"the command stopped after a write: {error.message}",
            hint="a write may have landed; check before running the command again",
            side_effects="partial",
            details={"cause": error.document()["error"]},
        )

    def cause_of(self, exc: BaseException) -> HipcError:  # noqa: PLR0911 - one arm per kind
        """Classify a failure as the error object, before any partial-write rewrite.

        Args:
            exc: The failure.

        Returns:
            The error.
        """
        if isinstance(exc, HipcError):
            return exc
        if isinstance(exc, errors.DriveError):
            return from_drive_error(exc, wrote=self.wrote, handoff=self.handoff)
        if isinstance(exc, click.UsageError):
            return _usage_error(exc)
        if isinstance(exc, (click.Abort, KeyboardInterrupt, EOFError)):
            # A prompt turns its own interrupt into an error in ask(); this one came mid-run.
            return HipcError("internal", "the command was interrupted")
        if isinstance(exc, click.ClickException):
            return usage(exc.format_message())
        if isinstance(exc, OSError):
            reason = exc.strerror or str(exc)
            if exc.filename is None:
                return usage(f"cannot use a local file: {reason}")
            return usage(f"cannot use `{exc.filename}`: {reason}")
        if self.flags.debug:
            click.echo(scrub("".join(traceback.format_exception(exc))), err=True)
        return HipcError("internal", f"unexpected failure: {type(exc).__name__}")

    @contextmanager
    def write(self) -> Iterator[None]:
        """Track one write, so a later failure knows whether something may have landed.

        Yields:
            Nothing; the write runs inside the block.

        Raises:
            BaseException: Re-raised after noting whether the write may have landed.
        """
        try:
            yield
        except errors.DriveError as exc:
            status = exc.status
            if status is None or status < _HTTP_ERROR or status >= _SERVER_ERROR:
                # No answer, a 5xx, or a 2xx this SDK could not read: it may have landed.
                self.uncertain = self.uncertain or not isinstance(exc, errors.DecryptError)
            raise
        except BaseException:
            # Ctrl-C, a local read error, a bug: part of the body may already be on the
            # wire, so nothing here can promise the write did not land.
            self.uncertain = True
            raise
        self.written += 1

    def emit(self, document: Any, text: TextLines) -> None:
        """Print a result: the document in JSON mode, ``text``'s lines otherwise.

        Args:
            document: The resource or list.
            text: The text-mode renderer.
        """
        if self.json:
            click.echo(json.dumps(document))
            return
        for line in text(document):
            click.echo(printable(line))

    def plan(self, steps: list[dict[str, Any]], *, confirmation: bool = False) -> None:
        """Print the ``--dry-run`` document; nothing is sent.

        Args:
            steps: What a real run would do, in order.
            confirmation: Whether a real run asks for ``--yes``.
        """
        document = {"dry_run": True, "plan": steps, "confirmation": confirmation}
        self.emit(document, _plan_lines)

    def note(self, line: str) -> None:
        """A text-mode note on stderr; dropped by ``--quiet`` and in JSON mode.

        Args:
            line: The note.
        """
        if not self.json and not self.flags.quiet:
            click.echo(f"note: {printable(line)}", err=True)


def drive_path(value: str) -> str:
    """``value`` as the drive stores a path, or a ``usage`` error naming why not.

    Args:
        value: A path in the drive.

    Returns:
        The normalised path.

    Raises:
        HipcError: ``usage`` for a path the drive cannot hold.
    """
    try:
        return hashes.validate_stored_path(value)
    except ValueError as exc:
        raise usage(f"`{value}` is not a path in the drive: {exc}", "give a relative path") from exc


def _usage_error(exc: click.UsageError) -> HipcError:
    """Click's argv errors, in this program's words where click's are about click."""
    where = exc.ctx.command_path if exc.ctx is not None else "hipc-drive"
    hint = f"run `{where} --help`"
    if isinstance(exc, click.exceptions.NoArgsIsHelpError):
        return usage(f"`{where}` needs a command", hint)
    if isinstance(exc, click.MissingParameter) and exc.param is not None:
        param = exc.param
        if isinstance(param, click.Option):
            named = " or ".join(f"`{opt}`" for opt in param.opts)
        else:
            named = f"`{param.human_readable_name}`"
        return usage(f"`{where}` needs {named}", hint)
    return usage(exc.format_message(), hint)


def printable(value: str) -> str:
    """``value`` with control, line-separator and bidi characters as ``?``.

    A path comes from whoever wrote the row, in a shared drive any member, so
    it must not move the cursor or reorder the line a person reads.

    Args:
        value: Text bound for a terminal.

    Returns:
        The text, safe to print.
    """
    return "".join("?" if _unsafe(char) else char for char in value)


def _unsafe(char: str) -> bool:
    return char in _BIDI_CONTROLS or unicodedata.category(char) in ("Cc", "Zl", "Zp")


def _plan_lines(document: dict[str, Any]) -> list[str]:
    lines = []
    for step in document["plan"]:
        target = step.get("path", "")
        if "to" in step:
            target = f"{step['from']} -> {step['to']}"
        lines.append(f"would {step['action']:<10} {target}".rstrip())
    if document["confirmation"]:
        lines.append("a real run needs --yes")
    return lines
