"""The one error object ``hippius`` prints, and the mapping from SDK exceptions to it.

``code`` comes from ``hippius``'s closed table (TENETS.md section 4); the exit code
follows from it and is only ever 1 or 2. Every message passes through
:func:`scrub` before it is printed, so a token, password, phrase or share-link
fragment that reached a message by accident is not repeated.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from hippius_drive import errors

ERRORS: tuple[tuple[str, int, str, str | None], ...] = (
    ("usage", 2, "the invocation is wrong: a flag, an argument, a variable, or a local file", None),
    (
        "confirmation_required",
        2,
        "the command needs a confirmation, and --yes was not passed",
        "--yes",
    ),
    (
        "extension_incompatible",
        2,
        "hippius-drive and hippius do not speak the same contract version, or hippius is "
        "older than min_host; the hint names `hippius drive install`",
        None,
    ),
    ("auth", 1, "401, or no token is configured", None),
    ("permission", 1, "403", None),
    ("not_found", 1, "404, or no file at the path", None),
    ("conflict", 1, "409: another client changed the file first, or the path is taken", None),
    ("payment_required", 1, "402: over the plan or out of credits", None),
    ("validation", 1, "400, or any other status this table does not name", None),
    ("rate_limited", 1, "429", None),
    ("timeout", 1, "the request ran out of time", None),
    ("unavailable", 1, "the connection failed, or 502, 503, or 504", None),
    ("partial_failure", 1, "part of a multi-file command failed; stdout holds what was done", None),
    (
        "internal",
        1,
        "500, an answer hippius-drive cannot read, or a file that will not decrypt",
        None,
    ),
)
"""The codes ``hippius-drive`` prints: code, exit, meaning, and the flag that fixes it."""

EXIT_CODES = {code: exit_code for code, exit_code, _, _ in ERRORS}

_SIZE_MISMATCH_HINT = (
    "run the download again; if the file's recorded size is known to be wrong, pass "
    "--allow-size-mismatch, which also accepts a file cut short"
)
_UNAVAILABLE_STATUSES = frozenset({425, 502, 503, 504})
_SERVER_ERROR = 500
_MS_PER_SECOND = 1000

# A share or invite URL carries its key in the fragment (#k=, #p=, #s=, #sp=, #i=).
_FRAGMENT = re.compile(r"#(sp|[kpsi])=[^\s`'\"]+")
_SECRETS: set[str] = set()
_MIN_SECRET_LEN = 4


def register_secret(value: str | None) -> None:
    """Remember a value no output may repeat: a token, a password, a phrase.

    Args:
        value: The secret; short or empty values are ignored.
    """
    if value and len(value.strip()) >= _MIN_SECRET_LEN:
        _SECRETS.add(value.strip())


def scrub(text: str) -> str:
    """``text`` with every registered secret and share fragment replaced by ``<redacted>``.

    Args:
        text: A message, hint, or detail string.

    Returns:
        The text, safe to print.
    """
    for secret in sorted(_SECRETS, key=len, reverse=True):
        text = text.replace(secret, "<redacted>")
    return _FRAGMENT.sub(lambda m: f"#{m.group(1)}=<redacted>", text)


def _scrub_value(value: Any) -> Any:
    if isinstance(value, str):
        return scrub(value)
    if isinstance(value, dict):
        return {key: _scrub_value(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_scrub_value(item) for item in value]
    return value


@dataclass
class ExtError(Exception):
    """A failure, as the error object ``hippius`` prints.

    Attributes:
        code: A code from :data:`ERRORS`.
        message: What went wrong; never holds a secret.
        hint: What to change, or None.
        retryable: Whether the same command could succeed if run again.
        side_effects: ``none``, or ``partial`` when a write may have landed.
        http_status: The HTTP status, or None when no answer came or none applies.
        retry_after_ms: How long to wait before a retry, when the server said.
        details: Structured context, or None.
    """

    code: str
    message: str
    hint: str | None = None
    retryable: bool = False
    side_effects: str = "none"
    http_status: int | None = None
    retry_after_ms: int | None = None
    details: dict[str, Any] | None = field(default=None)

    def __post_init__(self) -> None:
        """Refuse a code outside the closed table: it is the contract."""
        if self.code not in EXIT_CODES:
            raise ValueError(f"not an error code: {self.code}")
        super().__init__(self.message)

    @property
    def exit_code(self) -> int:
        """1 or 2, from the code."""
        return EXIT_CODES[self.code]

    def document(self) -> dict[str, Any]:
        """The ``{"error": {...}}`` object, every field present, secrets scrubbed.

        Returns:
            The error document.
        """
        return {
            "error": {
                "code": self.code,
                "message": scrub(self.message),
                "request_id": None,
                "hint": scrub(self.hint) if self.hint is not None else None,
                "retryable": self.retryable,
                "side_effects": self.side_effects,
                "http_status": self.http_status,
                "retry_after_ms": self.retry_after_ms,
                "details": _scrub_value(self.details),
            }
        }


def usage(message: str, hint: str | None = None) -> ExtError:
    """A ``usage`` error: the invocation has to change.

    Args:
        message: What is wrong.
        hint: What to change.

    Returns:
        The error.
    """
    return ExtError("usage", message, hint=hint)


LOGIN_HINT = "ask the user to run `hippius auth login --extension drive --paste`"
"""The fix for a missing or refused token when ``hippius`` handed it over: the user's call."""


def from_drive_error(exc: errors.DriveError, *, wrote: bool, handoff: bool = False) -> ExtError:
    """Map an SDK exception to the error object.

    Args:
        exc: The SDK failure.
        handoff: Whether ``hippius`` handed the token over, which changes how it is fixed.
        wrote: Whether a write may have landed in this run: an earlier one
            succeeded, or this one failed after it was sent (a timeout, a 5xx,
            an unreadable 2xx). Then ``side_effects`` is ``partial`` and the
            error is not retryable, because a retry could do the write twice.

    Returns:
        The error.
    """
    code, hint = _code_and_hint(exc, handoff)
    partial = wrote
    retry_after = exc.retry_after if isinstance(exc, errors.RateLimited) else None
    return ExtError(
        code,
        _message(exc),
        hint=hint,
        retryable=exc.retryable and not partial,
        side_effects="partial" if partial else "none",
        http_status=exc.status,
        retry_after_ms=retry_after * _MS_PER_SECOND if retry_after is not None else None,
        details=_details(exc),
    )


def _code_and_hint(  # noqa: PLR0911 - a table
    exc: errors.DriveError, handoff: bool
) -> tuple[str, str | None]:
    if isinstance(exc, errors.Unauthorized):
        if handoff:
            return "auth", LOGIN_HINT
        return "auth", "the token was refused: set HIPPIUS_TOKEN to a current token"
    if isinstance(exc, errors.PaidPlanRequired):
        return "permission", "this needs a paid Drive plan: upgrade in the console"
    if isinstance(exc, errors.Forbidden):
        return "permission", (
            "the token must belong to the account the drive's key file names; "
            "run `hippius-drive key status` to see that account"
        )
    if isinstance(exc, errors.NotFound):
        return "not_found", None
    if isinstance(exc, errors.Conflict):
        return "conflict", "read the file again, then retry"
    if isinstance(exc, errors.QuotaExceeded):
        return "payment_required", "upgrade the Drive plan or add credits in the console"
    if isinstance(exc, errors.RateLimited):
        return "rate_limited", "wait retry_after_ms, then retry"
    return _transport_code(exc), _SIZE_MISMATCH_HINT if isinstance(
        exc, errors.SizeMismatch
    ) else None


def _transport_code(exc: errors.DriveError) -> str:
    if isinstance(exc, errors.TransportError):
        return "timeout" if "Timeout" in exc.message.split(":", 1)[0] else "unavailable"
    if isinstance(exc, (errors.DecryptError, errors.InvalidResponse)):
        return "internal"
    status = exc.status
    if status is not None and status in _UNAVAILABLE_STATUSES:
        return "unavailable"
    if status is not None and status >= _SERVER_ERROR:
        return "internal"
    return "validation"


def _message(exc: errors.DriveError) -> str:
    if isinstance(exc, errors.TransportError):
        return f"cannot reach the Drive server: {exc.message}"
    if isinstance(exc, errors.SizeMismatch):
        return (
            "the download is truncated or inconsistent: it does not match the size the "
            f"Drive server reports ({exc.message})"
        )
    if isinstance(exc, errors.DecryptError):
        return f"the file will not decrypt with this key: {exc.message}"
    said = exc.message or exc.code
    return f"the Drive server says `{said}`" if exc.status is not None else said


def _details(exc: errors.DriveError) -> dict[str, Any] | None:
    if exc.status is None:
        return None
    details: dict[str, Any] = {"error": exc.code, "message": exc.message}
    if isinstance(exc, errors.Conflict):
        revision = exc.current_revision_id
        details["current_revision_id"] = revision.hex() if revision is not None else None
        details["current_revision_seq"] = exc.current_revision_seq
    if isinstance(exc, errors.QuotaExceeded):
        details["balance_cents"] = exc.balance_cents
        details["required_cents"] = exc.required_cents
    return details
