"""``__hippius schema``: the command tree, read from the click parser so it cannot drift.

The shape follows ``hippius schema``: ``schema_version``, ``global_flags``,
``commands`` (each with ``path``, ``about``, ``effect``, ``confirmation``,
``args`` and ``flags``), and ``errors``. ``path`` leaves out ``drive``, which
``hippius`` adds when it mounts the groups.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any

import click

from hippius_drive.ext.failure import ERRORS

SCHEMA_VERSION = 1


@dataclass(frozen=True)
class Leaf:
    """What the parser cannot say about a command: what it does to the server.

    Attributes:
        effect: ``read``, ``write``, or ``delete``.
        confirmation: Whether it needs ``--yes``.
        confirmation_when: When a conditional confirmation asks, or None.
        pagination: Whether it takes ``--limit``, ``--page-token`` and ``--all``.
        arg_help: Help text per positional argument, which click does not keep.
    """

    effect: str
    confirmation: bool = False
    confirmation_when: str | None = None
    pagination: bool = False
    arg_help: Mapping[str, str] = field(default_factory=dict)


GLOBAL_FLAGS: tuple[dict[str, Any], ...] = (
    {
        "name": "--output",
        "value_name": "OUTPUT",
        "possible_values": ["auto", "text", "json"],
        "default": "auto",
        "help": "auto is JSON when stdout is not a terminal, CI is set, or AI_AGENT is set "
        "and not off",
    },
    {"name": "--json", "help": "Same as --output json"},
    {"name": "--yes", "help": "Confirm a delete or an overwrite"},
    {"name": "--dry-run", "help": "Print the plan and send nothing"},
    {"name": "--no-input", "help": "Never prompt"},
    {"name": "--quiet", "help": "Drop text-mode notes; never an error"},
    {
        "name": "--debug",
        "help": "Print each request and status line, and a traceback for an unexpected failure",
    },
)


def document(root: click.Group, leaves: Mapping[tuple[str, ...], Leaf]) -> dict[str, Any]:
    """Build the schema document.

    Args:
        root: The ``hippius-drive`` command group.
        leaves: The effect and confirmation of each leaf, by path.

    Returns:
        The schema.

    Raises:
        KeyError: If a leaf has no entry in ``leaves``; a test keeps them in step.
    """
    commands = [_command(path, command, leaves[path]) for path, command in walk(root, ()) if path]
    return {
        "schema_version": SCHEMA_VERSION,
        "global_flags": [_param_row(**flag) for flag in GLOBAL_FLAGS],
        "commands": commands,
        "errors": [
            {"code": code, "exit": exit_code, "meaning": meaning, "flag": flag}
            for code, exit_code, meaning, flag in ERRORS
        ],
    }


def walk(
    group: click.Group, path: tuple[str, ...]
) -> Iterator[tuple[tuple[str, ...], click.Command]]:
    """Yield every visible leaf under ``group`` with its path, in name order.

    Args:
        group: The group to walk.
        path: The words that lead to it.

    Yields:
        ``(path, command)`` for each leaf.
    """
    for name in sorted(group.commands):
        command = group.commands[name]
        if command.hidden:
            continue
        if isinstance(command, click.Group):
            yield from walk(command, (*path, name))
        else:
            yield (*path, name), command


def _command(path: tuple[str, ...], command: click.Command, leaf: Leaf) -> dict[str, Any]:
    params = [p for p in command.params if p.name != "help"]
    return {
        "path": list(path),
        "about": command.get_short_help_str(limit=200),
        "effect": leaf.effect,
        "confirmation": leaf.confirmation,
        "confirmation_when": leaf.confirmation_when,
        "pagination": leaf.pagination,
        "args": [
            _param_row(
                name=param.name or "",
                value_name=param.human_readable_name,
                required=param.required,
                repeats=param.nargs == -1,
                possible_values=_choices(param),
                help=leaf.arg_help.get(param.name or "", ""),
            )
            for param in params
            if isinstance(param, click.Argument)
        ],
        "flags": [_flag(param) for param in params if isinstance(param, click.Option)],
    }


def _flag(option: click.Option) -> dict[str, Any]:
    long_names = [opt for opt in option.opts if opt.startswith("--")]
    default = option.default if not option.is_flag and option.default is not None else None
    return _param_row(
        name=long_names[0] if long_names else option.opts[0],
        value_name=None if option.is_flag else (option.metavar or (option.name or "").upper()),
        required=option.required,
        repeats=option.multiple,
        possible_values=_choices(option),
        default=str(default) if default is not None else None,
        help=option.help or "",
    )


def _choices(param: click.Parameter) -> list[str]:
    kind = param.type
    return [str(choice) for choice in kind.choices] if isinstance(kind, click.Choice) else []


def _param_row(  # noqa: PLR0913 - one keyword per schema field
    *,
    name: str,
    help: str,
    value_name: str | None = None,
    required: bool = False,
    repeats: bool = False,
    possible_values: list[str] | None = None,
    default: str | None = None,
) -> dict[str, Any]:
    return {
        "name": name,
        "value_name": value_name,
        "required": required,
        "repeats": repeats,
        "possible_values": possible_values or [],
        "default": default,
        "help": help,
    }
