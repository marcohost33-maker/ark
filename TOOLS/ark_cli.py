"""The one command-line parser of ARK (stdlib only).

``argparse`` keeps the last value of an option that is given twice. In a gate that is a check which the
caller asked for and which silently did not run: ``release_bundle --verify BAD --verify GOOD`` said "ok".
"""
from __future__ import annotations

import argparse
from typing import Any, Set


class _Once(argparse.Action):
    """Store a value, once."""

    def __call__(self, parser: argparse.ArgumentParser, namespace: argparse.Namespace, values: Any,
                 option_string: str | None = None) -> None:
        if self.option_strings:
            if self.dest in parser.given:
                parser.error(f"{self.option_strings[0]}: given more than once")
            parser.given.add(self.dest)
        setattr(namespace, self.dest, values)


class ArgumentParser(argparse.ArgumentParser):
    """``argparse.ArgumentParser`` whose default action refuses an option with a value that is given again (exit 2)."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.given: Set[str] = set()
        self.register("action", None, _Once)
        self.register("action", "store", _Once)

    def parse_known_args(self, args: Any = None, namespace: Any = None) -> Any:
        self.given = set()
        return super().parse_known_args(args, namespace)
