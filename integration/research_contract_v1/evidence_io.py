"""One reader, one writer and one CLI frame for every research-contract entry point.

The entry points (``normalize``, ``normalize_v1_1``, ``trusted_gate_pin_r2`` and its alias
``trusted_gate_pin``) decide on evidence files and leave a verdict in ``--out``. What they
share lives here once, so a rule cannot hold in one of them and be missing in the next:

* One grammar. Bytes become a document only through ``TOOLS/ark_json`` (I-JSON), plus the
  size, depth and node limits below. Each file is read once; after that only the parsed
  snapshot is passed on.
* No stale verdict. ``run_cli`` replaces ``--out`` with a REJECT *before* it reads any input.
  Whatever happens next (unreadable input, exception, kill), the file holds either the result
  of this run or a REJECT.
* ``--out`` is never an input file, under any name the file system knows it by.
* One output. A command line that names two different outputs, or an output together with a
  request for help, changes no file and ends with exit 3.

Out of reach: a failure before ``run_cli`` starts (interpreter or import error), and an
``--out`` that the operating system refuses to change. The latter ends with exit 3 as well, so
after exit 3 no file may be read as a result: callers MUST check the exit code.
"""
from __future__ import annotations

import argparse
from collections.abc import Callable, Mapping, Sequence
import json
import math
import os
from pathlib import Path
import stat
import sys
import tempfile
from typing import Any, NoReturn

TOOLS = Path(__file__).resolve().parents[2] / "TOOLS"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import ark_json  # noqa: E402  (the one JSON grammar of ARK)

EX_REJECT = 2
EX_OUTPUT = 3
EX_NOINPUT = 66

MAX_BUNDLE_BYTES = 8 * 1024 * 1024
MAX_POLICY_BYTES = 1024 * 1024
MAX_PIN_BYTES = 64 * 1024
MAX_TREE_DEPTH = 100
MAX_NODES = 100_000

UNTOUCHED = "no output written, no file changed; an earlier output is NOT a result of this call"


class InputError(ValueError):
    """An input that is not one readable, bounded I-JSON document."""


class OutputError(ValueError):
    """``--out`` cannot be used for a verdict."""


class UsageError(ValueError):
    """The command line does not describe a run."""


# ------------------------------- reading ------------------------------- #
def check_tree(root: Any) -> None:
    """Bound depth and size; iterative, because the tree is untrusted."""
    stack: list[tuple[Any, int]] = [(root, 0)]
    nodes = 0
    while stack:
        value, depth = stack.pop()
        nodes += 1
        if nodes > MAX_NODES:
            raise InputError("json:node-limit")
        if depth > MAX_TREE_DEPTH:
            raise InputError("json:depth-limit")
        if isinstance(value, dict):
            # json.dumps would turn the key 1 into "1": another document, not a copy.
            if not all(isinstance(k, str) for k in value):
                raise InputError("json:member-name-not-a-string")
            stack.extend((k, depth + 1) for k in value)
            stack.extend((v, depth + 1) for v in value.values())
        elif isinstance(value, list):
            stack.extend((v, depth + 1) for v in value)
        elif isinstance(value, float) and not math.isfinite(value):
            # 1e9999 is valid JSON text, but Python reads it as infinity.
            raise InputError("json:nonfinite-number")
        elif value is not None and not isinstance(value, (str, bool, int, float)):
            raise InputError("json:unsupported-type")


def parse(raw: bytes, *, max_bytes: int) -> Any:
    if len(raw) > max_bytes:
        raise InputError("json:byte-limit")
    try:
        value = ark_json.loads(raw.decode("utf-8", errors="strict"))
    except UnicodeError as exc:
        raise InputError("json:not-utf8") from exc
    except RecursionError as exc:
        raise InputError("json:depth-limit") from exc
    except ValueError as exc:
        raise InputError(f"json:unreadable:{exc}") from exc
    check_tree(value)
    return value


def snapshot(value: Any, *, max_bytes: int = MAX_BUNDLE_BYTES) -> Any:
    """Private plain copy of an in-memory document, under the same grammar as a file.

    The API functions check a document and then use it. The copy makes both steps see the
    same content, even if the caller or an injected callback changes the original.
    """
    if isinstance(value, Mapping) and not isinstance(value, dict):
        value = dict(value)
    check_tree(value)
    try:
        raw = json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
    except UnicodeError as exc:
        raise InputError("json:not-utf8") from exc
    except (TypeError, ValueError, RecursionError) as exc:
        raise InputError(f"json:not-serializable:{type(exc).__name__}") from exc
    return parse(raw, max_bytes=max_bytes)


def read_bounded(path: Path, max_bytes: int, label: str = "input") -> bytes:
    try:
        # Same rule as TOOLS/kernel_hash.require_regular_file: a named pipe would block for
        # ever, and an entry of a kernel file system passes as a regular file of size 0.
        info = path.stat()
        if not stat.S_ISREG(info.st_mode) or not info.st_size:
            raise InputError(f"{label}:unreadable:empty or not a regular file")
        with path.open("rb") as handle:
            raw = handle.read(max_bytes + 1)
    except InputError:
        raise
    except (OSError, ValueError) as exc:
        detail = getattr(exc, "strerror", None) or type(exc).__name__
        raise InputError(f"{label}:unreadable:{detail}") from exc
    if len(raw) > max_bytes:
        raise InputError(f"{label}:byte-limit")
    return raw


def read_object(path: Path, label: str, max_bytes: int) -> dict[str, Any]:
    raw = read_bounded(path, max_bytes, label)
    try:
        value = parse(raw, max_bytes=max_bytes)
    except InputError as exc:
        raise InputError(f"{label}:{exc}") from exc
    if not isinstance(value, dict):
        raise InputError(f"{label}:not-object")
    return value


# ------------------------------- writing ------------------------------- #
def check_output_path(out: Path, inputs: Sequence[Path]) -> None:
    """Refuse an ``--out`` that is an input under any name (path, case, link, short name)."""
    try:
        target = out.resolve(strict=False)
        for item in inputs:
            if target == item.resolve(strict=False):
                raise OutputError("cli:output-aliases-input")
            if out.exists() and item.exists() and os.path.samefile(out, item):
                raise OutputError("cli:output-hardlink-aliases-input")
        mode = out.lstat().st_mode if os.path.lexists(out) else None
    except (OSError, RuntimeError) as exc:
        raise OutputError(f"cli:unsafe-output-path:{type(exc).__name__}") from exc
    # A link is fine: os.replace swaps the link itself and never writes through it.
    if mode is not None and not (stat.S_ISREG(mode) or stat.S_ISLNK(mode)):
        raise OutputError("cli:output-not-a-regular-file")


def _encode(value: Mapping[str, Any], *, ascii_only: bool) -> bytes:
    text = json.dumps(value, indent=2, sort_keys=True, ensure_ascii=ascii_only, allow_nan=False)
    return (text + "\n").encode("utf-8")


def _replace(tmp: str, out: Path) -> None:
    try:
        os.replace(tmp, out)
    except PermissionError:
        # POSIX replaces a read-only file in a writable directory; Windows needs the
        # attribute cleared first. Same behaviour on both, or an old PASS would survive.
        if os.name != "nt" or out.is_symlink() or not out.is_file() or os.access(out, os.W_OK):
            raise
        os.chmod(out, stat.S_IWRITE)
        os.replace(tmp, out)


def write_report(out: Path, value: Mapping[str, Any], *, ascii_only: bool = False) -> None:
    data = _encode(value, ascii_only=ascii_only)  # encode before anything is touched
    out.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".ark-rc-", dir=out.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        _replace(tmp, out)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def _invalidate(out: Path, record: Mapping[str, Any]) -> None:
    """Replace an earlier verdict. Raises ``OutputError`` if this run cannot use ``out``."""
    try:
        write_report(out, record, ascii_only=True)
        return
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
    # The directory may refuse new files while the old verdict itself is writable. Written in
    # place, a link or a second hard link would carry the change to a file nobody named.
    try:
        info = out.lstat()
        if stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
            with out.open("r+b") as handle:
                handle.write(_encode(record, ascii_only=True))
                handle.truncate()
                handle.flush()
                os.fsync(handle.fileno())
            raise OutputError(f"cli:output-not-replaceable:{reason}:earlier verdict overwritten by REJECT")
    except OSError:
        pass
    survives = os.path.lexists(out)
    raise OutputError(
        f"cli:output-not-replaceable:{reason}"
        + (":EARLIER OUTPUT MAY REMAIN, DO NOT USE IT" if survives else "")
    )


# ------------------------------- CLI frame ------------------------------- #
class Parser(argparse.ArgumentParser):
    """Raises instead of exiting, and accepts no abbreviated options, so ``--out`` can be
    found reliably on a command line that is otherwise wrong."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, allow_abbrev=False, **kwargs)

    def error(self, message: str) -> NoReturn:
        raise UsageError(message)


def reject_record(reason: str, extra: Mapping[str, Any] | None = None) -> dict[str, Any]:
    return {"status": "REJECT", "reason": reason, "blocking": True, **(extra or {})}


def _say(record: Mapping[str, Any], stream: Any) -> None:
    print(json.dumps(record, sort_keys=True), file=stream)


def _is_value(parser: Parser, token: str) -> bool:
    """Does argparse take ``token`` as the value of a preceding ``--out``?

    Asked, not re-implemented: the answer for ``-1_0`` differs between Python versions, and
    ``-a b.json`` (with a space) is a file name although it starts like an option.
    """
    seen = argparse.Namespace()
    try:
        parser.parse_known_args(["--out", token], seen)
    except UsageError:
        pass  # at the latest the missing input; the value has been stored by then
    return getattr(seen, "out", None) is not None


def _same_entry(a: Path, b: Path) -> bool:
    """True only if replacing ``a`` replaces ``b``: one directory entry, whatever its spelling.

    Two hard links to one file are two entries: the second would keep the earlier verdict.
    In doubt the answer is False, and then no file is touched.
    """
    try:
        here, there = os.path.realpath(a.parent), os.path.realpath(b.parent)
        if here != there and not os.path.samefile(here, there):
            return False
        if a.name == b.name:
            return True
        # Another spelling (case, short name) of an entry that exists.
        found = a.lstat()
        return found.st_nlink == 1 and os.path.samestat(found, b.lstat())
    except (OSError, ValueError):
        return False


def _find_out(parser: Parser, argv: Sequence[str]) -> tuple[Path | None, list[str], bool]:
    """``(out, rest, complete)`` of a command line, whether argparse accepts it or not.

    ``out`` is the one output it names (None without ``--out``), ``rest`` every other token, and
    ``complete`` is False if an ``--out`` has no value. Raises ``OutputError`` if there is no
    single output that a verdict of this call may replace.
    """
    end = argv.index("--") if "--" in argv else len(argv)
    named: list[str] = []
    rest: list[str] = []
    at = 0
    while at < end:
        token = argv[at]
        at += 1
        if token.startswith("--out="):
            named.append(token.removeprefix("--out="))
        elif token != "--out":
            rest.append(token)
        elif at < end and _is_value(parser, argv[at]):
            named.append(argv[at])
            at += 1
        else:
            named.append("")
    if not named:
        return None, [*rest, *argv[end:]], True
    # argparse reads every token that starts with -h as a request for help.
    if any(token == "--help" or token.startswith("-h") for token in rest):
        raise OutputError(f"cli:help-with-output:{UNTOUCHED}")
    paths = [Path(name) for name in named if name]
    if not paths:
        raise OutputError(f"cli:output-without-path:{UNTOUCHED}")
    if not all(_same_entry(paths[-1], path) for path in paths):
        raise OutputError(f"cli:conflicting-outputs:{UNTOUCHED}")
    return paths[-1], [*rest, *argv[end:]], len(paths) == len(named)


def _usage_failure(
    parser: Parser, out: Path | None, rest: list[str], reason: str, extra: Mapping[str, Any] | None
) -> int:
    """No run took place, so an earlier PASS in ``--out`` must not look like its result."""
    print(parser.format_usage(), end="", file=sys.stderr)
    record = reject_record(f"usage:{reason}", extra)
    _say(record, sys.stderr)
    if out is None:
        return EX_REJECT
    tokens = [*rest, *(token.split("=", 1)[1] for token in rest if "=" in token)]
    try:
        check_output_path(out, [Path(token) for token in tokens if token])
        _invalidate(out, record)
    except (OutputError, OSError, ValueError) as exc:
        _say(reject_record(str(exc), extra), sys.stderr)
        return EX_OUTPUT
    return EX_REJECT


def run_cli(
    parser: Parser,
    argv: Sequence[str] | None,
    *,
    inputs: Sequence[str],
    compute: Callable[[argparse.Namespace], tuple[dict[str, Any], int, Mapping[str, Any]]],
    unreadable_exit: int = EX_NOINPUT,
    extra: Mapping[str, Any] | None = None,
) -> int:
    """Run ``compute`` so that ``--out`` never keeps an earlier verdict.

    ``inputs`` names every argument that is an input file. ``compute`` returns the report,
    the exit code and the summary for stdout. ``InputError`` maps to ``unreadable_exit``;
    any other exception is a REJECT with exit 2.
    """
    arguments = list(sys.argv[1:] if argv is None else argv)
    try:
        out, rest, complete = _find_out(parser, arguments)
    except OutputError as exc:
        _say(reject_record(str(exc), extra), sys.stderr)
        return EX_OUTPUT
    try:
        args = parser.parse_args(arguments)
        if not complete:  # argparse takes "--out=" for the current directory
            raise UsageError("argument --out: expected a path")
    except UsageError as exc:
        return _usage_failure(parser, out, rest, str(exc), extra)
    try:
        check_output_path(args.out, [getattr(args, name) for name in inputs])
        _invalidate(args.out, reject_record("run:incomplete", extra))
    except (OutputError, OSError, ValueError) as exc:
        _say(reject_record(str(exc), extra), sys.stderr)
        return EX_OUTPUT
    try:
        report, code, summary = compute(args)
        write_report(args.out, report)
    except OSError as exc:
        # The REJECT written above is still in place.
        _say(reject_record(f"report-write-failed:{exc.strerror or type(exc).__name__}", extra), sys.stderr)
        return EX_OUTPUT
    except Exception as exc:  # fail closed: an unforeseen shape is a REJECT, not a traceback
        code = unreadable_exit if isinstance(exc, InputError) else EX_REJECT
        reason = str(exc) if isinstance(exc, ValueError) else f"internal:{type(exc).__name__}:{exc}"
        record = reject_record(reason, extra)
        _say(record, sys.stderr)
        try:
            write_report(args.out, record, ascii_only=True)
        except OSError:
            return EX_OUTPUT
        return code
    _say(summary, sys.stdout)
    return code
