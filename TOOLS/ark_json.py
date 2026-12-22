"""The one JSON grammar of ARK: I-JSON, RFC 7493 (stdlib only).

Imported by every tool that turns JSON bytes into a decision: ``freeze_manifest``
(integrity gate), ``release_bundle`` (build and closed-world verifier), ``release_gate``
(manifest ``artifact`` at tag time), ``release_sbom`` (pin check) and ``validate_run``
(kernels, policy, schemas). Like ``ark_semver`` it lives in its own stdlib-only module
because the release gate runs before any third-party package is installed.

Python's ``json`` is more permissive than the documents ARK decides on. Each accepted
extra is a parser differential: another reader of the same bytes sees a different
document, so an audit verdict would depend on who parsed the input.

* Duplicate object member names (RFC 7493 section 2.3). Python keeps the last value,
  other parsers the first or reject. Names are compared after escape processing, as the
  RFC requires: ``"a"`` and ``"\\u0061"`` are the same name.
* ``NaN``, ``Infinity``, ``-Infinity``: not JSON at all (RFC 8259 section 6); Python
  accepts them by default.
* Surrogate and noncharacter code points in member names or string values, escaped or
  not (RFC 7493 section 2.1). Python decodes a lone ``\\ud800`` into a string that cannot
  be encoded as UTF-8 again.

Two limits, because the interpreter's own differ between Python versions, platforms and
environments, so the same document would be readable for one consumer and not for another:

* ``MAX_DEPTH``: CPython 3.12 and 3.13 stop near 10,000 levels and crash before that on a
  small C stack; 3.14 stops where the stack ends (2,242 levels at 512 KiB, 40,055 at 8 MiB).
* ``MAX_INT_DIGITS``: the default is 4,300, but ``PYTHONINTMAXSTRDIGITS`` changes it. No
  setting can go below 640.

Out of scope here (RFC 7493 SHOULD, not MUST): numbers beyond IEEE 754 double precision.

Every refusal is a ``ValueError`` (``StrictJSONError``), so callers that already treat
``json.JSONDecodeError`` as unreadable input need no new branch.
"""
from __future__ import annotations

import json
import re
from typing import Any, List, Tuple


MAX_DEPTH = 512
MAX_INT_DIGITS = 640

# Surrogates, U+FDD0..U+FDEF and the last two code points of each of the 17 planes.
_FORBIDDEN_RE = re.compile(
    "[\ud800-\udfff\ufdd0-\ufdef" + "".join(chr(p << 16 | 0xFFFE) + chr(p << 16 | 0xFFFF) for p in range(17)) + "]")
# Everything but brackets: a string (also an unterminated one, so that the scan never starts over)
# or a run of other characters.
_NO_BRACKET_RE = re.compile(r'"[^"\\]*+(?:\\.[^"\\]*+)*+"?|[^"\[\]{}]++', re.DOTALL)


class StrictJSONError(ValueError):
    """The text is JSON for Python but not I-JSON."""


def forbidden_code_point(text: str) -> str | None:
    found = _FORBIDDEN_RE.search(text)
    if found is None:
        return None
    cp = ord(found.group())
    return f"{'surrogate' if 0xD800 <= cp <= 0xDFFF else 'noncharacter'} U+{cp:04X}"


def _check_string(text: str, where: str) -> None:
    reason = forbidden_code_point(text)
    if reason:
        raise StrictJSONError(f"{reason} in {where}")


def _object(pairs: List[Tuple[str, Any]]) -> dict:
    obj: dict = {}
    for key, value in pairs:
        _check_string(key, "an object member name")
        if key in obj:
            raise StrictJSONError(f"duplicate object member name {key!a}")
        if isinstance(value, str):
            _check_string(value, f"the value of {key!a}")
        obj[key] = value
    return obj


def _constant(name: str) -> Any:
    raise StrictJSONError(f"non-finite number {name} is not JSON")


def _integer(text: str) -> int:
    if len(text) - text.startswith("-") > MAX_INT_DIGITS:
        raise StrictJSONError(f"an integer has more than {MAX_INT_DIGITS} digits")
    return int(text)


def _check_depth(text: str) -> None:
    """Refuse deep nesting before the recursive parser sees it."""
    if text.count("[") + text.count("{") <= MAX_DEPTH:
        return
    depth = 0
    for bracket in _NO_BRACKET_RE.sub("", text):
        if bracket in "[{":
            depth += 1
            if depth > MAX_DEPTH:
                raise StrictJSONError(f"nesting deeper than {MAX_DEPTH} levels")
        else:
            depth -= 1


def _check_array_strings(value: Any) -> None:
    """Strings directly inside arrays (object values are checked in ``_object``)."""
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, list):
            for element in item:
                if isinstance(element, str):
                    _check_string(element, "an array element")
                elif isinstance(element, (list, dict)):
                    stack.append(element)
        elif isinstance(item, dict):
            stack.extend(v for v in item.values() if isinstance(v, (list, dict)))


def loads(text: str) -> Any:
    """Parse ``text`` as I-JSON. Raises ``ValueError`` (incl. ``StrictJSONError``)."""
    _check_depth(text)
    value = json.loads(text, object_pairs_hook=_object, parse_constant=_constant, parse_int=_integer)
    if isinstance(value, str):
        _check_string(value, "the top-level string")
    _check_array_strings(value)
    return value


def load_path(path: str) -> Any:
    """Read a UTF-8 file and parse it with :func:`loads`."""
    with open(path, "r", encoding="utf-8") as fh:
        return loads(fh.read())
