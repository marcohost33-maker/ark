"""The one RFC 3339 ``date-time`` grammar of ARK (stdlib only).

``datetime.fromisoformat`` alone accepts other ISO 8601 forms (basic format, week dates, no minutes,
``+0000``), and its set grows with the Python version. It also cuts a fraction after six digits, so
two different instants could compare equal. Contract: ``SPECS/STRICT_JSON_SCHEMA_HARDENING_v1.md``.
"""
from __future__ import annotations

import re
from datetime import datetime
from typing import Tuple

_RFC3339_RE = re.compile(
    r"([0-9]{4}-[0-9]{2}-[0-9]{2})[Tt]((?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-9]{2})(?:\.([0-9]+))?"
    r"(?:[Zz]|([+-])([01][0-9]|2[0-3]):([0-5][0-9]))\Z"
)


def instant(text: str) -> Tuple[int, str]:
    """The instant an RFC 3339 section 5.6 ``date-time`` names, as a value that orders exactly.

    ``(whole seconds since 0001-01-01T00:00:00Z, digits of the fraction without trailing zeros)``:
    such digits order like the fractions they stand for, at any length and without the digit limit
    of the interpreter. The grammar decides the form, ``fromisoformat`` the calendar (no
    30 February). A leap second (``:60``), which RFC 3339 allows, stays refused: ``datetime`` cannot
    represent it. Raises ``ValueError``, also for a value that is not a string.
    """
    match = _RFC3339_RE.match(text) if isinstance(text, str) else None
    if not match:
        raise ValueError("not an RFC 3339 date-time (YYYY-MM-DDThh:mm:ss[.f](Z|+hh:mm))")
    day, clock, fraction, sign, hours, minutes = match.groups()
    passed = datetime.fromisoformat(f"{day}T{clock}") - datetime(1, 1, 1)
    offset = (int(hours) * 60 + int(minutes)) * 60 if sign else 0
    return (passed.days * 86400 + passed.seconds + (offset if sign == "-" else -offset),
            (fraction or "").rstrip("0"))
