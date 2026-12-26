"""The one reading of a number as the exact value it states (stdlib only).

Contract: ``SPECS/HYSTERESIS_FSM_v1.md``, "Numbers". Tools that compare against a threshold compute with
these fractions, not with binary roundings: ``0.1 + 0.2`` is ``0.3`` here.
"""
from __future__ import annotations

import math
import numbers
from decimal import Decimal
from fractions import Fraction
from typing import Any


def _shortest(value: Any, number: float) -> Fraction:
    """The shortest decimal that reads back as ``value``, in its own format or as a double.

    For the floating-point types of numeric libraries. 0.7 in single precision is 0.699999988 as a double,
    but it states 0.7. Their own ``str`` is not used: a print option of the library can shorten it.
    """
    exact = number if number == value else Fraction(*map(int, value.as_integer_ratio()))
    for digits in range(40):  # 36 identify every value of the widest format, IEEE quadruple precision
        text = f"{exact:.{digits}e}"
        if float(text) == value or type(value)(text) == value:
            return Fraction(text)
    raise ValueError("no decimal reads back as the value")


def exact(value: Any, name: str) -> Fraction:
    """The value a number states, without rounding it first: of a double the shortest decimal that reads back as it."""
    # The abstract types: an integer of a numeric library is exact too, its boolean is no number.
    if isinstance(value, bool) or not isinstance(value, numbers.Number):
        raise ValueError(f"{name} is not a finite number")
    try:
        if isinstance(value, numbers.Integral):  # by its index: a NumPy timedelta64 is registered here, but has a unit
            return Fraction(value.__index__())
        if isinstance(value, numbers.Rational):  # int(), because the integers of a library can overflow
            return Fraction(int(value.numerator), int(value.denominator))
        number = float(value)
        if not math.isfinite(number):
            raise ValueError
        if isinstance(value, float):
            return Fraction(float.__repr__(value))
        if isinstance(value, Decimal):
            if value and not number:  # 1E-999999999 written out would fill the memory
                raise ValueError
            return Fraction(value)
        return _shortest(value, number)
    except (TypeError, ValueError, OverflowError, AttributeError):
        raise ValueError(f"{name} is not a finite number in the range of a double") from None
