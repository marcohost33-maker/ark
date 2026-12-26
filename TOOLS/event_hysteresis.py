"""Two-threshold event windows and what is uncertain about them (stdlib only).

Contracts: ``SPECS/HYSTERESIS_FSM_v1.md`` (state machine, numbers) and ``SPECS/EVENT_FINDING_v1.md``
(findings). Sums and differences are formed from the decimal values the inputs state, not from
their binary roundings: ``0.1 + 0.2`` is ``0.3`` here, so a sample that lies on a threshold is on it.
"""
from __future__ import annotations

import math
import numbers
from dataclasses import dataclass
from decimal import Decimal
from fractions import Fraction
from typing import Any, Iterable, List, Optional

NO_BRACKET = "NEG.EVENT.NO_BRACKET"
BOUNDARY_UNSTABLE = "NEG.EVENT.BOUNDARY_UNSTABLE"
SHORT_WINDOW = "NEG.EVENT.SHORT_WINDOW"
HYSTERESIS_REQUIRED = "NEG.EVENT.HYSTERESIS_REQUIRED"
MERGE_AMBIGUOUS = "NEG.EVENT.MERGE_AMBIGUOUS"


@dataclass(frozen=True)
class EventWindow:
    t_start: float
    t_end: float
    t_enter_detected: float | None
    t_exit_detected: float | None
    confidence: float
    reason: str
    support_count: int


@dataclass(frozen=True)
class EventFinding:
    neg_id: str
    t: float | None  # the sample the finding is about; None: the parameters, not a sample
    detail: str


@dataclass(frozen=True)
class EventReport:
    windows: List[EventWindow]
    findings: List[EventFinding]

    @property
    def neg_ids(self) -> List[str]:
        return sorted({f.neg_id for f in self.findings})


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


def _exact(value: Any, name: str) -> Fraction:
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


@dataclass(frozen=True)
class _Candidate:
    start: int
    end: int
    exit: Optional[int]  # None: still in state at the end of the grid
    kept: bool


@dataclass(frozen=True)
class _Scan:
    times: List[Any]  # as given
    exact_times: List[Fraction]
    candidates: List[_Candidate]
    unstable: List[int]  # samples whose comparison an error of at most model_tol could turn
    open_start: bool  # an event may have begun before the grid

    def windows(self, min_support: int) -> List[EventWindow]:
        ts = self.times
        return [
            EventWindow(ts[c.start], ts[c.end], ts[c.start], None if c.exit is None else ts[c.exit],
                        min(1.0, (c.end - c.start + 1) / min_support), "hysteresis_fsm", c.end - c.start + 1)
            for c in self.candidates if c.kept
        ]


def _scan(t_grid: Iterable[float], score: Iterable[float], threshold: float, delta: float,
          min_support: int, min_duration: float, model_tol: float) -> _Scan:
    ts, ss = list(t_grid), list(score)
    if len(ts) != len(ss):
        raise ValueError("t_grid and score length mismatch")
    theta, band = _exact(threshold, "threshold"), _exact(delta, "delta")
    shortest, tol = _exact(min_duration, "min_duration"), _exact(model_tol, "model_tol")
    # A negative delta inverts the band (enter below exit) and is not hysteresis.
    if band < 0:
        raise ValueError("delta must be >= 0")
    if not min_support >= 1:
        raise ValueError("min_support must be >= 1")
    if shortest < 0:
        raise ValueError("min_duration must be >= 0")
    if tol < 0:
        raise ValueError("model_tol must be >= 0")
    times = [_exact(t, f"t_grid[{i}]") for i, t in enumerate(ts)]
    for i in range(1, len(times)):
        if not times[i - 1] < times[i]:
            raise ValueError(f"t_grid is not strictly increasing at index {i}")
    values = [_exact(s, f"score[{i}]") for i, s in enumerate(ss)]

    enter, leave = theta + band, theta - band
    candidates: List[_Candidate] = []
    unstable: List[int] = []
    start: Optional[int] = None

    def close(end: int, exit_i: Optional[int]) -> None:
        kept = end - start + 1 >= min_support and times[end] - times[start] >= shortest
        candidates.append(_Candidate(start, end, exit_i, kept))

    for i, s in enumerate(values):
        if start is None:
            if (s - tol >= enter) != (s + tol >= enter):
                unstable.append(i)
            if s >= enter:
                start = i
        else:
            if (s - tol <= leave) != (s + tol <= leave):
                unstable.append(i)
            if s <= leave:
                close(i - 1, i)
                start = None
    if start is not None:
        close(len(ts) - 1, None)
    open_start = bool(values) and (values[0] + tol >= enter or values[0] + tol > leave)
    return _Scan(ts, times, candidates, unstable, open_start)


def hysteresis_windows(t_grid: Iterable[float], score: Iterable[float], threshold: float, delta: float,
                       min_support: int = 2, min_duration: float = 0.0) -> List[EventWindow]:
    """The windows alone. What they leave open is in :func:`find_events`."""
    return _scan(t_grid, score, threshold, delta, min_support, min_duration, 0).windows(min_support)


def find_events(t_grid: Iterable[float], score: Iterable[float], threshold: float, delta: float,
                min_support: int = 2, min_duration: float = 0.0, merge_gap: float = 0.0,
                model_tol: float = 0.0) -> EventReport:
    """The windows of :func:`hysteresis_windows` and what they leave open (``SPECS/EVENT_FINDING_v1.md``).

    ``model_tol`` is the largest error a score may carry, ``merge_gap`` the pause up to which two
    windows may be one event. No finding changes a window: nothing is merged, moved or restored.
    """
    gap_limit = _exact(merge_gap, "merge_gap")
    if gap_limit < 0:
        raise ValueError("merge_gap must be >= 0")
    scan = _scan(t_grid, score, threshold, delta, min_support, min_duration, model_tol)
    ts, times = scan.times, scan.exact_times
    findings: List[EventFinding] = []
    if _exact(delta, "delta") <= _exact(model_tol, "model_tol"):
        findings.append(EventFinding(
            HYSTERESIS_REQUIRED, None, "delta does not exceed model_tol: a constant signal can enter and leave"))
    for i in scan.unstable:
        findings.append(EventFinding(BOUNDARY_UNSTABLE, ts[i], "an error within model_tol turns this decision"))
    if scan.open_start:
        findings.append(EventFinding(
            NO_BRACKET, ts[0], "the first sample is not below the band: an event may have begun before it"))
    previous: Optional[_Candidate] = None
    for c in scan.candidates:
        if c.exit is None:
            findings.append(EventFinding(NO_BRACKET, ts[c.end], "in state at the last sample: the end is not bracketed"))
        if not c.kept:
            findings.append(EventFinding(SHORT_WINDOW, ts[c.start], "dropped: below min_support or min_duration"))
        if previous is not None and times[c.start] - times[previous.end] <= gap_limit:
            findings.append(EventFinding(
                MERGE_AMBIGUOUS, ts[c.start], "within merge_gap of the window before, dropped ones included"))
        previous = c
    return EventReport(scan.windows(min_support), findings)
