"""Reliability curve, ECE, MCE and Brier score of binary forecasts, in exact fractions (stdlib only).

Contract: ``SPECS/CALIBRATION_v1.md``. The tool measures; whether a value is good enough is a rule of the caller.
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from fractions import Fraction
from typing import Any, Dict, Iterable, List, Optional, Tuple

from ark_number import exact

STRATEGIES = ("uniform", "quantile")
MAX_BINS = 10 ** 6


@dataclass(frozen=True)
class CalibrationBin:
    bin: int  # 1 to bins; the empty ones are not listed
    count: int
    positive: int
    p_sum: Fraction

    @property
    def mean_p(self) -> Fraction:
        return self.p_sum / self.count

    @property
    def rate(self) -> Fraction:
        return Fraction(self.positive, self.count)

    @property
    def gap(self) -> Fraction:
        return abs(self.mean_p - self.rate)


@dataclass(frozen=True)
class CalibrationReport:
    n: int
    bins: int
    strategy: str
    curve: List[CalibrationBin]
    exact_metrics: Dict[str, Fraction]
    spiegelhalter_z: Optional[float]

    @property
    def metrics(self) -> Dict[str, float]:
        """For ``contradiction_rules.evaluate_rules``."""
        return {name: float(value) for name, value in self.exact_metrics.items()}

    def as_dict(self) -> Dict[str, Any]:
        """The artifact, valid against ``SCHEMAS/calibration_report.schema.json``."""
        return {
            "type": "ark.calibration.v1", "n": self.n, "bins": self.bins, "strategy": self.strategy,
            "curve": [{"bin": b.bin, "count": b.count, "positive": b.positive, "mean_p": float(b.mean_p),
                       "rate": float(b.rate), "gap": float(b.gap)} for b in self.curve],
            "metrics": self.metrics, "spiegelhalter_z": self.spiegelhalter_z,
        }


def _group(p: Iterable[Any], y: Iterable[Any]) -> List[Tuple[Fraction, int, int]]:
    """``(value, count, positive)`` per distinct forecast, ascending."""
    ps, ys = list(p), list(y)
    if len(ps) != len(ys):
        raise ValueError("p and y length mismatch")
    if not ps:
        raise ValueError("no pairs")
    groups: Dict[Fraction, List[int]] = {}
    for i, (forecast, outcome) in enumerate(zip(ps, ys)):
        value, hit = exact(forecast, f"p[{i}]"), exact(outcome, f"y[{i}]")
        if not 0 <= value <= 1:
            raise ValueError(f"p[{i}] is not in [0, 1]")
        if hit not in (0, 1):
            raise ValueError(f"y[{i}] is neither 0 nor 1")
        group = groups.setdefault(value, [0, 0])
        group[0] += 1
        group[1] += int(hit)
    return [(value, count, positive) for value, (count, positive) in sorted(groups.items())]


def _isotonic_brier_sum(groups: List[Tuple[Fraction, int, int]]) -> Fraction:
    """Sum of the squared errors after isotonic regression (pool adjacent violators)."""
    blocks: List[Tuple[int, int]] = []  # (count, positive), shares strictly increasing
    for _, count, positive in groups:
        while blocks and blocks[-1][1] * count >= positive * blocks[-1][0]:
            before = blocks.pop()
            count, positive = count + before[0], positive + before[1]
        blocks.append((count, positive))
    return sum((Fraction(positive * (count - positive), count) for count, positive in blocks), Fraction(0))


def _z(excess: Fraction, variance: Fraction) -> Optional[float]:
    """``excess / sqrt(variance)``, ``None`` if it is undefined or no finite double."""
    if not variance:
        return None
    square = excess ** 2 / variance  # exact; scaled by a power of 4, because square or variance can leave the doubles
    half = (square.numerator.bit_length() - square.denominator.bit_length()) // 2
    try:
        return math.copysign(math.ldexp(math.sqrt(square / Fraction(4) ** half), half), excess)
    except OverflowError:
        return None


def calibrate(p: Iterable[float], y: Iterable[int], bins: int, strategy: str) -> CalibrationReport:
    """Measure the forecasts ``p`` against the outcomes ``y``. ``ValueError`` for input without a meaning."""
    number = exact(bins, "bins")
    if not 1 <= number <= MAX_BINS or number.denominator != 1:
        raise ValueError(f"bins must be an integer from 1 to {MAX_BINS}")
    if strategy not in STRATEGIES:
        raise ValueError(f"strategy must be one of {', '.join(STRATEGIES)}")
    bins = int(number)
    groups = _group(p, y)
    n = sum(count for _, count, _ in groups)
    cells: Dict[int, List[Any]] = {}
    seen = 0
    for value, count, positive in groups:
        place = value if strategy == "uniform" else Fraction(2 * seen + count, 2 * n)
        seen += count
        cell = cells.setdefault(max(1, math.ceil(place * bins)), [0, 0, Fraction(0)])
        cell[0] += count
        cell[1] += positive
        cell[2] += value * count
    curve = [CalibrationBin(k, *cells[k]) for k in sorted(cells)]

    share = Fraction(sum(positive for _, _, positive in groups), n)
    brier = sum((positive * (1 - v) ** 2 + (count - positive) * v ** 2 for v, count, positive in groups), Fraction(0)) / n
    isotonic, uncertainty = _isotonic_brier_sum(groups) / n, share * (1 - share)
    excess = sum(((positive - count * v) * (1 - 2 * v) for v, count, positive in groups), Fraction(0))
    variance = sum((count * (1 - 2 * v) ** 2 * v * (1 - v) for v, count, _ in groups), Fraction(0))
    return CalibrationReport(
        n, bins, strategy, curve,
        {
            f"METRIC.ece_{strategy}_{bins}": sum((b.count * b.gap for b in curve), Fraction(0)) / n,
            f"METRIC.mce_{strategy}_{bins}": max(b.gap for b in curve),
            "METRIC.brier": brier,
            "METRIC.brier_mcb": brier - isotonic,
            "METRIC.brier_dsc": uncertainty - isotonic,
            "METRIC.brier_unc": uncertainty,
        },
        _z(excess, variance))
