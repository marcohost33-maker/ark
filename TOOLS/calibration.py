"""Reliability curve, ECE, MCE and Brier score of binary forecasts, in exact fractions (stdlib only).

Contract: ``SPECS/CALIBRATION_v1.md``. The tool measures; whether a value is good enough is a rule of the caller.

CLI: ``python TOOLS/calibration.py --bins B --strategy uniform|quantile FILE`` prints the report of the pairs in a
``kernel.predictions.json``. Exit 0 done, 2 usage error, unusable file or stdout.
"""
from __future__ import annotations

import json
import math
import os
import re
import sys
from dataclasses import dataclass
from fractions import Fraction
from typing import Any, Dict, Iterable, List, Optional, Tuple

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import ark_cli  # noqa: E402  (the one command-line parser, stdlib only)
import ark_json  # noqa: E402  (the one JSON grammar)
import kernel_hash  # noqa: E402  (writes a result line that may fail)
from ark_number import exact  # noqa: E402

STRATEGIES = ("uniform", "quantile")
MAX_BINS = 10 ** 6
_BINNED_RE = re.compile(r"METRIC\.(?:ece|mce)_(uniform|quantile)_([1-9][0-9]{0,6})\Z")
_UNBINNED = ("METRIC.brier", "METRIC.brier_mcb", "METRIC.brier_dsc", "METRIC.brier_unc", "METRIC.pairs")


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
    curve = _curve(groups, bins, strategy)
    n, scores, z = _scores(groups)
    return CalibrationReport(n, bins, strategy, curve, {**_binned(curve, n, bins, strategy), **scores}, z)


def _curve(groups: List[Tuple[Fraction, int, int]], bins: int, strategy: str) -> List[CalibrationBin]:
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
    return [CalibrationBin(k, *cells[k]) for k in sorted(cells)]


def _binned(curve: List[CalibrationBin], n: int, bins: int, strategy: str) -> Dict[str, Fraction]:
    return {
        f"METRIC.ece_{strategy}_{bins}": sum((b.count * b.gap for b in curve), Fraction(0)) / n,
        f"METRIC.mce_{strategy}_{bins}": max(b.gap for b in curve),
    }


def _scores(groups: List[Tuple[Fraction, int, int]]) -> Tuple[int, Dict[str, Fraction], Optional[float]]:
    """``(n, metrics, spiegelhalter_z)``: what does not depend on bins."""
    n = sum(count for _, count, _ in groups)
    share = Fraction(sum(positive for _, _, positive in groups), n)
    brier = sum((positive * (1 - v) ** 2 + (count - positive) * v ** 2 for v, count, positive in groups), Fraction(0)) / n
    isotonic, uncertainty = _isotonic_brier_sum(groups) / n, share * (1 - share)
    excess = sum(((positive - count * v) * (1 - 2 * v) for v, count, positive in groups), Fraction(0))
    variance = sum((count * (1 - 2 * v) ** 2 * v * (1 - v) for v, count, _ in groups), Fraction(0))
    return n, {
        "METRIC.brier": brier,
        "METRIC.brier_mcb": brier - isotonic,
        "METRIC.brier_dsc": uncertainty - isotonic,
        "METRIC.brier_unc": uncertainty,
    }, _z(excess, variance)


def binning(name: str) -> Optional[Tuple[str, int]]:
    """``(strategy, bins)`` that an ECE or MCE name carries, ``None`` for any other name."""
    match = _BINNED_RE.match(name)
    return (match[1], int(match[2])) if match and int(match[2]) <= MAX_BINS else None


def is_recomputable(name: str) -> bool:
    """True for a metric whose value follows from its name and the pairs."""
    return name in _UNBINNED or binning(name) is not None


def recompute(p: Any, y: Any, names: Iterable[str]) -> Dict[str, Fraction]:
    """Exact ``METRIC.pairs`` and Brier metrics of the pairs, and ECE and MCE for the bins that ``names`` carry.

    ``ValueError`` for pairs without a meaning; its text holds nothing of the values.
    """
    if not isinstance(p, list) or not isinstance(y, list):
        raise ValueError("p and y are not both lists")
    groups = _group(p, y)
    n, metrics, _ = _scores(groups)
    metrics["METRIC.pairs"] = Fraction(n)
    for strategy, bins in sorted({found for found in map(binning, names) if found}):
        metrics.update(_binned(_curve(groups, bins, strategy), n, bins, strategy))
    return metrics


def main(argv: Optional[List[str]] = None) -> int:
    ap = ark_cli.ArgumentParser(description="Measure the pairs of a kernel.predictions.json (SPECS/CALIBRATION_v1.md).")
    ap.add_argument("--bins", type=int, required=True, help=f"1 to {MAX_BINS}; ECE and MCE depend on it")
    ap.add_argument("--strategy", choices=STRATEGIES, required=True)
    ap.add_argument("file", metavar="FILE")
    args = ap.parse_args(argv)
    try:
        kernel_hash.require_regular_file(args.file)
        kernel = ark_json.load_path(args.file)
        payload = kernel.get("payload") if isinstance(kernel, dict) else None
        if not isinstance(payload, dict) or not all(isinstance(payload.get(name), list) for name in ("p", "y")):
            raise ValueError("payload.p and payload.y are not both lists")
        report = calibrate(payload["p"], payload["y"], args.bins, args.strategy)
    except (OSError, ValueError, RecursionError) as exc:
        kernel_hash.emit(f"calibration: {args.file}: {type(exc).__name__}: {exc}", "stderr")
        return 2
    return 0 if kernel_hash.emit(json.dumps(report.as_dict(), indent=2)) else 2


if __name__ == "__main__":
    raise SystemExit(main())
