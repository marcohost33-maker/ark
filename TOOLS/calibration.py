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
import unicodedata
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
_RESERVED_WORD_RE = re.compile(r"ece|mce|.*(?:brier|calib|spiegelhalter)")
_PAIR_COUNT_RE = re.compile(r"(?:number|num|n|count|total|of)*pairs?(?:number|num|n|count|total)*")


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


def _sum(terms: Iterable[Tuple[int, int]]) -> Fraction:
    """Exact sum of ``(numerator, denominator)``. Decimals share few denominators, so nearly all of it is integer addition."""
    totals: Dict[int, int] = {}
    for numerator, denominator in terms:
        totals[denominator] = totals.get(denominator, 0) + numerator
    return sum((Fraction(total, denominator) for denominator, total in totals.items()), Fraction(0))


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
    return _sum((positive * (count - positive), count) for count, positive in blocks)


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
    n, scores = _scores(groups)
    return CalibrationReport(n, bins, strategy, curve, {**_binned(curve, n, bins, strategy), **scores}, _spiegelhalter(groups))


def _curve(groups: List[Tuple[Fraction, int, int]], bins: int, strategy: str) -> List[CalibrationBin]:
    n = sum(count for _, count, _ in groups)
    cells: Dict[int, List[Any]] = {}
    seen = 0
    for value, count, positive in groups:
        at, width = (value.numerator, value.denominator) if strategy == "uniform" else (2 * seen + count, 2 * n)
        seen += count
        cell = cells.setdefault(max(1, -(-at * bins // width)), [0, 0, []])  # rounded up, in integers
        cell[0] += count
        cell[1] += positive
        cell[2].append((value.numerator * count, value.denominator))
    return [CalibrationBin(k, count, positive, _sum(terms)) for k, (count, positive, terms) in sorted(cells.items())]


def _binned(curve: List[CalibrationBin], n: int, bins: int, strategy: str) -> Dict[str, Fraction]:
    excess = [abs(b.p_sum - b.positive) for b in curve]  # count * gap
    return {
        f"METRIC.ece_{strategy}_{bins}": _sum((e.numerator, e.denominator) for e in excess) / n,
        f"METRIC.mce_{strategy}_{bins}": max(e / b.count for e, b in zip(excess, curve)),
    }


def _scores(groups: List[Tuple[Fraction, int, int]]) -> Tuple[int, Dict[str, Fraction]]:
    """``(n, metrics)``: what does not depend on bins."""
    n = sum(count for _, count, _ in groups)
    share = Fraction(sum(positive for _, _, positive in groups), n)
    brier = _sum((positive * (v.denominator - v.numerator) ** 2 + (count - positive) * v.numerator ** 2, v.denominator ** 2)
                 for v, count, positive in groups) / n
    isotonic, uncertainty = _isotonic_brier_sum(groups) / n, share * (1 - share)
    return n, {
        "METRIC.brier": brier,
        "METRIC.brier_mcb": brier - isotonic,
        "METRIC.brier_dsc": uncertainty - isotonic,
        "METRIC.brier_unc": uncertainty,
    }


def _spiegelhalter(groups: List[Tuple[Fraction, int, int]]) -> Optional[float]:
    parts = [(v.numerator, v.denominator, count, positive) for v, count, positive in groups]
    return _z(_sum(((positive * d - count * a) * (d - 2 * a), d ** 2) for a, d, count, positive in parts),
              _sum((count * (d - 2 * a) ** 2 * a * (d - a), d ** 4) for a, d, count, _ in parts))


def binning(name: str) -> Optional[Tuple[str, int]]:
    """``(strategy, bins)`` that an ECE or MCE name carries, ``None`` for any other name."""
    match = _BINNED_RE.match(name)
    return (match[1], int(match[2])) if match and int(match[2]) <= MAX_BINS else None


def is_recomputable(name: str) -> bool:
    """True for a metric whose value follows from its name and the pairs."""
    return name in _UNBINNED or binning(name) is not None


def is_reserved(name: str) -> bool:
    """True for a ``METRIC.*`` name that says it is one of these metrics, but is not recomputed (CALIBRATION_v1, "Reserved names")."""
    if not name.startswith("METRIC.") or is_recomputable(name):
        return False
    text = "".join(c for c in unicodedata.normalize("NFKC", name.removeprefix("METRIC.")) if unicodedata.category(c) != "Cf")
    # Both readings: `testECE` holds a word that starts at a capital, `eCE` does not.
    words = [word for reading in (text, re.sub(r"([a-z])([A-Z])", r"\1 \2", text))
             for word in re.findall(r"[^\W\d_]+", reading.casefold())]
    letters = "".join(c for c in text.casefold() if c.isalpha())
    return any(map(_RESERVED_WORD_RE.match, words)) or _PAIR_COUNT_RE.fullmatch(letters) is not None


def recompute(p: Any, y: Any, names: Iterable[str]) -> Dict[str, Fraction]:
    """Exact ``METRIC.pairs`` and Brier metrics of the pairs, and ECE and MCE for the bins that ``names`` carry.

    ``ValueError`` for pairs without a meaning; its text holds nothing of the values.
    """
    if not isinstance(p, list) or not isinstance(y, list):
        raise ValueError("p and y are not both lists")
    groups = _group(p, y)
    n, metrics = _scores(groups)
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
    # The output is all this tool does, so a stdout that was closed before the start is unusable too.
    return 0 if sys.stdout is not None and kernel_hash.emit(json.dumps(report.as_dict(), indent=2)) else 2


if __name__ == "__main__":
    raise SystemExit(main())
