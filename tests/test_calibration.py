"""ECE, MCE and Brier score against vectors worked out by hand and against a second way to compute them.

``reference`` follows the definitions of CALIBRATION_v1 pair by pair on integers (thousandths), sorts nothing and
shares no code with the tool. The isotonic score comes from its min-max formula instead of pooling.
"""
from __future__ import annotations

import importlib
import json
import math
import random
import sys
from decimal import Decimal
from fractions import Fraction
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "TOOLS"))
cal = importlib.import_module("calibration")
cr = importlib.import_module("contradiction_rules")
sm = importlib.import_module("severity_mapping")

VECTORS = sorted((ROOT / "TESTVECTORS" / "calibration").glob("*.json"))
SCHEMA = Draft202012Validator(json.loads((ROOT / "SCHEMAS" / "calibration_report.schema.json").read_text(encoding="utf-8")))


@pytest.mark.parametrize("path", VECTORS, ids=lambda p: p.stem)
def test_calibration_vectors(path):
    vector = json.loads(path.read_text(encoding="utf-8"))
    inputs, want = vector["inputs"], vector["expected"]
    report = cal.calibrate(inputs["p"], inputs["y"], inputs["bins"], inputs["strategy"])
    SCHEMA.validate(json.loads(json.dumps(report.as_dict(), allow_nan=False)))
    assert report.as_dict()["strategy"] == inputs["strategy"]
    assert [{"bin": b.bin, "count": b.count, "positive": b.positive} for b in report.curve] == want["outputs"]["curve"]
    assert report.metrics == pytest.approx(want["metrics"], abs=1e-15)
    hits, issues = cr.evaluate_rules(inputs.get("rules", []), report.metrics, vector.get("baseline", {}))
    found = sorted({h.neg_id for h in hits} | {i.code for i in issues})
    assert (found, {sm.classify_neg_id(neg) for neg in found}) == (want["neg_ids"], {"SOFT_FAIL"} if found else set())
    assert want["status"] == ("REVIEW" if found else "ACCEPT")


def test_the_artifact_by_value():
    """By hand: bin 1 holds 0.1 (0 of 1), bin 2 holds 0.4 twice (1 of 2); the isotonic shares are the same."""
    artifact = cal.calibrate([0.4, 0.1, 0.4], [1, 0, 0], 4, "uniform").as_dict()
    metrics = {"METRIC.ece_uniform_4": 0.1, "METRIC.mce_uniform_4": 0.1, "METRIC.brier": 0.53 / 3,
               "METRIC.brier_mcb": 0.01, "METRIC.brier_dsc": 2 / 9 - 0.5 / 3, "METRIC.brier_unc": 2 / 9}
    assert artifact.pop("metrics") == pytest.approx(metrics, abs=1e-15)
    assert artifact.pop("spiegelhalter_z") == pytest.approx((0.6 * 0.2 - 0.4 * 0.2 - 0.1 * 0.8) / math.sqrt(
        2 * 0.04 * 0.24 + 0.64 * 0.09))
    assert artifact == {"type": "ark.calibration.v1", "n": 3, "bins": 4, "strategy": "uniform", "curve": [
        {"bin": 1, "count": 1, "positive": 0, "mean_p": 0.1, "rate": 0.0, "gap": 0.1},
        {"bin": 2, "count": 2, "positive": 1, "mean_p": 0.4, "rate": 0.5, "gap": 0.1}]}


def test_the_schema_requires_ece_and_mce():
    artifact = cal.calibrate([0.5], [1], 5, "uniform").as_dict()
    metrics = artifact["metrics"]
    for name in ("ece", "mce"):
        other = {k: v for k, v in metrics.items() if f"METRIC.{name}_" not in k}
        twice = {**other, f"METRIC.{'mce' if name == 'ece' else 'ece'}_quantile_9": 0.5}
        assert SCHEMA.is_valid(artifact) and not SCHEMA.is_valid({**artifact, "metrics": twice}) and len(twice) == 6


def reference(p, y, bins, strategy):
    """``p`` in thousandths."""
    n, cells = len(p), {}
    for value, hit in zip(p, y):
        if strategy == "uniform":
            place, whole = value, 1000
        else:
            place, whole = sum(q < value for q in p) + sum(q <= value for q in p), 2 * n
        k = next(k for k in range(1, bins + 1) if place * bins <= k * whole)
        cells.setdefault(k, []).append((value, hit))
    gaps = {k: Fraction(abs(sum(v - 1000 * h for v, h in cell)), 1000 * len(cell)) for k, cell in cells.items()}
    levels = sorted(set(p))
    fitted = {}
    for x in levels:
        def share(a, b):
            hits = [h for v, h in zip(p, y) if a <= v <= b]
            return Fraction(sum(hits), len(hits))
        fitted[x] = max(min(share(a, b) for b in levels if b >= x) for a in levels if a <= x)
    unc = Fraction(sum(y) * (n - sum(y)), n * n)
    brier = Fraction(sum((v - 1000 * h) ** 2 for v, h in zip(p, y)), 10 ** 6 * n)
    isotonic = sum((fitted[v] - h) ** 2 for v, h in zip(p, y)) / n
    spread = math.fsum((1 - v / 500) ** 2 * v / 1000 * (1 - v / 1000) for v in p)
    z = math.fsum((h - v / 1000) * (1 - v / 500) for v, h in zip(p, y)) / math.sqrt(spread) if spread else None
    return z, {k: len(cell) for k, cell in cells.items()}, {
        f"METRIC.ece_{strategy}_{bins}": sum(gaps[k] * len(cells[k]) for k in cells) / n,
        f"METRIC.mce_{strategy}_{bins}": max(gaps.values()),
        "METRIC.brier": brier, "METRIC.brier_mcb": brier - isotonic, "METRIC.brier_dsc": unc - isotonic,
        "METRIC.brier_unc": unc}


def test_every_measure_equals_its_definition_exactly():
    rng, on_a_limit, ties = random.Random(20261226), 0, 0
    for _ in range(2500):
        n, bins, strategy = rng.randrange(1, 14), rng.randrange(1, 13), rng.choice(cal.STRATEGIES)
        p = [rng.choice([rng.randrange(1001), 100 * rng.randrange(11)]) for _ in range(n)]
        y = [rng.randrange(2) for _ in range(n)]
        report = cal.calibrate([v / 1000 for v in p], y, bins, strategy)
        z, counts, metrics = reference(p, y, bins, strategy)
        assert report.spiegelhalter_z == (z if z is None else pytest.approx(z, abs=1e-12))
        assert ({b.bin: b.count for b in report.curve}, report.exact_metrics) == (counts, metrics)
        assert sum(b.positive for b in report.curve) == sum(y)
        exact = report.exact_metrics
        assert min(exact.values()) >= 0
        assert exact["METRIC.brier"] == exact["METRIC.brier_mcb"] - exact["METRIC.brier_dsc"] + exact["METRIC.brier_unc"]
        SCHEMA.validate(report.as_dict())
        on_a_limit += strategy == "uniform" and any(0 < v < 1000 and v * bins % 1000 == 0 for v in p)
        ties += len(set(p)) < n
    assert on_a_limit > 200 and ties > 200


def test_the_order_of_the_pairs_has_no_influence():
    rng = random.Random(1)
    pairs = [(rng.randrange(11) / 10, rng.randrange(2)) for _ in range(40)]
    reports = []
    for _ in range(5):
        rng.shuffle(pairs)
        reports.append(cal.calibrate(*zip(*pairs), 7, "quantile"))
    assert all(report == reports[0] for report in reports)


def test_quantile_bins_without_ties_are_equally_full():
    curve = cal.calibrate([i / 100 for i in range(60)], [0] * 60, 12, "quantile").curve
    assert [(b.bin, b.count) for b in curve] == [(k, 5) for k in range(1, 13)]


def test_binary_rounding_does_not_choose_the_bin():
    """0.07 * 100 is 7.000000000000001 in binary: bin 8 instead of 7."""
    assert math.ceil(0.07 * 100) == 8
    for value in (0.07, Decimal("0.07"), Fraction(7, 100)):
        assert cal.calibrate([value], [0], 100, "uniform").curve[0].bin == 7


def test_spiegelhalter_z():
    """By hand for p = 0.2, 0.8 and y = 1, 1: ((0.8)(0.6) + (0.2)(-0.6)) / sqrt(2 * 0.36 * 0.16)."""
    assert cal.calibrate([0.2, 0.8], [1, 1], 1, "uniform").spiegelhalter_z == pytest.approx(0.36 / math.sqrt(0.1152))
    assert cal.calibrate([0.2], [0], 1, "uniform").spiegelhalter_z == pytest.approx(-0.5)  # -0.12 / 0.24
    assert cal.calibrate([0, 0.5, 1], [1, 1, 1], 1, "uniform").spiegelhalter_z is None
    # sqrt(1 / p) for p near 0, also where the square or the variance is no double
    assert cal.calibrate([5e-324], [1], 1, "uniform").spiegelhalter_z == pytest.approx(math.sqrt(1 / 5) * 1e162)
    assert cal.calibrate([Fraction(1, 10**400)], [1], 1, "uniform").spiegelhalter_z == pytest.approx(1e200)
    assert cal.calibrate([Fraction(1, 10**700)], [1], 1, "uniform").spiegelhalter_z is None


@pytest.mark.parametrize("p, y, bins, strategy, message", [
    ([], [], 1, "uniform", "no pairs"),
    ([0.5], [1, 0], 1, "uniform", "length mismatch"),
    ([1.1], [1], 1, "uniform", r"p\[0\] is not in"),
    ([-0.1], [1], 1, "uniform", r"p\[0\] is not in"),
    ([float("nan")], [1], 1, "uniform", r"p\[0\] is not a finite"),
    (["0.5"], [1], 1, "uniform", r"p\[0\] is not a finite"),
    ([True], [1], 1, "uniform", r"p\[0\] is not a finite"),
    ([0.5], [True], 1, "uniform", r"y\[0\] is not a finite"),
    ([0.5, 0.5], [1, 0.5], 1, "uniform", r"y\[1\] is neither"),
    ([0.5], [2], 1, "uniform", r"y\[0\] is neither"),
    ([0.5], [-1], 1, "uniform", r"y\[0\] is neither"),
    ([0.5], [1], 0, "uniform", "bins must be"),
    ([0.5], [1], 1.5, "uniform", "bins must be"),
    ([0.5], [1], 10**6 + 1, "uniform", "bins must be"),
    ([0.5], [1], 10**4000, "uniform", "bins must be"),
    ([0.5], [1], True, "uniform", "bins is not"),
    ([0.5], [1], 1, "equal", "strategy must be"),
    ([0.5], [1], 1, ["uniform"], "strategy must be"),
])
def test_unusable_input_is_an_error(p, y, bins, strategy, message):
    with pytest.raises(ValueError, match=message):
        cal.calibrate(p, y, bins, strategy)


def test_the_bin_count_10_0_is_10():
    assert cal.calibrate([0.5], [1], 10.0, "uniform") == cal.calibrate([0.5], [1], 10, "uniform")
