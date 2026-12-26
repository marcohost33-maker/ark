"""Event windows are decided on decimal values, and what they leave open is a finding.

The expected values come from outside the code under test: integer arithmetic (tenths, no rounding),
exhaustive enumeration of every admissible error, and vectors written by hand.
"""
from __future__ import annotations

import importlib
import itertools
import json
import math
import random
import sys
from decimal import Decimal
from fractions import Fraction
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "TOOLS"))
eh = importlib.import_module("event_hysteresis")
sm = importlib.import_module("severity_mapping")
VECTORS = sorted((ROOT / "TESTVECTORS" / "event").glob("*.json"))


def _status(neg_ids) -> str:
    levels = {sm.classify_neg_id(neg) for neg in neg_ids}
    return "REJECT" if "HARD_FAIL" in levels else "REVIEW" if "SOFT_FAIL" in levels else \
        "ACCEPT_WITH_NOTES" if levels else "ACCEPT"


@pytest.mark.parametrize("path", VECTORS, ids=lambda p: p.stem)
def test_event_vectors(path):
    vec = json.loads(path.read_text(encoding="utf-8"))
    inputs, want = vec["inputs"], vec["expected"]
    report = eh.find_events(inputs["t_grid"], inputs["score"], **inputs["parameters"])
    assert (report.neg_ids, _status(report.neg_ids)) == (want["neg_ids"], want["status"])
    got = [{k: getattr(w, k) for k in ("t_start", "t_end", "t_exit_detected", "support_count")} for w in report.windows]
    assert got == want["outputs"]["windows"]
    plain = {k: v for k, v in inputs["parameters"].items() if k not in ("merge_gap", "model_tol")}
    assert eh.hysteresis_windows(inputs["t_grid"], inputs["score"], **plain) == report.windows  # findings move nothing


def test_every_event_id_has_a_vector():
    fired = {neg for p in VECTORS for neg in json.loads(p.read_text(encoding="utf-8"))["expected"]["neg_ids"]}
    known = {getattr(eh, name) for name in dir(eh) if str(getattr(eh, name)).startswith("NEG.EVENT.")}
    assert fired == known and len(known) == 5
    assert known == {neg for neg in sm.SOFT_EXACT | sm.WARN_EXACT if neg.startswith("NEG.EVENT.")}


def _reference(t, s, theta, delta, support, duration):
    """The state machine of HYSTERESIS_FSM_v1 on integers."""
    windows, start = [], None
    for i, value in enumerate(s):
        if start is None and value >= theta + delta:
            start = i
        elif start is not None and value <= theta - delta:
            windows.append((start, i - 1, i))
            start = None
    if start is not None:
        windows.append((start, len(s) - 1, None))
    return [(t[a], t[b], None if x is None else t[x], b - a + 1)
            for a, b, x in windows if b - a + 1 >= support and t[b] - t[a] >= duration]


def test_windows_of_decimal_inputs_equal_integer_arithmetic():
    """0.1 + 0.2 > 0.3 and 0.3 - 0.1 < 0.2 in binary: windows were missed or dropped."""
    rng, rounding_matters = random.Random(20261226), 0
    for _ in range(4000):
        t = sorted(rng.sample(range(40), rng.randrange(0, 9)))
        s = [rng.randrange(11) for _ in t]
        theta, delta, support, duration = rng.randrange(11), rng.randrange(5), rng.randrange(1, 4), rng.randrange(9)
        got = eh.hysteresis_windows([x / 10 for x in t], [x / 10 for x in s], theta / 10, delta / 10, support, duration / 10)
        want = _reference(t, s, theta, delta, support, duration)
        assert [(w.t_start, w.t_end, w.t_exit_detected, w.support_count) for w in got] == [
            (a / 10, b / 10, None if x is None else x / 10, n) for a, b, x, n in want]
        rounding_matters += theta / 10 + delta / 10 != (theta + delta) / 10 or theta / 10 - delta / 10 != (theta - delta) / 10
    assert rounding_matters > 500  # the sample reaches the inputs this test is about


def _path(s, theta, delta):
    state, path = False, []
    for value in s:
        state = value > theta - delta if state else value >= theta + delta
        path.append(state)
    return path


def test_without_boundary_unstable_no_admissible_error_changes_a_window():
    """Exhaustive over all errors in -tol..tol (integers): the finding is missing exactly if the path cannot change."""
    seen = {True: 0, False: 0}
    for s in itertools.product(range(0, 7), repeat=3):
        for theta, delta, tol in ((3, 1, 0), (3, 1, 1), (3, 2, 1), (3, 0, 1), (4, 1, 2)):
            report = eh.find_events(range(3), s, theta, delta, 1, 0, 0, tol)
            errors = itertools.product(range(-tol, tol + 1), repeat=3)
            changes = any(_path([a + b for a, b in zip(s, e)], theta, delta) != _path(s, theta, delta) for e in errors)
            assert (eh.BOUNDARY_UNSTABLE in report.neg_ids) == changes, (s, theta, delta, tol)
            seen[changes] += 1
    assert min(seen.values()) > 300


@pytest.mark.parametrize("delta", range(0, 4))
@pytest.mark.parametrize("tol", range(0, 4))
def test_hysteresis_required_iff_a_constant_signal_can_chatter(delta, tol):
    """Chatter: one true value, whose noisy samples enter and leave."""
    chatter = any(_path([true + a, true + b], 5, delta) == [True, False]
                  for true in range(11) for a in range(-tol, tol + 1) for b in range(-tol, tol + 1))
    assert (eh.HYSTERESIS_REQUIRED in eh.find_events([0, 1], [0, 0], 5, delta, model_tol=tol).neg_ids) == chatter


def test_a_dropped_window_is_named_with_its_start():
    report = eh.find_events([0, 1, 2, 3], [0, 9, 0, 0], 5, 1)
    assert report.windows == [] and [(f.neg_id, f.t) for f in report.findings] == [(eh.SHORT_WINDOW, 1)]


@pytest.mark.parametrize("score, open_at", [
    ([9, 9, 0, 0], [0]), ([0, 0, 9, 9], [3]), ([9, 9, 9, 9], [0, 3]), ([0, 9, 9, 0], []),
    ([9, 0, 0, 0], [0]), ([0, 0, 0, 9], [3]),  # dropped as too short, but how long was it?
])
def test_a_boundary_outside_the_grid_is_named_on_either_side(score, open_at):
    findings = eh.find_events([0, 1, 2, 3], score, 5, 1).findings
    assert [f.t for f in findings if f.neg_id == eh.NO_BRACKET] == open_at


def test_what_ran_before_the_grid_matters_iff_the_start_is_open():
    """The machine starts OUT. Exhaustive over all errors: would a machine that starts IN see other windows?"""
    seen = {True: 0, False: 0}
    for s in itertools.product(range(0, 7), repeat=2):
        for theta, delta, tol in ((3, 1, 0), (3, 1, 1), (3, 2, 0), (3, 2, 1), (3, 0, 0), (3, 0, 1)):
            findings = eh.find_events(range(2), s, theta, delta, 1, 0, 0, tol).findings
            differs = False
            for e in itertools.product(range(-tol, tol + 1), repeat=2):
                noisy = [a + b for a, b in zip(s, e)]
                out, held, state = _path(noisy, theta, delta), [], True
                for value in noisy:
                    state = value > theta - delta if state else value >= theta + delta
                    held.append(state)
                differs |= held != out or out[0]
            assert any((f.neg_id, f.t) == (eh.NO_BRACKET, 0) for f in findings) == differs, (s, theta, delta, tol)
            seen[differs] += 1
    assert min(seen.values()) > 50


def test_a_near_miss_without_any_window_is_unstable():
    report = eh.find_events([0, 1, 2], [0, 0.59, 0], 0.5, 0.1, model_tol=0.01)
    assert report.windows == [] and [(f.neg_id, f.t) for f in report.findings] == [(eh.BOUNDARY_UNSTABLE, 1)]


def test_merge_gap_is_inclusive_counts_dropped_windows_and_merges_nothing():
    grid, score = [0.0, 0.1, 0.2, 0.3, 0.4], [0, 1, 0, 1, 0]
    assert eh.MERGE_AMBIGUOUS in eh.find_events(grid, score, 0.5, 0.1, merge_gap=0.2).neg_ids  # 0.3 - 0.1 is 0.2
    assert eh.MERGE_AMBIGUOUS not in eh.find_events(grid, score, 0.5, 0.1, merge_gap=0.199).neg_ids
    assert len(eh.find_events(grid, score, 0.5, 0.1, 1, merge_gap=1).windows) == 2


@pytest.mark.parametrize("change", [
    {"score": [1, math.nan, 0]}, {"score": [1, math.inf, 0]}, {"score": [1, None, 0]}, {"score": [1, True, 0]},
    {"score": [1, "1", 0]}, {"score": [1, 10**400, 0], "t_grid": [0, math.nan, 2]}, {"t_grid": [0, 1, 1]},
    {"t_grid": [2, 1, 0]}, {"threshold": math.nan}, {"threshold": None}, {"delta": math.inf}, {"min_duration": math.nan},
    {"model_tol": -1}, {"merge_gap": -1}, {"model_tol": math.nan}, {"min_support": 0},
])
def test_unusable_input_is_refused_instead_of_read_as_no_event(change):
    args = {"t_grid": [0, 1, 2], "score": [1, 1, 0], "threshold": 0.5, "delta": 0.1, **change}
    with pytest.raises(ValueError):
        eh.find_events(**args)
    if not set(change) & {"model_tol", "merge_gap"}:
        with pytest.raises(ValueError):
            eh.hysteresis_windows(**args)


def test_other_number_types_state_their_decimal_value():
    np = pytest.importorskip("numpy")
    want = eh.hysteresis_windows([0, 1, 2], [0.3, 0.3, 0.0], 0.1, 0.2)
    assert len(want) == 1
    assert eh.hysteresis_windows([0, 1, 2], np.array([0.3, 0.3, 0.0]), np.float64(0.1), np.float64(0.2)) == want
    assert eh.hysteresis_windows([0, 1, 2], [Decimal("0.3")] * 2 + [0], Decimal("0.1"), Decimal("0.2")) == want
    assert eh.hysteresis_windows([], [], 0.1, 0.2) == [] == eh.find_events([], [], 0.1, 0.2).findings
    nanoseconds = [1_700_000_000_000_000_000 + 100 * i for i in range(5)]  # as doubles these are one instant
    score = [0, 1, 1, 1, 0]
    assert len(eh.hysteresis_windows(nanoseconds, score, 0.5, 0.1, min_duration=200)) == 1
    assert eh.hysteresis_windows(np.array(nanoseconds), np.array(score), 0.5, 0.1, min_duration=np.int64(200)) \
        == eh.hysteresis_windows(nanoseconds, score, 0.5, 0.1, min_duration=200)
    with pytest.raises(ValueError):
        eh.hysteresis_windows([0, 1], [np.bool_(True), 0], 0.5, 0.1)


TENTHS = {
    "Decimal": lambda np, n: Decimal(n) / 10,
    "Fraction": lambda np, n: Fraction(n, 10),
    "float16": lambda np, n: np.float16(n / 10),
    "float32": lambda np, n: np.float32(n / 10),
    "longdouble of a double": lambda np, n: np.longdouble(n / 10),
    "longdouble": lambda np, n: np.longdouble(str(Decimal(n) / 10)),
}


@pytest.mark.parametrize("kind", TENTHS)
@pytest.mark.parametrize("threshold_too", [True, False], ids=["all", "samples"])
def test_no_number_type_is_rounded_before_the_comparison(kind, threshold_too):
    """0.7 in single precision is 0.699999988 as a double and missed a threshold of 0.5 + 0.2."""
    np = pytest.importorskip("numpy")
    rng, found = random.Random(kind), 0
    for _ in range(600):
        t = sorted(rng.sample(range(40), rng.randrange(0, 9)))
        s = [rng.randrange(11) for _ in t]
        theta, delta, support, duration = rng.randrange(11), rng.randrange(5), rng.randrange(1, 4), rng.randrange(9)
        def tenth(n):
            return TENTHS[kind](np, n)
        other = tenth if threshold_too else (lambda n: n / 10)
        times = [tenth(x) for x in t]
        got = eh.hysteresis_windows(times, [tenth(x) for x in s], other(theta), other(delta), support, other(duration))
        want = _reference(range(len(t)), s, theta, delta, support, 0)
        want = [w for w in want if t[w[1]] - t[w[0]] >= duration]
        assert [(times.index(w.t_start), times.index(w.t_end), w.support_count) for w in got] == [(a, b, n) for a, b, _, n in want]
        found += len(want)
    assert found > 100


def test_more_digits_than_a_double_holds_decide():
    above = Decimal("1.00000000000000000001")
    assert len(eh.hysteresis_windows([0, 1, 2], [above, above, Decimal(0)], Decimal(1), Decimal("1e-20"))) == 1
    assert eh.hysteresis_windows([0, 1, 2], [Decimal(1), Decimal(1), Decimal(0)], Decimal(1), Decimal("1e-20")) == []
    third = Fraction(1, 3)
    assert len(eh.hysteresis_windows([0, 1, 2], [third, third, 0], third - Fraction(1, 7), Fraction(1, 7))) == 1


@pytest.mark.parametrize("value", [Decimal("NaN"), Decimal("sNaN"), Decimal("Infinity"), Decimal("1E+999999999"), Decimal("1E-999999999"), 1j])
def test_a_number_outside_the_range_of_a_double_is_refused_at_once(value):
    with pytest.raises(ValueError):
        eh.hysteresis_windows([0, 1], [value, 0], 0.5, 0.1)


@pytest.mark.parametrize("unit", ["s", "ns", "ps", "M"])
@pytest.mark.parametrize("place", ["t_grid", "score", "threshold", "delta", "min_duration", "model_tol", "merge_gap"])
def test_a_duration_with_a_unit_is_refused_as_no_number(place, unit):
    """NumPy registers timedelta64 as an integer: "s" raised a TypeError, "ns" and "ps" were read as the same bare count."""
    np = pytest.importorskip("numpy")
    args = {"t_grid": [0, 1, 2], "score": [1, 1, 0], "threshold": 0.5, "delta": 0.1}
    args[place] = [np.timedelta64(i, unit) for i in range(3)] if place in ("t_grid", "score") else np.timedelta64(0, unit)
    with pytest.raises(ValueError, match="is not a finite number"):
        eh.find_events(**args)


def test_library_numbers_at_the_edge_of_their_format():
    np = pytest.importorskip("numpy")
    big = np.array([2**62, 2**62, 0], dtype=np.int64)  # times a denominator of 2 this leaves 64 bits
    assert len(eh.hysteresis_windows([0, 1, 2], big, 0.5, 0.25)) == 1
    eps = np.finfo(np.longdouble).eps  # where the format is wider than a double, 1 + eps is none
    score = [np.longdouble(1) + eps] * 2 + [0]
    assert len(eh.hysteresis_windows([0, 1, 2], score, 1, eps / 2)) == 1
    assert eh.hysteresis_windows([0, 1, 2], score, 1, 2 * eps) == []


def test_a_print_option_of_the_library_changes_no_window():
    np = pytest.importorskip("numpy")
    score = np.array([0.7, 0.7, 0], dtype=np.float32)
    with np.printoptions(legacy="1.13", precision=2):
        assert len(eh.hysteresis_windows([0, 1, 2], score, 0.5, 0.2)) == 1
        assert len(eh.hysteresis_windows([0, 1, 2], np.array([0.123456789] * 2 + [0]), 0.123456789, 1e-12)) == 0
