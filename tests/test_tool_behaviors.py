"""Positive + negative behavioral tests for every ARK tool (issue #16).

Contract-mapped tools (`provenance_validate`, `severity_mapping`,
`contradiction_rules`, `validate_run`) are driven from reusable
`TESTVECTORS/**` fixtures asserting exact NEG IDs / statuses. Purely numeric
tools (`event_hysteresis`, `root_finding`) do not map to the status/neg_id
contract, so they are covered by direct behavioral assertions here.
No timing, randomness, or network is used.
"""
from __future__ import annotations

import importlib
import json
import math
import os
import subprocess
import sys
from decimal import Decimal
from fractions import Fraction
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "TOOLS"
TESTVECTORS = ROOT / "TESTVECTORS"
sys.path.insert(0, str(TOOLS))

provenance_validate = importlib.import_module("provenance_validate")
severity_mapping = importlib.import_module("severity_mapping")
contradiction_rules = importlib.import_module("contradiction_rules")
event_hysteresis = importlib.import_module("event_hysteresis")
root_finding = importlib.import_module("root_finding")
validate_run = importlib.import_module("validate_run")


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _status_from_negs(neg_ids, policy=None) -> str:
    """Mirror validate_run's worst-severity -> status routing (shared oracle)."""
    classes = [severity_mapping.classify_neg_id(n, policy or {}) for n in neg_ids]
    if "HARD_FAIL" in classes:
        return "REJECT"
    if "SOFT_FAIL" in classes:
        return "REVIEW"
    if any(c in ("WARNING", "KNOWN_ISSUE", "WAIVED_ISSUE") for c in classes):
        return "ACCEPT_WITH_NOTES"
    return "ACCEPT"


def _vectors(subdir: str):
    paths = sorted((TESTVECTORS / subdir).glob("*.json"))
    assert paths, f"no testvectors under TESTVECTORS/{subdir}"
    return [pytest.param(_load(p), id=p.stem) for p in paths]


# --------------------------------------------------------------------------- #
# provenance_validate — fixture-driven pos + neg
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("vec", _vectors("provenance"))
def test_provenance_behavior_vectors(vec):
    negs = provenance_validate.validate_prov_min(vec["inputs"]["prov"])
    assert sorted(negs) == sorted(vec["expected"]["neg_ids"])
    assert _status_from_negs(negs) == vec["expected"]["status"]


# --------------------------------------------------------------------------- #
# severity_mapping — fixture-driven pos + neg (incl. policy override)
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("vec", _vectors("severity"))
def test_severity_behavior_vectors(vec):
    neg_ids = vec["inputs"]["neg_ids"]
    policy = vec.get("policy")
    assert neg_ids == vec["expected"]["neg_ids"]
    assert _status_from_negs(neg_ids, policy) == vec["expected"]["status"]


def test_severity_non_downgradable_ignores_override():
    """A NON_DOWNGRADABLE id stays HARD_FAIL even if a policy tries to soften it."""
    policy = {"severity_overrides": {"NEG.ROOT.UNKNOWN_METHOD": "WARNING"}}
    assert severity_mapping.classify_neg_id("NEG.ROOT.UNKNOWN_METHOD", policy) == "HARD_FAIL"


# --------------------------------------------------------------------------- #
# contradiction_rules — fixture-driven pos + neg
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("vec", _vectors("contradiction"))
def test_contradiction_behavior_vectors(vec):
    inp = vec["inputs"]
    hits, issues = contradiction_rules.evaluate_rules(inp["rules"], inp["metrics"], inp["baseline"])
    neg_ids = sorted({h.neg_id for h in hits} | {i.code for i in issues})
    assert neg_ids == sorted(vec["expected"]["neg_ids"])
    assert _status_from_negs(neg_ids) == vec["expected"]["status"]


# --------------------------------------------------------------------------- #
# validate_run — pos (valid run -> ACCEPT) + neg (bad semver -> REJECT)
# --------------------------------------------------------------------------- #
def _write_valid_kernels(run_dir: Path, version: str = "1.0.0") -> None:
    kdir = run_dir / "kernels"
    kdir.mkdir(parents=True)
    for name in ("model", "plan", "events", "schema", "env"):
        (kdir / f"kernel.{name}.json").write_text(
            json.dumps(
                {"content_hash": f"sha256:{name}", "version": version, "payload": {"kind": name}}
            ),
            encoding="utf-8",
        )


def test_validate_run_positive_clean_run_accepts(tmp_path):
    run = tmp_path / "good_run"
    _write_valid_kernels(run)
    report = validate_run.validate_run(str(run))
    assert report["status"] == "ACCEPT"
    assert report["hard_fail"] == []


def test_validate_run_negative_invalid_semver_rejects(tmp_path):
    run = tmp_path / "bad_semver_run"
    _write_valid_kernels(run, version="1.0")  # not SemVer 2.0.0
    report = validate_run.validate_run(str(run))
    assert report["status"] == "REJECT"
    assert "NEG.KERNEL.INVALID_SEMVER" in report["hard_fail"]


def test_validate_run_malformed_policy_fails_closed(tmp_path):
    run = tmp_path / "policy_run"
    _write_valid_kernels(run)
    (run / "policy.json").write_text('{"bogus_key": 1}', encoding="utf-8")
    with pytest.raises(validate_run.PolicyError):
        validate_run.validate_run(str(run))


# --------------------------------------------------------------------------- #
# event_hysteresis — pos (one window w/ support) + neg (length mismatch, no event)
# --------------------------------------------------------------------------- #
def test_event_hysteresis_positive_detects_window():
    t = [0.0, 1.0, 2.0, 3.0, 4.0]
    s = [0.0, 0.7, 0.8, 0.2, 0.0]  # threshold=0.5, delta=0.1: enter@i1, exit@i3
    windows = event_hysteresis.hysteresis_windows(t, s, threshold=0.5, delta=0.1, min_support=2)
    assert len(windows) == 1
    w = windows[0]
    assert (w.t_start, w.t_end) == (1.0, 2.0)
    assert w.support_count == 2
    assert w.reason == "hysteresis_fsm"


def test_event_hysteresis_negative_no_crossing_yields_no_window():
    t = [0.0, 1.0, 2.0]
    s = [0.0, 0.1, 0.2]  # never reaches threshold+delta
    assert event_hysteresis.hysteresis_windows(t, s, threshold=0.5, delta=0.1) == []


def test_event_hysteresis_negative_length_mismatch_raises():
    with pytest.raises(ValueError):
        event_hysteresis.hysteresis_windows([0.0, 1.0], [0.1], threshold=0.5, delta=0.1)


# --------------------------------------------------------------------------- #
# root_finding — pos (bracketed root) + neg (no sign change, unknown method)
# --------------------------------------------------------------------------- #
def test_root_finding_positive_converges_to_sqrt2():
    res = root_finding.find_root_bracketed(lambda x: x * x - 2.0, (0.0, 2.0), method="brentq")
    assert res.converged is True
    assert res.root is not None
    assert math.isclose(res.root, math.sqrt(2.0), rel_tol=1e-9)


def test_root_finding_negative_no_sign_change_bracket():
    res = root_finding.find_root_bracketed(lambda x: x * x - 2.0, (2.0, 3.0), method="brentq")
    assert res.converged is False
    assert res.root is None
    assert res.message == "no sign change bracket"


def test_root_finding_negative_unknown_method():
    res = root_finding.find_root_bracketed(lambda x: x - 1.0, (0.0, 2.0), method="newton")
    assert res.converged is False
    assert res.message == "unknown method"


# --------------------------------------------------------------------------- #
# contradiction_rules — a value that is no number must not silence a rule
# --------------------------------------------------------------------------- #
def _hits(when, metrics, baseline=None):
    rule = {"rule_id": "r", "when": when, "neg_id": "NEG.QA.X", "severity": "HARD_FAIL", "summary": "s"}
    hits, issues = contradiction_rules.evaluate_rules([rule], metrics, baseline or {})
    return bool(hits), [i.code for i in issues]


UNUSABLE = ["NEG.CONTRADICTION.TYPE_MISMATCH"]


@pytest.mark.parametrize("op", ["gt", "ge", "lt", "le", "eq", "ne"])
@pytest.mark.parametrize("side", ["metrics", "baseline"])
def test_a_rule_on_nan_is_an_issue_not_silence(op, side):
    values = {"METRIC.x": 1.0}, {"METRIC.x": 1.0}
    values[side == "baseline"]["METRIC.x"] = math.nan
    hit, issues = _hits({op: ["METRIC.x", "baseline.METRIC.x"]}, *values)
    assert issues == UNUSABLE and hit == (op == "ne")


@pytest.mark.parametrize("value", [math.nan, math.inf, True, "5", None, [1], 10**400])
def test_an_unusable_value_counts_even_where_evaluation_does_not_reach_it(value):
    when = {"any": [{"eq": [1, 1]}, {"gt": ["METRIC.x", 5]}]}
    assert _hits(when, {"METRIC.x": value}) == (True, UNUSABLE)


def test_an_issue_does_not_replace_a_hit():
    """An infinite error above its limit is HARD_FAIL as before, plus the issue."""
    assert _hits({"gt": ["METRIC.x", 5]}, {"METRIC.x": math.inf}) == (True, UNUSABLE)
    assert _hits({"gt": ["METRIC.x", 5.0]}, {"METRIC.x": 10**400}) == (True, UNUSABLE)  # beyond every double
    assert _hits({"gt": ["METRIC.x", 5.0]}, {"METRIC.x": -10**400}) == (False, UNUSABLE)


def test_integers_above_2_to_53_are_compared_exactly():
    n = 2**53
    assert _hits({"eq": ["METRIC.n", n]}, {"METRIC.n": n + 1}) == (False, [])
    assert _hits({"gt": ["METRIC.n", n]}, {"METRIC.n": n + 1}) == (True, [])
    assert _hits({"eq": ["METRIC.n", 1]}, {"METRIC.n": 1.0}) == (True, [])


@pytest.mark.parametrize("whole, double", [(9007199254740995, 9007199254740995.0), (10**23, 1e23), (2**53 + 1, float(2**53))])
def test_one_value_in_two_notations_does_not_escape_a_rule(whole, double):
    """The double is already rounded: compared exactly, ``eq`` on the same stated value stayed silent."""
    for op, hit in (("eq", True), ("ge", True), ("le", True), ("ne", False), ("gt", False), ("lt", False)):
        assert _hits({op: ["METRIC.n", double]}, {"METRIC.n": whole}) == (hit, [])
        assert _hits({op: ["METRIC.n", whole]}, {"METRIC.n": double}) == (hit, [])


def test_numbers_of_a_numeric_library_are_numbers():
    np = pytest.importorskip("numpy")
    for value in (np.int64(7), np.float32(7), np.float64(7)):
        assert _hits({"eq": ["METRIC.n", 7]}, {"METRIC.n": value}) == (True, [])
    assert _hits({"gt": ["METRIC.n", 2**53]}, {"METRIC.n": np.int64(2**53 + 1)}) == (True, [])
    assert _hits({"eq": ["METRIC.n", 1]}, {"METRIC.n": np.bool_(True)}) == (True, UNUSABLE)


@pytest.mark.parametrize("kind", ["complex64", "complex128", "clongdouble"])
def test_a_complex_number_is_no_number_of_a_rule(kind):
    """float() of a NumPy complex number drops the imaginary part: 5+3j was compared as 5."""
    np = pytest.importorskip("numpy")
    for value in (getattr(np, kind)(5 + 3j), getattr(np, kind)(5)):
        assert _hits({"eq": ["METRIC.n", value]}, {"METRIC.n": 5}) == (False, UNUSABLE)
        assert not contradiction_rules._is_numeric_literal(value)


@pytest.mark.parametrize("unit", ["s", "ns", "ps", "D", "M", "Y"])
def test_a_duration_with_a_unit_is_no_number_of_a_rule(unit):
    """float() of a timedelta64 in "ns", "ps", "M" or "Y" is the bare count: 5 ns and 5 ps both equalled 5."""
    np = pytest.importorskip("numpy")
    five = np.timedelta64(5, unit)
    assert _hits({"eq": ["METRIC.n", five]}, {"METRIC.n": 5}) == (False, UNUSABLE)
    assert UNUSABLE[0] in _hits({"eq": ["METRIC.n", 5]}, {"METRIC.n": five})[1]
    assert UNUSABLE[0] in _hits({"eq": ["METRIC.n", "baseline.n"]}, {"METRIC.n": 5}, {"n": five})[1]


def test_the_release_notes_name_what_a_rule_literal_and_a_window_may_do_now():
    """VERSIONING_POLICY_v1 section 3.1: an input that failed before and passes now is named with its NEG ID."""
    np = pytest.importorskip("numpy")
    for literal in (Decimal("0.5"), Fraction(1, 2), np.float32(0.5)):
        assert _hits({"gt": ["METRIC.n", literal]}, {"METRIC.n": 1}) == (True, [])
        assert _hits({"lt": ["METRIC.n", literal]}, {"METRIC.n": 1}) == (False, [])
    times = [7 * 0.1, 0.8, 0.9, 1.0, 1.1]
    assert times[-1] - times[0] >= 0.4  # in binary; the numbers as stated are less apart
    assert event_hysteresis.hysteresis_windows(times, [1] * 5, 0.5, 0.1, min_duration=0.4) == []
    notes = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8").split("\n## [1.3.0]")[1].split("\n## [")[0]
    loosening = notes.split("**Verdict-loosening**")[1].split("**Verdict-tightening**")[0]
    literals = [entry for entry in loosening.split("\n- ") if "literal of a rule" in entry]
    assert len(literals) == 1 and all(name in literals[0] for name in ("`Decimal`", "`Fraction`", "NumPy", *UNUSABLE))
    assert repr(times[0]) in loosening
    assert loosening.count("\n- ") == 3 and "three verdict-loosenings" in notes


def test_the_order_of_issues_does_not_depend_on_the_hash_seed():
    code = ("import sys; sys.path.insert(0, sys.argv[1]); import contradiction_rules as c\n"
            "rule = {'rule_id': 'r', 'when': {'all': [{'gt': [f'METRIC.{x}', 1]} for x in 'dbacfe']},"
            " 'neg_id': 'N', 'severity': 'WARNING', 'summary': 's'}\n"
            "print([i.message[-1] for i in c.evaluate_rules([rule], {}, {})[1]])")
    for seed in "0123":
        out = subprocess.run([sys.executable, "-c", code, str(ROOT / "TOOLS")], capture_output=True, text=True,
                             env={**os.environ, "PYTHONHASHSEED": seed}, timeout=60)
        assert out.stdout.strip() == str(list("abcdef")), out.stderr


# --------------------------------------------------------------------------- #
# root_finding — "converged" is about the bracket, the residual about the root
# --------------------------------------------------------------------------- #
def test_the_residual_tells_a_root_from_a_pole():
    root = root_finding.find_root_bracketed(lambda x: x * x - 2.0, (0.0, 2.0))
    pole = root_finding.find_root_bracketed(lambda x: 1 / (x - 0.3), (0.0, 1.0), method="bisect")
    assert root.converged and abs(root.residual) < 1e-8
    assert pole.converged and abs(pole.residual) > 1e6  # sign change without a root
    assert root_finding.find_root_bracketed(lambda x: x, (0.0, 1.0)).residual == 0.0
    assert root_finding.find_root_bracketed(lambda x: x, (-1.0, 0.0)).residual == 0.0
    assert root_finding.find_root_bracketed(lambda x: x, (1.0, 2.0)).residual is None
