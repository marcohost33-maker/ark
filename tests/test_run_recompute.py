"""The run gate computes calibration metrics from the pairs of the run (CALIBRATION_v1, "Recomputed in the run gate").

A metric in ``kernel.metrics.json`` is what the producer says. A rule of the caller judged that number.
"""
from __future__ import annotations

import importlib
import json
import math
import os
import random
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "TOOLS"))
vr = importlib.import_module("validate_run")
kh = importlib.import_module("kernel_hash")
cal = importlib.import_module("calibration")
EXAMPLE = ROOT / "examples" / "minimal_run"
FINDINGS = ("hard_fail", "soft_fail", "warnings", "known_issues")
NOT_EVALUABLE, MISMATCH = "NEG.RECOMPUTE.NOT_EVALUABLE", "NEG.RECOMPUTE.CLAIM_MISMATCH"
UNKNOWN, LIMIT = "NEG.CONTRADICTION.UNKNOWN_METRIC", "NEG.CALIB.ECE_LIMIT"
ECE = "METRIC.ece_uniform_2"
# ECE with 2 uniform bins: (|0.2 - 0| + |0.9 - 1|) / 2 = 0.15
PAIRS = {"p": [0.2, 0.9], "y": [0, 1]}


def _rules(name=ECE, limit=0.05, op="gt", severity="HARD_FAIL"):
    return {"type": "ark.contradiction_rules.v1", "rules": [
        {"rule_id": "R1", "when": {op: [name, limit]}, "neg_id": LIMIT, "severity": severity, "summary": "limit"}]}


def _store(run: Path, name: str, payload) -> None:
    kernel = {"version": "1.0.0", "payload": payload}
    (run / "kernels" / name).write_text(json.dumps({"content_hash": kh.content_hash(kernel), **kernel}), encoding="utf-8")


def _run(tmp_path: Path, pairs=PAIRS, claims=None) -> Path:
    run = tmp_path / "run"
    shutil.copytree(EXAMPLE / "kernels", run / "kernels", dirs_exist_ok=True)
    if pairs is not None:
        _store(run, "kernel.predictions.json", pairs)
    if claims is not None:
        _store(run, "kernel.metrics.json", {"metric_snapshot": claims})
    return run


def _gate(report, name="metrics"):
    return next(g for g in report["gate_results"] if g["gate"] == name)


def _outcome(run: Path, rules=None, **kwargs):
    """``(status, neg_ids, gate metrics, report)`` of a report that is consistent."""
    report = vr.validate_run(str(run), contradiction_rules=rules, recompute_metrics=True, **kwargs)
    negs = sorted(n for key in FINDINGS for n in report[key])
    assert negs == sorted({n for g in report["gate_results"] for n in g["neg_ids"]})
    gate = _gate(report)
    assert (gate["result"] == "FAIL") == bool(gate["neg_ids"])
    json.dumps(report, allow_nan=False)
    return report["status"], negs, gate, report


@pytest.mark.parametrize("path", sorted((ROOT / "TESTVECTORS" / "run_recompute").glob("*.json")), ids=lambda p: p.stem)
def test_run_recompute_vectors(tmp_path, path):
    vector = json.loads(path.read_text(encoding="utf-8"))
    inputs = vector["inputs"]
    run = _run(tmp_path, inputs["kernel_predictions"], inputs.get("metric_snapshot"))
    status, negs, gate, _ = _outcome(run, inputs.get("contradiction_rules"))
    assert (status, negs) == (vector["expected"]["status"], vector["expected"]["neg_ids"])
    assert {m["name"]: m["value"] for m in gate["recomputed"]} == vector["expected"].get("metrics", {})


# ----------------------------------- without the flag ----------------------------------- #
def test_without_the_flag_the_claim_still_decides_and_says_so(tmp_path):
    report = vr.validate_run(str(_run(tmp_path, claims={ECE: 0.01})), contradiction_rules=_rules())
    assert (report["status"], report["metrics"]) == ("ACCEPT", [{"name": ECE, "value": 0.01, "origin": "claimed"}])
    assert _gate(report) == {"gate": "metrics", "result": "NOT_EVALUATED", "neg_ids": []}


# ---------------------------------------- values ---------------------------------------- #
def _definition(p, y, strategy, bins):
    """ECE, MCE and Brier score as a textbook computes them, in doubles; quantile only for distinct ``p``."""
    order = sorted(range(len(p)), key=p.__getitem__)
    cells = {}
    for rank, i in enumerate(order):
        k = max(1, math.ceil(p[i] * bins)) if strategy == "uniform" else math.ceil((rank + 0.5) / len(p) * bins)
        cells.setdefault(k, []).append(i)
    gaps = [(len(c), abs(sum(p[i] for i in c) - sum(y[i] for i in c)) / len(c)) for c in cells.values()]
    return (sum(n * g for n, g in gaps) / len(p), max(g for _, g in gaps), sum((a - b) ** 2 for a, b in zip(p, y)) / len(p))


@pytest.mark.parametrize("seed", range(12))
def test_the_gate_finds_the_values_of_the_definition(tmp_path, seed):
    rng = random.Random(seed)
    n, bins = rng.randint(1, 400), rng.choice([1, 3, 10, 15, 97])
    p, y = [rng.random() for _ in range(n)], [rng.randint(0, 1) for _ in range(n)]
    claims = {"METRIC.pairs": n}
    for strategy in ("uniform", "quantile"):
        ece, mce, claims["METRIC.brier"] = _definition(p, y, strategy, bins)
        claims |= {f"METRIC.ece_{strategy}_{bins}": ece, f"METRIC.mce_{strategy}_{bins}": mce}
    status, negs, gate, _ = _outcome(_run(tmp_path, {"p": p, "y": y}, claims))
    assert (status, negs, gate["result"], gate["reason"]) == ("ACCEPT", [], "PASS", None)
    values = {m["name"]: m["value"] for m in gate["recomputed"]}
    assert values.keys() == claims.keys() | {f"METRIC.brier_{part}" for part in ("mcb", "dsc", "unc")}
    assert all(abs(values[name] - claim) < 1e-9 for name, claim in claims.items())


@pytest.mark.parametrize("strategy, bins", [("uniform", 1), ("quantile", 7)])
def test_gate_and_tool_give_the_same_numbers(strategy, bins):
    p, y = [0.1, 0.1, 0.35, 0.8, 0.8, 1], [0, 1, 0, 1, 1, 1]
    report = cal.calibrate(p, y, bins, strategy)
    found = cal.recompute(p, y, report.exact_metrics)
    assert found == {**report.exact_metrics, "METRIC.pairs": len(p)}


# ---------------------------------------- rules ---------------------------------------- #
def test_a_rule_judges_the_recomputed_value_not_the_claim(tmp_path):
    status, negs, gate, report = _outcome(_run(tmp_path, claims={ECE: 0.01}), _rules())
    assert (status, negs, gate["mismatched"]) == ("REJECT", [LIMIT, MISMATCH], [ECE])
    assert report["metrics"] == [{"name": ECE, "value": 0.15, "origin": "recomputed"}]
    assert next(m for m in gate["recomputed"] if m["name"] == ECE) == {"name": ECE, "value": 0.15, "claimed": 0.01}


def test_a_metric_that_is_not_claimed_is_computed_for_the_rule(tmp_path):
    status, negs, gate, report = _outcome(_run(tmp_path), _rules(limit=0.2))
    assert (status, negs, gate["result"]) == ("ACCEPT", [], "PASS")
    assert report["metrics"] == [{"name": ECE, "value": 0.15, "origin": "recomputed"}]
    assert _outcome(_run(tmp_path), _rules(limit=0.1))[:2] == ("REJECT", [LIMIT])


@pytest.mark.parametrize("pairs", [None, {"p": [], "y": []}])
def test_a_claim_never_replaces_a_value_that_cannot_be_computed(tmp_path, pairs):
    status, negs, gate, report = _outcome(_run(tmp_path, pairs, {ECE: 0.01}), _rules(severity="SOFT_FAIL"))
    assert (status, negs, report["metrics"]) == ("REJECT", [UNKNOWN, NOT_EVALUABLE], [])
    assert report["soft_fail"] == [UNKNOWN]  # the severity of the rule
    assert "kernel.predictions.json" in _gate(report, "contradictions")["findings"][0]["detail"]


def test_other_metrics_stay_claims_and_the_gate_says_so(tmp_path):
    rules = _rules("METRIC.latency", 100)
    status, negs, gate, report = _outcome(_run(tmp_path, claims={"METRIC.latency": 5, ECE: 0.15}), rules)
    assert (status, negs, gate["result"], gate["not_verified"]) == ("ACCEPT", [], "NOT_VERIFIED", ["METRIC.latency"])
    assert report["metrics"] == [{"name": "METRIC.latency", "value": 5, "origin": "claimed"}]


def test_a_rise_compares_the_recomputed_value_with_the_registered_one(tmp_path):
    run = _run(tmp_path, claims={ECE: 0.02})
    plan = json.loads((run / "kernels" / "kernel.plan.json").read_text(encoding="utf-8"))["payload"]
    _store(run, "kernel.plan.json", {**plan, "baseline_id": "b1"})
    baseline = {"baseline_id": "b1", "baseline_type": "release", "baseline_scope": "example", "baseline_version": "1.0.0",
                "metric_snapshot": {ECE: 0.02}, "selection_policy": "pinned", "created_utc": "2026-12-22T10:10:10Z"}
    _store(run, "kernel.baseline.json", baseline)
    entry = {"baseline_id": "b1", "baseline_version": "1.0.0", "content_hash": json.loads(
        (run / "kernels" / "kernel.baseline.json").read_text(encoding="utf-8"))["content_hash"]}
    rules = _rules(limit="baseline." + ECE)
    status, negs, _, report = _outcome(
        run, rules, baseline_registry={"type": "ark.baseline_registry.v1", "baselines": [entry]})
    assert (status, negs) == ("REJECT", [LIMIT, MISMATCH])
    assert report["metrics"] == [{"name": ECE, "value": 0.15, "origin": "recomputed"},
                                 {"name": "baseline." + ECE, "value": 0.02, "origin": "registered"}]


def test_every_rule_gets_its_bins_whatever_the_run_claims(tmp_path):
    rules = _rules("METRIC.ece_uniform_3", 1)
    rules["rules"].append({**_rules("METRIC.mce_quantile_4", 1)["rules"][0], "rule_id": "R2"})
    status, negs, _, report = _outcome(_run(tmp_path, claims={ECE: 0.15}), rules)
    assert (status, negs, [m["name"] for m in report["metrics"]]) == ("ACCEPT", [], ["METRIC.ece_uniform_3", "METRIC.mce_quantile_4"])


@pytest.mark.parametrize("name", [
    "METRIC.ECE_uniform_10", "METRIC.ece", "METRIC.ece_uniform_10 ", "METRIC. ece_uniform_10", "METRIC.ece_uniform_10\n",
    "METRIC.ece_uniform_010", "METRIC.ece_uniform_0", "METRIC.mce_quantile_1000001", "METRIC.ece-uniform-10", "METRIC.eceuniform10",
    "METRIC.ece_kmeans_2", "METRIC.top1_ece", "METRIC.testECE", "METRIC.eCE", "METRIC.MCE", "METRIC.METRIC.ece_uniform_10",
    "METRIC.ece_uniform_\u0661\u0660", "METRIC.e\u200bce_uniform_10", "METRIC.Brier", "METRIC.brier_score",
    "METRIC.meanBrierScore", "METRIC.expected_calibration_error", "METRIC.miscalibration", "METRIC.spiegelhalter_z",
    "METRIC.Pairs", "METRIC.pairs ", "METRIC.pair", "METRIC.n_pairs", "METRIC.numPairs", "METRIC.number_of_pairs", "METRIC.pair-count"])
def test_a_rule_on_a_name_that_only_looks_like_one_is_refused(tmp_path, name):
    """The producer writes 0.01 under that name; it was judged as `claimed`."""
    assert cal.is_reserved(name) and not cal.is_recomputable(name)
    rules = _rules(name)
    for claims in ({name: 0.01}, None):  # whatever the run says
        with pytest.raises(vr.RulesError, match="R1 refers to .* reserved"):
            _outcome(_run(tmp_path, claims=claims), rules)
    # Accept control: without the flag every metric is a claim, and says so.
    report = vr.validate_run(str(_run(tmp_path, claims={name: 0.01})), contradiction_rules=rules)
    assert (report["status"], report["metrics"][0]["origin"]) == ("ACCEPT", "claimed")


@pytest.mark.parametrize("name", [
    "METRIC.latency", "METRIC.recency", "METRIC.precedence", "METRIC.cost_per_piece", "METRIC.pairs_per_second", "METRIC.dropped_pairs",
    "METRIC.repairs", "METRIC.accuracy", "METRIC.vertical_ibuprofen", "METRIC.dace", "METRIC.n", "METRIC.H\u00f6he", "METRIC.42",
    "METRIC.\uff25\uff23\uff25"])  # the last one: full-width letters, a stated limit
def test_a_rule_on_a_foreign_metric_goes_on(tmp_path, name):
    assert not cal.is_reserved(name)
    status, negs, _, report = _outcome(_run(tmp_path, claims={name: 0.01}), _rules(name))
    assert (status, negs, report["metrics"][0]["origin"]) == ("ACCEPT", [], "claimed")
    assert _outcome(_run(tmp_path, claims={name: 1}), _rules(name))[:2] == ("REJECT", [LIMIT])


@pytest.mark.parametrize("name", ["METRIC.brier", "METRIC.pairs", "METRIC.ece_uniform_10", "METRIC.mce_quantile_1000000"])
def test_a_recomputed_name_is_not_reserved(tmp_path, name):
    assert not cal.is_reserved(name) and not cal.is_reserved("baseline.METRIC.ece")
    # The registry of the caller vouches for a baseline, under whatever name.
    rules = _rules(name, "baseline.METRIC.ECE_uniform_10", severity="SOFT_FAIL")
    assert _outcome(_run(tmp_path), rules)[:2] == ("REVIEW", ["NEG.CONTRADICTION.MISSING_BASELINE"])


def test_a_reserved_name_deep_in_a_later_rule_is_a_tool_error(tmp_path):
    run, path, out = _run(tmp_path, claims={"METRIC.ece": 0.01}), tmp_path / "rules.json", tmp_path / "r.json"
    rules = _rules()
    rules["rules"].append({**_rules()["rules"][0], "rule_id": "R2", "when": {"any": [{"not": {"lt": [1, "METRIC.ece"]}}]}})
    path.write_text(json.dumps(rules), encoding="utf-8")
    args = ("--run", run, "--out", out, "--strict-exit", "--contradiction-rules", path)
    assert _cli("validate_run.py", *args).returncode == 1 and out.exists()  # the control writes a report: `not` holds
    done = _cli("validate_run.py", *args, "--recompute-metrics")
    assert (done.returncode, out.exists()) == (2, False)  # and no older verdict stays
    assert "R2 refers to 'METRIC.ece'" in done.stderr and "Traceback" not in done.stderr


NEUTRAL = ["METRIC.score_3", "METRIC.valece", "METRIC.testece_uniform_2", "METRIC.expected_cal_error", "METRIC.E.C.E", "METRIC.latency",
           "METRIC.\uff25\uff23\uff25", "METRIC.ece"]


@pytest.mark.parametrize("name", NEUTRAL)
def test_strict_rules_refuse_every_metric_that_is_not_recomputed(tmp_path, name):
    run, rules = _run(tmp_path, claims={name: 0.01}), _rules(name)
    with pytest.raises(vr.RulesError, match="R1 refers to .* no registered recomputation"):
        vr.validate_run(str(run), contradiction_rules=rules, require_recomputed_rules=True)
    # Also behind a branch that decides first, and as the right side of a comparison.
    rules["rules"][0]["when"] = {"any": [{"gt": ["METRIC.pairs", 0]}, {"not": {"lt": [1, name]}}]}
    with pytest.raises(vr.RulesError, match="no registered recomputation"):
        vr.validate_run(str(run), contradiction_rules=rules, require_recomputed_rules=True)


def test_strict_rules_imply_the_recomputation_and_judge_like_it(tmp_path):
    run = _run(tmp_path, claims={ECE: 0.15, "METRIC.latency": 3})  # an unused claim is no obstacle
    for limit, status in ((0.05, "REJECT"), (0.25, "ACCEPT")):
        strict = vr.validate_run(str(run), contradiction_rules=_rules(limit=limit), require_recomputed_rules=True)
        plain = vr.validate_run(str(run), contradiction_rules=_rules(limit=limit), recompute_metrics=True)
        assert {**strict, "created_utc": None} == {**plain, "created_utc": None}
        assert (strict["status"], strict["metrics"]) == (status, [{"name": ECE, "value": 0.15, "origin": "recomputed"}])


@pytest.mark.parametrize("also", [{}, {"recompute_metrics": True}], ids=["alone", "with_recompute_metrics"])
def test_strict_rules_look_at_every_rule_and_hold_beside_the_other_flag(tmp_path, also):
    run, rules = str(_run(tmp_path, claims={"METRIC.score_3": 0.01})), _rules("METRIC.brier", limit=0.99)
    assert vr.validate_run(run, contradiction_rules=rules, require_recomputed_rules=True, **also)["status"] == "ACCEPT"  # the control
    rules["rules"].append({**_rules("METRIC.score_3", limit=0.99)["rules"][0], "rule_id": "R2"})
    error = None
    try:
        vr.validate_run(run, contradiction_rules=rules, require_recomputed_rules=True, **also)
    except vr.RulesError as exc:
        error = str(exc)
    assert error is not None and "R2 refers to" in error and "no registered recomputation" in error


def test_strict_rules_accept_a_registered_baseline(tmp_path):
    rules = _rules(ECE, "baseline.METRIC.latency", severity="SOFT_FAIL")
    report = vr.validate_run(str(_run(tmp_path)), contradiction_rules=rules, require_recomputed_rules=True)
    assert (report["status"], report["soft_fail"]) == ("REVIEW", ["NEG.CONTRADICTION.MISSING_BASELINE"])


def test_strict_rules_need_rules(tmp_path):
    with pytest.raises(vr.RulesError, match="requires a rules document"):
        vr.validate_run(str(_run(tmp_path)), require_recomputed_rules=True)


def test_strict_rules_on_the_command_line_leave_no_older_verdict(tmp_path):
    run, path, out = _run(tmp_path, claims={"METRIC.score_3": 0.01}), tmp_path / "rules.json", tmp_path / "r.json"
    args = ("--run", run, "--out", out, "--strict-exit", "--require-recomputed-rules")
    path.write_text(json.dumps(_rules(limit=0.25)), encoding="utf-8")
    done = _cli("validate_run.py", *args, "--contradiction-rules", path)
    assert (done.returncode, [m["origin"] for m in json.loads(out.read_text(encoding="utf-8"))["metrics"]]) == (0, ["recomputed"]), done.stderr
    path.write_text(json.dumps(_rules("METRIC.score_3")), encoding="utf-8")
    done = _cli("validate_run.py", *args, "--contradiction-rules", path)
    assert (done.returncode, out.exists()) == (2, False) and "Traceback" not in done.stderr
    assert _cli("validate_run.py", *args).returncode == 2  # no rules: nothing the flag could hold


def test_the_detail_names_the_right_cause(tmp_path):
    rules = _rules()
    rules["rules"][0]["when"] = {"all": [{"gt": [ECE, 1]}, {"gt": ["METRIC.latency", 1]}]}
    *_, report = _outcome(_run(tmp_path, None, {"METRIC.x": 1}), rules)
    details = {f["detail"] for f in _gate(report, "contradictions")["findings"]}
    assert details == {"Unknown metric: METRIC.latency",
                       f"Unknown metric: {ECE}; the gate metrics could not recompute it from kernel.predictions.json"}


def test_a_limit_on_the_number_of_pairs(tmp_path):
    """One pair p = 1, y = 1 has an ECE of 0."""
    run = _run(tmp_path, {"p": [1], "y": [1]})
    assert _outcome(run, _rules())[0] == "ACCEPT"
    status, negs, _, report = _outcome(run, _rules("METRIC.pairs", 1000, "lt"))
    assert (status, negs, report["metrics"][0]["value"]) == ("REJECT", [LIMIT], 1)


# ---------------------------------------- claims ---------------------------------------- #
@pytest.mark.parametrize("claim, right", [
    (0.15, True), (0.150001, True), (0.149999, True), (0.1500011, False), (0.1499989, False), (0.2, False), (-0.15, False),
    ("0.15", False), (None, False), (True, False), ([], False)])
def test_the_tolerance_of_a_claim(tmp_path, claim, right):
    status, negs, gate, _ = _outcome(_run(tmp_path, claims={ECE: claim}))
    assert (status, negs) == (("ACCEPT", []) if right else ("REJECT", [MISMATCH]))
    number = isinstance(claim, (int, float)) and claim is not True
    assert next(m for m in gate["recomputed"] if m["name"] == ECE)["claimed"] == (claim if number else None)


@pytest.mark.parametrize("name", ["METRIC.brier", "METRIC.brier_mcb", "METRIC.brier_dsc", "METRIC.brier_unc", "METRIC.pairs",
                                  "METRIC.mce_uniform_2", "METRIC.ece_quantile_5"])
def test_a_claim_of_every_kind_is_compared(tmp_path, name):
    right = float(cal.recompute(PAIRS["p"], PAIRS["y"], [name])[name])
    assert _outcome(_run(tmp_path, claims={name: right}))[:2] == ("ACCEPT", [])
    _, negs, gate, _ = _outcome(_run(tmp_path, claims={name: right + 0.01, "METRIC.latency": 5}))
    assert (negs, gate["result"], gate["mismatched"], gate["not_verified"]) == ([MISMATCH], "FAIL", [name], ["METRIC.latency"])


@pytest.mark.parametrize("payload", [{"metric_snapshot": [[ECE, 0.01]]}, {ECE: 0.01}, [], "x"])
def test_claims_that_cannot_be_read_are_not_a_pass(tmp_path, payload):
    run = _run(tmp_path)
    _store(run, "kernel.metrics.json", payload)
    status, negs, gate, _ = _outcome(run)
    assert (status, negs, gate["result"]) == ("ACCEPT", [], "NOT_VERIFIED") and "metric_snapshot" in gate["reason"]


def test_a_claim_beyond_the_doubles_is_wrong_not_a_traceback():
    """No kernel with such a number has a content hash, but it can be read."""
    negs, members, _ = vr._recomputed({"payload": PAIRS}, {ECE: 10 ** 400}, [])
    assert (negs, members["mismatched"]) == ([MISMATCH], [ECE])


@pytest.mark.parametrize("name", [
    "METRIC.ece", "METRIC.ece_uniform_0", "METRIC.ece_uniform_02", "METRIC.ece_uniform_1000001", "METRIC.ece_uniform_2\n",
    "METRIC.ECE_uniform_2", "METRIC.ece_kmeans_2", "METRIC.brier_", "METRIC.ece_uniform_\u0662", "xMETRIC.brier"])
def test_a_name_that_only_looks_like_one_is_not_recomputed(tmp_path, name):
    assert not cal.is_recomputable(name)
    _, negs, gate, _ = _outcome(_run(tmp_path, claims={name: 0.15}))
    assert (negs, gate["result"], gate["not_verified"]) == ([], "NOT_VERIFIED", [name])


def test_the_largest_bin_count_is_recomputed():
    assert cal.binning("METRIC.mce_quantile_1000000") == ("quantile", 10 ** 6)


@pytest.mark.parametrize("count, usable", [(16, True), (17, False)])
def test_the_claims_do_not_decide_how_long_the_gate_runs(tmp_path, count, usable):
    values = cal.recompute(PAIRS["p"], PAIRS["y"], [f"METRIC.{m}_uniform_{b}" for b in range(1, count + 1) for m in ("ece", "mce")])
    status, negs, gate, _ = _outcome(_run(tmp_path, claims={name: float(v) for name, v in values.items()}))
    assert (status, negs) == (("ACCEPT", []) if usable else ("REJECT", [NOT_EVALUABLE]))
    assert (gate["reason"] is None) == usable
    assert gate["not_verified"] == ([] if usable else sorted(values))  # what was not checked is named


def test_strategy_and_bins_count_together_and_rules_do_not_count(tmp_path):
    names = [f"METRIC.ece_{s}_{b}" for s in ("uniform", "quantile") for b in range(1, 10)]
    claims = {name: float(value) for name, value in cal.recompute(PAIRS["p"], PAIRS["y"], names).items()}
    assert _outcome(_run(tmp_path, claims=claims))[:2] == ("REJECT", [NOT_EVALUABLE])
    rules = _rules()
    rules["rules"] = [{**rules["rules"][0], "rule_id": f"R{i}", "when": {"gt": [f"METRIC.ece_uniform_{i}", 1]}} for i in range(1, 41)]
    status, negs, _, report = _outcome(_run(tmp_path, claims={ECE: 0.15}), rules)
    assert (status, negs, len(report["metrics"])) == ("ACCEPT", [], 40)


# ---------------------------------------- pairs ---------------------------------------- #
@pytest.mark.parametrize("payload, reason", [
    (None, "no usable kernel.predictions.json"), ([0.5], "no usable kernel.predictions.json"),
    ({}, "p and y are not both lists"), ({"p": [0.5]}, "not both lists"), ({"p": "1", "y": "1"}, "not both lists"),
    ({"p": {"0": 1}, "y": {"0": 1}}, "not both lists"), ({"p": [], "y": []}, "no pairs"),
    ({"p": [0.5, 0.5], "y": [1]}, "length mismatch"), ({"p": [1.5], "y": [1]}, "p[0] is not in [0, 1]"),
    ({"p": [0.5], "y": [0.5]}, "y[0] is neither 0 nor 1"), ({"p": [0.5], "y": [True]}, "y[0] is not a finite number"),
    ({"p": [0.5, "secret"], "y": [1, 0]}, "p[1] is not a finite number"), ({"p": [None], "y": [1]}, "p[0]"),
    ({"p": [[0.5]], "y": [1]}, "p[0]")])
def test_unusable_pairs_are_a_reject_with_a_reason(tmp_path, payload, reason):
    status, negs, gate, _ = _outcome(_run(tmp_path, payload))
    assert (status, gate["neg_ids"], gate["recomputed"]) == ("REJECT", [NOT_EVALUABLE], [])
    assert reason in gate["reason"] and "secret" not in gate["reason"]


def test_a_file_that_is_no_kernel_gives_no_pairs(tmp_path):
    run = _run(tmp_path)
    (run / "kernels" / "kernel.predictions.json").write_text("{", encoding="utf-8")
    assert _outcome(run)[1] == sorted(["NEG.KERNEL.UNREADABLE", NOT_EVALUABLE])


def test_other_members_of_the_payload_are_allowed(tmp_path):
    assert _outcome(_run(tmp_path, {**PAIRS, "cohort": "holdout"}))[0] == "ACCEPT"


@pytest.mark.parametrize("recompute", [False, True])
def test_the_kernel_name_is_canonical(tmp_path, recompute):
    run = _run(tmp_path, None)
    _store(run, "kernel.PREDICTIONS.json", PAIRS)
    report = vr.validate_run(str(run), recompute_metrics=recompute)
    assert "NEG.KERNEL.NAME_CASE_MISMATCH" in report["hard_fail"] and (NOT_EVALUABLE in report["hard_fail"]) == recompute


# ------------------------------------- policy and CLI ------------------------------------- #
def _cli(tool, *args):
    return subprocess.run([sys.executable, str(ROOT / "TOOLS" / tool), *map(str, args)], capture_output=True, text=True, timeout=60)


@pytest.mark.parametrize("neg_id", [NOT_EVALUABLE, MISMATCH])
@pytest.mark.parametrize("lever", ["waivers", "known_issues", "severity_overrides"])
def test_no_policy_softens_these_ids(tmp_path, neg_id, lever):
    policy = {lever: {neg_id: "WARNING"} if lever == "severity_overrides" else [neg_id]}
    run = _run(tmp_path)
    with pytest.raises(vr.PolicyError):
        vr.validate_run(str(run), policy=policy, recompute_metrics=True)
    (run / "policy.json").write_text(json.dumps(policy), encoding="utf-8")
    assert _cli("validate_run.py", "--run", run, "--out", tmp_path / "r.json", "--strict-exit").returncode == 2


@pytest.mark.parametrize("flags, code", [([], 0), (["--recompute-metrics"], 1)])
def test_the_flag(tmp_path, flags, code):
    run = _run(tmp_path, claims={ECE: 0.01})
    done = _cli("validate_run.py", "--run", run, "--out", tmp_path / "r.json", "--strict-exit", *flags)
    assert done.returncode == code, done.stderr


def test_the_message_says_what_was_not_verified(tmp_path):
    run = _run(tmp_path, claims={"METRIC.latency": 5})
    done = _cli("validate_run.py", "--run", run, "--out", tmp_path / "r.json", "--recompute-metrics")
    assert done.stderr.splitlines() == ["validate_run: metrics not recomputed: 'METRIC.latency'"]


@pytest.mark.parametrize("strategy", ["uniform", "quantile"])
def test_the_claims_of_the_tool_are_accepted_by_the_gate(tmp_path, strategy):
    """The way of a producer: store the pairs, print the report, claim its metrics."""
    pairs = {"p": [0.1, 0.25, 0.3, 0.7, 0.99], "y": [0, 1, 0, 1, 1]}
    run = _run(tmp_path, pairs)
    done = _cli("calibration.py", "--bins", 3, "--strategy", strategy, run / "kernels" / "kernel.predictions.json")
    assert done.returncode == 0, done.stderr
    report = json.loads(done.stdout)
    assert report == cal.calibrate(pairs["p"], pairs["y"], 3, strategy).as_dict()
    _store(run, "kernel.metrics.json", {"metric_snapshot": {**report["metrics"], "METRIC.pairs": report["n"]}})
    status, negs, gate, _ = _outcome(run)
    assert (status, negs, gate["result"]) == ("ACCEPT", [], "PASS")


@pytest.mark.skipif(sys.platform == "win32", reason="needs a shell, /dev/full and named pipes")
def test_the_tool_does_not_claim_success_without_output_and_does_not_wait(tmp_path):
    tool = [sys.executable, str(ROOT / "TOOLS" / "calibration.py"), "--bins", "2", "--strategy", "uniform"]
    kernel = str(_run(tmp_path) / "kernels" / "kernel.predictions.json")
    places = [">&-"] + [">/dev/full"] * Path("/dev/full").exists()
    for place in places:
        assert subprocess.run(["sh", "-c", f'"$@" {place}', "sh", *tool, kernel], capture_output=True, timeout=60).returncode == 2, place
    os.mkfifo(tmp_path / "pipe")
    assert subprocess.run([*tool, str(tmp_path / "pipe")], capture_output=True, timeout=60).returncode == 2


@pytest.mark.parametrize("text", ["{", "[]", "{}", '{"payload": {"p": "1", "y": "1"}}', '{"payload": {"p": [2], "y": [1]}}', ""])
def test_the_tool_refuses_a_file_without_pairs(tmp_path, text):
    (tmp_path / "f.json").write_text(text, encoding="utf-8")
    done = _cli("calibration.py", "--bins", 3, "--strategy", "uniform", tmp_path / "f.json")
    assert (done.returncode, done.stdout) == (2, "") and "Traceback" not in done.stderr
    assert _cli("calibration.py", "--bins", 0, "--strategy", "uniform", EXAMPLE / "kernels" / "kernel.plan.json").returncode == 2
