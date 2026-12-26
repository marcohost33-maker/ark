"""The run gate evaluates the events a plan asks for (EVENT_FINDING_v1, "Events of a run")."""
from __future__ import annotations

import importlib
import json
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "TOOLS"))
vr = importlib.import_module("validate_run")
kh = importlib.import_module("kernel_hash")
sm = importlib.import_module("severity_mapping")

FINDINGS = ("hard_fail", "soft_fail", "warnings", "known_issues")
GRID, SCORE = [0, 1, 2, 3], [0.0, 0.9, 0.9, 0.0]
PARAMETERS = {"threshold": 0.5, "hysteresis_delta": 0.1}
REFUSED = ["NEG.EVENT.NOT_EVALUABLE"]


def _vectors(folder):
    return pytest.mark.parametrize("path", sorted((ROOT / "TESTVECTORS" / folder).glob("*.json")), ids=lambda p: p.stem)


def _run(tmp_path: Path, plan, events) -> Path:
    run = tmp_path / "run"
    shutil.copytree(ROOT / "examples" / "minimal_run" / "kernels", run / "kernels", dirs_exist_ok=True)
    for name, payload in (("plan", plan), ("events", events)):
        kernel = {"version": "1.0.0", "payload": payload}
        text = json.dumps({"content_hash": kh.content_hash(kernel), **kernel})
        (run / "kernels" / f"kernel.{name}.json").write_text(text, encoding="utf-8")
    return run


def _outcome(run: Path, **kwargs):
    report = vr.validate_run(str(run), **kwargs)
    gate = next(g for g in report["gate_results"] if g["gate"] == "events")
    assert sorted(neg for key in FINDINGS for neg in report[key]) == gate["neg_ids"]
    return report["status"], gate


@_vectors("event")
def test_a_run_gets_the_status_of_the_event_vector(tmp_path, path):
    vector = json.loads(path.read_text(encoding="utf-8"))
    inputs, want = vector["inputs"], vector["expected"]
    stated = {"hysteresis_delta" if k == "delta" else k: v for k, v in inputs["parameters"].items()}
    status, gate = _outcome(_run(tmp_path, {"events": stated}, {k: inputs[k] for k in ("t_grid", "score")}))
    assert (status, gate["neg_ids"], gate["windows"]) == (want["status"], want["neg_ids"], want["outputs"]["windows"])
    assert gate["result"] == ("FAIL" if want["neg_ids"] else "PASS") and gate["reason"] is None
    assert {f["neg_id"] for f in gate["findings"]} == set(want["neg_ids"])


def test_the_report_lists_every_finding_with_its_time(tmp_path):
    stated = {**PARAMETERS, "min_support": 3, "model_tol": 0.05}
    series = {"t_grid": [0, 1, 2, 3, 4], "score": [0.0, 0.62, 0.9, 0.0, 0.9]}
    findings = _outcome(_run(tmp_path, {"events": stated}, series))[1]["findings"]
    assert [(f["neg_id"], f["t"]) for f in findings] == [
        ("NEG.EVENT.BOUNDARY_UNSTABLE", 1), ("NEG.EVENT.SHORT_WINDOW", 1), ("NEG.EVENT.NO_BRACKET", 4),
        ("NEG.EVENT.SHORT_WINDOW", 4)]
    assert all(f["detail"] for f in findings) and set(findings[0]) == {"neg_id", "t", "detail"}


@_vectors("run_events")
def test_run_event_vectors(tmp_path, path):
    vector = json.loads(path.read_text(encoding="utf-8"))
    stated, want = vector["inputs"]["plan_events"], vector["expected"]
    status, gate = _outcome(_run(tmp_path, {} if stated is None else {"events": stated}, vector["inputs"]["events"]))
    assert (status, gate["neg_ids"], gate["windows"]) == (want["status"], want["neg_ids"], want["outputs"]["windows"])
    assert gate["result"] == ("FAIL" if want["neg_ids"] else "NOT_APPLICABLE" if stated is None else "PASS")


@pytest.mark.parametrize("stated, series, reason", [
    (None, {}, "must be objects"),
    ([], {}, "must be objects"),
    ({"hysteresis_delta": 0.1}, {}, "missing parameter(s): threshold"),
    ({"threshold": 0.5}, {}, "missing parameter(s): hysteresis_delta"),
    ({**PARAMETERS, "delta": 0.1}, {}, "unknown parameter(s): delta"),
    ({**PARAMETERS, "xtol": 1e-9, "rtol": 1e-9}, {}, "unknown parameter(s): rtol, xtol"),
    ({**PARAMETERS, "threshold": "0.5"}, {}, "threshold is not"),
    ({**PARAMETERS, "threshold": None}, {}, "threshold is not"),
    ({**PARAMETERS, "hysteresis_delta": True}, {}, "delta is not"),
    ({**PARAMETERS, "hysteresis_delta": -0.1}, {}, "delta must be"),
    ({**PARAMETERS, "min_duration": -1}, {}, "min_duration must be"),
    ({**PARAMETERS, "merge_gap": -1}, {}, "merge_gap must be"),
    ({**PARAMETERS, "model_tol": -1}, {}, "model_tol must be"),
    ({**PARAMETERS, "min_support": 0}, {}, "min_support must be"),
    ({**PARAMETERS, "min_support": 1.5}, {}, "min_support must be"),
    ({**PARAMETERS, "min_support": True}, {}, "min_support is not"),
    ({**PARAMETERS, "t_unit": ""}, {"t_unit": ""}, "t_unit"),
    ({**PARAMETERS, "t_unit": None}, {"t_unit": None}, "t_unit"),
    ({**PARAMETERS, "t_unit": 1}, {"t_unit": 1}, "t_unit"),
    ({**PARAMETERS, "t_unit": "s"}, {}, "t_unit"),
    ({**PARAMETERS, "t_unit": "s"}, {"t_unit": "S"}, "t_unit"),
    ({**PARAMETERS, "t_unit": "s"}, {"t_unit": "s "}, "t_unit"),
    (PARAMETERS, {"t_grid": None}, "non-empty lists"),
    (PARAMETERS, {"t_grid": [], "score": []}, "non-empty lists"),
    (PARAMETERS, {"t_grid": {}, "score": {}}, "non-empty lists"),
    (PARAMETERS, {"score": "0110"}, "non-empty lists"),
    (PARAMETERS, {"score": [0.0]}, "length mismatch"),
    (PARAMETERS, {"score": [0.0, None, 0.9, 0.0]}, "score[1]"),
    (PARAMETERS, {"t_grid": [0, 1, 1, 2]}, "strictly increasing at index 2"),
])
def test_an_evaluation_that_cannot_be_made_is_a_reject_with_a_reason(tmp_path, stated, series, reason):
    status, gate = _outcome(_run(tmp_path, {"events": stated}, {"t_grid": GRID, "score": SCORE, **series}))
    assert (status, gate["result"], gate["neg_ids"]) == ("REJECT", "FAIL", REFUSED)
    assert reason in gate["reason"] and gate["windows"] is None and gate["findings"] is None


@pytest.mark.parametrize("payload", [[], "x", 1])
def test_a_series_that_is_no_object_is_not_evaluable(tmp_path, payload):
    assert _outcome(_run(tmp_path, {"events": PARAMETERS}, payload))[1]["neg_ids"] == REFUSED


def test_not_evaluable_is_hard_by_the_table_not_by_the_strict_default():
    assert sm.classify_neg_id(REFUSED[0], strict_mode=False) == "HARD_FAIL"


def test_an_unknown_name_cannot_spoil_the_report(tmp_path):
    run = _run(tmp_path, {"events": {**PARAMETERS, "a\nb": 1, "ä": 2}}, {"t_grid": GRID, "score": SCORE})
    assert vr.main(["--run", str(run), "--out", str(tmp_path / "out.json")]) == 0
    assert _outcome(run)[1]["reason"].startswith("unknown parameter(s): ")


def test_the_integer_two_may_be_written_2_0(tmp_path):
    """The canonical form of a kernel is the same for both, so the verdict must be."""
    series = {"t_grid": GRID, "score": SCORE}
    results = [_outcome(_run(tmp_path, {"events": {**PARAMETERS, "min_support": n}}, series)) for n in (2, 2.0)]
    assert results[0] == results[1] and results[0][0] == "ACCEPT"


@pytest.mark.parametrize("payload", [{}, [], ["events"]])
def test_a_plan_without_event_parameters_asks_for_nothing(tmp_path, payload):
    status, gate = _outcome(_run(tmp_path, payload, {"t_grid": ["unusable"]}))
    assert (status, gate) == ("ACCEPT", {
        "gate": "events", "result": "NOT_APPLICABLE", "neg_ids": [], "reason": None, "windows": None, "findings": None})


@pytest.mark.parametrize("name", ["plan", "events"])
@pytest.mark.parametrize("text", [None, "{", '{"version": "1.0.0", "payload": null}'])
def test_without_both_kernels_nothing_is_evaluated(tmp_path, name, text):
    run = _run(tmp_path, {"events": PARAMETERS}, {"t_grid": GRID, "score": SCORE})
    path = run / "kernels" / f"kernel.{name}.json"
    path.unlink() if text is None else path.write_text(text, encoding="utf-8")
    report = vr.validate_run(str(run))
    gate = next(g for g in report["gate_results"] if g["gate"] == "events")
    assert (report["status"], gate["result"], gate["windows"]) == ("REJECT", "NOT_EVALUATED", None)


def test_policy_levers_apply_to_event_findings(tmp_path):
    run = _run(tmp_path, {"events": {**PARAMETERS, "min_support": 3}}, {"t_grid": GRID, "score": SCORE})
    short = "NEG.EVENT.SHORT_WINDOW"
    assert _outcome(run)[0] == "ACCEPT_WITH_NOTES"
    assert _outcome(run, policy={"severity_overrides": {short: "HARD_FAIL"}})[0] == "REJECT"
    assert vr.validate_run(str(run), policy={"waivers": [short]})["known_issues"] == [short]
