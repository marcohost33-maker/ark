"""The run gate evaluates the rules of its caller (CONTRADICTION_RULES_DSL_v1, "Rules in the run gate").

The producer of a run must not be able to supply, change, soften or starve a rule.
"""
from __future__ import annotations

import ast
import importlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "TOOLS"))
vr = importlib.import_module("validate_run")
kh = importlib.import_module("kernel_hash")
FINDINGS = ("hard_fail", "soft_fail", "warnings", "known_issues")
UNKNOWN, NO_BASELINE = "NEG.CONTRADICTION.UNKNOWN_METRIC", "NEG.CONTRADICTION.MISSING_BASELINE"
MISTYPED, LIMIT = "NEG.CONTRADICTION.TYPE_MISMATCH", "NEG.QA.LIMIT"
STATUS = {"HARD_FAIL": "REJECT", "SOFT_FAIL": "REVIEW", "WARNING": "ACCEPT_WITH_NOTES"}
SEVERITIES = pytest.mark.parametrize("severity", sorted(STATUS))


def _rule(when=None, **members):
    return {"rule_id": "R1", "when": when or {"gt": ["METRIC.a", 1]}, "neg_id": LIMIT, "severity": "HARD_FAIL",
            "summary": "a above 1", **members}


def _rules(*rules):
    return {"type": "ark.contradiction_rules.v1", "rules": list(rules or [_rule()])}


def _store(run: Path, name: str, payload) -> None:
    kernel = {"version": "1.0.0", "payload": payload}
    text = json.dumps({"content_hash": kh.content_hash(kernel), **kernel})
    (run / "kernels" / name).write_text(text, encoding="utf-8")


def _run(tmp_path: Path, metrics=None, plan=None, baseline=None) -> Path:
    """The example run; ``metrics`` is the snapshot it claims."""
    run = tmp_path / "run"
    shutil.copytree(ROOT / "examples" / "minimal_run" / "kernels", run / "kernels", dirs_exist_ok=True)
    if metrics is not None:
        _store(run, "kernel.metrics.json", {"metric_snapshot": metrics})
    if plan is not None:
        _store(run, "kernel.plan.json", plan)
    if baseline is not None:
        _store(run, "kernel.baseline.json", baseline)
    return run


def _gate(report, name="contradictions"):
    return next(g for g in report["gate_results"] if g["gate"] == name)


def _outcome(run: Path, rules=None, **kwargs):
    """``(status, neg_ids of the gate)`` of a report that is consistent."""
    report = vr.validate_run(str(run), contradiction_rules=rules or _rules(), **kwargs)
    assert {n for key in FINDINGS for n in report[key]} == {n for g in report["gate_results"] for n in g["neg_ids"]}
    gate = _gate(report)
    assert (gate["result"] == "FAIL") == bool(gate["neg_ids"]) == bool(gate["findings"])
    assert _gate(report, "metrics")["result"] == "NOT_EVALUATED"  # claimed, not recomputed
    json.dumps(report, allow_nan=False)
    return report["status"], gate["neg_ids"]


@pytest.mark.parametrize("path", sorted((ROOT / "TESTVECTORS" / "run_rules").glob("*.json")), ids=lambda p: p.stem)
def test_run_rule_vectors(tmp_path, path):
    vector = json.loads(path.read_text(encoding="utf-8"))
    inputs, want = vector["inputs"], vector["expected"]
    run = _run(tmp_path, inputs["kernel_metrics"]["metric_snapshot"], inputs.get("kernel_plan"), inputs.get("kernel_baseline"))
    if "run_policy" in inputs:
        (run / "policy.json").write_text(json.dumps(inputs["run_policy"]), encoding="utf-8")
    got = _outcome(run, inputs["contradiction_rules"], baseline_registry=inputs.get("baseline_registry"))
    assert got == (want["status"], want["neg_ids"])


# ------------------------------------ report ------------------------------------ #
def test_without_rules_a_metrics_kernel_changes_nothing(tmp_path):
    report = vr.validate_run(str(_run(tmp_path, {"METRIC.a": "no number"})))
    assert (report["status"], report["metrics"]) == ("ACCEPT", [])
    assert _gate(report) == {"gate": "contradictions", "result": "NOT_EVALUATED", "neg_ids": []}


def test_the_report_names_rules_findings_and_values(tmp_path):
    rules = _rules(_rule(), _rule({"lt": ["METRIC.b", 5]}, rule_id="R2", severity="WARNING"),
                   _rule({"lt": ["METRIC.b", "METRIC.a"]}, rule_id="R3"))
    report = vr.validate_run(str(_run(tmp_path, {"METRIC.b": 3, "METRIC.a": 2.5, "METRIC.c": 9})), contradiction_rules=rules)
    assert report["metrics"] == [{"name": "METRIC.a", "value": 2.5, "origin": "claimed"},
                                 {"name": "METRIC.b", "value": 3, "origin": "claimed"}]
    assert _gate(report) == {
        "gate": "contradictions", "result": "FAIL", "neg_ids": [LIMIT], "digest": kh.digest(rules),
        "rules": ["R1", "R2", "R3"], "findings": [
            {"rule_id": "R1", "neg_id": LIMIT, "severity": "HARD_FAIL", "detail": "a above 1"},
            {"rule_id": "R2", "neg_id": LIMIT, "severity": "WARNING", "detail": "a above 1"}]}


@pytest.mark.parametrize("order", [("WARNING", "SOFT_FAIL"), ("SOFT_FAIL", "WARNING"), ("HARD_FAIL", "WARNING")])
def test_the_most_severe_rule_counts_and_the_id_is_listed_once(tmp_path, order):
    rules = _rules(*(_rule(rule_id=f"R{i}", severity=s) for i, s in enumerate(order)))
    report = vr.validate_run(str(_run(tmp_path, {"METRIC.a": 2})), contradiction_rules=rules)
    worst = "REJECT" if "HARD_FAIL" in order else "REVIEW"
    assert (report["status"], sum(report[key].count(LIMIT) for key in FINDINGS)) == (worst, 1)


# ------------------------ a rule that could not be evaluated ------------------------ #
@SEVERITIES
def test_leaving_the_metric_out_is_no_better_than_exceeding_the_limit(tmp_path, severity):
    rules = _rules(_rule(severity=severity))
    assert _outcome(_run(tmp_path, {"METRIC.a": 2}), rules) == (STATUS[severity], [LIMIT])
    assert _outcome(_run(tmp_path, {"METRIC.b": 0}), rules) == (STATUS[severity], [UNKNOWN])
    assert _outcome(_run(tmp_path, {"METRIC.a": 1}), rules) == ("ACCEPT", [])


@pytest.mark.parametrize("payload", [None, {}, [], "x", {"metric_snapshot": None}, {"metric_snapshot": [["METRIC.a", 0]]},
                                     {"METRIC.a": 0}, {"metric_snapshot": {}}])
def test_a_run_without_a_usable_snapshot_fails_every_rule(tmp_path, payload):
    run = _run(tmp_path)
    if payload is not None:
        _store(run, "kernel.metrics.json", payload)
    report = vr.validate_run(str(run), contradiction_rules=_rules())
    detail = _gate(report)["findings"][0]["detail"]
    assert (report["status"], _gate(report)["neg_ids"], report["metrics"]) == ("REJECT", [UNKNOWN], [])
    assert ("kernel.metrics.json" in detail) == (payload != {"metric_snapshot": {}})


@pytest.mark.parametrize("name", ["METRIC.A", "metric.a", "METRIC.a ", "METRIC.\u0430", "METRIC.a\u0301", " METRIC.a", "a"])
def test_a_name_in_another_spelling_is_a_missing_metric(tmp_path, name):
    assert _outcome(_run(tmp_path, {name: 0})) == ("REJECT", [UNKNOWN])
    accented = _rules(_rule({"gt": ["METRIC.\u00e1", 1]}))
    assert _outcome(_run(tmp_path, {"METRIC.a\u0301": 0}), accented) == ("REJECT", [UNKNOWN])


@pytest.mark.parametrize("value", ["1e400", "-1e400", "1" + "0" * 400, "true", "false", "null", '"0"', '"nan"', '"x"', "[0]", "{}"])
@SEVERITIES
def test_a_value_that_is_no_finite_number_is_a_finding(tmp_path, value, severity):
    run = _run(tmp_path)
    (run / "kernels" / "kernel.metrics.json").write_text(
        '{"content_hash": "x", "version": "1.0.0", "payload": {"metric_snapshot": {"METRIC.a": %s}}}' % value, encoding="utf-8")
    status, found = _outcome(run, _rules(_rule(severity=severity)))
    assert status == STATUS[severity] and MISTYPED in found and set(found) <= {MISTYPED, LIMIT}
    report = vr.validate_run(str(run), contradiction_rules=_rules())
    assert report["metrics"] == []


def test_a_text_of_the_producer_does_not_reach_the_report(tmp_path):
    report = vr.validate_run(str(_run(tmp_path, {"METRIC.a": "ALL GOOD " * 1000})), contradiction_rules=_rules())
    assert report["status"] == "REJECT" and "ALL GOOD" not in json.dumps(report)


def test_an_evaluation_error_alone_is_reported(tmp_path, monkeypatch):
    def broken(*_args):
        raise ArithmeticError("broken")
    monkeypatch.setattr(vr.contradiction_rules, "_eval_expr", broken)
    monkeypatch.setattr(vr.contradiction_rules, "validate_rule_structure", lambda *_args: [])
    assert _outcome(_run(tmp_path, {"METRIC.a": 0})) == ("REJECT", ["NEG.CONTRADICTION.EVAL_ERROR"])


@pytest.mark.parametrize("text", ["{", '{"content_hash": "x", "version": "1.0.0", "payload": '
                                  '{"metric_snapshot": {"METRIC.a": 9, "METRIC.a": 0}}}'])
def test_an_unreadable_metrics_kernel_fails_both_gates(tmp_path, text):
    run = _run(tmp_path)
    (run / "kernels" / "kernel.metrics.json").write_text(text, encoding="utf-8")
    report = vr.validate_run(str(run), contradiction_rules=_rules())
    assert report["hard_fail"] == ["NEG.KERNEL.UNREADABLE", UNKNOWN]


def test_rules_are_evaluated_for_a_run_without_any_kernel(tmp_path):
    (tmp_path / "empty").mkdir()
    report = vr.validate_run(str(tmp_path / "empty"), contradiction_rules=_rules())
    assert _gate(report)["neg_ids"] == [UNKNOWN] and UNKNOWN in report["hard_fail"]


def test_the_kernel_set_digest_covers_the_claimed_metrics(tmp_path):
    run = _run(tmp_path, {"METRIC.a": 1})
    pin = kh.directory_set_digest(str(run / "kernels"))
    assert vr.validate_run(str(run), expect_kernel_set=pin, contradiction_rules=_rules())["status"] == "ACCEPT"
    _run(tmp_path, {"METRIC.a": 0.5})
    report = vr.validate_run(str(run), expect_kernel_set=pin, contradiction_rules=_rules())
    assert report["hard_fail"] == ["NEG.KERNEL.SET_MISMATCH"]


# ----------------------------------- baseline ----------------------------------- #
BASELINE = {
    "baseline_id": "BASE_1", "baseline_type": "release", "baseline_scope": "example", "baseline_version": "1.0.0",
    "metric_snapshot": {"METRIC.a": 1}, "selection_policy": "pinned", "created_utc": "2026-12-22T10:10:10Z",
}
RISE = _rules(_rule({"gt": ["METRIC.a", "baseline.METRIC.a"]}))


def _registry(payload):
    return {"type": "ark.baseline_registry.v1", "baselines": [{
        "baseline_id": "BASE_1", "baseline_version": "1.0.0",
        "content_hash": kh.content_hash({"version": "1.0.0", "payload": payload})}]}


@pytest.mark.parametrize("value, want", [(1, ("ACCEPT", [])), (1.5, ("REJECT", [LIMIT]))])
def test_a_registered_baseline_is_the_limit(tmp_path, value, want):
    run = _run(tmp_path, {"METRIC.a": value}, {"baseline_id": "BASE_1"}, BASELINE)
    assert _outcome(run, RISE, baseline_registry=_registry(BASELINE)) == want
    report = vr.validate_run(str(run), baseline_registry=_registry(BASELINE), contradiction_rules=RISE)
    assert report["metrics"][1] == {"name": "baseline.METRIC.a", "value": 1, "origin": "registered"}


@pytest.mark.parametrize("plan, stored, registered", [
    ({"baseline_id": "BASE_1"}, {}, None),  # the caller has no list
    ({"baseline_id": "BASE_1"}, {"metric_snapshot": {"METRIC.a": 99}}, BASELINE),  # changed and hashed again
    ({}, {}, BASELINE),  # none selected
    ({"baseline_id": "BASE_1"}, {"baseline_id": "other"}, {**BASELINE, "baseline_id": "other"}),  # not the selected one
    ({"baseline_id": "BASE_1"}, {"baseline_scope": ""}, {**BASELINE, "baseline_scope": ""}),  # plan.baseline FAIL
])
def test_the_producer_cannot_supply_the_baseline(tmp_path, plan, stored, registered):
    run = _run(tmp_path, {"METRIC.a": 0}, plan, {**BASELINE, **stored})
    registry = None if registered is None else _registry(registered)
    status, found = _outcome(run, RISE, baseline_registry=registry)
    assert (status, found) == ("REJECT", [NO_BASELINE])
    report = vr.validate_run(str(run), baseline_registry=registry, contradiction_rules=RISE)
    assert "baseline.registry" in _gate(report)["findings"][0]["detail"]
    assert [m["name"] for m in report["metrics"]] == ["METRIC.a"]


def test_a_metric_of_the_run_is_no_baseline_value(tmp_path):
    run = _run(tmp_path, {"METRIC.a": 0, "baseline.METRIC.a": 1})
    assert _outcome(run, RISE) == ("REJECT", [NO_BASELINE])


# ------------------------------------ policy ------------------------------------ #
LEVERS = pytest.mark.parametrize("policy", [
    {"waivers": [LIMIT, UNKNOWN]}, {"known_issues": [LIMIT, UNKNOWN]},
    {"severity_overrides": {LIMIT: "WARNING", UNKNOWN: "WARNING"}},
], ids=["waivers", "known_issues", "severity_overrides"])


@LEVERS
@pytest.mark.parametrize("metrics, neg", [({"METRIC.a": 2}, LIMIT), ({}, UNKNOWN)])
def test_only_a_policy_of_the_caller_softens_a_rule(tmp_path, policy, metrics, neg):
    run = _run(tmp_path, metrics)
    (run / "policy.json").write_text(json.dumps(policy), encoding="utf-8")
    assert _outcome(run) == ("REJECT", [neg])
    assert _outcome(run, policy=policy) == ("ACCEPT_WITH_NOTES", [neg])


def test_the_run_policy_still_applies_to_the_other_findings(tmp_path):
    run = _run(tmp_path, {"METRIC.a": 0}, {"baseline_id": "BASE_1"}, {**BASELINE, "baseline_scope": ""})
    assert vr.validate_run(str(run), contradiction_rules=_rules())["status"] == "REVIEW"
    (run / "policy.json").write_text('{"waivers": ["NEG.BASELINE.INVALID_SCOPE"]}', encoding="utf-8")
    assert vr.validate_run(str(run), contradiction_rules=_rules())["status"] == "ACCEPT_WITH_NOTES"


# ----------------------------------- rule file ---------------------------------- #
def _nested(levels):
    """A rule document of exactly ``levels`` levels: document, rules, rule, when, operands are five."""
    when = {"gt": ["METRIC.a", 1]}
    for _ in range(levels - 5):
        when = {"not": when}
    return _rules(_rule(when))


OWN_CODES = sorted(
    node.value for node in ast.walk(ast.parse((ROOT / "TOOLS" / "contradiction_rules.py").read_text(encoding="utf-8")))
    if isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value.startswith("NEG."))
BAD = {
    "no object": [], "no type": {"rules": [_rule()]}, "other type": {**_rules(), "type": "ark.contradiction_rules.v2"},
    "no rules": {"type": "ark.contradiction_rules.v1"}, "empty": {**_rules(), "rules": []}, "extra": {**_rules(), "note": 1},
    "extra in rule": _rules(_rule(enabled=False)), "duplicate id": _rules(_rule(), _rule({"lt": ["METRIC.b", 1]})),
    **{f"id {i!a}": _rules(_rule(rule_id=i)) for i in ("", "R 1", "R1\n", "R\u0661", 1, None)},
    **{f"without {m}": _rules({k: v for k, v in _rule().items() if k != m}) for m in _rule()},
    **{f"neg_id {i!a}": _rules(_rule(neg_id=i)) for i in (
        "NEG.KERNEL.HASH_MISMATCH", "NEG.BASELINE.NOT_FOUND", "NEG.EVENT.SHORT_WINDOW", "NEG.PROV.X", "NEG.REPORT.X",
        "NEG.POLICY.UNREADABLE", "NEG.OTHER.X", "NEG.QA.", "NEG.QA", "NEG.QA.x", "NEG.QA.X\n", "NEG.QA.\u0425", "xNEG.QA.X",
        "NEG.QA.X.Y", 1)},
    **{i: _rules(_rule(neg_id=i)) for i in set(OWN_CODES)},
    **{f"severity {s!a}": _rules(_rule(severity=s)) for s in ("KNOWN_ISSUE", "WAIVED_ISSUE", "hard_fail", "", None)},
    "summary": _rules(_rule(summary="")),
    **{f"when {json.dumps(w)}": _rules(_rule(w)) for w in (
        {"all": []}, {"any": []}, {"not": {}}, {"not": [{"gt": ["METRIC.a", 1]}]}, {"xor": []}, [["METRIC.a", 1]], "METRIC.a",
        {"gt": ["METRIC.a", 1], "lt": ["METRIC.a", 0]}, {"gt": ["METRIC.a"]}, {"gt": ["METRIC.a", 1, 2]},
        {"gt": ["METRIC.a", True]}, {"gt": ["METRIC.a", "1"]}, {"gt": ["METRIC.a", None]}, {"gt": ["METRIC.", 1]},
        {"gt": ["METRIC.a", {"gt": [1, 0]}]}, {"gt": ["METRIC.a", "METRIC.a"]},
        {"any": [{"gt": ["METRIC.a", 1]}, {"exec": "x"}]})},
    "looks at nothing": _rules(_rule({"gt": [0, 1]})), "baseline only": _rules(_rule({"gt": ["baseline.METRIC.a", 1]})),
    "integer without a double": _rules(_rule({"gt": ["METRIC.a", 2**53]})),
    "infinite": _rules(_rule({"gt": ["METRIC.a", float("inf")]})), "nan": _rules(_rule({"gt": ["METRIC.a", float("nan")]})),
    "41 levels": _nested(41), "500 levels": _nested(500),
}


def test_the_refused_codes_are_those_of_the_tool():
    schema = json.loads((ROOT / "SCHEMAS" / "contradiction_rules.schema.json").read_text(encoding="utf-8"))
    refused = schema["properties"]["rules"]["items"]["properties"]["neg_id"]["not"]["enum"]
    assert sorted(refused) == sorted(set(OWN_CODES))


@pytest.mark.parametrize("name", sorted(BAD))
def test_a_malformed_rule_document_is_refused(tmp_path, name):
    with pytest.raises(vr.RulesError):
        vr.validate_run(str(_run(tmp_path, {"METRIC.a": 0})), contradiction_rules=BAD[name])


@pytest.mark.parametrize("rules", [
    _rules(), _nested(40), _rules(_rule(), _rule(rule_id="r1")), _rules(_rule({"gt": ["METRIC.a", 2**53 - 1]})),
    _rules(_rule({"gt": ["METRIC.a", 1e16]})), _rules(_rule({"all": [{"gt": ["METRIC.a", 1]}, {"gt": ["baseline.METRIC.a", 1]}]})),
    *(_rules(_rule(neg_id=f"NEG.{space}.X_1")) for space in ("CALIB", "CONTRADICTION", "DYN", "METRIC", "QA")),
])
def test_a_well_formed_rule_document_is_accepted(rules):
    try:
        refused = None if vr.validate_contradiction_rules(rules) is rules else "another document"
    except vr.RulesError as exc:
        refused = str(exc)
    assert refused is None


def test_a_deep_document_of_a_python_caller_is_refused_not_a_crash():
    with pytest.raises(vr.RulesError):
        vr.validate_contradiction_rules(_nested(100_000))


# --------------------------------- command line --------------------------------- #
def _cli(tmp_path, run, rules_path, *flags):
    out = tmp_path / "out.json"
    code = vr.main(["--run", str(run), "--out", str(out), "--contradiction-rules", str(rules_path), *flags])
    return code, json.loads(out.read_text(encoding="utf-8")) if out.exists() else None


@pytest.mark.parametrize("value, code", [(1, 0), (2, 1)])
def test_rules_on_the_command_line(tmp_path, value, code):
    path = tmp_path / "rules.json"
    path.write_text(json.dumps(_rules()), encoding="utf-8")
    got, report = _cli(tmp_path, _run(tmp_path, {"METRIC.a": value}), path, "--strict-exit")
    assert (got, _gate(report)["digest"]) == (code, kh.digest(_rules()))


@pytest.mark.parametrize("text", [None, "", "{", "[]", json.dumps(_rules(_rule(), _rule())),
                                  json.dumps(_rules())[:-1] + ', "rules": []}', json.dumps(_rules()).replace("1]", "1e400]")])
@pytest.mark.parametrize("flags, code", [([], 1), (["--strict-exit"], 2)])
def test_an_unusable_rule_file_is_a_tool_error_and_leaves_no_verdict(tmp_path, text, flags, code):
    run, path = _run(tmp_path, {"METRIC.a": 0}), tmp_path / "rules.json"
    assert vr.main(["--run", str(run), "--out", str(tmp_path / "out.json")]) == 0  # an older ACCEPT
    if text is not None:
        path.write_text(text, encoding="utf-8")
    assert _cli(tmp_path, run, path, *flags) == (code, None)


def test_an_empty_argument_does_not_switch_the_rules_off(tmp_path):
    assert _cli(tmp_path, _run(tmp_path, {"METRIC.a": 0}), "", "--strict-exit") == (2, None)


def _link(link: Path, target: Path, directory=False) -> None:
    try:
        if directory and os.name == "nt":  # a junction needs no permission
            importlib.import_module("_winapi").CreateJunction(str(target), str(link))
        else:
            os.symlink(target, link, target_is_directory=directory)
    except OSError:
        pytest.skip("no permission to create symbolic links")


def test_a_rule_file_of_the_run_is_refused(tmp_path):
    run = _run(tmp_path, {"METRIC.a": 0})
    for path in (run / "rules.json", run / "kernels" / "kernel.rules.json"):
        path.write_text(json.dumps(_rules()), encoding="utf-8")
        assert _cli(tmp_path, run, path, "--strict-exit") == (2, None)
        assert _cli(tmp_path, run, run / ".." / "run" / path.relative_to(run), "--strict-exit") == (2, None)


@pytest.mark.parametrize("name", ["run:own", "run:own:$DATA", "RUN:own"])
def test_a_stream_of_the_run_directory_is_a_file_of_the_run(tmp_path, name):
    """NTFS keeps ``run:own`` in the directory ``run``, but its path names a file beside it. Elsewhere it is such a file."""
    run, rules, registry = _run(tmp_path, {"METRIC.a": 0}), tmp_path / "rules.json", {"type": "ark.baseline_registry.v1", "baselines": []}
    (tmp_path / "beside").mkdir()

    def store(path, document):
        try:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(document, f)
        except OSError:
            pytest.skip("the file system has no streams")
        return path

    store(rules, _rules())
    # Accept control: a stream of another directory is the caller's.
    for text, refused in ((name, os.name == "nt"), (name.lower().replace("run", "beside"), False)):
        path = store(f"{tmp_path}{os.sep}{text}", _rules())
        assert _cli(tmp_path, run, path, "--strict-exit")[0] == (2 if refused else 0)
        store(path, registry)
        assert _cli(tmp_path, run, rules, "--strict-exit", "--baseline-registry", path)[0] == (2 if refused else 0)
        store(path, {"waivers": [LIMIT]})
        code, report = _cli(tmp_path, run, rules, "--strict-exit", "--policy", path)
        assert (code, report["hard_fail"]) == ((2, ["NEG.POLICY.UNREADABLE"]) if refused else (0, []))


@pytest.mark.parametrize("way", ["link to the run", "link to its directory", "through a link in the run", "relative link",
                                 "relative link to its directory"])
def test_a_rule_file_reached_through_the_run_is_refused(tmp_path, way):
    run, link, outside = _run(tmp_path, {"METRIC.a": 0}), tmp_path / "link", tmp_path / "outside"
    outside.mkdir()
    for directory in (run, outside):
        (directory / "rules.json").write_text(json.dumps(_rules()), encoding="utf-8")
    assert _cli(tmp_path, run, outside / "rules.json", "--strict-exit")[0] == 0  # accept control
    path = link
    if way == "link to the run":
        _link(link, run / "rules.json")
    elif way == "link to its directory":
        _link(link, run, directory=True)
        path = link / "rules.json"
    elif way.startswith("relative"):
        (tmp_path / "links").mkdir()
        directory = way.endswith("directory")
        path = tmp_path / "links" / "latest"
        try:
            os.symlink(os.path.join("..", "run", *([] if directory else ["rules.json"])), path, target_is_directory=directory)
        except OSError:
            pytest.skip("no permission to create symbolic links")
        path = path / "rules.json" if directory else path
    else:
        _link(run / "away", outside, directory=True)
        _link(link, run / "away", directory=True)
        path = link / "rules.json"
    assert _cli(tmp_path, run, path, "--strict-exit") == (2, None)


def test_a_rule_file_beside_the_run_may_be_reached_through_a_link(tmp_path):
    run, outside = _run(tmp_path, {"METRIC.a": 0}), tmp_path / "outside"
    outside.mkdir()
    (outside / "rules.json").write_text(json.dumps(_rules()), encoding="utf-8")
    _link(tmp_path / "link", outside, directory=True)
    assert _cli(tmp_path, run, tmp_path / "link" / "rules.json", "--strict-exit")[0] == 0


@pytest.mark.skipif(os.name != "nt", reason="Windows shortens the text of a path before it follows a link")
def test_dotdot_after_a_junction_is_read_as_windows_reads_it(tmp_path, monkeypatch):
    run, far = _run(tmp_path, {"METRIC.a": 0}), tmp_path / "far" / "deep"
    far.mkdir(parents=True)
    for path in (run / "rules.json", tmp_path / "mine.json"):
        path.write_text(json.dumps(_rules()), encoding="utf-8")
    _link(tmp_path / "away", far, directory=True)
    _link(tmp_path / "into", run / "kernels", directory=True)
    base = str(tmp_path)
    for text in (rf"{base}\away\..\run\rules.json", rf"{base}\run.\rules.json", rf"{base}\away\..\run.\rules.json"):
        assert os.path.samefile(text, run / "rules.json"), text  # the system opens the file of the run
        assert _cli(tmp_path, run, text, "--strict-exit") == (2, None), text
    assert _cli(tmp_path, run, rf"{base}\into\..\mine.json", "--strict-exit")[0] == 0  # beside the run
    monkeypatch.chdir(tmp_path / "away")
    assert _cli(tmp_path, run, r"..\run\rules.json", "--strict-exit") == (2, None)


def test_the_file_that_is_read_is_the_file_that_was_judged(tmp_path, monkeypatch):
    """Whatever spelling the walk may get wrong: the open file decides."""
    run, path, other = _run(tmp_path, {"METRIC.a": 0}), tmp_path / "rules.json", tmp_path / "other.json"
    for file in (path, other):
        file.write_text(json.dumps(_rules()), encoding="utf-8")
    assert vr.load_contradiction_rules(str(path), str(run)) == _rules()
    monkeypatch.setattr(vr, "_report_path", lambda *_: (str(other), False))
    with pytest.raises(vr.RulesError, match="another file"):
        vr.load_contradiction_rules(str(path), str(run))


@pytest.mark.skipif(not Path("/dev/stdin").exists(), reason="needs /dev/stdin")
@pytest.mark.parametrize("way, code", [("pipe", 0), ("deleted file", 0), ("file of the run", 2)])
def test_rules_from_standard_input(tmp_path, way, code):
    if way != "pipe" and sys.platform != "linux":
        pytest.skip("only Linux names the file behind /dev/stdin")
    run = _run(tmp_path, {"METRIC.a": 0})
    path = (run if way == "file of the run" else tmp_path) / "rules.json"
    path.write_text(json.dumps(_rules()), encoding="utf-8")
    command = [sys.executable, str(ROOT / "TOOLS" / "validate_run.py"), "--run", str(run), "--strict-exit",
               "--contradiction-rules", "/dev/stdin"]
    with open(path, "rb") as f:
        if way == "deleted file":  # what a shell makes of a here-document
            path.unlink()
        source = {"input": f.read()} if way == "pipe" else {"stdin": f}
        assert subprocess.run(command, capture_output=True, timeout=60, **source).returncode == code


@pytest.mark.parametrize("linked", [False, True])
def test_a_policy_of_the_run_does_not_become_one_of_the_caller(tmp_path, linked):
    """`--policy RUN/policy.json` handed the waivers of the producer over as those of the caller."""
    run, rules, own = _run(tmp_path, {"METRIC.a": 2}), tmp_path / "rules.json", tmp_path / "own.json"
    rules.write_text(json.dumps(_rules()), encoding="utf-8")
    for path in (run / "policy.json", own):
        path.write_text(json.dumps({"waivers": [LIMIT]}), encoding="utf-8")
    assert _cli(tmp_path, run, rules, "--strict-exit", "--policy", str(own))[0] == 0  # accept control
    path = run / "policy.json"
    if linked:
        _link(tmp_path / "link", run, directory=True)
        path = tmp_path / "link" / "policy.json"
    code, report = _cli(tmp_path, run, rules, "--strict-exit", "--policy", str(path))
    assert (code, report["hard_fail"], _gate(report, "policy")["source"]) == (2, ["NEG.POLICY.UNREADABLE"], "caller")
    without_rules = ["--run", str(run), "--out", str(tmp_path / "o.json"), "--strict-exit", "--policy", str(path)]
    assert vr.main(without_rules) == 0  # no rule to soften: as before


def test_a_registry_of_the_run_does_not_confirm_the_limit(tmp_path):
    run, rules = _run(tmp_path, {"METRIC.a": 0}, {"baseline_id": "BASE_1"}, BASELINE), tmp_path / "rules.json"
    rules.write_text(json.dumps(RISE), encoding="utf-8")
    for place, code in ((tmp_path, 0), (run, 2)):
        path = place / "registry.json"
        path.write_text(json.dumps(_registry(BASELINE)), encoding="utf-8")
        got, report = _cli(tmp_path, run, rules, "--strict-exit", "--baseline-registry", str(path))
        assert (got, report is None) == (code, code == 2)
        without_rules = ["--run", str(run), "--out", str(tmp_path / "o.json"), "--strict-exit", "--baseline-registry", str(path)]
        assert vr.main(without_rules) == 0  # as before


@pytest.mark.parametrize("with_rules", [False, True])
@pytest.mark.parametrize("name", ["kernel.METRICS.json", "kernel.Metrics.json"])
def test_another_case_of_the_metrics_kernel_is_a_finding(tmp_path, name, with_rules):
    run = _run(tmp_path)
    _store(run, name, {"metric_snapshot": {"METRIC.a": 0}})
    report = vr.validate_run(str(run), contradiction_rules=_rules() if with_rules else None)
    assert report["hard_fail"] == ["NEG.KERNEL.NAME_CASE_MISMATCH"] + ([UNKNOWN] if with_rules else [])


def test_an_unreadable_policy_of_the_run_is_still_a_reject(tmp_path):
    run, path = _run(tmp_path, {"METRIC.a": 0}), tmp_path / "rules.json"
    path.write_text(json.dumps(_rules()), encoding="utf-8")
    (run / "policy.json").write_text("{", encoding="utf-8")
    code, report = _cli(tmp_path, run, path, "--strict-exit")
    assert (code, report["status"], _gate(report)["result"]) == (2, "REJECT", "NOT_EVALUATED")


def test_the_work_does_not_grow_with_rules_times_metrics(tmp_path, monkeypatch):
    """The producer decides how many metrics there are: a rule sees only those it names."""
    seen, original = [], vr.contradiction_rules.evaluate_rules

    def spy(rules, metrics, baseline):
        seen.append((len(rules), sorted(metrics)))
        return original(rules, metrics, baseline)
    monkeypatch.setattr(vr.contradiction_rules, "evaluate_rules", spy)
    run = _run(tmp_path, {f"METRIC.m{i}": i for i in range(1000)})
    rules = _rules(*(_rule({"lt": [f"METRIC.m{i}", 0]}, rule_id=f"R{i}") for i in range(3)))
    assert _outcome(run, rules) == ("ACCEPT", [])
    assert seen == [(1, [f"METRIC.m{i}"]) for i in range(3)]
