"""A verdict names what it covers, and every declared finding can fire.

Three ways a gate creates false assurance, each pinned here: a step that never ran reads like a
passed one, a NEG ID exists on paper only, and a decision path gains a non-deterministic import.
"""
from __future__ import annotations

import ast
import importlib
import json
import re
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "TOOLS"))
vr = importlib.import_module("validate_run")
sm = importlib.import_module("severity_mapping")
kh = importlib.import_module("kernel_hash")
EXAMPLE = ROOT / "examples" / "minimal_run"
FINDINGS = ("hard_fail", "soft_fail", "warnings", "known_issues")


def _results(report: dict) -> dict:
    return {g["gate"]: g["result"] for g in report["gate_results"]}


def _gate(report: dict, name: str) -> dict:
    return next(g for g in report["gate_results"] if g["gate"] == name)


def _assert_consistent(report: dict) -> None:
    gates = report["gate_results"]
    assert [g["gate"] for g in gates] == list(vr.GATES)
    for gate in gates:
        assert (gate["result"] == "FAIL") == bool(gate["neg_ids"]), gate
    found = {neg for key in FINDINGS for neg in report[key]}
    assert found == {neg for g in gates for neg in g["neg_ids"]}


def _copy(tmp_path: Path) -> Path:
    run = tmp_path / "run"
    shutil.copytree(EXAMPLE / "kernels", run / "kernels")
    return run


def _put(name: str, **members):
    def edit(run: Path) -> None:
        path = run / "kernels" / name
        kernel = json.loads(path.read_text(encoding="utf-8"))
        for key, value in members.items():
            if value is None:
                kernel.pop(key, None)
            else:
                kernel[key] = value
        path.write_text(json.dumps(kernel), encoding="utf-8")
    return edit


def _store(run: Path, name: str, payload) -> None:
    kernel = {"version": "1.0.0", "payload": payload}
    text = json.dumps({"content_hash": kh.content_hash(kernel), **kernel})
    (run / "kernels" / name).write_text(text, encoding="utf-8")


BASELINE = {
    "baseline_id": "BASE_1", "baseline_type": "release", "baseline_scope": "example", "baseline_version": "1.0.0",
    "metric_snapshot": {"METRIC.x": 1.5}, "selection_policy": "pinned", "created_utc": "2026-12-22T10:10:10Z",
}


def _baseline(plan=None, **members):
    """Store a valid selected baseline, with ``members`` of its payload (or of the plan) changed."""
    def edit(run: Path) -> None:
        _store(run, "kernel.plan.json", {"baseline_id": "BASE_1", **(plan or {})})
        _store(run, "kernel.baseline.json", {**BASELINE, **members})
    return edit


MODEL = "kernel.model.json"
# Every NEG ID validate_run can put into a report of its own findings -> an edit that triggers it.
TRIGGERS = {
    **{f"NEG.KERNEL.MISSING_{name.upper()}": (lambda run, n=name: (run / "kernels" / f"kernel.{n}.json").unlink())
       for name in ("model", "plan", "events", "schema", "env")},
    "NEG.KERNEL.NAME_CASE_MISMATCH": lambda run: (run / "kernels" / "KERNEL.x.json").write_text("{}", encoding="utf-8"),
    "NEG.KERNEL.UNREADABLE": lambda run: (run / "kernels" / MODEL).write_text("{", encoding="utf-8"),
    "NEG.KERNEL.MISSING_HASH": _put(MODEL, content_hash=None),
    "NEG.KERNEL.MISSING_VERSION": _put(MODEL, version=None),
    "NEG.KERNEL.INVALID_SEMVER": _put(MODEL, version="1"),
    "NEG.KERNEL.MISSING_PAYLOAD": _put(MODEL, payload=None),
    "NEG.KERNEL.HASH_MISMATCH": _put(MODEL, extra=1),
    "NEG.KERNEL.HASH_UNVERIFIABLE": _put(MODEL, content_hash="x"),
    "NEG.KERNEL.SET_MISMATCH": lambda run: shutil.copy(run / "kernels" / MODEL, run / "kernels" / "kernel.y.json"),
    "NEG.BASELINE.NOT_FOUND": _baseline(plan={"baseline_id": "BASE_UNKNOWN"}),
    "NEG.BASELINE.INCOMPATIBLE_VERSION": _baseline(plan={"baseline_version": "2.0.0"}),
    "NEG.BASELINE.INVALID_SCOPE": _baseline(baseline_scope=""),
    "NEG.BASELINE.INVALID_METRIC_SNAPSHOT": _baseline(metric_snapshot={}),
    "NEG.BASELINE.INVALID_TYPE": _baseline(baseline_type="nightly"),
    "NEG.BASELINE.INVALID_SELECTION_POLICY": _baseline(selection_policy=""),
    "NEG.BASELINE.INVALID_CREATED_UTC": _baseline(created_utc="2026-12-22"),
    "NEG.BASELINE.REGISTRY_MISMATCH": _baseline(metric_snapshot={"METRIC.x": 1.6}),
    "NEG.BASELINE.MULTIPLE_MATCHES": _baseline(plan={"baseline_id": "BASE_2"}, baseline_id="BASE_2"),
    "NEG.EVENT.NOT_EVALUABLE": _put("kernel.plan.json", payload={"events": {}}),
    "NEG.ROOT.UNKNOWN_METHOD": _put("kernel.plan.json", payload={"root": {"METHOD": "newton"}}),
}


def _registry(*entries):
    return {"type": "ark.baseline_registry.v1", "baselines": [
        {"baseline_id": i, "baseline_version": v, "content_hash": h} for i, v, h in entries]}


OTHER_HASH = f"{kh.SCHEME}:{'0' * 64}"
REGISTRY = _registry(("BASE_1", "1.0.0", kh.content_hash({"version": "1.0.0", "payload": BASELINE})),
                     ("BASE_2", "1.0.0", OTHER_HASH), ("BASE_2", "1.1.0", OTHER_HASH))


@pytest.mark.parametrize("neg_id", sorted(TRIGGERS))
def test_every_run_gate_finding_can_fire(tmp_path, neg_id):
    run = _copy(tmp_path)
    if ".BASELINE." in neg_id:
        _baseline()(run)  # the accept control has a selected baseline as well
    pin = kh.directory_set_digest(str(run / "kernels")) if neg_id == "NEG.KERNEL.SET_MISMATCH" else None
    given = REGISTRY if ".BASELINE." in neg_id else None
    clean = vr.validate_run(str(run), require_content_hash=True, expect_kernel_set=pin, baseline_registry=given)
    assert clean["status"] == "ACCEPT"
    _assert_consistent(clean)
    TRIGGERS[neg_id](run)
    report = vr.validate_run(str(run), require_content_hash=True, expect_kernel_set=pin, baseline_registry=given)
    key, status = {"HARD_FAIL": ("hard_fail", "REJECT"), "SOFT_FAIL": ("soft_fail", "REVIEW")}[sm.classify_neg_id(neg_id)]
    assert report["status"] == status and neg_id in report[key]
    _assert_consistent(report)


def _neg_literals(tool: str) -> set:
    """NEG IDs that are string values in the code. A mention in a docstring reports nothing."""
    source = (ROOT / "TOOLS" / f"{tool}.py").read_text(encoding="utf-8")
    return {
        node.value for node in ast.walk(ast.parse(source))
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and re.fullmatch(r"NEG\.[A-Z_.]+", node.value)
    }


def test_the_trigger_table_is_complete():
    """A new NEG ID in validate_run needs a trigger (or a dedicated test, listed here)."""
    literals = _neg_literals("validate_run")
    # "NEG.KERNEL.MISSING_" is the prefix of the five file IDs.
    elsewhere = {"NEG.KERNEL.MISSING_", "NEG.POLICY.UNREADABLE", "NEG.REPORT.SCHEMA_INVALID"}
    # Only with rules of the caller: tests/test_run_rules.py.
    elsewhere |= {f"NEG.CONTRADICTION.{code}" for code in ("UNKNOWN_METRIC", "MISSING_BASELINE", "EVAL_ERROR")}
    # Only with require_provenance: tests/test_run_provenance.py.
    elsewhere |= {f"NEG.PROV.{code}" for code in ("UNREADABLE", "KERNEL_HASH_MISMATCH", "KERNEL_NOT_COVERED", "KERNEL_ABSENT")}
    # Only with recompute_metrics: tests/test_run_recompute.py.
    elsewhere |= {"NEG.RECOMPUTE.NOT_EVALUABLE", "NEG.RECOMPUTE.CLAIM_MISMATCH"}
    files = {f"NEG.KERNEL.MISSING_{f.split('.')[1].upper()}" for f in vr.REQUIRED_KERNEL_FILES}
    assert literals - elsewhere == set(TRIGGERS) - files
    assert elsewhere <= literals and files <= set(TRIGGERS)
    api = (ROOT / "docs" / "API.md").read_text(encoding="utf-8")
    for neg_id in ("HASH_MISMATCH", "HASH_UNVERIFIABLE"):
        assert f"NEG.KERNEL.{neg_id}" in api


def test_ids_mapped_but_emitted_by_no_tool_are_known():
    """`severity_mapping` names findings no tool here reports. Not a bug, but it must stay visible."""
    emitted = set().union(*(_neg_literals(p.stem) for p in (ROOT / "TOOLS").glob("*.py") if p.stem != "severity_mapping"))
    mapped = sm.HARD_EXACT | sm.SOFT_EXACT | sm.WARN_EXACT | sm.NON_DOWNGRADABLE
    spec = (ROOT / "SPECS" / "NEG_SEVERITY_MAPPING_v1.md").read_text(encoding="utf-8")
    listed = spec.split("## Declared, not emitted", 1)[1].split("\n## ", 1)[0]
    assert mapped - emitted == set(re.findall(r"NEG\.[A-Z]+\.[A-Z_]+", listed))


def test_nothing_looked_at_is_not_a_pass(tmp_path):
    (tmp_path / "empty").mkdir()
    report = vr.validate_run(str(tmp_path / "empty"))
    _assert_consistent(report)
    results = _results(report)
    assert results.pop("kernel.files") == "FAIL" and results.pop("report.schema") == "PASS"
    assert results.pop("policy") == "NOT_APPLICABLE"  # looked for, and there is none
    assert set(results.values()) == {"NOT_EVALUATED"}


def test_root_method_gate_distinguishes_pinned_default_and_absent(tmp_path):
    run = _copy(tmp_path)
    assert _results(vr.validate_run(str(run)))["plan.root_method"] == "PASS"
    _put("kernel.plan.json", payload={}, content_hash="x")(run)
    assert _results(vr.validate_run(str(run)))["plan.root_method"] == "NOT_APPLICABLE"
    for unusable in ("{", '{"content_hash": "x", "version": "1.0.0"}', None):  # the last one: no plan at all
        path = run / "kernels" / "kernel.plan.json"
        path.unlink() if unusable is None else path.write_text(unusable, encoding="utf-8")
        results = _results(vr.validate_run(str(run)))
        assert results["plan.root_method"] == results["plan.baseline"] == "NOT_EVALUATED"


def test_no_implicit_baseline_selection(tmp_path):
    run = _copy(tmp_path)
    _store(run, "kernel.baseline.json", {})
    report = vr.validate_run(str(run))
    assert (report["status"], _results(report)["plan.baseline"]) == ("ACCEPT", "NOT_APPLICABLE")


NOT_FOUND, VERSION = ["NEG.BASELINE.NOT_FOUND"], ["NEG.BASELINE.INCOMPATIBLE_VERSION"]
SCOPE, SNAPSHOT = ["NEG.BASELINE.INVALID_SCOPE"], ["NEG.BASELINE.INVALID_METRIC_SNAPSHOT"]
TYPE, SELECTION = ["NEG.BASELINE.INVALID_TYPE"], ["NEG.BASELINE.INVALID_SELECTION_POLICY"]
CREATED = ["NEG.BASELINE.INVALID_CREATED_UTC"]


@pytest.mark.parametrize("pin, change, want", [
    ({}, {}, []),
    ({"baseline_version": "1.0.0"}, {}, []),
    ({"baseline_id": "base_1"}, {}, NOT_FOUND),
    ({"baseline_id": ""}, {"baseline_id": ""}, NOT_FOUND),
    ({"baseline_id": None}, {"baseline_id": None}, NOT_FOUND),
    ({"baseline_id": 1}, {"baseline_id": 1}, NOT_FOUND),
    ({"baseline_version": None}, {}, VERSION),
    ({"baseline_version": 1}, {"baseline_version": 1}, VERSION),
    ({}, {"baseline_version": ""}, VERSION),
    ({}, {"baseline_scope": None}, SCOPE),
    ({}, {"metric_snapshot": [1]}, SNAPSHOT),
    ({}, {"metric_snapshot": {"x": 1}}, SNAPSHOT),
    ({}, {"metric_snapshot": {"METRIC.x": True}}, SNAPSHOT),
    ({}, {"metric_snapshot": {"METRIC.x": float("inf")}}, SNAPSHOT),
    ({}, {"metric_snapshot": {"METRIC.x": 10**400}}, SNAPSHOT),
    ({}, {"metric_snapshot": {"METRIC.x": 1, "METRIC.y": "1"}}, SNAPSHOT),
    ({}, {"baseline_type": "run-local"}, []),
    ({}, {"baseline_type": "Release"}, TYPE),
    ({}, {"baseline_type": ["release"]}, TYPE),
    ({}, {"baseline_type": None}, TYPE),
    ({}, {"selection_policy": {"rule": "pinned"}}, []),
    ({}, {"selection_policy": {}}, SELECTION),
    ({}, {"selection_policy": None}, SELECTION),
    ({}, {"created_utc": "2026-02-29T10:10:10Z"}, CREATED),
    ({}, {"created_utc": "2026-12-22T10:10:10"}, CREATED),
    ({}, {"created_utc": 1}, CREATED),
])
def test_baseline_contract(pin, change, want):
    plan = {"payload": {"baseline_id": "BASE_1", **pin}}
    assert vr.check_baseline(plan, {"payload": {**BASELINE, **change}}) == (True, want)


@pytest.mark.parametrize("baseline", [None, [], {}, {"payload": None}, {"payload": "BASE_1"}])
def test_an_unusable_baseline_file_is_not_found(baseline):
    assert vr.check_baseline({"payload": {"baseline_id": "BASE_1"}}, baseline) == (True, NOT_FOUND)


def test_a_plan_that_fixes_a_version_without_an_id_does_not_switch_the_check_off():
    assert vr.check_baseline({"payload": {"baseline_version": "1.0.0"}}, {"payload": BASELINE}) == (True, NOT_FOUND)


# ------------------------------- baseline registry ------------------------------- #
@pytest.mark.parametrize("path", sorted((ROOT / "TESTVECTORS" / "baseline").glob("*.json")), ids=lambda p: p.stem)
def test_baseline_vectors(tmp_path, path):
    vector = json.loads(path.read_text(encoding="utf-8"))
    run, inputs = _copy(tmp_path), vector["inputs"]
    _store(run, "kernel.plan.json", inputs["kernel_plan"])
    if inputs.get("kernel_baseline"):
        _store(run, "kernel.baseline.json", inputs["kernel_baseline"])
    report = vr.validate_run(str(run), baseline_registry=inputs.get("baseline_registry"))
    found = sorted(neg for key in FINDINGS for neg in report[key])
    assert (report["status"], found) == (vector["expected"]["status"], vector["expected"]["neg_ids"])
    _assert_consistent(report)


HASH = REGISTRY["baselines"][0]["content_hash"]
MISMATCH, MULTIPLE = ["NEG.BASELINE.REGISTRY_MISMATCH"], ["NEG.BASELINE.MULTIPLE_MATCHES"]


@pytest.mark.parametrize("pin, entries, want", [
    ({}, [("BASE_1", "1.0.0", HASH)], []),
    ({"baseline_version": "1.0.0"}, [("BASE_1", "1.0.0", HASH), ("BASE_1", "1.1.0", OTHER_HASH)], []),
    ({}, [("BASE_1", "1.0.0", HASH), ("BASE_1", "1.1.0", OTHER_HASH)], MULTIPLE),  # which one does the plan want?
    ({"baseline_version": "1.0.0"}, [("BASE_1", "1.0.0", HASH), ("BASE_1", "1.0.0", OTHER_HASH)], MULTIPLE),
    ({}, [("BASE_1", "1.0.0", HASH)] * 2, MULTIPLE),
    ({}, [], MISMATCH),
    ({}, [("base_1", "1.0.0", HASH)], MISMATCH),
    ({}, [("BASE_1", "1.0.0", OTHER_HASH)], MISMATCH),
    ({}, [("BASE_1", "1.1.0", HASH)], MISMATCH),
    ({"baseline_version": "1.1.0"}, [("BASE_1", "1.0.0", HASH)], MISMATCH),
    ({"baseline_id": ""}, [("BASE_1", "1.0.0", HASH)], MISMATCH),
])
def test_registry_contract(pin, entries, want):
    plan = {"payload": {"baseline_id": "BASE_1", **pin}}
    kernel = {"version": "1.0.0", "payload": BASELINE}
    assert vr.check_baseline_registry(plan, kernel, kh.content_hash(kernel), _registry(*entries)) == want


def test_a_baseline_changed_and_hashed_again_is_seen_only_with_a_registry(tmp_path):
    """BASELINE_POLICY_v1: "no in-place baseline mutation" cannot be seen from the run alone."""
    run = _copy(tmp_path)
    _baseline(metric_snapshot={"METRIC.x": 99})(run)
    assert vr.validate_run(str(run), require_content_hash=True)["status"] == "ACCEPT"
    report = vr.validate_run(str(run), baseline_registry=REGISTRY)
    assert (report["status"], report["soft_fail"]) == ("REVIEW", MISMATCH)


def test_registry_gate_states_what_was_compared(tmp_path):
    run = _copy(tmp_path)
    gate = {"gate": "baseline.registry", "result": "NOT_APPLICABLE", "neg_ids": [], "digest": kh.digest(REGISTRY)}
    assert _gate(vr.validate_run(str(run), baseline_registry=REGISTRY), "baseline.registry") == gate
    _baseline()(run)
    assert _gate(vr.validate_run(str(run), baseline_registry=REGISTRY), "baseline.registry") == {**gate, "result": "PASS"}
    want = {**gate, "result": "NOT_EVALUATED", "digest": None}
    assert _gate(vr.validate_run(str(run)), "baseline.registry") == want
    (run / "kernels" / "kernel.plan.json").write_text("{", encoding="utf-8")
    want = {**gate, "result": "NOT_EVALUATED"}
    assert _gate(vr.validate_run(str(run), baseline_registry=REGISTRY), "baseline.registry") == want


@pytest.mark.parametrize("text", [
    None, "", "{", "[]", "{}", '{"type": "ark.baseline_registry.v2", "baselines": []}',
    '{"type": "ark.baseline_registry.v1", "baselines": [], "baselines": []}',
    json.dumps({**REGISTRY, "note": 1}), json.dumps(_registry(("", "1.0.0", OTHER_HASH))),
    json.dumps(_registry(("BASE_1", "1.0.0", "0" * 64))), json.dumps(_registry(("BASE_1", "1.0.0", OTHER_HASH + "\n"))),
])
@pytest.mark.parametrize("flags, code", [([], 1), (["--strict-exit"], 2)])
def test_an_unusable_registry_is_a_tool_error_and_leaves_no_verdict(tmp_path, text, flags, code):
    run, path, out = _copy(tmp_path), tmp_path / "registry.json", tmp_path / "out.json"
    if text is not None:
        path.write_text(text, encoding="utf-8")
    assert vr.main(["--run", str(run), "--out", str(out)]) == 0 and out.exists()  # an older ACCEPT
    assert vr.main(["--run", str(run), "--out", str(out), "--baseline-registry", str(path), *flags]) == code
    assert not out.exists()
    with pytest.raises(vr.RegistryError):
        vr.load_baseline_registry(str(path))


def test_registry_on_the_command_line(tmp_path):
    run, path, out = _copy(tmp_path), tmp_path / "registry.json", tmp_path / "out.json"
    path.write_text(json.dumps(REGISTRY), encoding="utf-8")
    args = ["--run", str(run), "--out", str(out), "--baseline-registry", str(path), "--strict-exit"]
    _baseline()(run)
    assert vr.main(args) == 0
    _baseline(metric_snapshot={"METRIC.x": 2})(run)
    assert vr.main(args) == 3
    _baseline(plan={"baseline_id": "BASE_2"}, baseline_id="BASE_2")(run)
    assert vr.main(args) == 1
    with pytest.raises(vr.RegistryError):
        vr.validate_run(str(run), baseline_registry={})
    with pytest.raises(vr.RegistryError):  # no JSON reader of ARK returns such a number; Python cannot print it
        vr.validate_run(str(run), baseline_registry={**REGISTRY, "baselines": 10**5000})


def test_review_is_reachable_and_a_policy_can_waive_a_soft_finding_only(tmp_path):
    run = _copy(tmp_path)
    _baseline(baseline_scope="")(run)
    assert vr.validate_run(str(run))["status"] == "REVIEW"
    report = vr.validate_run(str(run), policy={"waivers": SCOPE})
    assert (report["status"], report["known_issues"]) == ("ACCEPT_WITH_NOTES", SCOPE)
    with pytest.raises(vr.PolicyError):
        vr.validate_run(str(run), policy={"waivers": NOT_FOUND})


@pytest.mark.parametrize("payload, missing", [("null", True), ("{}", False), ("[]", False), ("0", False)])
def test_a_null_payload_is_a_missing_payload(payload, missing):
    kernel = json.loads('{"content_hash": "x", "version": "1.0.0", "payload": %s}' % payload)
    assert vr.check_kernel_payload(kernel) == (["NEG.KERNEL.MISSING_PAYLOAD"] if missing else [])


def test_files_the_gate_skips_are_named(tmp_path):
    run = _copy(tmp_path)
    (run / "kernels" / "kernel.plan.json.bak").write_text("{", encoding="utf-8")
    report = vr.validate_run(str(run))
    assert report["status"] == "ACCEPT" and _gate(report, "kernel.files")["ignored"] == ["kernel.plan.json.bak"]


def test_policy_failure_reports_that_no_check_ran(tmp_path):
    report = vr.policy_unreadable_report(str(tmp_path))
    _assert_consistent(report)
    assert _results(report)["kernel.files"] == "NOT_EVALUATED"
    # Same members in every report: a consumer may read gate["digest"] without asking first.
    full = vr.validate_run(str(EXAMPLE))
    assert [set(g) for g in report["gate_results"]] == [set(g) for g in full["gate_results"]]


def test_report_schema_failure_is_a_failed_gate():
    for report in (vr.validate_run(""), vr.policy_unreadable_report("")):
        assert report["status"] == "REJECT" and _results(report)["report.schema"] == "FAIL"
        _assert_consistent(report)


# ----------------------------------- policy ----------------------------------- #
def test_the_report_names_the_policy_that_was_applied(tmp_path):
    """Waivers of the producer and waivers of the caller look the same in `known_issues`."""
    run = _copy(tmp_path)
    want = {"gate": "policy", "result": "NOT_APPLICABLE", "neg_ids": [], "source": "none", "digest": None}
    assert _gate(vr.validate_run(str(run)), "policy") == want
    policy = {"waivers": ["NEG.BASELINE.INVALID_SCOPE"]}
    (run / "policy.json").write_text(json.dumps(policy, indent=4), encoding="utf-8")
    want = {**want, "result": "PASS", "source": "run", "digest": kh.digest(policy)}
    assert _gate(vr.validate_run(str(run)), "policy") == want
    want = {**want, "source": "caller", "digest": kh.digest({})}
    assert _gate(vr.validate_run(str(run), policy={}), "policy") == want
    odd = {"waivers": ["\ud800"]}  # no JSON file can hold it, a dict can
    assert _gate(vr.validate_run(str(run), policy=odd), "policy")["digest"] is None


@pytest.mark.parametrize("flags, source", [([], "run"), (["--policy", "missing.json"], "caller")])
def test_an_unusable_policy_is_a_failed_gate(tmp_path, flags, source):
    run = _copy(tmp_path)
    (run / "policy.json").write_text("{", encoding="utf-8")
    out = tmp_path / "r.json"
    assert vr.main(["--run", str(run), "--out", str(out), "--strict-exit", *flags]) == 2
    report = json.loads(out.read_text(encoding="utf-8"))
    _assert_consistent(report)
    assert _gate(report, "policy") == {
        "gate": "policy", "result": "FAIL", "neg_ids": [vr.POLICY_UNREADABLE], "source": source, "digest": None}


def test_a_stored_policy_that_is_no_file_is_not_an_absent_policy(tmp_path):
    run = _copy(tmp_path)
    (run / "policy.json").mkdir()
    with pytest.raises(vr.PolicyError, match="not a regular file"):
        vr.validate_run(str(run))


def test_reports_share_no_state(tmp_path):
    first = vr.policy_unreadable_report(str(tmp_path))
    for gate in first["gate_results"]:
        for value in gate.values():
            if isinstance(value, list):
                value.append("changed by the caller")
    assert "changed by the caller" not in json.dumps(vr.policy_unreadable_report(str(tmp_path)))


# ------------------------------- date-time form ------------------------------ #
@pytest.mark.parametrize("text", [
    "2026-12-22T10:10:10Z", "2026-12-22t10:10:10z", "2026-12-22T10:10:10.123456789-05:30", "2024-02-29T23:59:59+00:00",
])
def test_rfc_3339_date_times_pass(text):
    assert vr._check_date_time(text)


@pytest.mark.parametrize("text", [
    "20261222T101010+0000", "2026-W52-2T10:10:10+00:00", "2026-12-22 10:10:10+00:00", "2026-12-22T10:10:10 Z",
    "2026-12-22T10+00:00",
    "2026-12-22T10:10+00:00", "2026-12-22T10:10:10,5+00:00", "2026-12-22T10:10:10+00:00:30", "2026-12-22T10:10:10+0000",
    "2026-12-22T24:00:00Z",  # accepted by fromisoformat from Python 3.14 on, refused before
    "2026-02-30T10:10:10Z", "2026-12-22T10:10:10", "2026-12-22T10:10:10Z\n", "٢٠٢٦-12-22T10:10:10Z",
])
def test_other_iso_8601_forms_fail(text):
    with pytest.raises(ValueError):
        vr._check_date_time(text)


# --------------------------------- determinism -------------------------------- #
# Closed world: a module that is not listed (random, secrets, uuid, socket, torch, ...) needs a
# deliberate edit here. AGENTS.md: no random and no ML path in TOOLS/.
STDLIB = {
    "__future__", "argparse", "ast", "collections", "dataclasses", "datetime", "decimal", "fnmatch", "fractions",
    "hashlib", "json", "math", "numbers", "os", "pathlib", "re", "subprocess", "sys", "tempfile", "traceback", "typing", "venv",
}
THIRD_PARTY = {"jsonschema": {"validate_run.py"}, "scipy.optimize": {"root_finding.py"}}


def _imports(source: str) -> set:
    found = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            found |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            found.add(node.module if not node.level else ".")
        elif isinstance(node, ast.Name) and node.id in ("__import__", "eval", "exec"):
            found.add(node.id)
    return found


def test_tools_import_only_the_listed_modules():
    paths = sorted((ROOT / "TOOLS").glob("*.py"))
    assert len(paths) >= 14
    own = {p.stem for p in paths}
    bad = {
        f"{p.name}: {name}"
        for p in paths for name in _imports(p.read_text(encoding="utf-8")) - STDLIB - own
        if p.name not in THIRD_PARTY.get(name, ())
    }
    assert bad == set()


@pytest.mark.parametrize("line", ["import random", "from secrets import token_hex", "import numpy.random", "x = __import__('uuid')"])
def test_the_import_check_sees_a_forbidden_import(line):
    assert _imports(line) - STDLIB


def _ambient(source: str) -> set:
    """Reads of clock, entropy or environment that need no forbidden import."""
    names = {"now", "utcnow", "today", "urandom", "getrandom", "getenv", "environ", "getpid", "hash", "id"}
    found = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Attribute) and node.attr in names - {"hash", "id"}:
            found.add(node.attr)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ("hash", "id"):
            found.add(node.func.id)
    return found


def test_the_gate_reads_the_clock_only_for_created_utc():
    """`hash()` of a string differs per process, a clock or the environment per call."""
    decision = ("validate_run", "kernel_hash", "ark_json", "ark_semver", "severity_mapping", "contradiction_rules",
                "provenance_validate", "event_hysteresis", "ark_time", "ark_number", "calibration")
    found = {name: _ambient((ROOT / "TOOLS" / f"{name}.py").read_text(encoding="utf-8")) for name in decision}
    assert found.pop("validate_run") == {"now"}
    assert not any(found.values()), found
    source = (ROOT / "TOOLS" / "validate_run.py").read_text(encoding="utf-8")
    assert source.count("datetime.now(") == 1 and source.count("utc_now()") == 3  # def, two reports
    assert _ambient("import os\nos.urandom(1); hash('a'); os.environ['X']") == {"urandom", "hash", "environ"}
