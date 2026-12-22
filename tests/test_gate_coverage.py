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
EXAMPLE = ROOT / "examples" / "minimal_run"
FINDINGS = ("hard_fail", "soft_fail", "warnings", "known_issues")


def _results(report: dict) -> dict:
    return {g["gate"]: g["result"] for g in report["gate_results"]}


def _assert_consistent(report: dict) -> None:
    gates = report["gate_results"]
    assert [g["gate"] for g in gates] == [*vr.RUN_GATES, *vr.FOREIGN_GATES]
    for gate in gates:
        assert (gate["result"] == "FAIL") == bool(gate["neg_ids"]), gate
    found = {neg for key in FINDINGS for neg in report[key]} - {vr.POLICY_UNREADABLE}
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
    "NEG.ROOT.UNKNOWN_METHOD": _put("kernel.plan.json", payload={"root": {"METHOD": "newton"}}),
}


@pytest.mark.parametrize("neg_id", sorted(TRIGGERS))
def test_every_run_gate_finding_can_fire(tmp_path, neg_id):
    run = _copy(tmp_path)
    clean = vr.validate_run(str(run), require_content_hash=True)
    assert clean["status"] == "ACCEPT"
    _assert_consistent(clean)
    TRIGGERS[neg_id](run)
    report = vr.validate_run(str(run), require_content_hash=True)
    assert report["status"] == "REJECT" and neg_id in report["hard_fail"]
    _assert_consistent(report)


def test_the_trigger_table_is_complete():
    """A new NEG ID in validate_run needs a trigger (or a dedicated test, listed here)."""
    source = (ROOT / "TOOLS" / "validate_run.py").read_text(encoding="utf-8")
    literals = {
        node.value for node in ast.walk(ast.parse(source))
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and re.fullmatch(r"NEG\.[A-Z_.]+", node.value)
    }
    # "NEG.KERNEL.MISSING_" is the prefix of the five file IDs.
    elsewhere = {"NEG.KERNEL.MISSING_", "NEG.POLICY.UNREADABLE", "NEG.REPORT.SCHEMA_INVALID"}
    files = {f"NEG.KERNEL.MISSING_{f.split('.')[1].upper()}" for f in vr.REQUIRED_KERNEL_FILES}
    assert literals - elsewhere == set(TRIGGERS) - files
    assert elsewhere <= literals and files <= set(TRIGGERS)
    api = (ROOT / "docs" / "API.md").read_text(encoding="utf-8")
    for neg_id in ("HASH_MISMATCH", "HASH_UNVERIFIABLE"):
        assert f"NEG.KERNEL.{neg_id}" in api


def test_ids_mapped_but_emitted_by_no_tool_are_known():
    """`severity_mapping` names findings no tool here reports. Not a bug, but it must stay visible."""
    emitted = set()
    for path in (ROOT / "TOOLS").glob("*.py"):
        if path.name != "severity_mapping.py":
            emitted |= set(re.findall(r"NEG\.[A-Z]+\.[A-Z_]+", path.read_text(encoding="utf-8")))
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
    assert set(results.values()) == {"NOT_EVALUATED"}


def test_root_method_gate_distinguishes_pinned_default_and_absent(tmp_path):
    run = _copy(tmp_path)
    assert _results(vr.validate_run(str(run)))["plan.root_method"] == "PASS"
    _put("kernel.plan.json", payload={}, content_hash="x")(run)
    assert _results(vr.validate_run(str(run)))["plan.root_method"] == "NOT_APPLICABLE"
    (run / "kernels" / "kernel.plan.json").unlink()
    assert _results(vr.validate_run(str(run)))["plan.root_method"] == "NOT_EVALUATED"


def test_policy_failure_reports_that_no_check_ran(tmp_path):
    report = vr.policy_unreadable_report(str(tmp_path))
    _assert_consistent(report)
    assert _results(report)["kernel.files"] == "NOT_EVALUATED"


def test_report_schema_failure_is_a_failed_gate():
    for report in (vr.validate_run(""), vr.policy_unreadable_report("")):
        assert report["status"] == "REJECT" and _results(report)["report.schema"] == "FAIL"
        _assert_consistent(report)


# ------------------------------- date-time form ------------------------------ #
@pytest.mark.parametrize("text", [
    "2026-12-22T10:10:10Z", "2026-12-22t10:10:10z", "2026-12-22T10:10:10.123456789-05:30", "2024-02-29T23:59:59+00:00",
])
def test_rfc_3339_date_times_pass(text):
    assert vr._check_date_time(text)


@pytest.mark.parametrize("text", [
    "20261222T101010+0000", "2026-W52-2T10:10:10+00:00", "2026-12-22 10:10:10+00:00", "2026-12-22T10+00:00",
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
    "__future__", "argparse", "ast", "dataclasses", "datetime", "fnmatch", "hashlib", "json", "math", "os",
    "pathlib", "re", "subprocess", "sys", "tempfile", "traceback", "typing", "venv",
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
