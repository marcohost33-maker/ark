"""The run gate ties the provenance graph to the kernels it judged (PROVENANCE_MINIMAL_v1, "Provenance of a run").

A graph that is complete in itself may belong to another run: it was accepted next to kernels it does not name.
"""
from __future__ import annotations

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
pv = importlib.import_module("provenance_validate")
rf = importlib.import_module("root_finding")
EXAMPLE = ROOT / "examples" / "minimal_run"
FINDINGS = ("hard_fail", "soft_fail", "warnings", "known_issues")
UNREADABLE, MISMATCH, NOT_COVERED, ABSENT = (
    f"NEG.PROV.{c}" for c in ("UNREADABLE", "KERNEL_HASH_MISMATCH", "KERNEL_NOT_COVERED", "KERNEL_ABSENT"))
WRONG = f"{kh.SCHEME}:{'0' * 64}"
PLAN = "kernels/kernel.plan.json"


def _run(tmp_path: Path) -> Path:
    run = tmp_path / "run"
    shutil.copytree(EXAMPLE / "kernels", run / "kernels")
    shutil.copytree(EXAMPLE / "provenance", run / "provenance")
    return run


def _graph(run: Path) -> dict:
    return json.loads((run / "provenance" / "prov.json").read_text(encoding="utf-8"))


def _write(run: Path, graph) -> None:
    text = graph if isinstance(graph, str) else json.dumps(graph)
    (run / "provenance" / "prov.json").write_text(text, encoding="utf-8")


def _entity(graph: dict, ref: str = PLAN) -> dict:
    return next(e for e in graph["entities"] if e.get("location_ref") == ref)


def _gate(report):
    return next(g for g in report["gate_results"] if g["gate"] == "provenance")


def _outcome(run: Path, **kwargs):
    """``(status, gate)`` of a report that is consistent."""
    report = vr.validate_run(str(run), require_provenance=True, **kwargs)
    gate = _gate(report)
    listed = [n for key in FINDINGS for n in report[key]]
    assert sorted(listed) == sorted({n for g in report["gate_results"] for n in g["neg_ids"]})
    assert (gate["result"] == "FAIL") == bool(gate["neg_ids"])
    assert str(run) not in json.dumps(report, allow_nan=False)
    return report["status"], gate


@pytest.mark.parametrize("path", sorted((ROOT / "TESTVECTORS" / "run_provenance").glob("*.json")), ids=lambda p: p.stem)
def test_run_provenance_vectors(tmp_path, path):
    vector = json.loads(path.read_text(encoding="utf-8"))
    run, inputs = _run(tmp_path), vector["inputs"]
    if inputs["prov"] is None:
        shutil.rmtree(run / "provenance")
    else:
        _write(run, inputs["prov"])
    status, gate = _outcome(run)
    assert (status, gate["neg_ids"]) == (vector["expected"]["status"], vector["expected"]["neg_ids"])


def _cli(run: Path, out: Path, *flags):
    done = subprocess.run([sys.executable, str(ROOT / "TOOLS" / "validate_run.py"), "--run", str(run), "--out", str(out), *flags],
                          capture_output=True, timeout=60)
    return done.returncode, json.loads(out.read_text(encoding="utf-8"))


# ----------------------------------- without the flag ----------------------------------- #
@pytest.mark.parametrize("break_it", [
    lambda run: shutil.rmtree(run / "provenance"), lambda run: _write(run, "{"), lambda run: None])
def test_without_the_requirement_the_graph_is_not_looked_at(tmp_path, break_it):
    run = _run(tmp_path)
    break_it(run)
    report = vr.validate_run(str(run))
    assert report["status"] == "ACCEPT"
    assert _gate(report) == {"gate": "provenance", "result": "NOT_EVALUATED", "neg_ids": []}


# ----------------------------------- the usable graph ----------------------------------- #
def test_the_report_names_what_was_compared(tmp_path):
    run = _run(tmp_path)
    graph = _graph(run)
    graph["entities"][-1]["hash"] = "sha256:" + "1" * 64  # reports/gate_report.json
    _write(run, graph)
    status, gate = _outcome(run)
    assert status == "ACCEPT"
    assert gate == {"gate": "provenance", "result": "PASS", "neg_ids": [], "digest": kh.digest(graph), "reason": None,
                    "verified": sorted(vr.REQUIRED_KERNEL_FILES), "mismatched": [], "not_covered": [], "absent": [],
                    "unchecked": ["entity:gate_report"]}


def _rename(old, new):
    def edit(run):
        os.rename(run / old, run / "tmp")
        os.rename(run / "tmp", run / new)
    return edit


def _replace_by_directory(run):
    (run / "provenance" / "prov.json").unlink()
    (run / "provenance" / "prov.json").mkdir()


@pytest.mark.parametrize("edit, reason", [
    (lambda run: shutil.rmtree(run / "provenance"), "is not stored under exactly this name"),
    (lambda run: (run / "provenance" / "prov.json").unlink(), "is not stored under exactly this name"),
    # A file system that ignores case would open both: the verdict must not depend on it.
    (_rename("provenance", "Provenance"), "is not stored under exactly this name"),
    (_rename("provenance/prov.json", "provenance/PROV.json"), "is not stored under exactly this name"),
    (_replace_by_directory, "not a readable, non-empty regular file"),
    (lambda run: _write(run, ""), "not a readable, non-empty regular file"),
    (lambda run: _write(run, "{"), "not readable as I-JSON"),
    (lambda run: _write(run, '{"entities": [], "entities": [], "activities": [], "agents": [], "edges": []}'), "not readable as I-JSON"),
    (lambda run: _write(run, "[" * 100000), "not readable as I-JSON"),
    (lambda run: _write(run, "null"), "not a prov_min document: type at $"),
    (lambda run: _write(run, "{}"), "not a prov_min document: required at $"),
    (lambda run: _write(run, {**_graph(run), "secret text": 1}), "not a prov_min document: additionalProperties at $"),
    (lambda run: _write(run, {**_graph(run), "edges": [{"type": "secret text", "src": "a", "dst": "b"}]}),
     "not a prov_min document: enum at $.edges[0].type"),
])
def test_an_unusable_graph_is_a_reject_with_a_reason(tmp_path, edit, reason):
    run = _run(tmp_path)
    edit(run)
    status, gate = _outcome(run)
    assert (status, gate["neg_ids"], gate["digest"], gate["verified"]) == ("REJECT", [UNREADABLE], None, [])
    assert reason in gate["reason"] and "secret" not in gate["reason"]


@pytest.mark.parametrize("stored", ["Provenance", "PROV.json"])
def test_the_stored_spelling_counts_where_the_system_ignores_case(tmp_path, monkeypatch, stored):
    """On such a system the file opens under any spelling; only the listing shows the stored one."""
    run, listdir = _run(tmp_path), os.listdir
    monkeypatch.setattr(vr.os, "listdir", lambda path: [
        stored if name.casefold() == stored.casefold() else name for name in listdir(path)])
    assert _outcome(run)[1]["neg_ids"] == [UNREADABLE]


def test_a_graph_over_the_limit_is_not_read(tmp_path, monkeypatch):
    """A sparse file of terabytes costs the producer nothing and took the memory of the caller."""
    run = _run(tmp_path)
    size = (run / "provenance" / "prov.json").stat().st_size
    monkeypatch.setattr(vr, "MAX_PROVENANCE_BYTES", size)
    assert _outcome(run)[0] == "ACCEPT"
    monkeypatch.setattr(vr, "MAX_PROVENANCE_BYTES", size - 1)
    status, gate = _outcome(run)
    assert (status, gate["neg_ids"], gate["reason"]) == ("REJECT", [UNREADABLE], f"larger than {size - 1} bytes")


def test_a_graph_that_may_not_be_read_is_a_finding(tmp_path, monkeypatch):
    run, read = _run(tmp_path), vr.read_json

    def refuse(path):
        if path.endswith("prov.json"):
            raise PermissionError(13, "denied", path)
        return read(path)

    monkeypatch.setattr(vr, "read_json", refuse)
    status, gate = _outcome(run)
    assert (status, gate["reason"]) == ("REJECT", "not readable as I-JSON: PermissionError")


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs named pipes")
def test_a_named_pipe_does_not_block_the_gate(tmp_path):
    run = _run(tmp_path)
    (run / "provenance" / "prov.json").unlink()
    os.mkfifo(run / "provenance" / "prov.json")
    code, report = _cli(run, tmp_path / "report.json", "--require-provenance", "--strict-exit")
    assert (code, report["hard_fail"]) == (1, [UNREADABLE])


# --------------------------------------- coverage --------------------------------------- #
@pytest.mark.parametrize("ref", [
    "./kernels/kernel.plan.json", "kernels\\kernel.plan.json", "kernels//kernel.plan.json", "kernels/Kernel.plan.json",
    "/kernels/kernel.plan.json", "kernel.plan.json", "kernels/kernel.plan.json ", None])
def test_only_the_exact_reference_names_a_kernel(tmp_path, ref):
    run = _run(tmp_path)
    graph = _graph(run)
    entity = _entity(graph)
    entity["location_ref"] = ref
    _write(run, graph)
    status, gate = _outcome(run)
    assert (status, gate["neg_ids"], gate["not_covered"]) == ("REJECT", [NOT_COVERED], ["kernel.plan.json"])
    assert gate["unchecked"] == [entity["id"]]


@pytest.mark.parametrize("edit", [
    lambda e: e.pop("hash"), lambda e: e.update(hash=None), lambda e: e.update(hash=""),
    lambda e: e.update(hash=e["hash"].replace("jcs-sha256", "sha256")), lambda e: e.update(hash="0" * 64)])
def test_a_hash_that_cannot_be_compared_covers_nothing(tmp_path, edit):
    run = _run(tmp_path)
    graph = _graph(run)
    edit(_entity(graph))
    _write(run, graph)
    status, gate = _outcome(run)
    assert (status, gate["neg_ids"], gate["not_covered"]) == ("REJECT", [NOT_COVERED], ["kernel.plan.json"])
    assert "kernel.plan.json" not in gate["verified"]


NEAR_MISSES = ["JCS-SHA256:" + "0" * 64, "jcs-sha256:" + "F" * 64, WRONG[:-1], WRONG + "0", " " + WRONG, WRONG + "\n", "jcs-sha256"]


@pytest.mark.parametrize("kind", ["kernel", "dataset"])
@pytest.mark.parametrize("position, stated", [(0, WRONG), *((99, h) for h in (WRONG, *NEAR_MISSES))])
def test_one_wrong_entity_is_enough(tmp_path, position, stated, kind):
    """Also a near miss: next to a correct entity it was only ``unchecked``, and the gate said PASS."""
    run = _run(tmp_path)
    graph = _graph(run)
    graph["entities"].insert(position, {**_entity(graph), "id": "entity:other", "kind": kind, "hash": stated})
    graph["edges"].append({"type": "wasGeneratedBy", "src": "entity:other", "dst": "activity:plan_run"})
    _write(run, graph)
    status, gate = _outcome(run)
    assert (status, gate["neg_ids"], gate["unchecked"]) == ("REJECT", [MISMATCH], [])
    assert gate["mismatched"] == ["kernel.plan.json"] and "kernel.plan.json" not in gate["verified"]


@pytest.mark.parametrize("stated", [lambda h: h.upper(), lambda h: h + "\n", lambda h: " " + h])
def test_the_right_digest_in_a_wrong_form_is_wrong(tmp_path, stated):
    """As for the ``content_hash`` in the kernel itself (KERNEL_CONTENT_HASH_v1, section 2)."""
    run = _run(tmp_path)
    graph = _graph(run)
    _entity(graph)["hash"] = stated(_entity(graph)["hash"])
    _write(run, graph)
    assert _outcome(run)[1]["neg_ids"] == [MISMATCH]


def test_another_scheme_next_to_a_correct_entity_stays_visible(tmp_path):
    run = _run(tmp_path)
    graph = _graph(run)
    graph["entities"].append({**_entity(graph), "id": "entity:other", "hash": "sha256:" + "1" * 64})
    graph["edges"].append({"type": "wasGeneratedBy", "src": "entity:other", "dst": "activity:plan_run"})
    _write(run, graph)
    status, gate = _outcome(run)
    assert (status, gate["unchecked"], len(gate["verified"])) == ("ACCEPT", ["entity:other"], 5)


def test_names_that_a_report_cannot_hold_are_escaped(tmp_path):
    """Noncharacters are legal in a file name and not in I-JSON. The file system need not store them."""
    name, wrong = "kernel.\ufdd0.json", "kernel.\ufdd1.json"
    (_run(tmp_path) / "provenance" / "prov.json").write_text(json.dumps({
        "entities": [{"id": "e", "kind": "kernel", "location_ref": "kernels/kernel.a.json", "hash": WRONG}],
        "activities": [], "agents": [], "edges": []}), encoding="utf-8")
    gate = vr.check_provenance(str(tmp_path / "run"), {name: WRONG, wrong: None, "kernel.a.json": WRONG})[1]
    assert gate["not_covered"] == ["kernel.\\ufdd0.json", "kernel.\\ufdd1.json"]


def test_a_changed_kernel_is_found_although_its_own_hash_is_right(tmp_path):
    """The kernel states the hash of its new content, so only the graph still speaks about the old one."""
    run = _run(tmp_path)
    path = run / "kernels" / "kernel.plan.json"
    kernel = json.loads(path.read_text(encoding="utf-8"))
    kernel["payload"]["note"] = "changed later"
    kernel["content_hash"] = kh.content_hash(kernel)
    path.write_text(json.dumps(kernel), encoding="utf-8")
    assert vr.validate_run(str(run))["status"] == "ACCEPT"
    status, gate = _outcome(run)
    assert (status, gate["neg_ids"], gate["mismatched"]) == ("REJECT", [MISMATCH], ["kernel.plan.json"])


def test_the_recomputed_hash_counts_not_the_stated_one(tmp_path):
    run = _run(tmp_path)
    path = run / "kernels" / "kernel.plan.json"
    kernel = json.loads(path.read_text(encoding="utf-8"))
    kernel["content_hash"] = WRONG
    path.write_text(json.dumps(kernel), encoding="utf-8")
    graph = _graph(run)
    _entity(graph)["hash"] = WRONG  # agrees with the kernel, and both are wrong
    _write(run, graph)
    status, gate = _outcome(run)
    assert (status, gate["neg_ids"]) == ("REJECT", [MISMATCH])


@pytest.mark.parametrize("name", ["kernel.metrics.json", "kernel.extra.json"])
def test_optional_and_additional_kernels_need_an_entity_too(tmp_path, name):
    run = _run(tmp_path)
    kernel = {"version": "1.0.0", "payload": {"metric_snapshot": {}}}
    kernel["content_hash"] = kh.content_hash(kernel)
    (run / "kernels" / name).write_text(json.dumps(kernel), encoding="utf-8")
    status, gate = _outcome(run)
    assert (status, gate["neg_ids"], gate["not_covered"]) == ("REJECT", [NOT_COVERED], [name])
    graph = _graph(run)
    graph["entities"].append({"id": "entity:more", "kind": "kernel", "hash": kernel["content_hash"], "location_ref": f"kernels/{name}"})
    graph["edges"].append({"type": "wasGeneratedBy", "src": "entity:more", "dst": "activity:plan_run"})
    _write(run, graph)
    status, gate = _outcome(run)
    assert gate["neg_ids"] == [] and name in gate["verified"]


@pytest.mark.parametrize("stated", [WRONG, None, "sha256:1"])
def test_a_kernel_of_the_graph_that_the_run_lacks_is_a_finding(tmp_path, stated):
    """An optional kernel that was removed after the graph was written showed nowhere."""
    run = _run(tmp_path)
    graph = _graph(run)
    graph["entities"].append({"id": "entity:gone", "kind": "kernel", "hash": stated, "location_ref": "kernels/kernel.baseline.json"})
    graph["edges"].append({"type": "wasGeneratedBy", "src": "entity:gone", "dst": "activity:plan_run"})
    _write(run, graph)
    status, gate = _outcome(run)
    assert (status, gate["neg_ids"], gate["absent"]) == ("REJECT", [ABSENT], ["kernel.baseline.json"])
    assert gate["unchecked"] == [] and len(gate["verified"]) == 5


@pytest.mark.parametrize("ref", [
    None, "", "kernels", "kernels/", "kernels/notes.json", "kernels/kernel.x.txt", "kernels/old/kernel.x.json", "kernels/kernel.x/y.json",
    "other/kernel.x.json",
    "kernels/Kernel.x.json", "kernel.x.json"])
def test_what_the_gate_would_not_read_as_a_kernel_is_not_missed(tmp_path, ref):
    run = _run(tmp_path)
    graph = _graph(run)
    graph["entities"].append({"id": "entity:other", "kind": "file", "hash": "sha256:1", "location_ref": ref})
    graph["edges"].append({"type": "wasGeneratedBy", "src": "entity:other", "dst": "activity:plan_run"})
    _write(run, graph)
    status, gate = _outcome(run)
    assert (status, gate["absent"], gate["unchecked"]) == ("ACCEPT", [], ["entity:other"])


@pytest.mark.parametrize("stated, neg_id", [(WRONG, MISMATCH), (None, NOT_COVERED)])
def test_a_kernel_without_a_computable_hash_is_never_verified(tmp_path, stated, neg_id):
    run = _run(tmp_path)
    (run / "kernels" / "kernel.plan.json").write_text("{", encoding="utf-8")
    graph = _graph(run)
    _entity(graph)["hash"] = stated
    _write(run, graph)
    status, gate = _outcome(run)
    assert (status, gate["neg_ids"]) == ("REJECT", [neg_id]) and "kernel.plan.json" not in gate["verified"]


def test_without_a_kernel_nothing_was_evaluated(tmp_path):
    run = _run(tmp_path)
    shutil.rmtree(run / "kernels")
    (run / "kernels").mkdir()
    report = vr.validate_run(str(run), require_provenance=True)
    assert report["status"] == "REJECT"
    assert _gate(report) == {"gate": "provenance", "result": "NOT_EVALUATED", "neg_ids": []}


# ---------------------------------------- policy ---------------------------------------- #
@pytest.mark.parametrize("neg_id", [UNREADABLE, MISMATCH, NOT_COVERED, ABSENT])
@pytest.mark.parametrize("lever", ["waivers", "known_issues", "severity_overrides"])
def test_no_policy_softens_these_ids(tmp_path, neg_id, lever):
    """Neither the caller's nor, above all, the one that the producer puts next to the graph."""
    policy = {lever: {neg_id: "WARNING"} if lever == "severity_overrides" else [neg_id]}
    with pytest.raises(vr.PolicyError):
        vr.validate_run(str(_run(tmp_path)), policy=policy, require_provenance=True)
    run = tmp_path / "run"
    (run / "policy.json").write_text(json.dumps(policy), encoding="utf-8")
    code, report = _cli(run, tmp_path / "report.json", "--require-provenance", "--strict-exit")
    assert (code, report["status"]) == (2, "REJECT")  # a policy that cannot be used, never an ACCEPT


@pytest.mark.parametrize("policy, status", [
    (None, "ACCEPT_WITH_NOTES"), ({"severity_overrides": {"NEG.PROV.MISSING_ASSOCIATION_EDGE": "HARD_FAIL"}}, "REJECT")])
def test_a_fault_of_the_graph_is_a_note_unless_the_caller_raises_it(tmp_path, policy, status):
    run = _run(tmp_path)
    graph = _graph(run)
    graph["edges"] = [e for e in graph["edges"] if e["dst"] != "agent:producer"]
    _write(run, graph)
    got, gate = _outcome(run, policy=policy)
    assert (got, gate["result"], gate["neg_ids"]) == (status, "FAIL", ["NEG.PROV.MISSING_ASSOCIATION_EDGE"])
    assert len(gate["verified"]) == 5  # the kernels are covered all the same


# ------------------------------------- the producer ------------------------------------- #
def _entities(*directories):
    return subprocess.run([sys.executable, str(ROOT / "TOOLS" / "kernel_hash.py"), "--entities", *map(str, directories)],
                          capture_output=True, text=True, timeout=60)


def test_the_printed_entities_cover_the_run(tmp_path):
    run = _run(tmp_path)
    kernel = {"version": "1.0.0", "payload": {"metric_snapshot": {}}, "content_hash": "none"}
    (run / "kernels" / "kernel.metrics.json").write_text(json.dumps(kernel), encoding="utf-8")
    done = _entities(run / "kernels")
    assert done.returncode == 0, done.stderr
    graph = _graph(run)
    entities = json.loads(done.stdout)
    graph["entities"] = entities
    graph["edges"] = [{"type": "wasGeneratedBy", "src": e["id"], "dst": "activity:plan_run"} for e in entities]
    graph["edges"] += [{"type": "wasAssociatedWith", "src": "activity:plan_run", "dst": "agent:producer"},
                       {"type": "wasAssociatedWith", "src": "activity:validate_run", "dst": "agent:ark"}]
    _write(run, graph)
    status, gate = _outcome(run)
    assert (status, gate["result"], len(gate["verified"])) == ("ACCEPT", "PASS", 6)


def test_the_example_states_what_the_tool_prints():
    stated = {e["id"]: e for e in json.loads((EXAMPLE / "provenance" / "prov.json").read_text(encoding="utf-8"))["entities"]}
    assert all(stated[e["id"]] == e for e in kh.directory_entities(str(EXAMPLE / "kernels")))


def test_entities_are_never_an_empty_or_a_mixed_list(tmp_path):
    (tmp_path / "empty").mkdir()
    done = _entities(tmp_path / "empty")
    assert (done.returncode, done.stdout) == (2, "")
    assert _entities(EXAMPLE / "kernels", EXAMPLE / "kernels").returncode == 2


# ------------------------------------------ CLI ------------------------------------------ #
@pytest.mark.parametrize("flags, code, status", [
    (["--strict-exit"], 0, "ACCEPT"), (["--strict-exit", "--require-provenance"], 1, "REJECT"), (["--require-provenance"], 0, "REJECT")])
def test_cli(tmp_path, flags, code, status):
    run = _run(tmp_path)
    graph = _graph(run)
    _entity(graph)["hash"] = WRONG
    _write(run, graph)
    got, report = _cli(run, tmp_path / "report.json", *flags)
    assert (got, report["status"]) == (code, status)


# --------------------------------- found on the way --------------------------------- #
@pytest.mark.parametrize("doc", [None, [], "x", 5, {}, {"edges": None}, {"edges": 5}, {"edges": "xy"}])
def test_a_document_that_is_no_graph_has_findings_not_a_traceback(doc):
    """It raised AttributeError or TypeError. Without ``--require-provenance`` nothing checks the schema before."""
    assert "NEG.PROV.MISSING_CORE_NODE" in pv.validate_prov_min(doc)


@pytest.mark.parametrize("method", sorted(vr.ROOT_ALLOWED_METHODS))
def test_every_root_method_returns_a_plain_float(method):
    """toms748 returned a NumPy scalar: ``repr`` and type of the result depended on the method."""
    result = rf.find_root_bracketed(lambda x: x * x - 2, (0.0, 2.0), method=method)
    assert type(result.root) is float and abs(result.root - 2 ** 0.5) < 1e-7
