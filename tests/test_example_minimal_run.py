"""Golden smoke test for the minimal end-to-end example (issue #17).

Runs the committed example pipeline into a temp dir and asserts the output
artifacts equal the golden `expected/` files on every field except the
wall-clock `created_utc`.
"""
from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "minimal_run"


def _load_pipeline():
    spec = importlib.util.spec_from_file_location(
        "ark_example_pipeline", ROOT / "examples" / "run_pipeline.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _read(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _normalize(doc: dict) -> dict:
    out = dict(doc)
    out["created_utc"] = "__NORMALIZED__"
    return out


def test_example_pipeline_runs_and_matches_golden(tmp_path):
    pipeline = _load_pipeline()
    result = pipeline.run_pipeline(str(EXAMPLE))

    # Positive behavior: clean minimal run accepts with no negatives.
    assert result["gate_report"]["status"] == "ACCEPT"
    assert result["gate_report"]["hard_fail"] == []
    assert result["gate_report"]["soft_fail"] == []
    assert result["prov_neg_ids"] == []

    # Golden equality (created_utc normalized).
    assert _normalize(result["gate_report"]) == _read(EXAMPLE / "expected" / "gate_report.json")
    assert _normalize(result["evidence_profile"]) == _read(
        EXAMPLE / "expected" / "evidence_profile.json"
    )


def test_example_pipeline_main_writes_artifacts(tmp_path, monkeypatch):
    pipeline = _load_pipeline()
    out_dir = tmp_path / "reports"
    monkeypatch.setattr(
        "sys.argv",
        ["run_pipeline.py", "--run", str(EXAMPLE), "--out-dir", str(out_dir)],
    )
    assert pipeline.main() == 0
    written = _read(out_dir / "gate_report.json")
    assert written["status"] == "ACCEPT"
    assert (out_dir / "evidence_profile.json").exists()


def test_example_replay_is_deterministic_modulo_timestamp(tmp_path):
    """Deterministic replay: two runs are identical except for created_utc."""
    pipeline = _load_pipeline()
    first = _normalize(pipeline.run_pipeline(str(EXAMPLE))["gate_report"])
    second = _normalize(pipeline.run_pipeline(str(EXAMPLE))["gate_report"])
    assert first == second


def test_example_negative_missing_kernel_is_rejected(tmp_path):
    """Negative behavior: removing a kernel file flips the example to REJECT."""
    broken = tmp_path / "broken_run"
    shutil.copytree(EXAMPLE, broken)
    (broken / "kernels" / "kernel.model.json").unlink()
    pipeline = _load_pipeline()
    report = pipeline.run_pipeline(str(broken))["gate_report"]
    assert report["status"] == "REJECT"
    assert "NEG.KERNEL.MISSING_MODEL" in report["hard_fail"]


def _main(pipeline, monkeypatch, run, *flags):
    monkeypatch.setattr("sys.argv", ["run_pipeline.py", "--run", str(run), *flags])
    return pipeline.main()


def _without(kind):
    def edit(run):
        path = run / "provenance" / "prov.json"
        doc = _read(path)
        doc["edges"] = [e for e in doc["edges"] if e["type"] != kind]
        path.write_text(json.dumps(doc), encoding="utf-8")
    return edit


def _no_env(run):
    (run / "kernels" / "kernel.env.json").unlink()


def _policy(**levers):
    return lambda run: (run / "policy.json").write_text(json.dumps(levers), encoding="utf-8")


NO_AGENT = "NEG.PROV.MISSING_ASSOCIATION_EDGE"
ABSENT = "NEG.PROV.KERNEL_ABSENT"  # the graph still names the kernel that is gone


@pytest.mark.parametrize("edits, status, code, neg_ids", [
    ([], "ACCEPT", 0, {"ARK-KERNEL": [], "ARK-PROV": []}),
    ([_no_env], "REJECT", 1, {"ARK-KERNEL": ["NEG.KERNEL.MISSING_ENV"], "ARK-PROV": [ABSENT]}),
    ([_without("wasAssociatedWith")], "ACCEPT_WITH_NOTES", 0, {"ARK-KERNEL": [], "ARK-PROV": [NO_AGENT]}),
    ([_no_env, _without("wasAssociatedWith")], "REJECT", 1, {"ARK-KERNEL": ["NEG.KERNEL.MISSING_ENV"], "ARK-PROV": [ABSENT, NO_AGENT]}),
    # The policy of the run counts for the provenance findings as well, also where it is stricter.
    ([_without("wasAssociatedWith"), _policy(severity_overrides={NO_AGENT: "HARD_FAIL"})], "REJECT", 1,
     {"ARK-KERNEL": [], "ARK-PROV": [NO_AGENT]}),
    ([_without("wasAssociatedWith"), _policy(severity_overrides={NO_AGENT: "SOFT_FAIL"})], "REVIEW", 3,
     {"ARK-KERNEL": [], "ARK-PROV": [NO_AGENT]}),
    ([_without("wasAssociatedWith"), _policy(waivers=[NO_AGENT])], "ACCEPT_WITH_NOTES", 0,
     {"ARK-KERNEL": [], "ARK-PROV": [NO_AGENT]}),
])
def test_the_pipeline_reports_what_its_stages_found(tmp_path, monkeypatch, capsys, edits, status, code, neg_ids):
    """It printed ACCEPT, "minimal graph is complete" and exit 0 next to the findings."""
    run = tmp_path / "run"
    shutil.copytree(EXAMPLE, run)
    for edit in edits:
        edit(run)
    assert _main(_load_pipeline(), monkeypatch, run) == code
    assert capsys.readouterr().out.startswith(f"STATUS={status} ")
    profile = _read(run / "reports" / "evidence_profile.json")
    assert profile["status"] == status
    assert {item["gate_id"]: item["neg_ids"] for item in profile["items"]} == neg_ids
    for item in profile["items"]:
        assert ("complete" in item["summary"] or "payload-valid" in item["summary"]) == (not item["neg_ids"])


@pytest.mark.parametrize("prov", [None, "{", "{}", '{"entities": [], "entities": []}'])
def test_a_missing_or_unusable_graph_is_a_reject(tmp_path, monkeypatch, capsys, prov):
    """Leaving the graph out is a finding about the run (since 1.6.0), before it was a failure of the tool (exit 2)."""
    run = tmp_path / "run"
    shutil.copytree(EXAMPLE, run)
    path = run / "provenance" / "prov.json"
    path.unlink() if prov is None else path.write_text(prov, encoding="utf-8")
    assert _main(_load_pipeline(), monkeypatch, run) == 1
    assert capsys.readouterr().out.startswith("STATUS=REJECT ")
    items = {item["gate_id"]: item for item in _read(run / "reports" / "evidence_profile.json")["items"]}
    assert (items["ARK-KERNEL"]["neg_ids"], items["ARK-PROV"]["neg_ids"]) == ([], ["NEG.PROV.UNREADABLE"])


def test_a_graph_of_another_run_is_a_reject(tmp_path, monkeypatch, capsys):
    """The pipeline printed ACCEPT and "minimal graph is complete" next to a hash that is not the kernel's."""
    run = tmp_path / "run"
    shutil.copytree(EXAMPLE, run)
    path = run / "provenance" / "prov.json"
    doc = _read(path)
    next(e for e in doc["entities"] if e["kind"] == "kernel")["hash"] = "jcs-sha256:" + "0" * 64
    path.write_text(json.dumps(doc), encoding="utf-8")
    assert _main(_load_pipeline(), monkeypatch, run) == 1
    assert "prov_neg=1" in capsys.readouterr().out


def test_without_a_kernel_the_profile_claims_nothing_about_the_graph(tmp_path):
    run = tmp_path / "run"
    shutil.copytree(EXAMPLE, run)
    for path in (run / "kernels").iterdir():
        path.unlink()
    profile = _load_pipeline().run_pipeline(str(run))["evidence_profile"]
    assert profile["status"] == "REJECT" and profile["items"][1]["summary"].startswith("not evaluated")


def test_the_profile_refers_to_what_was_read_and_written(tmp_path, monkeypatch):
    """With --out-dir it named the report in the run, which may be planted there, and always a graph."""
    run, out = tmp_path / "run", tmp_path / "out"
    shutil.copytree(EXAMPLE, run)
    (run / "reports").mkdir(exist_ok=True)
    (run / "reports" / "gate_report.json").write_text('{"status": "PLANTED"}', encoding="utf-8")

    def refs():
        items = _read(out / "evidence_profile.json")["items"]
        return [ref for item in items for ref in item["evidence_refs"]]

    pipeline = _load_pipeline()
    assert _main(pipeline, monkeypatch, run, "--out-dir", str(out)) == 0
    assert refs() == [f"{out}/gate_report.json", "provenance/prov.json"]
    assert _read(Path(refs()[0]))["status"] == "ACCEPT"
    (run / "provenance" / "prov.json").unlink()
    assert _main(pipeline, monkeypatch, run, "--out-dir", str(out)) == 1
    assert refs() == [f"{out}/gate_report.json"] * 2


def test_too_little_memory_leaves_no_older_verdict(tmp_path, monkeypatch, capsys):
    run = tmp_path / "run"
    shutil.copytree(EXAMPLE, run)
    pipeline = _load_pipeline()
    assert _main(pipeline, monkeypatch, run) == 0

    def full(*args, **kwargs):
        raise MemoryError

    monkeypatch.setattr(pipeline.vr, "validate_run", full)
    assert _main(pipeline, monkeypatch, run) == 2
    assert "MemoryError" in capsys.readouterr().err and list((run / "reports").iterdir()) == []


def test_known_issues_of_the_kernels_stay_in_the_profile(tmp_path, monkeypatch):
    run = tmp_path / "run"
    shutil.copytree(EXAMPLE, run)
    path = run / "kernels" / "kernel.plan.json"
    plan = _read(path)
    plan["payload"].update(baseline_id="B")
    pipeline = _load_pipeline()
    plan["content_hash"] = pipeline.vr.kernel_hash.content_hash(plan)
    path.write_text(json.dumps(plan), encoding="utf-8")
    baseline = {"version": "1.0.0", "payload": {
        "baseline_id": "B", "baseline_type": "none of them", "baseline_scope": "example", "baseline_version": "1.0.0",
        "metric_snapshot": {}, "selection_policy": "pinned", "created_utc": "2026-12-22T10:10:10Z"}}
    baseline["content_hash"] = pipeline.vr.kernel_hash.content_hash(baseline)
    (run / "kernels" / "kernel.baseline.json").write_text(json.dumps(baseline), encoding="utf-8")
    _policy(known_issues=["NEG.BASELINE.INVALID_TYPE"])(run)
    result = pipeline.run_pipeline(str(run))
    assert result["gate_report"]["known_issues"] == ["NEG.BASELINE.INVALID_TYPE"]
    assert "NEG.BASELINE.INVALID_TYPE" in result["evidence_profile"]["items"][0]["neg_ids"]


@pytest.mark.parametrize("policy", ["{", '{"waivers": ["NEG.PROV.UNREADABLE"]}'])
def test_a_stage_that_cannot_run_leaves_no_verdict(tmp_path, monkeypatch, capsys, policy):
    run = tmp_path / "run"
    shutil.copytree(EXAMPLE, run)
    pipeline = _load_pipeline()
    assert _main(pipeline, monkeypatch, run) == 0  # an older ACCEPT
    (run / "policy.json").write_text(policy, encoding="utf-8")
    assert _main(pipeline, monkeypatch, run) == 2
    assert "no result" in capsys.readouterr().err
    assert list((run / "reports").iterdir()) == []


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs named pipes")
def test_a_named_pipe_does_not_block_the_pipeline(tmp_path):
    run = tmp_path / "run"
    shutil.copytree(EXAMPLE, run)
    (run / "provenance" / "prov.json").unlink()
    os.mkfifo(run / "provenance" / "prov.json")
    done = subprocess.run([sys.executable, str(ROOT / "examples" / "run_pipeline.py"), "--run", str(run)], capture_output=True, timeout=60)
    assert done.returncode == 1 and b"STATUS=REJECT" in done.stdout


@pytest.mark.skipif(not os.path.exists("/dev/full"), reason="needs /dev/full")
def test_a_result_that_cannot_be_printed_is_no_verdict(tmp_path):
    run = tmp_path / "run"
    shutil.copytree(EXAMPLE, run)
    with open("/dev/full", "w") as full:
        done = subprocess.run([sys.executable, str(ROOT / "examples" / "run_pipeline.py"), "--run", str(run)], stdout=full, stderr=subprocess.PIPE, timeout=60)
    assert (done.returncode, done.stderr) == (2, b"")


def test_example_expected_files_are_valid_status(tmp_path):
    """Guard: committed golden files stay parseable + ACCEPT (no silent rot)."""
    for name in ("gate_report.json", "evidence_profile.json"):
        doc = _read(EXAMPLE / "expected" / name)
        assert doc["status"] == "ACCEPT"
        assert doc["created_utc"] == "__NORMALIZED__"


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(pytest.main([__file__, "-q"]))
