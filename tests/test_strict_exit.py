"""Opt-in exit-code semantics for the validate_run CLI (issue #37).

Default stays as before (0 whenever a report was written, 1 on a policy error or
an unwritable report), so existing callers that read only the report keep
working. ``--strict-exit`` makes the exit code carry the verdict:
0 ACCEPT/ACCEPT_WITH_NOTES, 1 REJECT, 2 tool error, 3 REVIEW. 2 is argparse's own
usage-error code, so "the tool did not run cleanly" never looks like a verdict.
"""
from __future__ import annotations

import importlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "TOOLS"))

vr = importlib.import_module("validate_run")

GOOD = {"content_hash": "sha256:x", "version": "1.0.0", "payload": {}}
NAMES = ("model", "plan", "events", "schema", "env")


def _write_run(run_dir: Path, skip=()) -> Path:
    kdir = run_dir / "kernels"
    kdir.mkdir(parents=True)
    for n in NAMES:
        if n not in skip:
            (kdir / f"kernel.{n}.json").write_text(json.dumps(GOOD), encoding="utf-8")
    return run_dir


def _main(argv) -> int:
    try:
        return vr.main(argv)
    except BaseException as exc:  # noqa: BLE001 - SystemExit/tracebacks are verdicts too
        raise AssertionError(f"CLI raised instead of reporting: {type(exc).__name__}: {exc}"[:300]) from exc


def _status(path: Path) -> str:
    return json.loads(path.read_text(encoding="utf-8"))["status"]


# ------------------------------ pure mapping ------------------------------- #
@pytest.mark.parametrize(
    "status, code",
    [("ACCEPT", 0), ("ACCEPT_WITH_NOTES", 0), ("REJECT", 1), ("REVIEW", 3)],
)
def test_strict_exit_code_by_status(status, code):
    assert vr.strict_exit_code(status) == code


def test_strict_exit_covers_every_schema_status():
    enum = vr.report_schema_validator().schema["properties"]["status"]["enum"]
    assert set(enum) == set(vr._STRICT_EXIT_BY_STATUS)


@pytest.mark.parametrize("status", ["", "accept", "PASS", None, ["REVIEW"], {"s": 1}])
def test_strict_exit_unknown_status_fails_closed(status):
    assert vr.strict_exit_code(status) == vr.EXIT_REJECT


def _exit_vectors():
    paths = sorted((ROOT / "TESTVECTORS" / "exit").glob("*.json"))
    assert paths, "no testvectors under TESTVECTORS/exit"
    return [pytest.param(json.loads(p.read_text(encoding="utf-8")), id=p.stem) for p in paths]


@pytest.mark.parametrize("vec", _exit_vectors())
def test_strict_exit_golden_vectors(vec):
    # SPECS/REPORTING_POLICY_v1.md is the contract; the vectors are its oracle.
    assert vec["inputs"]["status"] == vec["expected"]["status"]
    assert vr.strict_exit_code(vec["inputs"]["status"]) == vec["expected"]["outputs"]["strict_exit"]


def test_golden_vectors_cover_every_schema_status():
    covered = {v.values[0]["expected"]["status"] for v in _exit_vectors()}
    assert covered == set(vr._STRICT_EXIT_BY_STATUS)


def test_tool_error_code_is_distinct_from_every_verdict():
    assert vr.EXIT_TOOL_ERROR not in set(vr._STRICT_EXIT_BY_STATUS.values())


# ------------------------------ CLI, default ------------------------------- #
def test_default_reject_still_exits_zero(tmp_path):
    run = _write_run(tmp_path / "run", skip=("plan",))
    out = tmp_path / "r.json"
    assert _main(["--run", str(run), "--out", str(out)]) == 0
    assert _status(out) == "REJECT"


# ------------------------------ CLI, strict -------------------------------- #
def test_strict_accept_exits_zero(tmp_path):
    run = _write_run(tmp_path / "run")
    out = tmp_path / "r.json"
    assert _main(["--run", str(run), "--out", str(out), "--strict-exit"]) == 0
    assert _status(out) == "ACCEPT"


def test_strict_reject_exits_one(tmp_path):
    run = _write_run(tmp_path / "run", skip=("plan",))
    out = tmp_path / "r.json"
    assert _main(["--run", str(run), "--out", str(out), "--strict-exit"]) == 1
    assert _status(out) == "REJECT"


def test_strict_review_exits_three(tmp_path):
    run = _write_run(tmp_path / "run")
    baseline = {"baseline_id": "B", "baseline_version": "1", "metric_snapshot": {"METRIC.x": 1}}  # no scope
    for name, payload in (("plan", {"baseline_id": "B"}), ("baseline", baseline)):
        text = json.dumps({**GOOD, "payload": payload})
        (run / "kernels" / f"kernel.{name}.json").write_text(text, encoding="utf-8")
    out = tmp_path / "r.json"
    assert _main(["--run", str(run), "--out", str(out), "--strict-exit"]) == 3
    assert _status(out) == "REVIEW"


def test_strict_policy_error_is_tool_error_with_reject_report(tmp_path):
    run = _write_run(tmp_path / "run")
    (run / "policy.json").write_text("{not json", encoding="utf-8")
    out = tmp_path / "r.json"
    assert _main(["--run", str(run), "--out", str(out), "--strict-exit"]) == 2
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["status"] == "REJECT"
    assert report["hard_fail"] == [vr.POLICY_UNREADABLE]


def test_strict_unwritable_report_is_tool_error(tmp_path):
    run = _write_run(tmp_path / "run")
    blocker = tmp_path / "blocker"
    blocker.write_text("x", encoding="utf-8")
    out = blocker / "sub" / "r.json"
    assert _main(["--run", str(run), "--out", str(out), "--strict-exit"]) == 2


def test_usage_error_shares_the_tool_error_code(capsys):
    with pytest.raises(SystemExit) as exc:
        vr.main(["--strict-exit"])  # --run missing
    assert exc.value.code == vr.EXIT_TOOL_ERROR
    capsys.readouterr()


# ------------------------- internal failure (crash) ------------------------ #
# An uncaught exception exits 1, which under --strict-exit reads as REJECT, and
# it left an older report (possibly ACCEPT) at the output path. A crash is a
# tool error: exit 2 strict / 1 default, and no stale verdict stays on disk.
def _boom(*_a, **_k):
    raise RuntimeError("simulated internal failure")


@pytest.mark.parametrize("strict, code", [(True, 2), (False, 1)])
def test_internal_failure_is_tool_error_and_drops_stale_report(tmp_path, monkeypatch, capsys, strict, code):
    run = _write_run(tmp_path / "run")
    out = tmp_path / "r.json"
    out.write_text(json.dumps({"status": "ACCEPT", "run_id": "stale"}), encoding="utf-8")
    monkeypatch.setattr(vr, "validate_run", _boom)
    argv = ["--run", str(run), "--out", str(out)] + (["--strict-exit"] if strict else [])
    assert _main(argv) == code
    assert not out.exists()
    assert "internal error" in capsys.readouterr().err


def test_internal_failure_while_building_policy_reject_is_tool_error(tmp_path, monkeypatch, capsys):
    run = _write_run(tmp_path / "run")
    (run / "policy.json").write_text("{not json", encoding="utf-8")
    monkeypatch.setattr(vr, "policy_unreadable_report", _boom)
    assert _main(["--run", str(run), "--out", str(tmp_path / "r.json"), "--strict-exit"]) == 2
    capsys.readouterr()


# ------------------------- real process, end to end ------------------------ #
def _cli(script: Path, *args: str) -> int:
    import subprocess

    return subprocess.run(
        [sys.executable, str(script), *args], capture_output=True, text=True, timeout=60
    ).returncode


def test_process_exit_codes_end_to_end(tmp_path):
    script = ROOT / "TOOLS" / "validate_run.py"
    good = _write_run(tmp_path / "good")
    bad = _write_run(tmp_path / "bad", skip=("plan",))
    assert _cli(script, "--run", str(good), "--strict-exit") == 0
    assert _cli(script, "--run", str(bad), "--strict-exit") == 1
    assert _cli(script, "--run", str(bad)) == 0  # default unchanged
    assert _cli(script, "--strict-exit") == 2  # usage error: --run missing
    assert _cli(script, "--bogus") == 2  # usage error, default mode too


def test_process_missing_schema_is_tool_error_end_to_end(tmp_path):
    # A real internal failure: the gate_report schema is not installed next to TOOLS/.
    import shutil

    tools = tmp_path / "pkg" / "TOOLS"
    shutil.copytree(ROOT / "TOOLS", tools, ignore=shutil.ignore_patterns("__pycache__"))
    run = _write_run(tmp_path / "run")
    out = tmp_path / "r.json"
    out.write_text(json.dumps({"status": "ACCEPT", "run_id": "stale"}), encoding="utf-8")
    assert _cli(tools / "validate_run.py", "--run", str(run), "--out", str(out), "--strict-exit") == 2
    assert not out.exists()


needs_dev_full = pytest.mark.skipif(not Path("/dev/full").exists(), reason="needs /dev/full")


def _run_tool(tool, *args, unbuffered=False, **streams):
    # Set explicitly: many CI and cloud shells export PYTHONUNBUFFERED=1, which would hide the buffered case.
    env = {key: value for key, value in os.environ.items() if key != "PYTHONUNBUFFERED"}
    if unbuffered:
        env["PYTHONUNBUFFERED"] = "1"
    streams = {"stdout": subprocess.PIPE, "stderr": subprocess.PIPE, **streams}
    return subprocess.run([sys.executable, str(ROOT / "TOOLS" / tool), *map(str, args)], env=env, **streams)


@needs_dev_full
@pytest.mark.parametrize("flags, code", [([], 1), (["--strict-exit"], 2)])
@pytest.mark.parametrize("unbuffered", [False, True])
def test_a_failing_stdout_is_a_tool_error_not_a_verdict(tmp_path, flags, code, unbuffered):
    """Uncaught it was exit 1 (= REJECT) or, buffered, 120 on interpreter exit."""
    run = _write_run(tmp_path / "run")
    with open("/dev/full", "w") as full:
        done = _run_tool("validate_run.py", "--run", run, *flags, unbuffered=unbuffered, stdout=full)
        both = _run_tool("validate_run.py", "--run", run, *flags, unbuffered=unbuffered, stdout=full, stderr=full)
    assert done.returncode == both.returncode == code and b"cannot write to stdout" in done.stderr


@needs_dev_full
@pytest.mark.parametrize("skip, flags, code", [((), [], 0), ((), ["--strict-exit"], 0), (("plan",), ["--strict-exit"], 1)])
@pytest.mark.parametrize("unbuffered", [False, True])
def test_a_failing_stderr_does_not_change_the_exit_code(tmp_path, skip, flags, code, unbuffered):
    run = _write_run(tmp_path / "run", skip=skip)  # its hashes are of an undefined scheme: a note on stderr
    assert b"not verified" in _run_tool("validate_run.py", "--run", run, *flags).stderr
    with open("/dev/full", "w") as full:
        done = _run_tool("validate_run.py", "--run", run, *flags, unbuffered=unbuffered, stderr=full)
    assert done.returncode == code


@pytest.mark.skipif(os.name != "posix", reason="closes a file descriptor in the child")
def test_a_closed_stderr_does_not_spill_into_stdout(tmp_path):
    run = _write_run(tmp_path / "run")
    done = _run_tool("validate_run.py", "--run", run, preexec_fn=lambda: os.close(2), stderr=None)
    assert done.returncode == 0 and len(done.stdout.splitlines()) == 1


@needs_dev_full
@pytest.mark.parametrize("flags", [[], ["--check"], ["--set"]])
@pytest.mark.parametrize("unbuffered", [False, True])
def test_kernel_hash_reports_a_failing_stdout_as_a_usage_class_error(flags, unbuffered):
    kernels = ROOT / "examples" / "minimal_run" / "kernels"
    path = kernels if flags == ["--set"] else kernels / "kernel.env.json"
    with open("/dev/full", "w") as full:
        assert _run_tool("kernel_hash.py", *flags, path, unbuffered=unbuffered, stdout=full).returncode == 2


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="needs file names that are not UTF-8")
@pytest.mark.parametrize("encoding, want", [("utf-8:surrogateescape", b"run\xff"), ("utf-8:strict", b"run\\udcff")])
def test_the_printed_path_is_the_real_one_where_stdout_can_carry_it(tmp_path, monkeypatch, encoding, want):
    run = _write_run(tmp_path / "run")
    os.rename(run, os.fsencode(tmp_path) + b"/run\xff")
    monkeypatch.setenv("PYTHONIOENCODING", encoding)
    done = subprocess.run([sys.executable, str(ROOT / "TOOLS" / "validate_run.py"), "--run",
                           os.fsencode(tmp_path) + b"/run\xff"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    assert done.returncode == 0 and done.stdout.startswith(os.fsencode(tmp_path) + b"/" + want + b"/")


def test_an_empty_policy_option_does_not_fall_back_to_the_policy_of_the_run(tmp_path):
    run = _write_run(tmp_path / "run")
    out = tmp_path / "r.json"
    assert _main(["--run", str(run), "--out", str(out), "--strict-exit", "--policy", ""]) == 2
    assert json.loads(out.read_text(encoding="utf-8"))["hard_fail"] == [vr.POLICY_UNREADABLE]
