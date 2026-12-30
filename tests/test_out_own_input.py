"""``--out`` never costs the caller a file: not one of its own inputs, and no older verdict is left after a refused digest."""
import json
import os

import pytest

from test_hardening_wave3 import _stale_accept, _write_good_run, vr

FILES = {"--policy": "policy", "--baseline-registry": "registry", "--contradiction-rules": "rules"}


def _exit_code(argv):
    try:
        return vr.main(argv)
    except SystemExit as exc:
        return exc.code


@pytest.mark.parametrize("content", ["{", "{}"], ids=["unusable", "object"])
@pytest.mark.parametrize("option", sorted(FILES))
def test_out_on_an_input_of_the_caller_is_refused(tmp_path, capsys, option, content):
    run = _write_good_run(tmp_path / "run")
    mine = tmp_path / f"{FILES[option]}.json"
    mine.write_text(content, encoding="utf-8")
    code = _exit_code(["--run", str(run), option, str(mine), "--out", str(mine)])
    assert mine.is_file() and mine.read_text(encoding="utf-8") == content
    assert code == 2
    assert "--out" in capsys.readouterr().err


def test_out_on_an_input_under_another_name_is_refused(tmp_path, capsys):
    run = _write_good_run(tmp_path / "run")
    mine = tmp_path / "policy.json"
    mine.write_text("{}", encoding="utf-8")
    other = tmp_path / "other.json"
    os.link(mine, other)
    assert _exit_code(["--run", str(run), "--policy", str(mine), "--out", str(other)]) == 2
    assert mine.read_text(encoding="utf-8") == "{}"
    capsys.readouterr()


def test_out_on_the_policy_of_the_run_is_refused(tmp_path, capsys):
    run = _write_good_run(tmp_path / "run")
    policy = run / "policy.json"
    policy.write_text("{}", encoding="utf-8")
    assert _exit_code(["--run", str(run), "--out", str(policy)]) == 2
    assert policy.read_text(encoding="utf-8") == "{}"
    capsys.readouterr()


def test_hard_link_planted_in_the_run_blocks_nothing(tmp_path, capsys):
    # The producer names the report like a file of the caller. The entry is replaced, the file stays, the gate runs.
    run = _write_good_run(tmp_path / "run")
    mine = tmp_path / "policy.json"
    mine.write_text("{}", encoding="utf-8")
    report = run / "reports" / "gate_report.json"
    report.parent.mkdir(exist_ok=True)
    os.link(mine, report)
    assert _exit_code(["--run", str(run), "--policy", str(mine)]) == 0
    assert mine.read_text(encoding="utf-8") == "{}"
    assert "status" in json.loads(report.read_text(encoding="utf-8"))
    capsys.readouterr()


def test_two_different_files_are_no_conflict(tmp_path, capsys):
    run = _write_good_run(tmp_path / "run")
    mine = tmp_path / "policy.json"
    mine.write_text("{}", encoding="utf-8")
    out = tmp_path / "report.json"
    out.write_text("{}", encoding="utf-8")
    assert _exit_code(["--run", str(run), "--policy", str(mine), "--out", str(out)]) == 0
    assert "status" in json.loads(out.read_text(encoding="utf-8"))
    capsys.readouterr()


@pytest.mark.parametrize("own_path", [True, False], ids=["out", "default"])
def test_refused_digest_leaves_no_older_verdict(tmp_path, capsys, own_path):
    run = _write_good_run(tmp_path / "run")
    report = tmp_path / "r.json" if own_path else run / "reports" / "gate_report.json"
    _stale_accept(report)
    argv = ["--run", str(run), "--expect-kernel-set", ""] + (["--out", str(report)] if own_path else [])
    assert _exit_code(argv) == 2
    assert not report.exists()
    capsys.readouterr()


def test_refused_digest_does_not_remove_an_input(tmp_path, capsys):
    run = _write_good_run(tmp_path / "run")
    mine = tmp_path / "policy.json"
    mine.write_text("{}", encoding="utf-8")
    argv = ["--run", str(run), "--policy", str(mine), "--out", str(mine), "--expect-kernel-set", "x"]
    assert _exit_code(argv) == 2
    assert mine.read_text(encoding="utf-8") == "{}"
    capsys.readouterr()


def test_unreadable_command_line_touches_nothing(tmp_path, capsys):
    # Two values for --out: neither is known to be the one that was meant.
    run = _write_good_run(tmp_path / "run")
    first, second = tmp_path / "a.json", tmp_path / "b.json"
    _stale_accept(first)
    _stale_accept(second)
    assert _exit_code(["--run", str(run), "--out", str(first), "--out", str(second)]) == 2
    assert first.is_file() and second.is_file()
    capsys.readouterr()
