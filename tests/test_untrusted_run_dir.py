"""The producer of a run wrote its directory: no entry in it may hang the gate or steer its writes.

Links are CWE-59. The accept control is the same run without the planted entry.
"""
from __future__ import annotations

import json
import os
import random
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "TOOLS"))
import validate_run as vr  # noqa: E402

needs_fifo = pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs named pipes")


@pytest.fixture
def run(tmp_path):
    shutil.copytree(ROOT / "examples" / "minimal_run" / "kernels", tmp_path / "run" / "kernels")
    assert vr.main(["--run", str(tmp_path / "run"), "--strict-exit"]) == 0  # accept control
    return tmp_path / "run"


def _link(link: Path, target: Path) -> None:
    try:
        link.symlink_to(target, target_is_directory=target.is_dir())
    except OSError:
        pytest.skip("this account may not create symbolic links")


def _tool(tool: str, *args) -> int:
    """A process with a time limit: the failure these tests are about is one that never returns."""
    return subprocess.run([sys.executable, str(ROOT / "TOOLS" / tool), *map(str, args)], timeout=60,
                          stdin=subprocess.DEVNULL, capture_output=True).returncode


def _status(path: Path) -> str:
    return json.loads(path.read_text(encoding="utf-8"))["status"]


@needs_fifo
def test_a_named_pipe_among_the_kernels_is_unreadable(run):
    os.mkfifo(run / "kernels" / "kernel.x.json")
    assert _tool("validate_run.py", "--run", run, "--strict-exit") == 1
    report = json.loads((run / "reports" / "gate_report.json").read_text(encoding="utf-8"))
    assert "NEG.KERNEL.UNREADABLE" in report["hard_fail"]
    assert _tool("kernel_hash.py", "--set", run / "kernels") == 2


@needs_fifo
def test_a_named_pipe_as_policy_is_an_unreadable_policy(run):
    os.mkfifo(run / "policy.json")
    assert _tool("validate_run.py", "--run", run, "--strict-exit") == 2


@needs_fifo
def test_a_named_pipe_in_place_of_the_report_is_replaced(run):
    report = run / "reports" / "gate_report.json"
    report.unlink()
    os.mkfifo(report)
    assert _tool("validate_run.py", "--run", run, "--strict-exit") == 0
    assert _status(report) == "ACCEPT"


@pytest.mark.parametrize("explicit", [False, True])
@pytest.mark.parametrize("hard", [False, True])
def test_a_link_in_place_of_the_report_is_replaced_not_followed(run, tmp_path, explicit, hard):
    victim = tmp_path / "victim.txt"
    victim.write_text("precious", encoding="utf-8")
    report = run / "reports" / "gate_report.json"
    report.unlink()
    report.hardlink_to(victim) if hard else _link(report, victim)
    assert vr.main(["--run", str(run), "--strict-exit", *(["--out", str(report)] if explicit else [])]) == 0
    assert victim.read_text(encoding="utf-8") == "precious"
    assert not report.is_symlink() and _status(report) == "ACCEPT"
    assert sorted(p.name for p in report.parent.iterdir()) == ["gate_report.json"]  # nothing left over


@pytest.mark.parametrize("broken", [False, True])
def test_a_linked_reports_directory_is_a_tool_error_and_untouched(run, tmp_path, monkeypatch, broken):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "gate_report.json").write_text("precious", encoding="utf-8")
    shutil.rmtree(run / "reports")
    _link(run / "reports", elsewhere)
    if broken:  # the clean-up after an internal failure must not follow the link either
        monkeypatch.setattr(vr, "validate_run", lambda *a, **k: 1 / 0)
    assert vr.main(["--run", str(run), "--strict-exit"]) == 2
    assert (elsewhere / "gate_report.json").read_text(encoding="utf-8") == "precious"


def test_a_run_reached_through_a_link_of_the_caller_still_works(run, tmp_path):
    _link(tmp_path / "alias", run)
    assert vr.main(["--run", str(tmp_path / "alias"), "--strict-exit"]) == 0
    assert vr.main(["--run", str(tmp_path / "alias"), "--out", str(run / "reports" / "x.json"), "--strict-exit"]) == 0


def test_outside_the_run_a_link_is_the_choice_of_the_caller(run, tmp_path):
    target, link = tmp_path / "target.json", tmp_path / "link.json"
    target.write_text("{}", encoding="utf-8")
    _link(link, target)
    assert vr.main(["--run", str(run), "--out", str(link), "--strict-exit"]) == 0
    assert link.is_symlink() and _status(target) == "ACCEPT"


@pytest.mark.skipif(not Path("/dev/full").exists(), reason="needs /dev/full")
def test_a_failed_write_deletes_only_a_report(run, tmp_path):
    """`--out /dev/full` as root removed the device. Never pass the device itself here."""
    _link(tmp_path / "device", Path("/dev/full"))
    assert vr.main(["--run", str(run), "--out", str(tmp_path / "device"), "--strict-exit"]) == 2
    assert (tmp_path / "device").is_symlink()


@pytest.mark.parametrize("kind, kept", [("pipe", True), ("link", True), ("file", False)])
def test_the_clean_up_deletes_only_a_regular_file(run, tmp_path, monkeypatch, kind, kept):
    """A pipe stands for a device: same branch, nothing lost if the check is missing."""
    out = tmp_path / "out"
    if kind == "pipe":
        if not hasattr(os, "mkfifo"):
            pytest.skip("needs named pipes")
        os.mkfifo(out)
    elif kind == "link":
        (tmp_path / "older.json").write_text("{}", encoding="utf-8")
        _link(out, tmp_path / "older.json")
    else:
        out.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(vr, "validate_run", lambda *a, **k: 1 / 0)
    assert vr.main(["--run", str(run), "--out", str(out), "--strict-exit"]) == 2
    assert os.path.lexists(out) is kept
    assert (tmp_path / "older.json").exists() is (kind == "link")  # nor what the link leads to


def test_the_clean_up_removes_a_planted_link_but_not_its_target(run, tmp_path, monkeypatch):
    """Otherwise the producer leaves a finished ACCEPT to be read after the tool failed."""
    report, accept = run / "reports" / "gate_report.json", tmp_path / "accept.json"
    report.rename(accept)
    _link(report, accept)
    monkeypatch.setattr(vr, "validate_run", lambda *a, **k: 1 / 0)
    assert vr.main(["--run", str(run), "--strict-exit"]) == 2
    assert not os.path.lexists(report) and _status(accept) == "ACCEPT"


def test_the_run_directory_itself_is_no_report_path(run):
    assert vr.main(["--run", str(run), "--out", str(run), "--strict-exit"]) == 2
    assert (run / "kernels").is_dir()


@pytest.mark.parametrize("run_dir, out, inside", [
    ("r", "r/reports/x.json", True), ("r", "r/../x.json", False), ("r", "r/./../x.json", False), ("r", "r2/x.json", False), ("r", "r", False),
    ("", "reports/x.json", True), (".", "x.json", True), ("r/", "r//./x.json", True), ("r2/../r", "r/x.json", True),
])
def test_what_counts_as_inside_the_run(tmp_path, monkeypatch, run_dir, out, inside):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "r").mkdir()
    (tmp_path / "r2").mkdir()
    assert vr._report_path(run_dir, out)[1] is inside


@pytest.mark.parametrize("spelling", ["alias-out", "alias-run", "alias-of-reports"])
def test_another_spelling_of_the_run_changes_nothing(run, tmp_path, spelling):
    """The run is recognised by file identity; `$PWD` and `getcwd` may already disagree."""
    victim = tmp_path / "victim.txt"
    victim.write_text("precious", encoding="utf-8")
    report = run / "reports" / "gate_report.json"
    report.unlink()
    _link(report, victim)
    _link(tmp_path / "alias", tmp_path)
    _link(tmp_path / "latest", run / "reports")
    alias = tmp_path / "alias" / "run"
    args = {"alias-out": (run, alias / "reports" / "gate_report.json"), "alias-run": (alias, report),
            "alias-of-reports": (run, tmp_path / "latest" / "gate_report.json")}[spelling]
    assert vr.main(["--run", str(args[0]), "--out", str(args[1]), "--strict-exit"]) == 0
    assert victim.read_text(encoding="utf-8") == "precious" and _status(report) == "ACCEPT"


def test_another_case_of_the_run_changes_nothing(run, tmp_path):
    if not (tmp_path / "RUN").exists():
        pytest.skip("needs a case-insensitive file system")
    report = run / "reports" / "gate_report.json"
    victim = tmp_path / "victim.txt"
    victim.write_text("precious", encoding="utf-8")
    report.unlink()
    report.hardlink_to(victim)
    out = tmp_path / "RUN" / "REPORTS" / "gate_report.json"
    assert vr.main(["--run", str(run), "--out", str(out), "--strict-exit"]) == 0
    assert victim.read_text(encoding="utf-8") == "precious" and _status(report) == "ACCEPT"


@pytest.mark.parametrize("out", [
    pytest.param("run/reports/../x.json", marks=pytest.mark.skipif(
        os.name == "nt", reason="Windows collapses `..` before it follows links: this is run/x.json")),
    "latest/x.json"])
def test_a_planted_directory_link_is_seen_on_every_way(run, tmp_path, monkeypatch, out):
    """`..` after a link leads to the parent of its target; a link of the caller may lead to a planted one."""
    elsewhere = tmp_path / "other" / "a"
    (elsewhere / "b").mkdir(parents=True)
    for directory in (elsewhere, elsewhere / "b"):
        (directory / "x.json").write_text("precious", encoding="utf-8")
    shutil.rmtree(run / "reports")
    _link(run / "reports", elsewhere / "b")
    _link(tmp_path / "latest", run / "reports")
    monkeypatch.chdir(tmp_path)
    before = sorted(tmp_path.rglob("*"))
    assert vr.main(["--run", "run", "--out", out, "--strict-exit"]) == 2
    assert sorted(tmp_path.rglob("*")) == before
    assert all(p.read_text(encoding="utf-8") == "precious" for p in elsewhere.rglob("x.json"))


def test_a_run_path_with_dotdot_after_a_link_works(run, tmp_path):
    (tmp_path / "far" / "v1").mkdir(parents=True)
    shutil.move(run, tmp_path / "far" / "r1")
    _link(tmp_path / "current", tmp_path / "far" / "v1")
    odd = os.path.join(str(tmp_path / "current"), "..", "r1")
    if os.name == "nt":
        pytest.skip("Windows collapses `..` before it follows links")
    assert vr.main(["--run", odd, "--strict-exit"]) == 0


def test_links_in_a_circle_are_a_tool_error(run, tmp_path):
    _link(tmp_path / "a", tmp_path / "b")
    _link(tmp_path / "b", tmp_path / "a")
    assert vr.main(["--run", str(run), "--out", str(tmp_path / "a" / "x.json"), "--strict-exit"]) == 2


def test_leftover_temporary_files_do_not_block_or_get_followed(run, tmp_path):
    victim = tmp_path / "victim.txt"
    victim.write_text("precious", encoding="utf-8")
    _link(run / "reports" / "gate_report.json.0.tmp", victim)
    (run / "reports" / "gate_report.json.1.tmp").write_text("half", encoding="utf-8")
    assert vr.main(["--run", str(run), "--strict-exit"]) == 0
    assert victim.read_text(encoding="utf-8") == "precious"
    assert len(list((run / "reports").iterdir())) == 3
    for i in range(2, 100):
        (run / "reports" / f"gate_report.json.{i}.tmp").touch()
    assert vr.main(["--run", str(run), "--strict-exit"]) == 2


def test_a_directory_in_place_of_the_report_is_a_tool_error(run):
    report = run / "reports" / "gate_report.json"
    report.unlink()
    report.mkdir()
    assert vr.main(["--run", str(run), "--strict-exit"]) == 2
    assert [p.name for p in (run / "reports").iterdir()] == ["gate_report.json"]


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission bits")
def test_the_report_has_the_permissions_of_the_umask(run):
    old = os.umask(0o027)
    try:
        assert vr.main(["--run", str(run), "--strict-exit"]) == 0
    finally:
        os.umask(old)
    assert (run / "reports" / "gate_report.json").stat().st_mode & 0o777 == 0o640


def test_a_file_of_size_zero_is_refused_unopened(run, monkeypatch):
    """`/proc/kmsg` is a regular file of size 0 and never ends."""
    (run / "kernels" / "kernel.x.json").touch()
    monkeypatch.setattr(vr, "read_json", lambda path, real=vr.read_json: real(path) if os.path.getsize(path) else 1 / 0)
    assert "NEG.KERNEL.UNREADABLE" in vr.validate_run(str(run))["hard_fail"]


@pytest.mark.parametrize("target, out", [
    ("../run/reports", "latest/gate_report.json"), ("./../run", "latest/reports/gate_report.json"),
    ("../links/../run/reports", "latest/gate_report.json")])
def test_a_relative_link_of_the_caller_leads_into_the_run(run, tmp_path, target, out):
    """`..` at the start of a relative target was taken for the directory of the link: "not inside", link followed."""
    victim, report = tmp_path / "victim.txt", run / "reports" / "gate_report.json"
    victim.write_text("precious", encoding="utf-8")
    report.unlink()
    _link(report, victim)
    (tmp_path / "links").mkdir()
    try:
        os.symlink(target.replace("/", os.sep), tmp_path / "links" / "latest", target_is_directory=True)
    except OSError:
        pytest.skip("this account may not create symbolic links")
    assert vr.main(["--run", str(run), "--out", str(tmp_path / "links" / out), "--strict-exit"]) == 0
    assert victim.read_text(encoding="utf-8") == "precious" and _status(report) == "ACCEPT"


def _directory_link(link: Path, target: str, junction: bool) -> None:
    if junction:
        import _winapi
        try:
            return _winapi.CreateJunction(str(link.parent / target), str(link))
        except OSError:  # not every target can have a junction (a missing one); a symbolic link can lead there
            if os.path.lexists(link):
                os.rmdir(link)
    os.symlink(target, link, target_is_directory=True)


@pytest.mark.parametrize("through_links", [False, True])
@pytest.mark.parametrize("seed", range(4))
def test_random_paths_lead_where_the_system_says(tmp_path, monkeypatch, seed, through_links):
    """The system is the oracle: the file found is the one it opens, and "inside" follows from that alone.

    ``through_links``: a link may lead through another one. There Windows reads a relative symbolic link
    differently from ``realpath``, so a refusal is allowed, a wrong answer is not.
    """
    rng, checked, unsure = random.Random(seed), {True: 0, False: 0}, []
    monkeypatch.chdir(tmp_path)
    places = ["run", "run/a", "run/a/b", "x", "x/y", "x/run"]
    for place in places:
        os.makedirs(place)
        Path(place, "f").write_text(place, encoding="utf-8")
    names = ["run", "a", "b", "x", "y", "f", *(f"l{i}" for i in range(8)), "..", ".", ""]
    made: list[str] = []
    for i in range(8):  # links of the caller only; those of the run have their own tests
        link = Path(rng.choice(["", "x", "x/y"]), f"l{i}")
        goal = rng.choice(places + (made if through_links else []))
        if through_links and rng.random() < 0.5:
            goal = os.path.join(goal, rng.choice(["..", os.path.join("..", "run"), "a"]))
        file = os.path.isfile(os.path.join(goal, "f")) and rng.random() < 0.4
        goal = os.path.join(goal, "f") if file else goal
        target = str(tmp_path / goal)
        if rng.random() < 0.7:  # by hand: relpath() would shorten "link/.." as text
            target = os.path.join(*[".."] * len(link.parent.parts), goal)
        try:
            if file:
                os.symlink(target, tmp_path / link)
            else:
                _directory_link(tmp_path / link, target, os.name == "nt" and rng.random() < 0.5)
        except OSError:
            pytest.skip("this account may not create symbolic links")
        if not file:
            made.append(str(link))
    root, run = os.path.realpath("."), os.path.realpath("run")

    def steps(path):
        """The names that the system finds there, without leaving the directory of the test."""
        there = [os.path.join(path, name) for name in names]
        return [p for p in there if os.path.exists(p or ".") and os.path.realpath(p).startswith(root)]

    for _ in range(400):
        path = ""
        while not os.path.isfile(path):
            path = rng.choice(steps(path))
        try:
            found, inside = vr._report_path("run", path)
        except OSError as exc:
            unsure.append((path, str(exc)))
            continue
        assert os.path.samefile(found, path), path
        assert inside is (os.path.commonpath([run, os.path.realpath(path)]) == run), path
        checked[inside] += 1
    assert min(checked.values()) > 40, checked
    assert not unsure or os.name == "nt" and through_links, unsure[:3]


@pytest.mark.parametrize("planted", ["link", "hard link", "nothing"])
@pytest.mark.parametrize("links", [1, 2])
def test_a_file_link_of_the_caller_leads_into_the_run(run, tmp_path, planted, links):
    """`latest.json -> run/reports/gate_report.json`: only the directory was judged, the last link was followed."""
    victim, report, out = tmp_path / "victim.txt", run / "reports" / "gate_report.json", tmp_path / "latest.json"
    victim.write_text("precious", encoding="utf-8")
    report.unlink()
    if planted == "link":
        _link(report, victim)
    elif planted == "hard link":
        os.link(victim, report)
    if links == 2:
        _link(tmp_path / "between.json", report)
    _link(out, tmp_path / "between.json" if links == 2 else report)
    assert vr.main(["--run", str(run), "--out", str(out), "--strict-exit"]) == 0
    assert victim.read_text(encoding="utf-8") == "precious"
    assert not report.is_symlink() and _status(report) == "ACCEPT" and out.is_symlink()


def test_the_clean_up_sees_a_file_link_into_the_run(run, tmp_path, monkeypatch):
    """The older ACCEPT in the run stayed readable under the name that the caller gave."""
    _link(tmp_path / "latest.json", run / "reports" / "gate_report.json")
    monkeypatch.setattr(vr, "validate_run", lambda *a, **k: 1 / 0)
    assert vr.main(["--run", str(run), "--out", str(tmp_path / "latest.json"), "--strict-exit"]) == 2
    assert not (tmp_path / "latest.json").exists() and (tmp_path / "latest.json").is_symlink()


@pytest.mark.skipif(os.name != "posix", reason="POSIX limit of a path")
def test_a_path_too_long_to_look_at_is_a_tool_error(run, tmp_path, monkeypatch):
    """`islink` says False for a path over PATH_MAX, so a planted link was no link (compare CVE-2025-4517).

    The system still follows the short relative path that the caller typed.
    """
    monkeypatch.chdir(tmp_path)
    limit = os.pathconf("/", "PC_PATH_MAX")
    while len(os.getcwd()) + 120 < limit:
        name = "d" * min(200, limit - len(os.getcwd()) - 60)
        os.mkdir(name)
        os.chdir(name)
    deep = "r" * 100
    shutil.copytree(run / "kernels", os.path.join(deep, "kernels"))
    (tmp_path / "elsewhere").mkdir()
    os.symlink(tmp_path / "elsewhere", os.path.join(deep, "reports"))
    assert os.path.islink(os.path.join(deep, "reports"))  # the system sees it
    assert vr.main(["--run", deep, "--out", os.path.join(deep, "reports", "x.json"), "--strict-exit"]) == 2
    assert not any((tmp_path / "elsewhere").iterdir())


@pytest.mark.parametrize("name", ["reports/", "reports/.", "new/", "new/.", "new/.."])
def test_a_directory_name_is_no_report_path(run, name):
    """Without its last part, `new/` would name a file."""
    assert vr.main(["--run", str(run), "--out", f"{run}{os.sep}{name.replace('/', os.sep)}", "--strict-exit"]) == 2
    assert not (run / "new").is_file() and (run / "reports").is_dir()


def test_the_clean_up_takes_a_file_with_a_separator_for_no_file(run, monkeypatch):
    plan = run / "kernels" / "kernel.plan.json"
    monkeypatch.setattr(vr, "validate_run", lambda *a, **k: 1 / 0)
    assert vr.main(["--run", str(run), "--out", f"{plan}{os.sep}", "--strict-exit"]) == 2
    assert plan.is_file()


@pytest.mark.skipif(os.name != "posix", reason="needs /dev/stdout")
@pytest.mark.parametrize("mode, before", [("w", ""), ("a", "older line\n"), ("pipe", "")])
def test_a_report_on_stdout_is_whole_and_alone(run, tmp_path, mode, before):
    """The path was printed over its start (a file) or behind its end (a pipe), with exit code 0."""
    args = [sys.executable, str(ROOT / "TOOLS" / "validate_run.py"), "--run", str(run), "--strict-exit", "--out", "/dev/stdout"]
    if mode == "pipe":
        done = subprocess.run(args, stdout=subprocess.PIPE, timeout=60)
        text = done.stdout.decode()
    else:
        (tmp_path / "all.txt").write_text(before, encoding="utf-8")
        with open(tmp_path / "all.txt", mode, encoding="utf-8") as f:
            done = subprocess.run(args, stdout=f, timeout=60)
        text = (tmp_path / "all.txt").read_text(encoding="utf-8")
    assert done.returncode == 0 and text.startswith(before)
    assert json.loads(text.removeprefix(before))["status"] == "ACCEPT"


@pytest.mark.skipif(not Path("/dev/full").exists(), reason="needs /dev/full")
def test_a_report_that_stdout_cannot_take_is_a_tool_error(run):
    with open("/dev/full", "w", encoding="utf-8") as full:
        done = subprocess.run([sys.executable, str(ROOT / "TOOLS" / "validate_run.py"), "--run", str(run), "--strict-exit",
                               "--out", "/dev/stdout"], stdout=full, stderr=subprocess.PIPE, timeout=60)
    assert done.returncode == 2 and b"cannot write" in done.stderr and Path("/dev/full").exists()


def test_an_older_longer_file_outside_leaves_no_rest(run, tmp_path):
    out = tmp_path / "x.json"
    out.write_text("x" * 100_000, encoding="utf-8")
    assert vr.main(["--run", str(run), "--out", str(out), "--strict-exit"]) == 0 and _status(out) == "ACCEPT"


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission bits")
def test_a_report_outside_has_the_permissions_of_the_umask(run, tmp_path):
    before = os.umask(0o027)
    try:
        assert vr.main(["--run", str(run), "--out", str(tmp_path / "x.json"), "--strict-exit"]) == 0
    finally:
        os.umask(before)
    assert (tmp_path / "x.json").stat().st_mode & 0o777 == 0o640


@needs_fifo
def test_the_reader_of_a_pipe_outside_gets_the_whole_report(run, tmp_path):
    os.mkfifo(tmp_path / "pipe")
    args = [sys.executable, str(ROOT / "TOOLS" / "validate_run.py"), "--run", str(run), "--out", str(tmp_path / "pipe")]
    with subprocess.Popen(args, stdout=subprocess.DEVNULL) as tool:
        read = subprocess.run([sys.executable, "-c", "import sys; print(open(sys.argv[1]).read())", str(tmp_path / "pipe")],
                              capture_output=True, text=True, timeout=60)
        assert tool.wait(timeout=60) == 0
    assert json.loads(read.stdout)["status"] == "ACCEPT"


def test_the_null_device_is_a_report_path(run):
    assert vr.main(["--run", str(run), "--out", os.devnull, "--strict-exit"]) == 0
    assert os.path.exists(os.devnull)


def test_two_answers_about_one_path_are_a_tool_error(run, tmp_path, monkeypatch):
    before = (run / "reports" / "gate_report.json").read_bytes()
    monkeypatch.setattr(vr.os.path, "realpath", lambda path, **_: str(path) + "?" * len(str(path)))
    assert vr.main(["--run", str(run), "--out", str(tmp_path / "a" / ".." / "x.json"), "--strict-exit"]) == 2
    assert not (tmp_path / "x.json").exists() and (run / "reports" / "gate_report.json").read_bytes() == before


@pytest.mark.parametrize("repeated", ["--run", "--out", "--policy", "--expect-kernel-set", "--baseline-registry",
                                      "--contradiction-rules"])
def test_an_option_given_twice_is_a_usage_error(run, tmp_path, capsys, repeated):
    """argparse takes the last value: the check that the first one asked for would not run, and nobody would know."""
    values = {"--run": str(run), "--out": str(tmp_path / "x.json"), repeated: str(run)}
    args = [part for item in values.items() for part in item]
    with pytest.raises(SystemExit) as stop:
        vr.main([*args, repeated, str(run)])
    assert stop.value.code == 2 and f"{repeated}: given more than once" in capsys.readouterr().err
    assert not (tmp_path / "x.json").exists()
