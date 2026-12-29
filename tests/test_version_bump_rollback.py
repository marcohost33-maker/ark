"""``version_bump`` after its first write: a failure puts the tree back or says it could not.

Preconditions refuse before any write (``test_version_consistency.py``). These tests fail
the bump *after* it started writing -- in each of its three tool phases, by an interrupt,
by a tool timeout -- and require the touched files to be byte-identical to before, or an
explicit ``ROLLBACK INCOMPLETE`` when a restore itself fails. They also pin the structural
check of the provenance example rewrite. Cross-family review GPT-6 R1/R4 (2026-11-21).
"""
from __future__ import annotations

import importlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "TOOLS"))

version_bump = importlib.import_module("version_bump")
release_gate = importlib.import_module("release_gate")

PROV = version_bump.PROV_EXAMPLE


def _copy_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    shutil.copytree(
        ROOT, repo, ignore=shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache", ".ruff_cache")
    )
    return repo


def _snapshot(repo: Path) -> dict[str, bytes]:
    return {
        str(p.relative_to(repo)): p.read_bytes()
        for p in sorted(repo.rglob("*"))
        if p.is_file() and "__pycache__" not in p.parts
    }


def _prepare(tmp_path: Path) -> tuple[Path, str, str]:
    repo = _copy_repo(tmp_path)
    old = release_gate.read_version(repo)
    major, minor, _ = (int(x) for x in old.split("+")[0].split("-")[0].split("."))
    new = f"{major}.{minor + 1}.0"
    path = repo / "CHANGELOG.md"
    text = path.read_text(encoding="utf-8")
    path.write_text(text.replace("## [Unreleased]\n", f"## [Unreleased]\n\n## [{new}] - unreleased\n\n- test\n", 1),
                    encoding="utf-8", newline="\n")
    return repo, old, new


def _failing_tool(monkeypatch, fail_at: int, exc: BaseException):
    """Run the real tools, but raise ``exc`` right after tool call number ``fail_at`` (1-based)."""
    real = version_bump._run_tool
    calls = []

    def tool(root, *args):
        calls.append(args)
        real(root, *args)
        if len(calls) == fail_at:
            raise exc

    monkeypatch.setattr(version_bump, "_run_tool", tool)
    return calls


# fail_at 1: after --regenerate (new manifest + lockstep edits written)
# fail_at 2: after --pin (new pin written, old pin still there)
# fail_at 3: after the final freeze gate (old pin already removed)
@pytest.mark.parametrize("fail_at", [1, 2, 3])
def test_failure_after_first_write_restores_every_byte(tmp_path, monkeypatch, fail_at):
    repo, old, new = _prepare(tmp_path)
    before = _snapshot(repo)
    calls = _failing_tool(monkeypatch, fail_at, version_bump.BumpError("injected"))
    with pytest.raises(version_bump.BumpError, match="injected -- every file the bump touched was restored"):
        version_bump.bump(repo, new)
    assert len(calls) == fail_at
    assert _snapshot(repo) == before
    assert version_bump.version_drift(repo, old) == []


def test_interrupt_restores_and_propagates(tmp_path, monkeypatch):
    repo, _, new = _prepare(tmp_path)
    before = _snapshot(repo)
    _failing_tool(monkeypatch, 2, KeyboardInterrupt())
    with pytest.raises(KeyboardInterrupt):
        version_bump.bump(repo, new)
    assert _snapshot(repo) == before


def test_failed_restore_is_reported_not_hidden(tmp_path, monkeypatch):
    repo, _, new = _prepare(tmp_path)
    _failing_tool(monkeypatch, 1, version_bump.BumpError("injected"))
    real_restore = version_bump._restore

    def restore(root, snapshot, *args):
        failed = real_restore(root, snapshot, *args)
        (root / "VERSION").write_text(new + "\n", encoding="utf-8")  # restore undone behind its back
        return failed + ["VERSION: simulated"]

    monkeypatch.setattr(version_bump, "_restore", restore)
    with pytest.raises(version_bump.BumpError) as info:
        version_bump.bump(repo, new)
    msg = str(info.value)
    assert msg.startswith("injected") and "ROLLBACK INCOMPLETE" in msg and "VERSION: simulated" in msg
    assert "was restored" not in msg


def test_restore_reads_back_and_names_a_silent_noop(tmp_path, monkeypatch):
    repo, _, _ = _prepare(tmp_path)
    target = repo / "VERSION"
    original = target.read_bytes()
    target.write_bytes(b"9.9.9\n")
    real_open = open

    def noop_open(path, mode="r", *a, **kw):
        if Path(path) == target and "w" in mode:
            return real_open(Path(path).parent / "VERSION.sink", mode, *a, **kw)
        return real_open(path, mode, *a, **kw)

    monkeypatch.setattr("builtins.open", noop_open)
    failed = version_bump._restore(repo, {"VERSION": original, "artifacts/never.sha256": None})
    assert failed == ["VERSION: bytes differ after restore"]


def test_tool_timeout_is_a_bump_error(tmp_path, monkeypatch):
    def timeout(*a, **kw):
        raise subprocess.TimeoutExpired(cmd="tool", timeout=300)

    monkeypatch.setattr(version_bump.subprocess, "run", timeout)
    caught: BaseException | None = None
    try:
        version_bump._run_tool(tmp_path, "freeze_manifest.py", "--regenerate")
    except BaseException as exc:  # noqa: BLE001 - the type is what is asserted
        caught = exc
    # main() maps BumpError to "version bump refused" + exit 1; a bare TimeoutExpired was a traceback.
    assert isinstance(caught, version_bump.BumpError), type(caught)
    assert "freeze_manifest.py --regenerate failed" in str(caught)


def _set_prov(repo: Path, mutate) -> None:
    path = repo / PROV
    data = json.loads(path.read_text(encoding="utf-8"))
    text = mutate(data, path.read_text(encoding="utf-8"))
    path.write_text(text, encoding="utf-8", newline="\n")
    golden = repo / version_bump.GOLDEN_REPORT  # holds the digest of the graph
    digest = version_bump.kernel_hash.digest
    golden.write_text(golden.read_text(encoding="utf-8").replace(digest(data), digest(json.loads(text))), encoding="utf-8", newline="\n")


def test_a_golden_report_of_another_graph_is_drift(tmp_path):
    repo, old, new = _prepare(tmp_path)
    golden = repo / version_bump.GOLDEN_REPORT
    stale = golden.read_bytes()
    _set_prov(repo, lambda d, t: t.replace("producer of the run", "somebody else", 1))
    golden.write_bytes(stale)
    assert version_bump.version_drift(repo, old) == [
        f"{version_bump.GOLDEN_REPORT}: does not hold the digest of {version_bump.PROV_EXAMPLE} exactly once"]


def test_a_digest_that_stands_twice_in_the_golden_report_is_drift(tmp_path):
    repo, old, new = _prepare(tmp_path)
    golden = repo / version_bump.GOLDEN_REPORT
    digest = version_bump.kernel_hash.digest(json.loads((repo / PROV).read_text(encoding="utf-8")))
    golden.write_text(golden.read_text(encoding="utf-8").replace('"minimal_run"', f'"{digest}"'), encoding="utf-8", newline="\n")
    assert len(version_bump.version_drift(repo, old)) == 1


@pytest.mark.parametrize("case", ["non-tool-agent-version", "compact-layout"])
def test_provenance_rewrite_must_equal_the_structural_edit(tmp_path, case):
    repo, old, new = _prepare(tmp_path)
    if case == "non-tool-agent-version":
        # A person agent that happens to carry the old version string: the textual rewrite
        # would change it, version_drift never reads it.
        _set_prov(repo, lambda d, t: t.replace(
            '"agents": [\n',
            f'"agents": [\n    {{"id": "agent:reviewer", "kind": "person", "version": "{old}"}},\n', 1))
    else:
        # Same content, compact separators: the textual rewrite would miss the fields.
        _set_prov(repo, lambda d, t: json.dumps(d, separators=(",", ":")) + "\n")
    assert version_bump.version_drift(repo, old) == []  # a consistent tree before the bump
    before = _snapshot(repo)
    with pytest.raises(version_bump.BumpError, match="does not equal the structural one"):
        version_bump.bump(repo, new)
    assert _snapshot(repo) == before  # refused before the first write


@pytest.mark.parametrize("mode", [["--regenerate"], ["--add", "README.md"]])
def test_freeze_manifest_writes_lf_bytes_on_every_os(tmp_path, mode):
    # The bundle pin is computed over working-tree bytes; .gitattributes stores the manifest
    # as LF. A CRLF manifest written on Windows gave a pin that a fresh checkout (and CI on
    # every OS) could not reproduce (measured 2026-11-21: 2876a905... vs 8dc28c2e...).
    repo = _copy_repo(tmp_path)
    proc = subprocess.run(
        [sys.executable, "-I", str(repo / "TOOLS" / "freeze_manifest.py"), *mode],
        cwd=repo, capture_output=True, text=True, timeout=300,
    )
    assert proc.returncode == 0, proc.stderr
    manifest = repo / "artifacts" / f"FREEZE_MANIFEST_v{release_gate.read_version(repo)}.json"
    data = manifest.read_bytes()
    assert b"\r" not in data and data.endswith(b"}\n")


def test_provenance_rewrite_of_the_shipped_example_is_structural():
    old = release_gate.read_version(ROOT)
    edits = version_bump.planned_edits(ROOT, old, "99.0.0")
    data = json.loads(edits[PROV])
    assert [a["tool_version"] for a in data["activities"] if "tool_version" in a] == ["99.0.0"]
    assert [a["version"] for a in data["agents"] if a.get("kind") == "tool"] == ["99.0.0"]


def test_child_tool_runs_with_a_relative_root(tmp_path, monkeypatch):
    # Codex #46 (P2): with --root given relatively, the child script path was relative to the caller's cwd
    # while the child already ran with cwd=root, so Python looked for repo/repo/TOOLS/<tool>.
    repo = tmp_path / "repo"
    (repo / "TOOLS").mkdir(parents=True)
    (repo / "TOOLS" / "probe_ok.py").write_text("import sys\nsys.exit(0)\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    version_bump._run_tool(Path("repo"), "probe_ok.py")


def test_child_tool_failure_with_a_relative_root_is_still_reported(tmp_path, monkeypatch):
    # Negative control: resolving the root must not swallow a real tool failure.
    repo = tmp_path / "repo"
    (repo / "TOOLS").mkdir(parents=True)
    (repo / "TOOLS" / "probe_fail.py").write_text("import sys\nsys.exit(3)\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    with pytest.raises(version_bump.BumpError, match="exit 3"):
        version_bump._run_tool(Path("repo"), "probe_fail.py")


# ---- GPT-6 R5 NR-ARK-R5-001 (2026-11-21), re-checked at main 2834a28 (2026-12-02) ---- #
# A path that did not exist before the bump may only be removed by the rollback if the bump
# itself (or the tool step whose job is to create it) made it. The new bundle pin is written
# by ``release_bundle.py --pin``; if it appears while ``freeze_manifest.py --regenerate`` runs,
# the bump cannot prove whose file it is. Deleting it would destroy someone else's work.

def _foreign_pin_during_regenerate(monkeypatch, repo: Path, new: str, foreign: bytes):
    real = version_bump._run_tool

    def tool(root, *args):
        real(root, *args)
        if args == ("freeze_manifest.py", "--regenerate"):
            (repo / "artifacts" / f"RELEASE_BUNDLE_v{new}.sha256").write_bytes(foreign)
            raise version_bump.BumpError("injected")

    monkeypatch.setattr(version_bump, "_run_tool", tool)


def test_rollback_preserves_a_new_path_the_bump_did_not_create(tmp_path, monkeypatch):
    repo, old, new = _prepare(tmp_path)
    before = _snapshot(repo)
    foreign = b"0" * 64 + b"  someone-else.tar\n"
    _foreign_pin_during_regenerate(monkeypatch, repo, new, foreign)
    with pytest.raises(version_bump.BumpError) as info:
        version_bump.bump(repo, new)
    msg = str(info.value)
    pin = f"artifacts/RELEASE_BUNDLE_v{new}.sha256"
    # The original failure stays the message; the preserved path makes the rollback incomplete.
    assert msg.startswith("injected") and "ROLLBACK INCOMPLETE" in msg
    assert f"{pin}: appeared during the bump without being created by it, preserved" in msg
    assert "was restored" not in msg
    assert (repo / pin).read_bytes() == foreign
    # Everything the bump did write is back to its bytes from before.
    after = _snapshot(repo)
    assert after.pop(str(Path(pin))) == foreign  # _snapshot keys use the OS separator (Windows CI)
    assert after == before


def test_rollback_still_removes_the_pin_its_own_pin_step_wrote(tmp_path, monkeypatch):
    # Positive control for the test above: once the pin step ran, the new pin is the bump's
    # own and the rollback removes it (same as fail_at=2 in the matrix, asserted explicitly).
    repo, _, new = _prepare(tmp_path)
    before = _snapshot(repo)
    _failing_tool(monkeypatch, 2, version_bump.BumpError("injected"))
    with pytest.raises(version_bump.BumpError, match="every file the bump touched was restored"):
        version_bump.bump(repo, new)
    assert not (repo / "artifacts" / f"RELEASE_BUNDLE_v{new}.sha256").exists()
    assert _snapshot(repo) == before


# ---- Follow-up to NR-ARK-R5-001 (2026-12-02, red at main 6f067d5) ---- #
# "Absent before" was decided once, before the first write. A file of unknown origin that
# appeared between that look and the bump's own write counted as the bump's: it was
# overwritten without a word, and a later failure deleted it and reported a full restore.
# Creating such a path must be exclusive, so a write that finds it taken refuses.

FOREIGN = b"someone else's file\n"


@pytest.mark.parametrize("fail_pin_step", [False, True])
def test_pin_that_appears_before_the_pin_step_is_never_taken_over(tmp_path, monkeypatch, fail_pin_step):
    repo, _, new = _prepare(tmp_path)
    before = _snapshot(repo)
    pin = f"artifacts/RELEASE_BUNDLE_v{new}.sha256"
    real = version_bump._run_tool

    def tool(root, *args):
        if fail_pin_step and args == ("release_bundle.py", "--pin"):
            raise version_bump.BumpError("pin step failed")
        real(root, *args)
        if args == ("freeze_manifest.py", "--regenerate"):  # the step itself succeeds
            (repo / pin).write_bytes(FOREIGN)

    monkeypatch.setattr(version_bump, "_run_tool", tool)
    with pytest.raises(version_bump.BumpError) as info:
        version_bump.bump(repo, new)
    assert "ROLLBACK INCOMPLETE" in str(info.value) and f"{pin}: appeared during the bump" in str(info.value)
    after = _snapshot(repo)
    assert after.pop(str(Path(pin))) == FOREIGN
    assert after == before


def test_manifest_that_appears_before_its_write_is_never_taken_over(tmp_path, monkeypatch):
    repo, _, new = _prepare(tmp_path)
    before = _snapshot(repo)
    manifest = f"artifacts/FREEZE_MANIFEST_v{new}.json"
    real = version_bump.planned_edits

    class Planned(dict):
        def items(self):  # the write loop asks for this after the snapshot was taken
            (repo / manifest).write_bytes(FOREIGN)
            return super().items()

    monkeypatch.setattr(version_bump, "planned_edits", lambda *a: Planned(real(*a)))
    with pytest.raises(version_bump.BumpError) as info:
        version_bump.bump(repo, new)
    assert "ROLLBACK INCOMPLETE" in str(info.value) and f"{manifest}: appeared during the bump" in str(info.value)
    after = _snapshot(repo)
    assert after.pop(str(Path(manifest))) == FOREIGN
    assert after == before


def test_manifest_that_appears_while_the_edits_are_planned_is_not_overwritten(tmp_path, monkeypatch):
    # Same gap, one step earlier: the file is already there when the snapshot is taken, so it
    # looked like one of the files the bump may rewrite, and a successful bump replaced it.
    repo, _, new = _prepare(tmp_path)
    before = _snapshot(repo)
    manifest = f"artifacts/FREEZE_MANIFEST_v{new}.json"
    real = version_bump.planned_edits

    def planned(*args):
        result = real(*args)
        (repo / manifest).write_bytes(FOREIGN)
        return result

    monkeypatch.setattr(version_bump, "planned_edits", planned)
    with pytest.raises(version_bump.BumpError):
        version_bump.bump(repo, new)
    after = _snapshot(repo)
    assert after.pop(str(Path(manifest))) == FOREIGN
    assert after == before


def test_line_rewrite_changes_only_the_version_not_other_numbers_on_the_line():
    # Every occurrence on the line was replaced, so a tool version that merely starts with
    # the old release version was rewritten too: "ruff 0.15.18" became "ruff 0.16.08".
    line = "**Status:** v0.15.1 (ruff 0.15.18)\n"
    got = version_bump._replace_line(line, r"\*\*Status:\*\* v", "0.15.1", "0.16.0", "README.md")
    assert got == "**Status:** v0.16.0 (ruff 0.15.18)\n"


@pytest.mark.parametrize(
    "line, want",
    [
        # A lockstep line may name the version twice (AGENTS.md: version and manifest path).
        # Replacing only the first left the agent instructions on the previous manifest.
        ("- **Version:** 0.15.1 (see `artifacts/FREEZE_MANIFEST_v0.15.1.json`).\n",
         "- **Version:** 0.16.0 (see `artifacts/FREEZE_MANIFEST_v0.16.0.json`).\n"),
        # A longer number before the version: "first occurrence" would have hit it.
        ("- **Version:** ruff 0.15.18, release 0.15.1.\n", "- **Version:** ruff 0.15.18, release 0.16.0.\n"),
        ("- **Version:** 10.15.1 0.15.1.2 0.15.1\n", "- **Version:** 10.15.1 0.15.1.2 0.16.0\n"),
        # SemVer: a pre-release or build suffix makes it another version.
        ("- **Version:** 0.15.1-rc.1 0.15.1+build.2 0.15.1.\n", "- **Version:** 0.15.1-rc.1 0.15.1+build.2 0.16.0.\n"),
    ],
)
def test_line_rewrite_replaces_every_whole_version_token(line, want):
    assert version_bump._replace_line(line, r"- \*\*Version:\*\* ", "0.15.1", "0.16.0", "AGENTS.md") == want


def test_line_rewrite_refuses_a_line_that_does_not_name_the_version():
    with pytest.raises(version_bump.BumpError, match="does not name 0.15.1"):
        version_bump._replace_line("- **Version:** 0.15.18\n", r"- \*\*Version:\*\* ", "0.15.1", "0.16.0", "AGENTS.md")


def test_bump_moves_the_manifest_path_in_agents_md(tmp_path):
    # End to end on the real tree: after the bump no lockstep line may still name the old version's manifest.
    repo, old, new = _prepare(tmp_path)
    version_bump.bump(repo, new)
    line = next(ln for ln in (repo / "AGENTS.md").read_text(encoding="utf-8").splitlines() if ln.startswith("- **Version:** "))
    assert f"FREEZE_MANIFEST_v{new}.json" in line and f"FREEZE_MANIFEST_v{old}.json" not in line


def test_drift_names_a_stale_manifest_path_in_agents_md(tmp_path):
    repo = _copy_repo(tmp_path)
    v = release_gate.read_version(repo)
    assert version_bump.version_drift(repo, v) == []
    path = repo / "AGENTS.md"
    text = path.read_text(encoding="utf-8")
    path.write_text(text.replace(f"FREEZE_MANIFEST_v{v}.json", "FREEZE_MANIFEST_v0.0.1.json", 1), encoding="utf-8", newline="\n")
    assert version_bump.version_drift(repo, v) == ["AGENTS.md: lockstep line names FREEZE_MANIFEST_v0.0.1.json"]


# ---- GPT-6.2 R2 on #51 (2026-12-03): NR-R2-ARK-01/02 ---- #
# The rollback trusted "the bump created or wrote this path" forever. A file another writer
# replaced after the bump had written it was deleted (new pin) or overwritten with the old
# bytes (lockstep copy), and the rollback reported a full restore.

def _foreign_write_then_fail(monkeypatch, repo: Path, rel: str, fail_step: tuple):
    """Run the real tools; when ``fail_step`` starts, someone else has rewritten ``rel``, and the step fails."""
    real = version_bump._run_tool

    def tool(root, *args):
        if args == fail_step:
            (repo / rel).write_bytes(FOREIGN)  # between two steps of the bump, not during one
            raise version_bump.BumpError("injected")
        real(root, *args)

    monkeypatch.setattr(version_bump, "_run_tool", tool)


def test_rollback_keeps_a_new_pin_someone_else_replaced_after_the_pin_step(tmp_path, monkeypatch):
    repo, _, new = _prepare(tmp_path)
    before = _snapshot(repo)
    pin = f"artifacts/RELEASE_BUNDLE_v{new}.sha256"
    _foreign_write_then_fail(monkeypatch, repo, pin, ("freeze_manifest.py",))
    with pytest.raises(version_bump.BumpError) as info:
        version_bump.bump(repo, new)
    msg = str(info.value)
    assert "ROLLBACK INCOMPLETE" in msg and f"{pin}: changed during the bump by someone else, preserved" in msg
    after = _snapshot(repo)
    assert after.pop(str(Path(pin))) == FOREIGN
    assert after == before


def test_rollback_keeps_an_existing_file_someone_else_changed_after_the_bump_wrote_it(tmp_path, monkeypatch):
    repo, _, new = _prepare(tmp_path)
    before = _snapshot(repo)
    rel = "CITATION.cff"
    _foreign_write_then_fail(monkeypatch, repo, rel, ("release_bundle.py", "--pin"))
    with pytest.raises(version_bump.BumpError) as info:
        version_bump.bump(repo, new)
    msg = str(info.value)
    assert "ROLLBACK INCOMPLETE" in msg and f"{rel}: changed during the bump by someone else, preserved" in msg
    after = _snapshot(repo)
    assert after.pop(rel) == FOREIGN and before.pop(rel) != FOREIGN
    assert after == before


def test_rollback_keeps_a_file_someone_else_wrote_right_after_the_bump_closed_it(tmp_path, monkeypatch):
    # The window between the bump's own write and any read-back of it: the bump must remember
    # the bytes it meant to write, not whatever the path holds a moment later.
    repo, _, new = _prepare(tmp_path)
    before = _snapshot(repo)
    rel = "CITATION.cff"
    real_open = open

    class _ThenForeign:
        def __init__(self, fh):
            self._fh = fh

        def __enter__(self):
            return self._fh.__enter__()

        def __exit__(self, *exc):
            result = self._fh.__exit__(*exc)
            (repo / rel).write_bytes(FOREIGN)  # lands once the bump has closed the file
            return result

    def racing_open(file, mode="r", *args, **kwargs):
        fh = real_open(file, mode, *args, **kwargs)
        return _ThenForeign(fh) if Path(file) == repo / rel and mode in ("w", "x") else fh

    real_tool = version_bump._run_tool

    def tool(root, *args):
        if args == ("release_bundle.py", "--pin"):
            raise version_bump.BumpError("injected")
        real_tool(root, *args)

    monkeypatch.setattr(version_bump, "open", racing_open, raising=False)
    monkeypatch.setattr(version_bump, "_run_tool", tool)
    with pytest.raises(version_bump.BumpError) as info:
        version_bump.bump(repo, new)
    msg = str(info.value)
    assert "ROLLBACK INCOMPLETE" in msg and f"{rel}: changed during the bump by someone else, preserved" in msg
    after = _snapshot(repo)
    assert after.pop(rel) == FOREIGN and before.pop(rel) != FOREIGN
    assert after == before


def test_rollback_still_restores_what_a_failed_tool_step_left_half_written(tmp_path, monkeypatch):
    # Positive control: a path the failing step itself was writing is the bump's own, whatever it holds.
    repo, _, new = _prepare(tmp_path)
    before = _snapshot(repo)
    real = version_bump._run_tool

    def tool(root, *args):
        real(root, *args)
        if args == ("release_bundle.py", "--pin"):
            (repo / "artifacts" / f"RELEASE_BUNDLE_v{new}.sha256").write_bytes(b"half a pi")
            raise version_bump.BumpError("pin step died")

    monkeypatch.setattr(version_bump, "_run_tool", tool)
    with pytest.raises(version_bump.BumpError, match="every file the bump touched was restored"):
        version_bump.bump(repo, new)
    assert _snapshot(repo) == before


def test_drift_names_a_stale_manifest_path_in_the_readme_status_line(tmp_path):
    repo = _copy_repo(tmp_path)
    v = release_gate.read_version(repo)
    path = repo / "README.md"
    text = path.read_text(encoding="utf-8")
    line = next(ln for ln in text.splitlines() if ln.startswith("**Status:** v"))
    path.write_text(text.replace(line, line + " `artifacts/FREEZE_MANIFEST_v0.0.1.json`", 1), encoding="utf-8", newline="\n")
    assert version_bump.version_drift(repo, v) == ["README.md: lockstep line names FREEZE_MANIFEST_v0.0.1.json"]
