"""An option given twice is refused by every tool, not only by the run gate.

argparse keeps the last value. What the first one asked for did not happen, and the exit code was 0.
"""
from __future__ import annotations

import ast
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "TOOLS"))
import release_bundle  # noqa: E402

TWICE = "given more than once"


@pytest.fixture(scope="module")
def bundle(tmp_path_factory):
    out = tmp_path_factory.mktemp("bundle")
    assert release_bundle.main(["--root", str(ROOT), "--out", str(out)]) == 0
    return next(out.iterdir())


def _refused(capsys, args) -> bool:
    with pytest.raises(SystemExit) as stop:
        release_bundle.main(args)
    return stop.value.code == 2 and TWICE in capsys.readouterr().err


def test_a_second_bundle_does_not_hide_a_bad_one(bundle, tmp_path, capsys):
    bad = tmp_path / "bad.tar"
    bad.write_bytes(bundle.read_bytes() + b"x")
    assert release_bundle.main(["--verify", str(bad)]) == 1
    assert _refused(capsys, ["--verify", str(bad), "--verify", str(bundle)])


def test_a_second_digest_does_not_hide_a_wrong_one(bundle, capsys):
    digest = release_bundle.sha256_hex(bundle.read_bytes())
    assert release_bundle.main(["--verify", str(bundle), "--sha256", digest]) == 0
    assert release_bundle.main(["--verify", str(bundle), "--sha256", "0" * 64]) == 1
    assert _refused(capsys, ["--verify", str(bundle), "--sha256", "0" * 64, "--sha256", digest])


def test_an_empty_bundle_name_is_a_usage_error_not_a_crash():
    """An unset variable of a script."""
    assert release_bundle.main(["--verify", ""]) == 2


def test_the_freeze_manifest_does_not_drop_the_first_path(tmp_path):
    """`--add a --add b` pinned b alone and said "added 1 path(s)"."""
    for name in ("TOOLS", "artifacts"):
        shutil.copytree(ROOT / name, tmp_path / name, ignore=shutil.ignore_patterns("__pycache__"))
    manifest = tmp_path / "artifacts" / f"FREEZE_MANIFEST_v{(ROOT / 'VERSION').read_text(encoding='utf-8').strip()}.json"
    before = manifest.read_bytes()
    for name in ("a.md", "b.md"):
        (tmp_path / name).write_text(name, encoding="utf-8")
    done = subprocess.run([sys.executable, str(tmp_path / "TOOLS" / "freeze_manifest.py"), "--add", "a.md", "--add", "b.md"],
                          capture_output=True, text=True, timeout=60)
    assert done.returncode == 2 and TWICE in done.stderr
    assert manifest.read_bytes() == before


def test_every_tool_uses_the_parser_that_refuses_it():
    """A closed rule: a new tool with the parser of the standard library would bring the defect back."""
    found = {
        path.name
        for path in (ROOT / "TOOLS").glob("*.py")
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
        if isinstance(node, ast.Attribute) and node.attr == "ArgumentParser"
        and isinstance(node.value, ast.Name) and node.value.id == "argparse"
        or isinstance(node, ast.ImportFrom) and node.module == "argparse"
    }
    assert found == {"ark_cli.py"}


def test_the_parser_can_be_used_again():
    import ark_cli
    parser = ark_cli.ArgumentParser()
    parser.add_argument("--one", action="store")
    parser.add_mutually_exclusive_group().add_argument("--two")
    parser.add_argument("rest", nargs="*")
    for _ in range(2):  # what one call was given does not count for the next
        args = parser.parse_args(["--one", "1", "--two=2", "a", "b"])
        assert (args.one, args.two, args.rest) == ("1", "2", ["a", "b"])
    for twice in (["--one", "1", "--one", "1"], ["--two", "1", "--tw", "2"]):  # the same value, a shortened name
        with pytest.raises(SystemExit) as stop:
            parser.parse_args(twice)
        assert stop.value.code == 2
