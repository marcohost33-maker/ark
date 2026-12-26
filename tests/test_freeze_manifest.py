from __future__ import annotations

import importlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "TOOLS"
sys.path.insert(0, str(TOOLS))


@pytest.fixture(scope="module")
def freeze_mod():
    return importlib.import_module("freeze_manifest")


def test_freeze_manifest_in_sync_against_repo(freeze_mod):
    """Sync case -> green: the committed manifest matches the working tree."""
    negs = freeze_mod.verify_manifest(str(ROOT / freeze_mod.DEFAULT_MANIFEST))
    assert negs == [], negs


def _mini_repo(freeze_mod, tmp_path: Path) -> Path:
    """Build a tiny repo with one tracked file + a freeze manifest covering it."""
    repo = tmp_path / "repo"
    (repo / "artifacts").mkdir(parents=True)
    tracked = repo / "data.txt"
    tracked.write_text("hello\n", encoding="utf-8")
    manifest = {
        "artifact": "mini",
        "created_utc": "2026-12-26T00:00:00+00:00",
        "files": [
            {
                "path": "data.txt",
                "sha256": freeze_mod.sha256_file(str(tracked)),
                "bytes": tracked.stat().st_size,
            }
        ],
    }
    mpath = repo / "artifacts" / "manifest.json"
    mpath.write_text(json.dumps(manifest), encoding="utf-8")
    return repo


def _policy_repo_with_unpinned_required_file(freeze_mod, tmp_path: Path) -> Path:
    """Build a tiny repo where one required coverage file is not pinned."""
    repo = tmp_path / "policy-repo"
    (repo / "artifacts").mkdir(parents=True)
    (repo / "TOOLS").mkdir()
    pinned = repo / "TOOLS" / "known.py"
    unpinned = repo / "TOOLS" / "unpinned.py"
    pinned.write_text("VALUE = 1\n", encoding="utf-8")
    unpinned.write_text("VALUE = 2\n", encoding="utf-8")
    manifest = {
        "artifact": "mini-policy",
        "created_utc": "2026-12-26T00:00:00+00:00",
        "files": [
            {
                "path": "TOOLS/known.py",
                "sha256": freeze_mod.sha256_file(str(pinned)),
                "bytes": pinned.stat().st_size,
            }
        ],
    }
    (repo / "artifacts" / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return repo


def test_freeze_gate_green_when_synced(freeze_mod, tmp_path):
    repo = _mini_repo(freeze_mod, tmp_path)
    negs = freeze_mod.verify_manifest(str(repo / "artifacts" / "manifest.json"), root=str(repo))
    assert negs == []


def test_freeze_gate_red_on_content_drift(freeze_mod, tmp_path):
    """Drift case -> RED: file content changed after freeze -> MANIFEST_MISMATCH."""
    repo = _mini_repo(freeze_mod, tmp_path)
    (repo / "data.txt").write_text("hello world, grown\n", encoding="utf-8")
    negs = freeze_mod.verify_manifest(str(repo / "artifacts" / "manifest.json"), root=str(repo))
    assert "NEG.ARCHIVE.MANIFEST_MISMATCH" in negs


def test_freeze_gate_red_on_missing_file(freeze_mod, tmp_path):
    """Drift case -> RED: tracked file deleted -> MISSING_FILE."""
    repo = _mini_repo(freeze_mod, tmp_path)
    (repo / "data.txt").unlink()
    negs = freeze_mod.verify_manifest(str(repo / "artifacts" / "manifest.json"), root=str(repo))
    assert "NEG.ARCHIVE.MISSING_FILE" in negs


def test_freeze_gate_red_on_byte_only_drift(freeze_mod, tmp_path):
    """Even a same-hash-impossible byte mismatch must trip (defense in depth)."""
    repo = _mini_repo(freeze_mod, tmp_path)
    mpath = repo / "artifacts" / "manifest.json"
    manifest = json.loads(mpath.read_text(encoding="utf-8"))
    manifest["files"][0]["bytes"] = 9999  # tamper recorded length only
    mpath.write_text(json.dumps(manifest), encoding="utf-8")
    negs = freeze_mod.verify_manifest(str(mpath), root=str(repo))
    assert "NEG.ARCHIVE.MANIFEST_MISMATCH" in negs


def test_freeze_gate_red_on_unpinned_required_coverage_file(freeze_mod, tmp_path):
    """Coverage case -> RED: a required file class exists but is not pinned."""
    repo = _policy_repo_with_unpinned_required_file(freeze_mod, tmp_path)
    negs = freeze_mod.verify_manifest(str(repo / "artifacts" / "manifest.json"), root=str(repo))
    assert "NEG.ARCHIVE.UNPINNED_REQUIRED_FILE" in negs


def test_freeze_gate_red_on_duplicate_manifest_path(freeze_mod, tmp_path):
    """Duplicate path entries are ambiguous and must fail closed."""
    repo = _mini_repo(freeze_mod, tmp_path)
    mpath = repo / "artifacts" / "manifest.json"
    manifest = json.loads(mpath.read_text(encoding="utf-8"))
    manifest["files"].append(dict(manifest["files"][0]))
    mpath.write_text(json.dumps(manifest), encoding="utf-8")
    negs = freeze_mod.verify_manifest(str(mpath), root=str(repo))
    assert "NEG.ARCHIVE.MANIFEST_MISMATCH" in negs


def test_freeze_gate_red_on_empty_manifest(freeze_mod, tmp_path):
    repo = tmp_path / "r2"
    (repo / "artifacts").mkdir(parents=True)
    mpath = repo / "artifacts" / "manifest.json"
    mpath.write_text(json.dumps({"artifact": "x", "files": []}), encoding="utf-8")
    negs = freeze_mod.verify_manifest(str(mpath), root=str(repo))
    assert "NEG.ARCHIVE.MANIFEST_MISMATCH" in negs


def test_freeze_gate_red_on_malformed_manifest(freeze_mod, tmp_path):
    repo = tmp_path / "r3"
    (repo / "artifacts").mkdir(parents=True)
    mpath = repo / "artifacts" / "manifest.json"
    mpath.write_text("{ not json", encoding="utf-8")
    negs = freeze_mod.verify_manifest(str(mpath), root=str(repo))
    assert "NEG.ARCHIVE.MANIFEST_MISMATCH" in negs


@pytest.mark.parametrize(
    "text",
    [
        '{"files": [], "files": [{"path": "TOOLS/known.py"}]}',  # duplicate key (I-JSON)
        '{"artifact": NaN, "files": [{"path": "TOOLS/known.py"}]}',  # non-finite number
        '[{"path": "TOOLS/known.py"}]',  # not an object: was an AttributeError crash
    ],
    ids=["duplicate-key", "nan", "not-an-object"],
)
def test_freeze_gate_red_on_non_strict_manifest_json(freeze_mod, tmp_path, text):
    repo = tmp_path / "r4"
    (repo / "artifacts").mkdir(parents=True)
    mpath = repo / "artifacts" / "manifest.json"
    mpath.write_text(text, encoding="utf-8")
    assert freeze_mod.verify_manifest(str(mpath), root=str(repo)) == ["NEG.ARCHIVE.MANIFEST_MISMATCH"]


def test_strict_json_loads_accepts_what_json_accepts_otherwise(freeze_mod):
    text = '{"a": 1, "b": [1.5, -2, null, true], "c": {"a": "x"}}'
    assert freeze_mod.strict_json_loads(text) == json.loads(text)


def test_freeze_gate_red_if_manifest_pins_itself(freeze_mod, tmp_path):
    """The manifest must never pin its own path (chicken/egg) -> drift signal."""
    repo = tmp_path / "r4"
    (repo / "artifacts").mkdir(parents=True)
    # The manifest at the path the gate excludes as "itself" (DEFAULT_MANIFEST), pinning that path.
    self_rel = freeze_mod.DEFAULT_MANIFEST.replace("\\", "/")
    real = repo / self_rel
    manifest = {
        "artifact": "x",
        "files": [{"path": self_rel, "sha256": "0", "bytes": 0}],
    }
    real.write_text(json.dumps(manifest), encoding="utf-8")
    negs = freeze_mod.verify_manifest(str(real), root=str(repo))
    assert "NEG.ARCHIVE.MANIFEST_MISMATCH" in negs


def test_regenerate_then_verify_roundtrip(freeze_mod, tmp_path):
    """Regenerate from drifted tree -> verify green (re-freeze closes drift)."""
    repo = _mini_repo(freeze_mod, tmp_path)
    (repo / "data.txt").write_text("grown content here\n", encoding="utf-8")
    mpath = repo / "artifacts" / "manifest.json"
    new_manifest = freeze_mod.regenerate_manifest(str(mpath), root=str(repo))
    mpath.write_text(json.dumps(new_manifest), encoding="utf-8")
    negs = freeze_mod.verify_manifest(str(mpath), root=str(repo))
    assert negs == []


def test_regenerate_adds_missing_required_policy_paths(freeze_mod, tmp_path):
    """Regenerate must close required coverage gaps, not only refresh existing entries."""
    repo = _policy_repo_with_unpinned_required_file(freeze_mod, tmp_path)
    mpath = repo / "artifacts" / "manifest.json"
    new_manifest = freeze_mod.regenerate_manifest(str(mpath), root=str(repo))
    pinned = {e["path"] for e in new_manifest["files"]}
    assert {"TOOLS/known.py", "TOOLS/unpinned.py"} <= pinned
    mpath.write_text(json.dumps(new_manifest), encoding="utf-8")
    assert freeze_mod.verify_manifest(str(mpath), root=str(repo)) == []


def test_add_paths_extends_coverage_then_verify_green(freeze_mod, tmp_path):
    """add_paths pins a previously-untracked file; the gate is green afterward."""
    repo = _mini_repo(freeze_mod, tmp_path)
    extra = repo / "extra.txt"
    extra.write_text("more content\n", encoding="utf-8")
    mpath = repo / "artifacts" / "manifest.json"
    new_manifest = freeze_mod.add_paths(str(mpath), ["extra.txt"], root=str(repo))
    mpath.write_text(json.dumps(new_manifest), encoding="utf-8")
    pinned = {e["path"] for e in new_manifest["files"]}
    assert {"data.txt", "extra.txt"} <= pinned
    assert freeze_mod.verify_manifest(str(mpath), root=str(repo)) == []


def test_add_paths_rejects_nonexistent_file(freeze_mod, tmp_path):
    """Fail-closed: adding a path with no working-tree file raises (no silent skip)."""
    repo = _mini_repo(freeze_mod, tmp_path)
    mpath = repo / "artifacts" / "manifest.json"
    with pytest.raises(FileNotFoundError):
        freeze_mod.add_paths(str(mpath), ["ghost.txt"], root=str(repo))


def test_add_paths_refuses_to_pin_the_manifest_itself(freeze_mod, tmp_path):
    """Fail-closed: the manifest must never pin its own path (chicken/egg)."""
    repo = _mini_repo(freeze_mod, tmp_path)
    mpath = repo / "artifacts" / "manifest.json"
    with pytest.raises(ValueError):
        freeze_mod.add_paths(str(mpath), [freeze_mod.DEFAULT_MANIFEST], root=str(repo))


def test_add_paths_is_idempotent(freeze_mod, tmp_path):
    """Re-adding an already-covered path does not duplicate entries."""
    repo = _mini_repo(freeze_mod, tmp_path)
    mpath = repo / "artifacts" / "manifest.json"
    new_manifest = freeze_mod.add_paths(str(mpath), ["data.txt"], root=str(repo))
    paths = [e["path"] for e in new_manifest["files"]]
    assert paths.count("data.txt") == 1


def test_committed_manifest_pins_the_integrity_tool_itself(freeze_mod):
    """Issue #9 regression: the freeze tool + its tests are pinned by their own gate."""
    manifest = freeze_mod.load_manifest(
        str(ROOT / freeze_mod.DEFAULT_MANIFEST)
    )
    pinned = {e["path"] for e in manifest["files"]}
    for required in (
        "TOOLS/freeze_manifest.py",
        "tests/test_freeze_manifest.py",
        "tests/test_semver.py",
        "tests/test_tools_smoke.py",
    ):
        assert required in pinned, f"self-trust gap: {required} not pinned"


def test_committed_manifest_covers_every_required_policy_path(freeze_mod):
    """ARK-NG-002 coverage-policy regression: no required class may be silently unpinned."""
    manifest = freeze_mod.load_manifest(
        str(ROOT / freeze_mod.DEFAULT_MANIFEST)
    )
    pinned = {e["path"] for e in manifest["files"]}
    required = freeze_mod.discover_required_paths(str(ROOT))
    assert required <= pinned, f"unpinned required files: {sorted(required - pinned)}"


def test_refreeze_of_unchanged_content_is_byte_idempotent(freeze_mod, tmp_path):
    """A re-freeze without a content change must not move created_utc (and with it the bundle pin)."""
    repo = _mini_repo(freeze_mod, tmp_path)
    mpath = repo / "artifacts" / "manifest.json"
    first = freeze_mod.regenerate_manifest(str(mpath), root=str(repo))
    first["created_utc"] = "2000-01-01T00:00:00+00:00"  # any earlier freeze time
    mpath.write_text(json.dumps(first), encoding="utf-8")
    again = freeze_mod.regenerate_manifest(str(mpath), root=str(repo))
    assert again == first
    assert freeze_mod.add_paths(str(mpath), [first["files"][0]["path"]], root=str(repo)) == first


def test_refreeze_of_changed_content_gets_a_new_freeze_time(freeze_mod, tmp_path):
    repo = _mini_repo(freeze_mod, tmp_path)
    mpath = repo / "artifacts" / "manifest.json"
    first = freeze_mod.regenerate_manifest(str(mpath), root=str(repo))
    first["created_utc"] = "2000-01-01T00:00:00+00:00"
    mpath.write_text(json.dumps(first), encoding="utf-8")
    (repo / "data.txt").write_text("grown content here\n", encoding="utf-8")
    again = freeze_mod.regenerate_manifest(str(mpath), root=str(repo))
    assert again["created_utc"] != "2000-01-01T00:00:00+00:00"
    assert again["files"] != first["files"]


@pytest.mark.parametrize("change", [
    {"artifact": None}, {"artifact": 5}, {"artifact": ""}, {"artifact": "ARK-Core_v9.9.9_freeze"},
    {"created_utc": "yesterday"}, {"note": 1},
])
def test_what_the_gate_refuses_about_the_form_a_refreeze_repairs(freeze_mod, tmp_path, change):
    repo = _mini_repo(freeze_mod, tmp_path)
    mpath = repo / "artifacts" / "FREEZE_MANIFEST_v1.0.0.json"
    good = freeze_mod.load_manifest(str(repo / "artifacts" / "manifest.json"))
    good["artifact"] = "ARK-Core_v1.0.0_freeze"
    mpath.write_text(json.dumps(good), encoding="utf-8")
    assert freeze_mod.verify_manifest(str(mpath), root=str(repo)) == []
    mpath.write_text(json.dumps({**good, **change}), encoding="utf-8")
    want = "NEG.ARCHIVE.MANIFEST_MISMATCH" if "artifact" in change else "NEG.ARCHIVE.SCHEMA_FAIL"
    assert freeze_mod.verify_manifest(str(mpath), root=str(repo)) == [want]
    again = freeze_mod.regenerate_manifest(str(mpath), root=str(repo))
    mpath.write_text(json.dumps(again), encoding="utf-8")
    assert freeze_mod.verify_manifest(str(mpath), root=str(repo)) == []
    assert (again["created_utc"] == good["created_utc"]) == ("created_utc" not in change)  # same content, same freeze


def test_a_manifest_under_another_name_still_needs_an_artifact(freeze_mod, tmp_path):
    repo = _mini_repo(freeze_mod, tmp_path)
    mpath = repo / "artifacts" / "manifest.json"
    manifest = freeze_mod.load_manifest(str(mpath))
    del manifest["artifact"]
    mpath.write_text(json.dumps(manifest), encoding="utf-8")
    assert freeze_mod.verify_manifest(str(mpath), root=str(repo)) == ["NEG.ARCHIVE.MANIFEST_MISMATCH"]


@pytest.mark.parametrize("length", [1.0, "1", None, True])  # 1.0 and True are equal to 1
def test_a_length_is_an_integer(freeze_mod, tmp_path, length):
    repo = _mini_repo(freeze_mod, tmp_path)
    mpath = repo / "artifacts" / "manifest.json"
    (repo / "data.txt").write_bytes(b"x")  # one byte on every OS, no newline translation
    manifest = freeze_mod.regenerate_manifest(str(mpath), root=str(repo))
    assert manifest["files"][0]["bytes"] == 1
    manifest["files"][0]["bytes"] = length
    mpath.write_text(json.dumps(manifest), encoding="utf-8")
    assert freeze_mod.verify_manifest(str(mpath), root=str(repo)) == ["NEG.ARCHIVE.MANIFEST_MISMATCH"]
    again = freeze_mod.regenerate_manifest(str(mpath), root=str(repo))
    assert type(again["files"][0]["bytes"]) is int  # == cannot tell it from 1.0 or True
    mpath.write_text(json.dumps(again), encoding="utf-8")
    assert freeze_mod.verify_manifest(str(mpath), root=str(repo)) == []


@pytest.mark.parametrize("spoil", [
    lambda files: files.reverse(), lambda files: files.append(dict(files[0])), lambda files: files[0].update(mode="0644"),
    lambda files: files[0].update(sha256=files[0]["sha256"].upper()), lambda files: files[0].pop("bytes"),
    lambda files: files.append("x"), lambda files: files.append({"path": 5}),
], ids=["order", "twice", "member", "case", "no-length", "no-object", "no-path"])
def test_a_refreeze_repairs_every_fault_of_the_file_list(freeze_mod, tmp_path, spoil):
    repo = _mini_repo(freeze_mod, tmp_path)
    mpath = repo / "artifacts" / "manifest.json"
    (repo / "TOOLS").mkdir()
    (repo / "TOOLS" / "x.py").write_text("X = 1\n", encoding="utf-8")
    manifest = freeze_mod.regenerate_manifest(str(mpath), root=str(repo))
    assert len(manifest["files"]) == 2
    spoil(manifest["files"])
    mpath.write_text(json.dumps(manifest), encoding="utf-8")
    assert freeze_mod.verify_manifest(str(mpath), root=str(repo)) != []
    mpath.write_text(json.dumps(freeze_mod.regenerate_manifest(str(mpath), root=str(repo))), encoding="utf-8")
    assert freeze_mod.verify_manifest(str(mpath), root=str(repo)) == []


def test_the_command_line_says_that_it_repaired_a_length(freeze_mod, tmp_path):
    copy = tmp_path / Path(freeze_mod.DEFAULT_MANIFEST).name
    manifest = freeze_mod.load_manifest(str(ROOT / freeze_mod.DEFAULT_MANIFEST))
    manifest["files"][0]["bytes"] = float(manifest["files"][0]["bytes"])
    copy.write_text(json.dumps(manifest), encoding="utf-8")
    call = [sys.executable, str(ROOT / "TOOLS" / "freeze_manifest.py"), "--manifest", str(copy), "--regenerate"]
    said = [subprocess.run(call, capture_output=True, text=True, timeout=60).stdout.split(" ")[0] for _ in "12"]
    assert said == ["re-froze", "already"]
