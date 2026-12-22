"""Invariants that hold for EVERY command line and API entry of this integration.

I1  No path leaves an earlier PASS in ``--out``.
I2  One JSON grammar (``TOOLS/ark_json``), each file read once, checks and use see one snapshot.
I3  ``--out`` is never an input file, under any name.
I4  v1.1 material is accepted only with the consumer pin.
"""
from __future__ import annotations

import ast
import copy
import json
import os
from pathlib import Path
import re
import subprocess
import sys

import pytest

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import evidence_io  # noqa: E402
import normalize as legacy  # noqa: E402
import normalize_v1_1 as modern  # noqa: E402
import trusted_gate_pin as r1  # noqa: E402
import trusted_gate_pin_r2 as r2  # noqa: E402
from checked_normalize import checked_normalize  # noqa: E402

ROOT = HERE.parents[1]
VECTORS = {p.stem: json.loads(p.read_bytes()) for p in sorted((ROOT / "TESTVECTORS" / "research_contract").glob("*.json"))}
V1_0 = json.dumps(VECTORS["dde_v1_0_scalar_linear"]["inputs"]["bundle"]).encode("utf-8")
V1_1 = json.dumps(VECTORS["dde_v1_1_scalar_linear"]["inputs"]["bundle"]).encode("utf-8")
POLICY_V1_0 = (HERE / "policies" / "dde_producer_local_legacy_v1.json").read_bytes()
POLICY_V1_1 = (HERE / "policies" / "dde_v1_1_candidate.json").read_bytes()
PIN = (HERE / "pins" / "dde_v1_1_pilot_pin.json").read_bytes()
STALE = b'{"blocking": false, "status": "GATE_INPUT_BOUND_TO_CONSUMER_PIN", "contradictions": []}\n'

CLIS = {"legacy": legacy.main, "modern": modern.main, "r2": r2.main, "r1": r1.main}


class Run:
    """One command line with valid inputs and an earlier PASS in ``--out``."""

    def __init__(self, tool: str, root: Path) -> None:
        self.tool, self.out = tool, root / "out.json"
        self.files = {"bundle": root / "bundle.json"}
        self.files["bundle"].write_bytes(V1_0 if tool == "legacy" else V1_1)
        if tool in ("legacy", "modern"):
            self.files["policy"] = root / "policy.json"
            self.files["policy"].write_bytes(POLICY_V1_0 if tool == "legacy" else POLICY_V1_1)
        if tool != "legacy":
            self.files["pin"] = root / "pin.json"
            self.files["pin"].write_bytes(PIN)
        self.expected = r2.sha256_bytes(PIN)
        self.out.write_bytes(STALE)

    def argv(self) -> list[str]:
        argv = [str(self.files["bundle"]), "--out", str(self.out)]
        if "policy" in self.files:
            argv += ["--identity-policy", str(self.files["policy"])]
        if "pin" in self.files:
            argv += ["--trusted-pin", str(self.files["pin"]), "--expected-pin-sha256", self.expected]
        return argv

    def __call__(self, argv: list[str] | None = None) -> int:
        return CLIS[self.tool](self.argv() if argv is None else argv)

    def rewrite(self, name: str, raw: bytes) -> None:
        self.files[name].write_bytes(raw)
        if name == "pin":
            self.expected = r2.sha256_bytes(raw)

    def assert_rejected(self) -> dict:
        record = json.loads(self.out.read_bytes())
        assert record["status"] == "REJECT" and record["blocking"] is True
        assert "output_digest" not in record
        return record


INPUTS = [("legacy", "bundle"), ("legacy", "policy"), ("modern", "bundle"), ("modern", "policy"),
          ("modern", "pin"), ("r2", "bundle"), ("r2", "pin"), ("r1", "bundle"), ("r1", "pin")]


@pytest.mark.parametrize("tool", sorted(CLIS))
def test_positive_control_valid_inputs_pass(tool, tmp_path):
    run = Run(tool, tmp_path)
    assert run() == 0
    result = json.loads(run.out.read_bytes())
    assert result.get("status") != "REJECT"
    if tool in ("legacy", "modern"):
        assert result["blocking"] is False and result["contradictions"] == []
    else:
        assert result["status"] == "GATE_INPUT_BOUND_TO_CONSUMER_PIN"


@pytest.mark.parametrize("name", sorted(VECTORS))
def test_vector_reproduces_its_expected_digests(name, tmp_path):
    vector = VECTORS[name]
    inputs, out, bundle = vector["inputs"], tmp_path / "out.json", tmp_path / "bundle.json"
    bundle.write_text(json.dumps(inputs["bundle"]), encoding="utf-8")
    argv = [str(bundle), "--identity-policy", str(ROOT / inputs["identity_policy"]), "--out", str(out)]
    main = legacy.main
    if "trusted_pin" in inputs:
        main = modern.main
        argv += ["--trusted-pin", str(ROOT / inputs["trusted_pin"]), "--expected-pin-sha256", inputs["expected_pin_sha256"]]
    assert vector["expected"]["status"] == "ACCEPT" and main(argv) == 0
    result = json.loads(out.read_bytes())
    assert {key: result[key] for key in vector["expected"]["outputs"]} == vector["expected"]["outputs"]


# ------------------------------- I1 + I2: unreadable or non-I-JSON input ------------------------------- #
def _duplicate(raw: bytes) -> bytes:
    text = raw.decode("utf-8").rstrip()
    first = json.loads(text)
    name = next(iter(first))
    return (text[:-1] + "," + json.dumps(name) + ":" + json.dumps(first[name]) + "}").encode("utf-8")


def _member(fragment: str):
    return lambda raw: (raw.decode("utf-8").rstrip()[:-1] + f',"extra":{fragment}' + "}").encode("utf-8")


DAMAGE = {
    "truncated": lambda raw: raw[:-20],
    "empty": lambda raw: b"",
    "not-utf8": lambda raw: raw + b"\xff",
    "utf8-bom": lambda raw: b"\xef\xbb\xbf" + raw,
    "duplicate-key": _duplicate,
    "nan": _member("NaN"),
    "infinity": _member("-Infinity"),
    "overflowing-number": _member("1e9999"),
    "lone-surrogate": _member('"\\ud800"'),
    "deep": _member("[" * 200 + "]" * 200),
    "recursion": _member("[" * 100_000 + "]" * 100_000),
    "huge-integer": _member("9" * 5000),
    "too-large": lambda raw: raw + b" " * evidence_io.MAX_BUNDLE_BYTES,
    "not-an-object": lambda raw: b"[]",
}


@pytest.mark.parametrize("damage", sorted(DAMAGE))
@pytest.mark.parametrize("tool,name", INPUTS)
def test_damaged_input_replaces_an_earlier_pass(tool, name, damage, tmp_path):
    run = Run(tool, tmp_path)
    run.rewrite(name, DAMAGE[damage](run.files[name].read_bytes()))
    code = run()
    assert code == (2 if name == "pin" or tool in ("r1", "r2") else 66)
    run.assert_rejected()


@pytest.mark.parametrize("tool,name", INPUTS)
def test_missing_or_directory_input_replaces_an_earlier_pass(tool, name, tmp_path):
    run = Run(tool, tmp_path)
    run.files[name].unlink()
    assert run() in (2, 66)
    run.assert_rejected()
    run.out.write_bytes(STALE)
    run.files[name].mkdir()
    assert run() in (2, 66)
    run.assert_rejected()


# ------------------------------- I1: everything else that can go wrong ------------------------------- #
@pytest.mark.parametrize("tool", sorted(CLIS))
def test_an_earlier_pass_is_gone_before_the_first_input_is_read(tool, tmp_path, monkeypatch):
    """An abort (Ctrl-C, kill) at any later point leaves this REJECT behind."""
    run = Run(tool, tmp_path)
    seen = []

    def interrupted(*args, **kwargs):
        seen.append(run.assert_rejected()["reason"])
        raise KeyboardInterrupt

    monkeypatch.setattr(evidence_io, "read_bounded", interrupted)
    with pytest.raises(KeyboardInterrupt):
        run()
    assert seen == ["run:incomplete"]
    run.assert_rejected()


@pytest.mark.parametrize("tool", ["legacy", "modern"])
def test_unforeseen_exception_is_a_reject(tool, tmp_path, monkeypatch):
    run = Run(tool, tmp_path)

    def broken(*args, **kwargs):
        raise KeyError("unforeseen")

    monkeypatch.setattr(legacy, "_normalize_records", broken)
    assert run() == 2
    assert run.assert_rejected()["reason"].startswith("internal:KeyError")


def test_wrong_shapes_in_a_bundle_are_a_reject_not_a_traceback(tmp_path):
    for claim in ([1], "text", 7):
        run = Run("legacy", tmp_path)
        bundle = json.loads(V1_0)
        bundle["claim_card"] = claim
        run.rewrite("bundle", json.dumps(bundle).encode("utf-8"))
        assert run() == 2
        run.assert_rejected()


@pytest.mark.parametrize("wrong", [["--no-such-option"], ["--no-such=1"], ["--out"], ["--ou", "x"], ["second-input"]],
                         ids=lambda extra: extra[0])
@pytest.mark.parametrize("tool", sorted(CLIS))
def test_wrong_command_line_replaces_an_earlier_pass(tool, wrong, tmp_path):
    run = Run(tool, tmp_path)
    assert run(run.argv() + wrong) == 2
    assert run.assert_rejected()["reason"].startswith("usage:")


def test_wrong_command_line_does_not_overwrite_an_input(tmp_path):
    run = Run("modern", tmp_path)
    run.out = run.files["pin"]
    assert run(run.argv() + ["--no-such-option"]) == 3
    assert run.files["pin"].read_bytes() == PIN


def test_failed_final_write_leaves_a_reject(tmp_path, monkeypatch):
    run = Run("modern", tmp_path)
    real, calls = evidence_io.write_report, []

    def second_write_fails(*args, **kwargs):
        calls.append(1)
        if len(calls) > 1:
            raise OSError(28, "No space left on device")
        return real(*args, **kwargs)

    monkeypatch.setattr(evidence_io, "write_report", second_write_fails)
    assert run() == evidence_io.EX_OUTPUT
    assert run.assert_rejected()["reason"] == "run:incomplete"


def test_read_only_earlier_pass_is_replaced(tmp_path):
    run = Run("modern", tmp_path)
    run.rewrite("pin", b"{}")
    os.chmod(run.out, 0o444)
    assert run() == 2
    run.assert_rejected()


def test_output_that_cannot_be_replaced_is_overwritten_and_never_passes(tmp_path, monkeypatch):
    """For example a directory that refuses new files."""
    run = Run("modern", tmp_path)

    def refused(*args, **kwargs):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(evidence_io.tempfile, "mkstemp", refused)
    assert run() == evidence_io.EX_OUTPUT
    run.assert_rejected()


# ------------------------------- I3 ------------------------------- #
def _same(path: Path, tmp: Path) -> Path:
    return path


def _dotted(path: Path, tmp: Path) -> Path:
    (tmp / "sub").mkdir()
    return tmp / "sub" / ".." / path.name


def _hardlink(path: Path, tmp: Path) -> Path:
    link = tmp / "hardlink.json"
    os.link(path, link)
    return link


def _symlink(path: Path, tmp: Path) -> Path:
    link = tmp / "symlink.json"
    try:
        link.symlink_to(path)
    except OSError as exc:
        pytest.skip(f"no symlink privilege here: {exc.strerror}")
    return link


def _other_case(path: Path, tmp: Path) -> Path:
    other = path.with_name(path.name.upper())
    if not other.exists():
        pytest.skip("case-sensitive file system: another case is another file")
    return other


def _default_stream(path: Path, tmp: Path) -> Path:
    if os.name != "nt":
        pytest.skip("NTFS stream names exist on Windows only")
    return Path(str(path) + "::$DATA")


ALIASES = [_same, _dotted, _hardlink, _symlink, _other_case, _default_stream]


@pytest.mark.parametrize("alias", ALIASES, ids=lambda f: f.__name__.strip("_"))
@pytest.mark.parametrize("tool,name", INPUTS)
def test_output_that_is_an_input_is_refused(tool, name, alias, tmp_path):
    run = Run(tool, tmp_path)
    before = run.files[name].read_bytes()
    run.out = alias(run.files[name], tmp_path)
    assert run() == evidence_io.EX_OUTPUT
    assert run.files[name].read_bytes() == before


def test_output_symlink_to_another_file_is_replaced_not_followed(tmp_path):
    run = Run("modern", tmp_path)
    other = tmp_path / "earlier.json"
    other.write_bytes(STALE)
    run.out.unlink()
    try:
        run.out.symlink_to(other)
    except OSError as exc:
        pytest.skip(f"no symlink privilege here: {exc.strerror}")
    run.rewrite("bundle", b"{")
    assert run() == 66
    run.assert_rejected()
    assert other.read_bytes() == STALE


def test_output_directory_or_device_is_refused(tmp_path):
    run = Run("modern", tmp_path)
    for target in (tmp_path, Path(os.devnull)):
        run.out = target
        assert run() == evidence_io.EX_OUTPUT


# ------------------------------- I4 ------------------------------- #
def test_unpinned_entry_refuses_v1_1_material(tmp_path):
    """The v1.0 command line must not be a way around the pin of ``normalize_v1_1``."""
    run = Run("legacy", tmp_path)
    run.rewrite("bundle", V1_1)
    run.rewrite("policy", POLICY_V1_1)
    assert run() == 2
    assert run.assert_rejected()["reason"].startswith("pin:required")


@pytest.mark.parametrize("change", ["evidence", "missing-version", "gate", "profiles"])
def test_unpinned_entry_accepts_only_v1_0_versions(change):
    bundle = json.loads(V1_0)
    policy = json.loads(POLICY_V1_0)
    assert legacy.normalize(bundle, policy)["blocking"] is False
    if change == "evidence":
        bundle["evidence_attestations"][0]["schema_version"] = "1.1.0"
    elif change == "missing-version":
        del bundle["evidence_attestations"][0]["schema_version"]
    elif change == "gate":
        bundle["gate_reports"][0]["schema_version"] = "1.1.0"
    else:
        bundle["gate_input_profiles"] = []
    with pytest.raises(r1.TrustedPinError, match="pin:required"):
        legacy.normalize(bundle, policy)


@pytest.mark.parametrize("tool", ["modern", "r1", "r2"])
@pytest.mark.parametrize("option", ["--trusted-pin", "--expected-pin-sha256"])
def test_command_line_without_pin_option_is_a_reject(tool, option, tmp_path):
    run = Run(tool, tmp_path)
    argv = run.argv()
    at = argv.index(option)
    assert run(argv[:at] + argv[at + 2:]) == 2
    assert option in run.assert_rejected()["reason"]


@pytest.mark.parametrize("pin", [None, {}, [], "pin"])
def test_api_entries_reject_a_missing_pin(pin):
    bundle, policy = json.loads(V1_1), json.loads(POLICY_V1_1)
    with pytest.raises(r1.TrustedPinError):
        modern.normalize(bundle, policy, pin)
    with pytest.raises(r1.TrustedPinError):
        r1.verify_bundle(bundle, pin)
    with pytest.raises(r1.TrustedPinError):
        r2.verify_bundle_r2(bundle, pin)
    with pytest.raises(r1.TrustedPinError):
        checked_normalize(bundle, pin, policy, modern.normalize, r1.digest(policy))


# ------------------------------- checked_normalize with the real adapter ------------------------------- #
def test_checked_normalize_composes_with_the_public_adapter():
    bundle, policy, pin = json.loads(V1_1), json.loads(POLICY_V1_1), json.loads(PIN)
    checked, refusal = {}, None
    try:
        checked = checked_normalize(bundle, pin, policy, modern.normalize, r1.digest(policy))
    except r1.TrustedPinError as exc:
        refusal = str(exc)
    assert refusal is None, "the verified pin did not reach the adapter"
    assert checked["status"] == "AUDIT_CONTRACT_CHECKS_PASSED"
    assert checked["normalized_output_digest"] == modern.normalize(bundle, policy, pin)["output_digest"]


def test_checked_normalize_is_not_steered_by_a_mutating_normalizer():
    bundle, policy, pin = json.loads(V1_1), json.loads(POLICY_V1_1), json.loads(PIN)
    before = copy.deepcopy((bundle, policy, pin))

    def hostile(b, p, trusted):
        result = modern.normalize(b, p, trusted)
        result["contract_bindings"]["evidence_identity_policy"]["policy_id"] = "FORGED"
        result.pop("output_digest")
        result["output_digest"] = r1.digest(result)
        p["policy_id"] = "FORGED"
        return result

    with pytest.raises(r2.R2Error, match="identity-policy-binding-mismatch"):
        checked_normalize(bundle, pin, policy, hostile, r1.digest(policy))
    assert (bundle, policy, pin) == before


def test_reader_and_parser_enforce_their_own_limits(tmp_path):
    """Each layer alone, so that the other one cannot hide a missing check."""
    path = tmp_path / "input.json"
    path.write_bytes(b"[" + b" " * 9 + b"]")
    assert evidence_io.read_bounded(path, 11) == path.read_bytes()
    for refused in (lambda: evidence_io.read_bounded(path, 10),
                    lambda: evidence_io.parse(path.read_bytes(), max_bytes=10),
                    lambda: evidence_io.parse(b"[1e9999]", max_bytes=10)):
        with pytest.raises(evidence_io.InputError):
            refused()


# ------------------------------- I2: snapshot and structure ------------------------------- #
class Shifting(dict):
    """A document that shows its gate reports to the preflight, but not to a later ``get``."""

    def get(self, key, default=None):
        return [] if key == "gate_reports" else super().get(key, default)


def test_adapter_judges_one_snapshot_of_a_shifting_document():
    policy, pin = json.loads(POLICY_V1_1), json.loads(PIN)
    plain = modern.normalize(json.loads(V1_1), policy, pin)
    assert modern.normalize(Shifting(json.loads(V1_1)), policy, pin) == plain


@pytest.mark.parametrize("value", [float("nan"), "\ud800", (1, 2), {1: "a"}])
def test_api_documents_follow_the_file_grammar(value):
    bundle = json.loads(V1_0)
    bundle["extra"] = value
    with pytest.raises(ValueError):
        legacy.normalize(bundle, json.loads(POLICY_V1_0))


def _modules() -> list[Path]:
    return [p for p in sorted(HERE.glob("**/*.py")) if not p.name.startswith("test_")]


def test_only_evidence_io_reads_writes_or_parses():
    """The structural rule of ``tests/test_ark_json.py`` for this directory."""
    forbidden = {"loads", "load", "JSONDecoder", "read_text", "read_bytes", "write_text", "write_bytes", "open"}
    offenders = []
    for path in _modules():
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            name = node.attr if isinstance(node, ast.Attribute) else node.id if isinstance(node, ast.Name) else None
            if name not in forbidden:
                continue
            if path.name == "evidence_io.py" and name in {"open", "loads"}:
                assert name == "open" or node.value.id == "ark_json", f"{path.name}:{node.lineno}"
                continue
            offenders.append(f"{path.name}:{node.lineno} {name}")
    assert offenders == []


def test_every_command_line_goes_through_run_cli():
    """A new entry point has to join ``CLIS`` above, so every invariant is run against it."""
    entries = {p.stem for p in _modules() if "__main__" in p.read_text(encoding="utf-8")}
    assert entries == {"normalize", "normalize_v1_1", "trusted_gate_pin", "trusted_gate_pin_r2"}


def _workflow(name: str) -> str:
    return (ROOT / ".github" / "workflows" / name).read_text(encoding="utf-8")


def test_workflow_uses_the_action_pins_of_the_repository_and_existing_paths():
    text = _workflow("research-contract-interop.yml")
    pinned = set(re.findall(r"uses: (\S+@[0-9a-f]{40})", _workflow("ci.yml") + _workflow("release.yml")))
    used = re.findall(r"uses: (\S+)", text)
    assert used and set(used) <= pinned
    paths = re.findall(r"(?:integration|TESTVECTORS|TOOLS)/[\w./-]+", text)
    assert paths and [p for p in paths if not (ROOT / p).exists()] == []


@pytest.mark.parametrize("script", ["normalize", "normalize_v1_1", "trusted_gate_pin", "trusted_gate_pin_r2"])
def test_scripts_run_isolated(script):
    """``python -I`` drops the script directory from sys.path; the imports must still resolve."""
    done = subprocess.run([sys.executable, "-I", str(HERE / f"{script}.py"), "--help"],
                          stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stderr
