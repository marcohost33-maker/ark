"""content_hash is verified, not only present (SPECS/KERNEL_CONTENT_HASH_v1.md).

Red at v1.2.0: a run whose payload was changed under ``content_hash: "x"`` or under an unchanged
hash was accepted, because the gate only checked that the member is not empty.
"""
from __future__ import annotations

import hashlib
import importlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "TOOLS"))
kh = importlib.import_module("kernel_hash")
vr = importlib.import_module("validate_run")
sm = importlib.import_module("severity_mapping")
EXAMPLE = ROOT / "examples" / "minimal_run"
MODEL = "kernel.model.json"


def _run(tmp_path: Path) -> Path:
    run = tmp_path / "run"
    shutil.copytree(EXAMPLE / "kernels", run / "kernels")
    return run


def _edit(run: Path, **members) -> None:
    path = run / "kernels" / MODEL
    kernel = json.loads(path.read_text(encoding="utf-8"))
    kernel.update(members)
    path.write_text(json.dumps(kernel), encoding="utf-8")


def _gate(report: dict, name: str) -> dict:
    return next(g for g in report["gate_results"] if g["gate"] == name)


# ----------------------------- RFC 8785 encoding ----------------------------- #
# IEEE 754 bit pattern -> text, RFC 8785 Appendix B.
RFC8785_NUMBERS = [
    ("0000000000000000", "0"), ("8000000000000000", "0"),
    ("0000000000000001", "5e-324"), ("8000000000000001", "-5e-324"),
    ("7fefffffffffffff", "1.7976931348623157e+308"), ("ffefffffffffffff", "-1.7976931348623157e+308"),
    ("4340000000000000", "9007199254740992"), ("c340000000000000", "-9007199254740992"),
    ("4430000000000000", "295147905179352830000"),
    ("44b52d02c7e14af5", "9.999999999999997e+22"), ("44b52d02c7e14af6", "1e+23"),
    ("44b52d02c7e14af7", "1.0000000000000001e+23"),
    ("444b1ae4d6e2ef4e", "999999999999999700000"), ("444b1ae4d6e2ef4f", "999999999999999900000"),
    ("444b1ae4d6e2ef50", "1e+21"),
    ("3eb0c6f7a0b5ed8c", "9.999999999999997e-7"), ("3eb0c6f7a0b5ed8d", "0.000001"),
    ("41b3de4355555553", "333333333.3333332"), ("41b3de4355555554", "333333333.33333325"),
    ("41b3de4355555555", "333333333.3333333"), ("41b3de4355555556", "333333333.3333334"),
    ("41b3de4355555557", "333333333.33333343"),
    ("becbf647612f3696", "-0.0000033333333333333333"), ("43143ff3c1cb0959", "1424953923781206.2"),
]


@pytest.mark.parametrize("bits, text", RFC8785_NUMBERS)
def test_numbers_follow_rfc_8785_appendix_b(bits, text):
    import struct

    assert kh.canonical_bytes(struct.unpack(">d", bytes.fromhex(bits))[0]) == text.encode()


def test_reference_documents_of_the_jcs_project():
    """`values` and `weird` from the testdata of cyberphone/json-canonicalization (Apache-2.0)."""
    values = json.loads(r'''{"numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],
        "string": "\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/", "literals": [null, true, false]}''')
    assert kh.canonical_bytes(values).decode() == (
        '{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],'
        '"string":"€$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}')
    weird = {"\u20ac": 1, "\r": 2, "\ufb33": 3, "1": 4, "\U0001f602": 5, "\u0080": 6, "\u00f6": 7, "</script>": 8}
    names = list(json.loads(kh.canonical_bytes(weird)))
    # U+1F602 (surrogates D83D DE02) sorts before U+FB33: UTF-16 code units, not code points.
    assert names == ["\r", "1", "</script>", "\u0080", "\u00f6", "\u20ac", "\U0001f602", "\ufb33"]


def test_layout_order_and_number_spelling_do_not_change_the_hash():
    a = json.loads('{"version":"1.0.0","payload":{"a":1.0,"b":[10e-1, -0.0]},"content_hash":"x"}')
    b = json.loads('{ "payload": {"b": [1, 0], "a": 1}, "version": "1.0.0" }')
    assert kh.content_hash(a) == kh.content_hash(b)
    want = hashlib.sha256(b'{"payload":{"a":1,"b":[1,0]},"version":"1.0.0"}').hexdigest()
    assert kh.content_hash(a) == f"jcs-sha256:{want}"


@pytest.mark.parametrize("value", [2**53, -(2**53), float("inf"), float("nan"), "\ud800", {"\ud800": 1}, {1: 2}, (1,), b"x"])
def test_values_without_a_canonical_form_are_refused(value):
    with pytest.raises(kh.CanonicalizationError):
        kh.canonical_bytes({"payload": [value]})
    assert kh.canonical_bytes([2**53 - 1, -(2**53 - 1)]) == b"[9007199254740991,-9007199254740991]"


def test_encoding_does_not_depend_on_the_recursion_limit():
    deep: list = []
    for _ in range(50_000):
        deep = [deep]
    assert kh.canonical_bytes(deep) == b"[" * 50_001 + b"]" * 50_001


# ----------------------------------- gate ------------------------------------ #
def test_testvectors():
    paths = sorted((ROOT / "TESTVECTORS" / "kernel_hash").glob("*.json"))
    assert len(paths) == 4
    for path in paths:
        vector = json.loads(path.read_text(encoding="utf-8"))
        inputs, expected = vector["inputs"], vector["expected"]
        state, negs = vr.check_content_hash(inputs["kernel"], inputs["require_content_hash"])
        assert (state, negs) == (expected["outputs"]["content_hash_state"], expected["neg_ids"]), path.name
        assert expected["status"] == ("REJECT" if negs else "ACCEPT")


def test_changed_payload_under_an_unchanged_hash_is_rejected(tmp_path):
    run = _run(tmp_path)
    assert vr.validate_run(str(run))["status"] == "ACCEPT"
    _edit(run, payload={"kind": "model", "name": "example.linear", "params": {"slope": -999, "intercept": 1.0}})
    report = vr.validate_run(str(run))
    assert report["status"] == "REJECT"
    assert report["hard_fail"] == ["NEG.KERNEL.HASH_MISMATCH"]
    assert _gate(report, "kernel.content_hash")["mismatched"] == [MODEL]


@pytest.mark.parametrize("members", [{"version": "1.0.1"}, {"extra": 1}])
def test_members_outside_the_payload_are_covered(tmp_path, members):
    run = _run(tmp_path)
    _edit(run, **members)
    assert vr.validate_run(str(run))["hard_fail"] == ["NEG.KERNEL.HASH_MISMATCH"]


@pytest.mark.parametrize("change", [
    str.upper, str.title, lambda h: " " + h, lambda h: h + "\n", lambda h: h[:-1], lambda h: h + "0",
    lambda h: h.replace(":", "="), lambda h: "jcs-sha256", lambda h: "jcs-sha256:" + "0" * 64,
])
def test_a_near_miss_never_turns_the_check_off(tmp_path, change):
    run = _run(tmp_path)
    good = json.loads((run / "kernels" / MODEL).read_text(encoding="utf-8"))["content_hash"]
    _edit(run, content_hash=change(good))
    assert vr.validate_run(str(run))["hard_fail"] == ["NEG.KERNEL.HASH_MISMATCH"]


@pytest.mark.parametrize("raw", ["9007199254740993", "1e400"])
def test_a_claim_on_an_object_without_canonical_form_is_a_mismatch(tmp_path, raw):
    path = _run(tmp_path) / "kernels" / MODEL
    path.write_text('{"content_hash":"jcs-sha256:%s","version":"1.0.0","payload":%s}' % ("0" * 64, raw), encoding="utf-8")
    assert vr.validate_run(str(path.parents[1]))["hard_fail"] == ["NEG.KERNEL.HASH_MISMATCH"]


@pytest.mark.parametrize("value", ["x", "sha256:" + "0" * 64, True, 1, ["jcs-sha256:"], {"a": 1}])
def test_undefined_schemes_are_named_and_refused_on_request(tmp_path, value):
    run = _run(tmp_path)
    _edit(run, content_hash=value)
    report = vr.validate_run(str(run))
    assert report["status"] == "ACCEPT"  # verdict of 1.2.0 kept
    gate = _gate(report, "kernel.content_hash")
    assert (gate["result"], gate["not_verified"], len(gate["verified"])) == ("NOT_VERIFIED", [MODEL], 4)
    strict = vr.validate_run(str(run), require_content_hash=True)
    assert (strict["status"], strict["hard_fail"]) == ("REJECT", ["NEG.KERNEL.HASH_UNVERIFIABLE"])


def test_the_run_cannot_waive_or_configure_the_check(tmp_path):
    for neg in ("NEG.KERNEL.HASH_MISMATCH", "NEG.KERNEL.HASH_UNVERIFIABLE"):
        assert sm.is_non_downgradable(neg) and sm.classify_neg_id(neg) == "HARD_FAIL"
        with pytest.raises(vr.PolicyError):
            vr.validate_policy_shape({"waivers": [neg]})
    with pytest.raises(vr.PolicyError):
        vr.validate_policy_shape({"require_content_hash": False})


# ------------------------------------ CLI ------------------------------------ #
def _cli(tool: str, *args) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(ROOT / "TOOLS" / tool), *map(str, args)],
                          capture_output=True, text=True, encoding="utf-8")


def test_gate_cli_reports_and_requires(tmp_path):
    run = _run(tmp_path)
    done = _cli("validate_run.py", "--run", run, "--strict-exit", "--require-content-hash")
    assert (done.returncode, done.stderr) == (0, "")
    _edit(run, content_hash="x")
    done = _cli("validate_run.py", "--run", run, "--strict-exit")
    assert done.returncode == 0 and "content_hash not verified: 'kernel.model.json'" in done.stderr
    assert _cli("validate_run.py", "--run", run, "--strict-exit", "--require-content-hash").returncode == 1


def test_kernel_hash_cli_round_trip(tmp_path):
    path = _run(tmp_path) / "kernels" / MODEL
    before = path.read_bytes()
    assert _cli("kernel_hash.py", "--write", path).returncode == 0
    assert path.read_bytes() == before  # already right: not rewritten
    _edit(path.parents[1], content_hash="x", payload={"n": 0.1, "t": "ä"})
    assert _cli("kernel_hash.py", "--check", path).returncode == 1
    assert _cli("kernel_hash.py", "--write", path).returncode == 0
    assert _cli("kernel_hash.py", "--check", path).returncode == 0
    assert json.loads(path.read_text(encoding="utf-8"))["payload"] == {"n": 0.1, "t": "ä"}
    assert not list(path.parent.glob("*.tmp"))


@pytest.mark.parametrize("text", ["[1]", "{", '{"payload": 1e400}', '{"a":1,"a":2}'])
def test_kernel_hash_cli_refuses_what_it_cannot_hash(tmp_path, text):
    path = tmp_path / "k.json"
    path.write_text(text, encoding="utf-8")
    assert _cli("kernel_hash.py", "--write", path).returncode == 2
    assert path.read_text(encoding="utf-8") == text


def test_committed_example_hashes_are_real():
    files = sorted((EXAMPLE / "kernels").glob("*.json"))
    assert len(files) == 5
    for path in files:
        assert kh.check(json.loads(path.read_text(encoding="utf-8")))[0] == kh.VERIFIED, path.name
