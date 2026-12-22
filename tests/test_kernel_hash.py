"""content_hash is verified, not only present (SPECS/KERNEL_CONTENT_HASH_v1.md).

Red at v1.2.0: a run whose payload was changed under ``content_hash: "x"`` or under an unchanged
hash was accepted, because the gate only checked that the member is not empty.
"""
from __future__ import annotations

import hashlib
import importlib
import json
import os
import shutil
import stat
import struct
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
# IEEE 754 bit pattern -> text, RFC 8785 Appendix B (compared with the draft source of the RFC,
# cyberphone/ietf-json-canon, and with the copy in Go's encoding/json tests).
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
    assert kh.canonical_bytes(struct.unpack(">d", bytes.fromhex(bits))[0]) == text.encode()


# Input of the 100-million-line ES6 number test of cyberphone/json-canonicalization (Apache-2.0,
# testdata/numgen.js): 4 values, a series with both signs, edge cases, 2000 values at the
# subnormal boundary, then a SHA-256 chain. The project publishes the SHA-256 of the first N lines.
ES6_SERIES = """
    446696695dbd1cc3 443211ede4974a35 43fce97ca0f21056 43c7213080c1a6ac 439280f39a348556 435d9b1f5d20d557
    4327af4c4a80aaac 42f2f2a36ecd5556 42be51057e155558 428840d131aaaaac 4253670dc1555557 421f0b4935555557
    41e8d5d42aaaaaac 41b3de4355555556 417fca0555555556 41496e6aaaaaaaab 4114585555555555 40e046aaaaaaaaab
    40aa0aaaaaaaaaaa 4074d55555555555 4040aaaaaaaaaaab 400aaaaaaaaaaaab 3fd5555555555555 3fa1111111111111
    3f6b4e81b4e81b4f 3f35d867c3ece2a5 3f0179ec9cbd821e 3ecbf647612f3696 3e965e9f80f29212 3e61e54c672874db
    3e2ca213d840baf8 3df6e80fe033c8c6 3dc2533fe68fd3d2 3d8d51ffd74c861c 3d5774ccac3d3817 3d22c3d6f030f9ac
    3cee0624b3818f79 3cb804ea293472c7 3c833721ba905bd3 3c4ebe9c5db3c61e 3c18987d17c304e5 3be3ad30dfcf371d
    3baf7b816618582f 3b792f9ab81379bf 3b442615600f9499 3b101e77800c76e1 3ad9ca58cce0be35 3aa4a1e0a3e6fe90
    3a708180831f320d 3a3a68cd9e985016
"""
ES6_EDGES = """
    4024000000000000 4014000000000000 3fe0000000000000 3fa999999999999a 3f747ae147ae147b 3f40624dd2f1a9fc
    3f0a36e2eb1c432d 3ed4f8b588e368f1 3ea0c6f7a0b5ed8d 3e6ad7f29abcaf48 3e35798ee2308c3a 3ed539223589fa95
    3ed4ff26cd5a7781 3ed4f95a762283ff 3ed4f8c60703520c 3ed4f8b72f19cd0d 3ed4f8b5b31c0c8d 3ed4f8b58d1c461a
    3ed4f8b5894f7f0e 3ed4f8b588ee37f3 3ed4f8b588e47da4 3ed4f8b588e3849c 3ed4f8b588e36bb5 3ed4f8b588e36937
    3ed4f8b588e368f8 3ed4f8b588e368f1 3ff0000000000000 bff0000000000000 bfeffffffffffffa bfeffffffffffffb
    3feffffffffffffa 3feffffffffffffb 3feffffffffffffc 3feffffffffffffe bfefffffffffffff bfefffffffffffff
    3fefffffffffffff 3fefffffffffffff 3fd3333333333332 3fd3333333333333 3fd3333333333334 10000000000000
    ffffffffffffd fffffffffffff 7fefffffffffffff ffefffffffffffff 4340000000000000 c340000000000000
    4430000000000000 44b52d02c7e14af5 44b52d02c7e14af6 44b52d02c7e14af7 444b1ae4d6e2ef4e 444b1ae4d6e2ef4f
    444b1ae4d6e2ef50 3eb0c6f7a0b5ed8c 3eb0c6f7a0b5ed8d 41b3de4355555553 41b3de4355555554 41b3de4355555555
    41b3de4355555556 41b3de4355555557 becbf647612f3696 43143ff3c1cb0959
"""
ES6_SHA256 = {
    1_000: "be18b62b6f69cdab33a7e0dae0d9cfa869fda80ddc712221570f9f40a5878687",
    10_000: "b9f7a8e75ef22a835685a52ccba7f7d6bdc99e34b010992cbc5864cd12be6892",
}


def _es6_numbers():
    sign = 1 << 63
    series = [int(x, 16) for x in ES6_SERIES.split()]
    yield from (0, sign, 1, sign | 1)
    yield from (sign | bits for bits in series)
    yield from series
    yield from (int(x, 16) for x in ES6_EDGES.split())
    yield from range(1 << 52, (1 << 52) + 2000)
    block = bytes(32)
    while True:
        block = hashlib.sha256(block).digest()
        for (bits,) in struct.iter_unpack("<Q", block):
            if bits & ~sign and (bits >> 52) & 0x7FF != 0x7FF:  # not zero, not infinite, not NaN
                yield bits


def test_numbers_match_the_published_digest_of_the_es6_test_file():
    """An expectation from outside: neither the numbers nor the digest come from this repository."""
    lines, seen = hashlib.sha256(), {}
    for count, bits in enumerate(_es6_numbers(), 1):
        number = struct.unpack(">d", bits.to_bytes(8, "big"))[0]
        lines.update(b"%x,%s\n" % (bits, kh.canonical_bytes(number)))
        if count in ES6_SHA256:
            seen[count] = lines.hexdigest()
            if len(seen) == len(ES6_SHA256):
                break
    assert seen == ES6_SHA256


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


# --------------------------------- kernel set -------------------------------- #
def _pin(run: Path) -> str:
    return kh.directory_set_digest(str(run / "kernels"))


def _swap(run: Path) -> None:
    a, b = run / "kernels" / MODEL, run / "kernels" / "kernel.env.json"
    first, second = a.read_bytes(), b.read_bytes()
    a.write_bytes(second)
    b.write_bytes(first)


def _rehashed_payload(run: Path) -> None:
    _edit(run, payload={"slope": -999})
    path = run / "kernels" / MODEL
    kernel = json.loads(path.read_text(encoding="utf-8"))
    path.write_text(json.dumps({**kernel, "content_hash": kh.content_hash(kernel)}), encoding="utf-8")


def _extra_file(run: Path) -> None:
    shutil.copy(run / "kernels" / MODEL, run / "kernels" / "kernel.extra.json")


@pytest.mark.parametrize("change", [_swap, _rehashed_payload, _extra_file])
def test_only_a_pin_from_outside_sees_what_valid_hashes_hide(tmp_path, change):
    """Every content_hash stays valid in these three runs; the claim ceiling of the spec, as a test."""
    run = _run(tmp_path)
    pin = _pin(run)
    report = vr.validate_run(str(run), require_content_hash=True, expect_kernel_set=pin)
    gate = _gate(report, "kernel.set")
    assert (report["status"], gate["result"], gate["digest"]) == ("ACCEPT", "PASS", pin)
    change(run)
    unpinned = vr.validate_run(str(run), require_content_hash=True)
    gate = _gate(unpinned, "kernel.set")
    assert unpinned["status"] == "ACCEPT" and gate["result"] == "NOT_EVALUATED" and gate["digest"] != pin
    pinned = vr.validate_run(str(run), require_content_hash=True, expect_kernel_set=pin)
    assert (pinned["status"], pinned["hard_fail"]) == ("REJECT", ["NEG.KERNEL.SET_MISMATCH"])


def test_the_set_digest_ignores_layout_and_the_stored_claim(tmp_path):
    run = _run(tmp_path)
    pin = _pin(run)
    path = run / "kernels" / MODEL
    kernel = json.loads(path.read_text(encoding="utf-8"))
    path.write_text(json.dumps({**kernel, "content_hash": "x"}, indent=7), encoding="utf-8")
    assert vr.validate_run(str(run), expect_kernel_set=pin)["status"] == "ACCEPT"


def test_the_set_digest_is_the_specified_one():
    hashes = {"kernel.b.json": "jcs-sha256:" + "1" * 64, "kernel.a.json": "jcs-sha256:" + "0" * 64}
    want = ('{"kernels":{"kernel.a.json":"jcs-sha256:%s","kernel.b.json":"jcs-sha256:%s"},'
            '"type":"ark.kernel_set.v1"}' % ("0" * 64, "1" * 64))
    assert kh.set_digest(hashes) == "jcs-sha256:" + hashlib.sha256(want.encode()).hexdigest()


@pytest.mark.parametrize("raw", ["{", "[]", '{"version":"1.0.0","content_hash":"x","payload":1e400}'])
def test_a_kernel_without_a_hash_never_matches_a_pin(tmp_path, raw):
    run = _run(tmp_path)
    pin = _pin(run)
    (run / "kernels" / MODEL).write_text(raw, encoding="utf-8")
    report = vr.validate_run(str(run), expect_kernel_set=pin)
    assert "NEG.KERNEL.SET_MISMATCH" in report["hard_fail"] and _gate(report, "kernel.set")["digest"] is None


@pytest.mark.parametrize("value", ["", "x", "0" * 64, "sha256:" + "0" * 64, "JCS-SHA256:" + "0" * 64,
                                   "jcs-sha256:" + "0" * 64 + "\n"])
def test_a_malformed_pin_is_an_error_not_a_skipped_check(tmp_path, value):
    run = _run(tmp_path)
    with pytest.raises(ValueError):
        vr.validate_run(str(run), expect_kernel_set=value)
    done = _cli("validate_run.py", "--run", run, "--expect-kernel-set", value)
    assert done.returncode == 2 and not (run / "reports").exists()


def test_the_pin_through_both_command_lines(tmp_path):
    run = _run(tmp_path)
    done = _cli("kernel_hash.py", "--set", run / "kernels")
    pin = done.stdout.split()[0]
    assert done.returncode == 0 and pin == _pin(run)
    args = ("--run", run, "--strict-exit", "--expect-kernel-set")
    assert _cli("validate_run.py", *args, pin).returncode == 0
    assert _cli("validate_run.py", *args, "jcs-sha256:" + "0" * 64).returncode == 1
    (tmp_path / "empty").mkdir()
    assert _cli("kernel_hash.py", "--set", tmp_path / "empty").returncode == 2


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="needs file names that are not UTF-8")
def test_a_file_name_that_is_not_utf_8_still_gives_a_readable_report(tmp_path):
    run = _run(tmp_path)
    pin = _pin(run)
    shutil.copy(run / "kernels" / MODEL, os.fsencode(run / "kernels") + b"/kernel.\xff.json")
    out = tmp_path / "r.json"
    done = _cli("validate_run.py", "--run", run, "--out", out, "--strict-exit")
    assert done.returncode == 0
    report = importlib.import_module("ark_json").load_path(str(out))  # the project's own reader
    assert "kernel.\\udcff.json" in _gate(report, "kernel.content_hash")["verified"]
    assert _gate(report, "kernel.set")["digest"] is None
    assert _cli("validate_run.py", "--run", run, "--strict-exit", "--expect-kernel-set", pin).returncode == 1
    assert vr._run_id("/x/run\udcff") == "run\\udcff"


def test_printable_escapes_exactly_what_i_json_excludes():
    text = "a\udcff\ufdd0\U0010ffff\\ \u00e4\U0001f600\n"
    assert kh.printable(text) == "a\\udcff\\ufdd0\\U0010ffff\\ \u00e4\U0001f600\n"


def test_a_failed_replace_leaves_no_temporary_file(tmp_path, monkeypatch):
    path = _run(tmp_path) / "kernels" / MODEL
    before = path.read_bytes()

    def refuse(*_args):
        raise PermissionError("target is locked")

    monkeypatch.setattr(kh.os, "replace", refuse)
    with pytest.raises(PermissionError):
        kh._write(str(path), {"a": 1})
    assert path.read_bytes() == before and not list(path.parent.glob("*.tmp"))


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


def test_kernel_hash_cli_says_when_it_replaces_a_wrong_claim(tmp_path):
    path = _run(tmp_path) / "kernels" / MODEL
    _edit(path.parents[1], content_hash="x")
    assert _cli("kernel_hash.py", "--write", path).stderr == ""  # no claim, nothing to report
    _edit(path.parents[1], payload={})
    assert "did not match" in _cli("kernel_hash.py", "--write", path).stderr


@pytest.mark.skipif(os.name != "posix", reason="POSIX links and modes")
def test_write_follows_a_link_and_keeps_the_mode(tmp_path):
    target = _run(tmp_path) / "kernels" / MODEL
    _edit(target.parents[1], content_hash="x")
    target.chmod(0o640)
    link = tmp_path / "link.json"
    link.symlink_to(target)
    assert _cli("kernel_hash.py", "--write", link).returncode == 0
    assert link.is_symlink() and stat.S_IMODE(target.stat().st_mode) == 0o640
    assert kh.check(json.loads(target.read_text(encoding="utf-8")))[0] == kh.VERIFIED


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


def _reference(value) -> str:
    """The encoding written down recursively, as a check on the iterative one."""
    if isinstance(value, dict):
        names = sorted(value, key=lambda name: name.encode("utf-16-be"))
        return "{" + ",".join(json.dumps(n, ensure_ascii=False) + ":" + _reference(value[n]) for n in names) + "}"
    if isinstance(value, list):
        return "[" + ",".join(map(_reference, value)) + "]"
    return kh._scalar(value)


def test_iterative_encoding_equals_the_recursive_definition():
    values = [None, True, 0, -1.5, "", "\u20ac\"", [], {}]
    for _ in range(3):  # every shape: empty, scalar and container members first, between and last
        values += [[a, b, c] for a in values[:9] for b in values[-3:] for c in values[:9:4]]
        values += [{"b": a, "a": b, "\U0001f600": a, "\ufb33": b} for a in values[:9] for b in values[-3:]]
    assert len(values) == 299
    for value in values:
        assert kh.canonical_bytes(value).decode("utf-8") == _reference(value)


def test_the_deepest_readable_kernel_can_be_hashed_and_stored(tmp_path):
    depth = kh.ark_json.MAX_DEPTH - 1  # the kernel object itself is one level
    path = tmp_path / "kernel.x.json"
    path.write_text('{"version":"1.0.0","payload":' + "[" * depth + "]" * depth + "}", encoding="utf-8")
    assert kh.main(["--write", str(path)]) == 0 and kh.main(["--check", str(path)]) == 0
