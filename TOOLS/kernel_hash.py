#!/usr/bin/env python3
"""Verifiable ``content_hash`` of a kernel object (SPECS/KERNEL_CONTENT_HASH_v1.md).

``content_hash = "jcs-sha256:" + sha256(JCS(kernel without content_hash))`` with JCS =
JSON Canonicalization Scheme, RFC 8785. Stdlib only, no clock, no randomness.

CLI::

    python TOOLS/kernel_hash.py FILE [FILE ...]          # print the hash of each kernel
    python TOOLS/kernel_hash.py --check FILE [FILE ...]  # exit 1 unless every hash is verified
    python TOOLS/kernel_hash.py --write FILE [FILE ...]  # store it in content_hash

A verified hash shows that the object is the one that was hashed, not who hashed it.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import sys
from typing import Any, Dict, List, Tuple

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import ark_json  # noqa: E402  (the one JSON grammar, I-JSON, stdlib only)

SCHEME = "jcs-sha256"
_CLAIM_RE = re.compile(r"jcs-sha256:[0-9a-f]{64}\Z")
MAX_SAFE_INTEGER = 2**53 - 1

VERIFIED = "VERIFIED"
MISMATCH = "MISMATCH"
UNVERIFIABLE = "UNVERIFIABLE"
MISSING = "MISSING"


class CanonicalizationError(ValueError):
    """The value has no canonical form under SPECS/KERNEL_CONTENT_HASH_v1.md."""


def _number(value: float) -> str:
    """ECMAScript ``Number::toString`` (RFC 8785 section 3.2.2.3).

    ``repr`` already yields the shortest digits that round-trip; only the layout differs.
    """
    if not math.isfinite(value):
        raise CanonicalizationError("a number is not a finite IEEE 754 double")
    if value == 0:
        return "0"  # also -0
    sign = "-" if value < 0 else ""
    mantissa, _, exponent = repr(abs(value)).partition("e")
    whole, _, fraction = mantissa.partition(".")
    raw = whole + fraction
    digits = raw.lstrip("0")
    # value = 0.<digits> * 10**point
    point = len(whole) + int(exponent or 0) - (len(raw) - len(digits))
    digits = digits.rstrip("0")
    count = len(digits)
    if count <= point <= 21:
        text = digits + "0" * (point - count)
    elif 0 < point <= 21:
        text = digits[:point] + "." + digits[point:]
    elif -6 < point <= 0:
        text = "0." + "0" * -point + digits
    else:
        exp = point - 1
        tail = "." + digits[1:] if count > 1 else ""
        text = f"{digits[0]}{tail}e{'+' if exp > 0 else '-'}{abs(exp)}"
    return sign + text


def _scalar(value: Any) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        # json's escapes (without ensure_ascii) are exactly those of RFC 8785 section 3.2.2.2.
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, int):
        if abs(value) > MAX_SAFE_INTEGER:
            raise CanonicalizationError("an integer literal is beyond +/-(2**53 - 1)")
        return str(value)
    if isinstance(value, float):
        return _number(value)
    raise CanonicalizationError(f"{type(value).__name__} is not a JSON value")


def _utf16(name: str) -> bytes:
    return name.encode("utf-16-be")


class _Raw(str):
    """Punctuation on the work stack, as opposed to a JSON string value."""


def canonical_bytes(value: Any) -> bytes:
    """RFC 8785 encoding of a parsed I-JSON value; raises ``CanonicalizationError``.

    Iterative, so the outcome does not depend on the caller's stack depth.
    """
    out: List[str] = []
    stack: List[Any] = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, _Raw):
            out.append(item)
        elif isinstance(item, dict):
            if not all(isinstance(name, str) for name in item):
                raise CanonicalizationError("an object member name is not a string")
            try:
                names = sorted(item, key=_utf16, reverse=True)
            except UnicodeEncodeError as exc:
                raise CanonicalizationError("a member name holds a lone surrogate") from exc
            stack.append(_Raw("}"))
            for i, name in enumerate(names):
                stack.append(item[name])
                comma = "," if i < len(names) - 1 else ""
                stack.append(_Raw(comma + _scalar(name) + ":"))
            out.append("{")
        elif isinstance(item, list):
            stack.append(_Raw("]"))
            for i in range(len(item) - 1, -1, -1):
                stack.append(item[i])
                if i:
                    stack.append(_Raw(","))
            out.append("[")
        else:
            out.append(_scalar(item))
    try:
        return "".join(out).encode("utf-8")
    except UnicodeEncodeError as exc:
        raise CanonicalizationError("a string holds a lone surrogate") from exc


def content_hash(kernel: Dict[str, Any]) -> str:
    """The ``content_hash`` value of a kernel object; its present value is ignored."""
    if not isinstance(kernel, dict):
        raise CanonicalizationError("a kernel is a JSON object")
    subject = {name: value for name, value in kernel.items() if name != "content_hash"}
    return f"{SCHEME}:{hashlib.sha256(canonical_bytes(subject)).hexdigest()}"


def check(kernel: Dict[str, Any]) -> Tuple[str, str]:
    """``(state, reason)`` of the stored ``content_hash``; never raises for a parsed object.

    ``VERIFIED``; ``MISMATCH`` for a claim in this scheme that is malformed, differs or cannot
    be recomputed; ``UNVERIFIABLE`` for a value of an undefined scheme; ``MISSING``.
    """
    stored = kernel.get("content_hash")
    if not stored:
        return MISSING, "content_hash is missing or empty"
    if not isinstance(stored, str) or not stored.lstrip().casefold().startswith(SCHEME):
        return UNVERIFIABLE, f"content_hash is not a {SCHEME} value"
    if not _CLAIM_RE.match(stored):
        return MISMATCH, f"malformed {SCHEME} value"
    try:
        expected = content_hash(kernel)
    except CanonicalizationError as exc:
        return MISMATCH, f"no canonical form: {exc}"
    if stored != expected:
        return MISMATCH, f"expected {expected}"
    return VERIFIED, expected


def _write(path: str, kernel: Dict[str, Any]) -> None:
    """Replace the file in one step: a failed write leaves the old kernel in place."""
    text = json.dumps(kernel, indent=2, ensure_ascii=False) + "\n"
    tmp = path + ".tmp"
    with open(tmp, "x", encoding="utf-8", newline="\n") as fh:
        try:
            fh.write(text)
        except BaseException:
            fh.close()
            os.remove(tmp)
            raise
    os.replace(tmp, path)


def main(argv: List[str] | None = None) -> int:
    """Exit 0 done / all verified, 1 a hash is not verified, 2 usage error or unusable file."""
    ap = argparse.ArgumentParser(description="Compute, check or store the content_hash of kernels.")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="exit 1 unless every content_hash is verified")
    mode.add_argument("--write", action="store_true",
                      help="store the hash in content_hash (rewrites the file with 2-space indentation)")
    ap.add_argument("files", nargs="+", metavar="FILE")
    args = ap.parse_args(argv)
    rc = 0
    for path in args.files:
        try:
            kernel = ark_json.load_path(path)
            if not isinstance(kernel, dict):
                raise CanonicalizationError("a kernel is a JSON object")
            if args.check:
                state, reason = check(kernel)
                print(f"{state}  {path}  {reason}")
                if state != VERIFIED:
                    rc = max(rc, 1)
                continue
            value = content_hash(kernel)
            if args.write and kernel.get("content_hash") != value:
                _write(path, {"content_hash": value, **{k: v for k, v in kernel.items() if k != "content_hash"}})
        except (OSError, ValueError, RecursionError) as exc:
            print(f"kernel_hash: {path}: {type(exc).__name__}: {exc}", file=sys.stderr)
            rc = 2
            continue
        print(f"{value}  {path}")
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
