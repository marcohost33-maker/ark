#!/usr/bin/env python3
"""Verifiable ``content_hash`` of a kernel object (SPECS/KERNEL_CONTENT_HASH_v1.md).

``content_hash = "jcs-sha256:" + sha256(JCS(kernel without content_hash))`` with JCS =
JSON Canonicalization Scheme, RFC 8785. Stdlib only, no clock, no randomness.

CLI::

    python TOOLS/kernel_hash.py FILE [FILE ...]          # print the hash of each kernel
    python TOOLS/kernel_hash.py --check FILE [FILE ...]  # exit 1 unless every hash is verified
    python TOOLS/kernel_hash.py --write FILE [FILE ...]  # store it in content_hash
    python TOOLS/kernel_hash.py --set DIR [DIR ...]      # digest of all kernels in a directory
    python TOOLS/kernel_hash.py --entities DIR           # their entities for provenance/prov.json

A verified hash shows that the object is the one that was hashed, not who hashed it. The set digest
does more only for a caller who got it from outside the run (``validate_run --expect-kernel-set``).
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import sys
from typing import Any, Dict, Iterable, List, Tuple

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import ark_cli  # noqa: E402  (the one command-line parser, stdlib only)
import ark_json  # noqa: E402  (the one JSON grammar, I-JSON, stdlib only)

SCHEME = "jcs-sha256"
_CLAIM_RE = re.compile(r"jcs-sha256:[0-9a-f]{64}\Z")
SET_TYPE = "ark.kernel_set.v1"  # domain separation: a set digest is never the hash of a kernel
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

    def push(opening: str, members: Iterable[Tuple[str, Any]], closing: str) -> None:
        """Encode scalar members at once; only containers go back on the stack."""
        parts: List[Any] = []
        text = [opening]
        for prefix, member in members:
            text.append(prefix)
            if isinstance(member, (dict, list)):
                parts += (_Raw("".join(text)), member)
                text = []
            else:
                text.append(_scalar(member))
        text.append(closing)
        parts.append(_Raw("".join(text)))
        stack.extend(reversed(parts))

    while stack:
        item = stack.pop()
        if isinstance(item, _Raw):
            out.append(item)
        elif isinstance(item, dict):
            if not all(isinstance(name, str) for name in item):
                raise CanonicalizationError("an object member name is not a string")
            try:
                names = sorted(item, key=_utf16)
            except UnicodeEncodeError as exc:
                raise CanonicalizationError("a member name holds a lone surrogate") from exc
            push("{", ((("," if i else "") + _scalar(name) + ":", item[name]) for i, name in enumerate(names)), "}")
        elif isinstance(item, list):
            push("[", (("," if i else "", member) for i, member in enumerate(item)), "]")
        else:
            out.append(_scalar(item))
    try:
        return "".join(out).encode("utf-8")
    except UnicodeEncodeError as exc:
        raise CanonicalizationError("a string holds a lone surrogate") from exc


def digest(value: Any) -> str:
    """``jcs-sha256:<hex>`` of a parsed JSON value, all members included."""
    return f"{SCHEME}:{hashlib.sha256(canonical_bytes(value)).hexdigest()}"


def content_hash(kernel: Dict[str, Any]) -> str:
    """The ``content_hash`` value of a kernel object; its present value is ignored."""
    if not isinstance(kernel, dict):
        raise CanonicalizationError("a kernel is a JSON object")
    return digest({name: value for name, value in kernel.items() if name != "content_hash"})


def is_kernel_name(name: str) -> bool:
    return name.startswith("kernel.") and name.endswith(".json")


def is_digest(value: Any) -> bool:
    """True for a well-formed ``jcs-sha256:<64 lowercase hex>`` string."""
    return isinstance(value, str) and _CLAIM_RE.match(value) is not None


def claims_scheme(value: Any) -> bool:
    """True for a value meant to be of this scheme, also a near miss (``JCS-SHA256:...``, a short digest).

    Only :func:`is_digest` values can be right. A near miss is wrong, not unknown: a typo must not turn a check off.
    """
    return isinstance(value, str) and value.lstrip().casefold().startswith(SCHEME)


def printable(name: str) -> str:
    """``name`` with every code point escaped that an I-JSON report cannot hold.

    A file name that is not UTF-8 reaches Python as lone surrogates; noncharacters are legal in it.
    """
    return "".join(
        ch if ark_json.forbidden_code_point(ch) is None else ch.encode("unicode_escape").decode("ascii") for ch in name)


def emit(text: str, name: str = "stdout") -> bool:
    """Print a line to ``sys.stdout`` or ``sys.stderr``; ``False`` if it cannot be written.

    An exit code is a verdict here, so a broken stream must not change it by accident: uncaught, the
    error exits 1, and what stays in the buffer turns any code into 120 when Python flushes again on
    exit, hence the null device. A stream that was closed before the start (``None``) takes nothing.
    """
    stream = getattr(sys, name)
    if stream is None:
        return True
    try:
        try:
            print(text, file=stream, flush=True)
        except UnicodeEncodeError:
            print(text.encode(stream.encoding, "backslashreplace").decode(stream.encoding), file=stream, flush=True)
    except (OSError, ValueError):
        try:
            null = os.open(os.devnull, os.O_WRONLY)
            os.dup2(null, stream.fileno())
            os.close(null)
        except (OSError, ValueError):
            pass  # not a real file (a test or an embedding caller replaced the stream)
        return False
    return True


def set_digest(hashes: Dict[str, str]) -> str:
    """Digest of a set of kernels, ``{file name: recomputed content hash}``.

    Covers what no single ``content_hash`` can: which kernels there are and which file is which.
    """
    return digest({"type": SET_TYPE, "kernels": hashes})


def _load(path: str) -> Dict[str, Any]:
    kernel = ark_json.load_path(path)
    if not isinstance(kernel, dict):
        raise CanonicalizationError("a kernel is a JSON object")
    return kernel


def require_regular_file(path: str) -> None:
    """Refuse a stored name that is no file: opening a named pipe waits forever, a device may never end.

    So may an entry of a kernel file system (``/proc/kmsg``), which passes as a regular file of size 0.
    """
    if not os.path.isfile(path) or not os.path.getsize(path):
        raise OSError(f"empty or not a regular file: {path}")


def _directory_hashes(kernels_dir: str) -> Dict[str, str]:
    """``file name -> recomputed content hash`` of the kernel files stored in a directory; never empty."""
    names = sorted(filter(is_kernel_name, os.listdir(kernels_dir)))
    if not names:
        raise CanonicalizationError("no kernel.*.json file in this directory")
    hashes = {}
    for name in names:
        path = os.path.join(kernels_dir, name)
        require_regular_file(path)
        hashes[name] = content_hash(_load(path))
    return hashes


def directory_set_digest(kernels_dir: str) -> str:
    """:func:`set_digest` of the kernel files stored in a directory."""
    return set_digest(_directory_hashes(kernels_dir))


def directory_entities(kernels_dir: str) -> List[Dict[str, str]]:
    """The entities that name these kernels in the graph of their run (PROVENANCE_MINIMAL_v1, "Provenance of a run")."""
    entities = [{"id": f"entity:{name[:-len('.json')]}", "kind": "kernel", "hash": value, "location_ref": f"kernels/{name}"}
                for name, value in _directory_hashes(kernels_dir).items()]
    canonical_bytes(entities)  # a file name that no JSON file can hold is an error here, not a broken graph later
    return entities


def check(kernel: Dict[str, Any], recomputed: str | None = None) -> Tuple[str, str]:
    """``(state, reason)`` of the stored ``content_hash``; never raises for a parsed object.

    ``recomputed`` spares the second pass when the caller already has :func:`content_hash`.

    ``VERIFIED``; ``MISMATCH`` for a claim in this scheme that is malformed, differs or cannot
    be recomputed; ``UNVERIFIABLE`` for a value of an undefined scheme; ``MISSING``.
    """
    stored = kernel.get("content_hash")
    if not stored:
        return MISSING, "content_hash is missing or empty"
    if not claims_scheme(stored):
        return UNVERIFIABLE, f"content_hash is not a {SCHEME} value"
    if not _CLAIM_RE.match(stored):
        return MISMATCH, f"malformed {SCHEME} value"
    try:
        expected = recomputed or content_hash(kernel)
    except CanonicalizationError as exc:
        return MISMATCH, f"no canonical form: {exc}"
    if stored != expected:
        return MISMATCH, f"expected {expected}"
    return VERIFIED, expected


def _write(path: str, kernel: Dict[str, Any]) -> None:
    """Replace the file in one step: a failed write leaves the old kernel in place.

    Through a symbolic link its target is replaced, not the link; the file mode is kept.
    """
    path = os.path.realpath(path)
    text = json.dumps(kernel, indent=2, ensure_ascii=False) + "\n"
    tmp = path + ".tmp"
    fh = open(tmp, "x", encoding="utf-8", newline="\n")
    try:
        with fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())  # the data before the rename, or a crash can leave an empty file
        os.chmod(tmp, os.stat(path).st_mode & 0o7777)
        os.replace(tmp, path)
    except BaseException:
        os.remove(tmp)
        raise


def main(argv: List[str] | None = None) -> int:
    """Exit 0 done / all verified, 1 a hash is not verified, 2 usage error, unusable file or stdout."""
    ap = ark_cli.ArgumentParser(description="Compute, check or store the content_hash of kernels.")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="exit 1 unless every content_hash is verified")
    mode.add_argument("--write", action="store_true",
                      help="store the hash in content_hash (rewrites the file with 2-space indentation)")
    mode.add_argument("--set", action="store_true",
                      help="print one digest over names and hashes of the kernel files in each DIRECTORY")
    mode.add_argument("--entities", action="store_true",
                      help="print the kernel files in one DIRECTORY as entities for provenance/prov.json (a JSON list)")
    ap.add_argument("files", nargs="+", metavar="FILE")
    args = ap.parse_args(argv)
    if args.entities and len(args.files) != 1:
        ap.error("--entities takes one DIRECTORY: a graph belongs to one run")
    rc = 0
    for path in args.files:
        try:
            if args.set:
                rc = rc if emit(f"{directory_set_digest(path)}  {path}") else 2
                continue
            if args.entities:
                rc = rc if emit(json.dumps(directory_entities(path), indent=2)) else 2
                continue
            kernel = _load(path)
            if args.check:
                state, reason = check(kernel)
                if not emit(f"{state}  {path}  {reason}"):
                    rc = 2
                elif state != VERIFIED:
                    rc = max(rc, 1)
                continue
            value = content_hash(kernel)
            if args.write and kernel.get("content_hash") != value:
                if check(kernel, value)[0] == MISMATCH:
                    # Rewriting is what --write is for, but it also buries the evidence of a change.
                    emit(f"kernel_hash: {path}: replacing a {SCHEME} value that did not match", "stderr")
                _write(path, {"content_hash": value, **{k: v for k, v in kernel.items() if k != "content_hash"}})
        except (OSError, ValueError, RecursionError) as exc:
            emit(f"kernel_hash: {path}: {type(exc).__name__}: {exc}", "stderr")
            rc = 2
            continue
        rc = rc if emit(f"{value}  {path}") else 2
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
