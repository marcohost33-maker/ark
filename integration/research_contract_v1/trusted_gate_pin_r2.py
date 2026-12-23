"""ARK Research Contract Consumer Gate Preflight R2 (candidate, NOT a release verifier).

Security properties, within explicit scope:
- immutable expected DOCUMENT PROFILE and INPUT DIGEST from a *separately* pinned policy;
- the one ARK JSON grammar (``TOOLS/ark_json``) with size limits, see ``evidence_io``;
- fail closed on a failed GateReport; never equate proof of binding with scientific truth;
- CLI pins exact policy file bytes against a consumer-supplied out-of-band digest;
- atomic output replace, with preflight against overwriting input/pin paths.

LIMITS: trust in --expected-pin-sha256 itself, signing identities, repository release,
scientific claims and independent review are OUTSIDE this checker.

normalize_v1_1.normalize/main run verify_bundle_r2 as a mandatory preflight (ARK-F-001).
"""
from __future__ import annotations

import argparse
from collections.abc import Mapping
import hashlib
import hmac
from pathlib import Path
import re
import sys
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import evidence_io  # noqa: E402

# Avoid adapting the upstream codec (the original digest must remain byte-identical).
from trusted_gate_pin import TrustedPinError, verify_bundle as verify_r1, digest as project_digest  # noqa: E402

SHA_RE = re.compile(r"sha256:[0-9a-f]{64}\Z")
MAX_GATE_DOCUMENTS = 1024


class R2Error(TrustedPinError):
    pass


def sha256_bytes(payload: bytes) -> str:
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def verify_bundle_r2(bundle: Any, pin: Any) -> dict[str, Any]:
    """Validate content closure, pinned input digest and PASS gate state.

    pin is ASSUMED consumer-authoritative by this in-memory API. For file-based
    use, always use CLI or independently authenticate the pin bytes first.
    """
    if not isinstance(bundle, Mapping) or not isinstance(pin, Mapping):
        raise R2Error("input:not-mappings")
    try:
        bundle = evidence_io.snapshot(bundle)
        pin = evidence_io.snapshot(pin)
    except evidence_io.InputError as exc:
        raise R2Error(str(exc)) from exc
    if pin.get("schema_name") != "ARKTrustedGatePin" or pin.get("schema_version") != "2.0.0":
        raise R2Error("pin:r2-schema-required")
    if set(pin) != {
        "schema_name", "schema_version", "gate_id", "claim_id", "run_id",
        "profile_id", "profile_version", "profile_digest", "input_manifest",
        "input_digest", "gate_report_digest", "scope_policy",
    }:
        raise R2Error("pin:r2-field-set-mismatch")
    report_digest = pin["gate_report_digest"]
    if not isinstance(report_digest, str) or not SHA_RE.fullmatch(report_digest):
        raise R2Error("pin:gate-report-digest-invalid")
    declared_digest = pin["input_digest"]
    if not isinstance(declared_digest, str) or not SHA_RE.fullmatch(declared_digest):
        raise R2Error("pin:input-digest-invalid")
    if not isinstance(pin["input_manifest"], list):
        raise R2Error("pin:input-manifest-not-array")
    if len(pin["input_manifest"]) > MAX_GATE_DOCUMENTS:
        raise R2Error("pin:too-many-documents")
    # Delegate profile/identity/full-document recomputation to the upstream-compatible R1.
    base_pin = {k: v for k, v in pin.items() if k not in ("input_digest", "gate_report_digest")}
    base_pin["schema_version"] = "1.0.0"
    try:
        binding = verify_r1(bundle, base_pin)
    except (TypeError, ValueError, OverflowError, RecursionError, UnicodeError, KeyError) as exc:
        raise R2Error(f"upstream-binding-rejected:{exc}") from exc
    actual_digest = binding["input_digest"]
    if not hmac.compare_digest(declared_digest, actual_digest):
        raise R2Error("gate:expected-input-digest-mismatch")

    gate = bundle["gate_reports"][0]
    if gate.get("schema_name") != "GateReport":
        raise R2Error("gate:invalid-schema-name")
    if gate.get("result") != "PASS":
        raise R2Error("gate:not-pass")
    try:
        current_report_digest = project_digest(gate)
    except (TypeError, ValueError, OverflowError, UnicodeError, RecursionError) as exc:
        raise R2Error("gate:report-not-canonical") from exc
    if not hmac.compare_digest(report_digest, current_report_digest):
        raise R2Error("gate:trusted-report-digest-mismatch")
    # This confirms only the exact gate material is bound to consumer expectations.
    # SupersessionReports and scientific claims are evaluated by separate validators.
    return {
        "status": "GATE_INPUT_BOUND_TO_CONSUMER_PIN",
        "gate_id": binding["gate_id"],
        "run_id": binding["run_id"],
        "claim_id": binding["claim_id"],
        "profile_digest": binding["profile_digest"],
        "gate_report_digest": report_digest,
        "input_digest": binding["input_digest"],
        "input_count": binding["input_count"],
        "gate_result": "PASS",
        "gate_material_verification": "VERIFIED",
        "pin_authority": "ASSUMED_FROM_CALLER",
        "unverified_sections": sorted(set(bundle) - {
            "model_spec", "run_plan", "claim_card", "evidence_attestations",
            "gate_reports", "gate_input_profiles",
        }),
        "scientific_truth": "NOT_ESTABLISHED",
        "release_trust": "NOT_ESTABLISHED",
    }


def load_pin_file(path: Path, expected_sha256: str) -> dict[str, Any]:
    """Read a pin file once and check its exact bytes against the out-of-band digest."""
    if not isinstance(expected_sha256, str) or not SHA_RE.fullmatch(expected_sha256):
        raise R2Error("pin:expected-pin-sha256-invalid")
    try:
        raw = evidence_io.read_bounded(path, evidence_io.MAX_PIN_BYTES, "pin")
        if not hmac.compare_digest(sha256_bytes(raw), expected_sha256):
            raise R2Error("pin:out-of-band-file-digest-mismatch")
        pin = evidence_io.parse(raw, max_bytes=evidence_io.MAX_PIN_BYTES)
    except evidence_io.InputError as exc:
        raise R2Error(str(exc)) from exc
    if not isinstance(pin, dict):
        raise R2Error("pin:not-object")
    return pin


def _compute(args: argparse.Namespace) -> tuple[dict[str, Any], int, Mapping[str, Any]]:
    pin = load_pin_file(args.trusted_pin, args.expected_pin_sha256)
    bundle = evidence_io.read_object(args.bundle, "bundle", evidence_io.MAX_BUNDLE_BYTES)
    result = verify_bundle_r2(bundle, pin)
    result["pin_authority"] = "FILE_DIGEST_MATCHED_OUT_OF_BAND_EXPECTATION"
    return result, 0, result


def main(argv: list[str] | None = None) -> int:
    parser = evidence_io.Parser(description="ARK R2 strict consumer-held gate preflight (not scientific/release approval)")
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--trusted-pin", type=Path, required=True)
    parser.add_argument("--expected-pin-sha256", required=True,
                        help="sha256:<64 lowercase hex> over EXACT trusted-pin file bytes; from independently managed configuration")
    parser.add_argument("--out", type=Path, required=True)
    return evidence_io.run_cli(
        parser, argv, inputs=("bundle", "trusted_pin"), compute=_compute,
        unreadable_exit=evidence_io.EX_REJECT,
        extra={"scientific_truth": "NOT_ESTABLISHED", "release_trust": "NOT_ESTABLISHED"},
    )


if __name__ == "__main__":
    raise SystemExit(main())
