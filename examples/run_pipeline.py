#!/usr/bin/env python3
"""Minimal, deterministic end-to-end ARK pipeline (issue #17).

Flow:  validate_run  ->  provenance validation  ->  report/evidence profile.

Run:
    py examples/run_pipeline.py --run examples/minimal_run

The profile carries one status for all stages: the worst of the gate's and the provenance findings'.
Exit code as ``validate_run --strict-exit``: 0 ACCEPT / ACCEPT_WITH_NOTES, 1 REJECT, 3 REVIEW, 2 when a
stage could not run (then no older artifact is left behind) or the result line could not be written.

Deterministic replay: every field of both output artifacts is fixed for the
committed ``examples/minimal_run`` inputs except ``created_utc`` (wall clock).
The golden test (``tests/test_example_minimal_run.py``) normalizes that single
field, so re-running yields byte-identical artifacts modulo the timestamp.
"""
from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "TOOLS"))

import ark_json  # noqa: E402
import validate_run as vr  # noqa: E402
from jsonschema import Draft202012Validator, ValidationError  # noqa: E402
from provenance_validate import validate_prov_min  # noqa: E402
from severity_mapping import classify_neg_id  # noqa: E402

SCHEMAS = os.path.join(ROOT, "SCHEMAS")
STATUSES = ("ACCEPT", "ACCEPT_WITH_NOTES", "REVIEW", "REJECT")  # from best to worst


def _read_json(path: str) -> dict:
    return ark_json.load_path(path)  # the same JSON grammar as the gate (I-JSON)


def _validator(schema_name: str) -> Draft202012Validator:
    schema = _read_json(os.path.join(SCHEMAS, schema_name))
    return Draft202012Validator(schema, format_checker=vr.strict_format_checker())


def _status(neg_ids: list, policy: dict) -> str:
    """Status of findings of another tool under the policy of the run gate (severity_mapping)."""
    levels = {classify_neg_id(neg, policy, policy.get("known_issues", []), policy.get("waivers", [])) for neg in neg_ids}
    return "REJECT" if "HARD_FAIL" in levels else "REVIEW" if "SOFT_FAIL" in levels else STATUSES[bool(levels)]


def _summary(clean: str, neg_ids: list) -> str:
    return f"{len(neg_ids)} finding(s), see neg_ids" if neg_ids else clean


def run_pipeline(run_dir: str) -> dict:
    """Execute the three stages; return {gate_report, prov_neg_ids, evidence_profile}."""
    # Stage 1 — gate validation (also self-validates the report schema).
    policy, _source = vr._resolve_policy(run_dir, None)
    gate_report = vr.validate_run(run_dir)
    gate_neg_ids = [neg for key in ("hard_fail", "soft_fail", "warnings", "known_issues") for neg in gate_report[key]]

    # Stage 2 — provenance: schema shape + semantic minimal-graph check.
    prov_path = os.path.join(run_dir, "provenance", "prov.json")
    if os.path.exists(prov_path) and not os.path.isfile(prov_path):  # a named pipe would block for ever
        raise OSError(f"not a regular file: {prov_path}")
    prov_doc = _read_json(prov_path)
    _validator("prov_min.schema.json").validate(prov_doc)  # raises on bad shape
    prov_neg_ids = validate_prov_min(prov_doc)

    # Stage 3 — evidence profile (REPORTING_POLICY_v1). The gate says NOT_EVALUATED about provenance,
    # so its status alone must not stand for both stages.
    evidence_profile = {
        "run_id": gate_report["run_id"],
        "status": max(gate_report["status"], _status(prov_neg_ids, policy), key=STATUSES.index),
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "items": [
            {
                "gate_id": "ARK-KERNEL",
                "summary": _summary("five kernel files present and payload-valid", gate_neg_ids),
                "evidence_refs": ["reports/gate_report.json"],
                "neg_ids": gate_neg_ids,
            },
            {
                "gate_id": "ARK-PROV",
                "summary": _summary("provenance minimal graph is complete", prov_neg_ids),
                "evidence_refs": ["provenance/prov.json"],
                "neg_ids": prov_neg_ids,
            },
        ],
    }
    _validator("report_evidence_profile.schema.json").validate(evidence_profile)
    return {
        "gate_report": gate_report,
        "prov_neg_ids": prov_neg_ids,
        "evidence_profile": evidence_profile,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Minimal ARK pipeline example.")
    ap.add_argument("--run", default=os.path.join("examples", "minimal_run"))
    ap.add_argument("--out-dir", default=None, help="Defaults to <run>/reports")
    args = ap.parse_args()

    out_dir = args.out_dir or os.path.join(args.run, "reports")
    artifacts = [os.path.join(out_dir, name) for name in ("gate_report.json", "evidence_profile.json")]
    try:
        result = run_pipeline(args.run)
        # The writer of the gate: a link planted in the run directory is not followed.
        vr._write_report(result["gate_report"], args.run, artifacts[0])
        vr._write_report(result["evidence_profile"], args.run, artifacts[1])
    except (OSError, ValueError, RecursionError, ValidationError) as exc:  # PolicyError is a ValueError
        for path in artifacts:
            vr._discard_stale_report(args.run, path)
        print(f"run_pipeline: no result: {type(exc).__name__}: {str(exc).split(chr(10))[0]}", file=sys.stderr)
        return vr.EXIT_TOOL_ERROR

    gr, status = result["gate_report"], result["evidence_profile"]["status"]
    written = vr.kernel_hash.emit(
        f"STATUS={status} "
        f"hard={len(gr['hard_fail'])} soft={len(gr['soft_fail'])} "
        f"warn={len(gr['warnings'])} prov_neg={len(result['prov_neg_ids'])}\n"
        f"artifacts -> {out_dir}/gate_report.json, {out_dir}/evidence_profile.json"
    )
    return vr.strict_exit_code(status) if written else vr.EXIT_TOOL_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
