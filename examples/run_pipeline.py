#!/usr/bin/env python3
"""Minimal, deterministic end-to-end ARK pipeline (issue #17).

Flow:  validate_run (kernels, then provenance of the run)  ->  report/evidence profile.

Run:
    py examples/run_pipeline.py --run examples/minimal_run

The profile carries the status of the gate, which judges kernels and provenance together.
Exit code as ``validate_run --strict-exit``: 0 ACCEPT / ACCEPT_WITH_NOTES, 1 REJECT, 3 REVIEW, 2 when a
stage could not run (then no older artifact is left behind) or the result line could not be written.

Deterministic replay: every field of both output artifacts is fixed for the
committed ``examples/minimal_run`` inputs except ``created_utc`` (wall clock).
The golden test (``tests/test_example_minimal_run.py``) normalizes that single
field, so re-running yields byte-identical artifacts modulo the timestamp.
"""
from __future__ import annotations

import os
import sys
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "TOOLS"))

import ark_cli  # noqa: E402
import ark_json  # noqa: E402
import validate_run as vr  # noqa: E402
from jsonschema import Draft202012Validator, ValidationError  # noqa: E402

SCHEMAS = os.path.join(ROOT, "SCHEMAS")


def _read_json(path: str) -> dict:
    return ark_json.load_path(path)  # the same JSON grammar as the gate (I-JSON)


def _validator(schema_name: str) -> Draft202012Validator:
    schema = _read_json(os.path.join(SCHEMAS, schema_name))
    return Draft202012Validator(schema, format_checker=vr.strict_format_checker())


def _summary(clean: str, neg_ids: list) -> str:
    return f"{len(neg_ids)} finding(s), see neg_ids" if neg_ids else clean


def run_pipeline(run_dir: str, gate_report_ref: str = "reports/gate_report.json") -> dict:
    """Execute the stages; return {gate_report, prov_neg_ids, evidence_profile}.

    ``gate_report_ref`` names the place where the caller stores the gate report.
    """
    # Stages 1 and 2 — the run gate. With ``require_provenance`` it also checks that the graph is usable and speaks about
    # the kernels it judged: a graph that is complete in itself may state the hash of any other file.
    gate_report = vr.validate_run(run_dir, require_provenance=True)
    prov_gate = next(gate for gate in gate_report["gate_results"] if gate["gate"] == "provenance")
    prov_neg_ids = prov_gate["neg_ids"]
    gate_neg_ids = [neg for key in ("hard_fail", "soft_fail", "warnings", "known_issues") for neg in gate_report[key]
                    if neg not in prov_neg_ids]

    # Stage 3 — evidence profile (REPORTING_POLICY_v1).
    evidence_profile = {
        "run_id": gate_report["run_id"],
        "status": gate_report["status"],
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "items": [
            {
                "gate_id": "ARK-KERNEL",
                "summary": _summary("five kernel files present and payload-valid", gate_neg_ids),
                "evidence_refs": [gate_report_ref],
                "neg_ids": gate_neg_ids,
            },
            {
                "gate_id": "ARK-PROV",
                "summary": _summary(
                    "provenance graph is complete and covers every kernel" if prov_gate["result"] == vr.PASS
                    else "not evaluated: the gate found no kernel file to cover", prov_neg_ids),
                # Only a graph that was read is evidence; otherwise the gate report says why there is none.
                "evidence_refs": ["provenance/prov.json" if prov_gate.get("digest") else gate_report_ref],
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
    ap = ark_cli.ArgumentParser(description="Minimal ARK pipeline example.")
    ap.add_argument("--run", default=os.path.join("examples", "minimal_run"))
    ap.add_argument("--out-dir", default=None, help="Defaults to <run>/reports")
    args = ap.parse_args()

    out_dir = args.out_dir or os.path.join(args.run, "reports")
    artifacts = [os.path.join(out_dir, name) for name in ("gate_report.json", "evidence_profile.json")]
    try:
        # With --out-dir the report of this call does not lie in the run, but an older or a planted one may.
        result = run_pipeline(args.run, f"{out_dir}/gate_report.json" if args.out_dir else "reports/gate_report.json")
        # The writer of the gate: a link planted in the run directory is not followed.
        vr._write_report(result["gate_report"], args.run, artifacts[0])
        vr._write_report(result["evidence_profile"], args.run, artifacts[1])
    except (OSError, ValueError, RecursionError, MemoryError, ValidationError) as exc:  # PolicyError is a ValueError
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
