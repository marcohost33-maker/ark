# REPORTING_POLICY_v1
Version: 1.3.0
Status: DRAFT

Required outputs:
- reports/gate_report.json
- optional reports/evidence_profile.json when status != ACCEPT

Reports must be self-validated against JSON Schema before a run is considered finalized.

CLI exit codes (validate_run):
- Default: 0 whenever a report was written, whatever its status; 1 when the policy cannot
  be established (REJECT report with NEG.POLICY.UNREADABLE is still written), the report
  or its path on stdout cannot be written, or the validator fails internally (no report); 2 on a command-line
  usage error.
- Whenever no report is written, an older report at the output path is removed where the
  file system allows it, so a stale verdict is never left behind silently.
- Opt-in `--strict-exit` (issue #37): the exit code carries the verdict.
  - 0 = ACCEPT or ACCEPT_WITH_NOTES
  - 1 = REJECT
  - 2 = tool error: policy not established (report still written, fail-closed), report or
    stdout not writable, internal failure (no report), or a command-line usage error (argparse's own code)
  - 3 = REVIEW
- Any status outside the gate_report status enum maps to 1 (fail-closed).
- A message that stderr cannot take is lost; the exit code stays the same.
- Golden vectors: TESTVECTORS/exit/*.json (`expected.outputs.strict_exit`).

## Gate results (normative)
A verdict covers only what was looked at. `gate_results` therefore names every step of
`SPECS/ALGORITHM_CATALOG_v1.md`, always in the same order, and what became of it:

| `gate` | Catalog step |
|---|---|
| `kernel.files`, `kernel.structure`, `kernel.content_hash`, `kernel.set`, `plan.root_method`, `plan.baseline` | 1 validate kernels |
| `report.schema` | 9 self-schema validation |
| `registry.contracts`, `events`, `metrics`, `contradictions`, `provenance` | 2-6, performed by other tools |

Severity mapping and report generation (7, 8) are the act of writing the report. Each entry has
`gate`, `result` and `neg_ids` (sorted, unique); `kernel.structure` adds `files`,
`kernel.content_hash` adds `verified`, `mismatched` and `not_verified` (file names), `kernel.files`
adds `ignored` (entries of `kernels/` that are no kernel files and were not opened), `kernel.set` adds
`digest` (string or `null`). In file names and `run_id`, code points that
I-JSON excludes (surrogates, for a name that is not UTF-8, and noncharacters) are written as escapes.

| `result` | Meaning |
|---|---|
| `PASS` | the check ran on at least one object and found nothing |
| `FAIL` | the check found the listed `neg_ids`; exactly the entries with a non-empty list |
| `NOT_VERIFIED` | `kernel.content_hash` only: at least one value could not be checked, none is wrong |
| `NOT_APPLICABLE` | the run holds nothing to check (no root method pinned: the default applies; no baseline selected) |
| `NOT_EVALUATED` | the check did not run, because its input is missing (for `kernel.set`: the caller expects nothing) or it is another tool's step |

- The union of all `neg_ids` equals the findings of the report, except `NEG.POLICY.UNREADABLE`,
  which is raised before any gate runs.
- `ACCEPT` says nothing about a gate that is not `PASS`. A consumer that relies on a step requires
  `PASS` for that gate, and treats an absent gate like `NOT_EVALUATED`.
- `gate_results` states coverage; the status is still derived from the findings alone.
