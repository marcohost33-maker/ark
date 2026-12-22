# BASELINE_POLICY_v1
Version: 1.3.0
Status: DRAFT

Baselines are explicit artifacts stored as `kernel.baseline.json`.

Required fields:
- baseline_id
- baseline_type (run-local|release|project|gold-standard)
- baseline_scope
- baseline_version
- metric_snapshot
- selection_policy
- created_utc
- content_hash (`SPECS/KERNEL_CONTENT_HASH_v1.md`)

Rules:
- no implicit baseline selection
- no in-place baseline mutation
- baseline drift requires new baseline_id or version bump

## What the run gate checks (1.3.0)
`kernel.baseline.json` is a kernel: `content_hash` and `version` are top-level members, the other
required fields are members of `payload`. `kernel.plan.json` selects a baseline by naming it in
`payload.baseline_id`, and may fix `payload.baseline_version`. Without `payload.baseline_id` nothing
is selected, even if a baseline file is present, and the gate `plan.baseline` is `NOT_APPLICABLE`.

For a selected baseline:

| NEG ID | When | Severity |
|---|---|---|
| `NEG.BASELINE.NOT_FOUND` | the plan's `baseline_id` is not a non-empty string, or no readable `kernel.baseline.json` carries exactly this id | HARD_FAIL, non-downgradable |
| `NEG.BASELINE.INCOMPATIBLE_VERSION` | `baseline_version` of the baseline is not a non-empty string, or the plan fixes another one (exact comparison, no ranges) | HARD_FAIL |
| `NEG.BASELINE.INVALID_SCOPE` | `baseline_scope` is missing or empty | SOFT_FAIL |
| `NEG.BASELINE.INVALID_METRIC_SNAPSHOT` | `metric_snapshot` is not a non-empty object of `METRIC.*` names and finite numbers, the form `CONTRADICTION_RULES_DSL_v1` can refer to | SOFT_FAIL |

Not checked, because no NEG ID is defined for them: `baseline_type`, `selection_policy`,
`created_utc`, and whether the snapshot fits the run. "No in-place mutation" cannot be seen from one
run; a caller enforces it with the kernel set digest (`KERNEL_CONTENT_HASH_v1`, section 4).
