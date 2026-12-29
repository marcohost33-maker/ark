# BASELINE_POLICY_v1
Version: 1.6.0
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
`payload.baseline_id`, and may fix `payload.baseline_version`. Without either member nothing
is selected, even if a baseline file is present, and the gate `plan.baseline` is `NOT_APPLICABLE`. A plan that
fixes only the version selects a baseline it does not name, which is `NEG.BASELINE.NOT_FOUND`.

For a selected baseline:

| NEG ID | When | Severity |
|---|---|---|
| `NEG.BASELINE.NOT_FOUND` | the plan's `baseline_id` is not a non-empty string, or no readable `kernel.baseline.json` carries exactly this id | HARD_FAIL, non-downgradable |
| `NEG.BASELINE.INCOMPATIBLE_VERSION` | `baseline_version` of the baseline is not a non-empty string, or the plan fixes another one (exact comparison, no ranges) | HARD_FAIL |
| `NEG.BASELINE.INVALID_SCOPE` | `baseline_scope` is missing or empty | SOFT_FAIL |
| `NEG.BASELINE.INVALID_METRIC_SNAPSHOT` | `metric_snapshot` is not a non-empty object of `METRIC.*` names and finite numbers, the form `CONTRADICTION_RULES_DSL_v1` can refer to | SOFT_FAIL |
| `NEG.BASELINE.INVALID_TYPE` | `baseline_type` is not one of the four values above | SOFT_FAIL |
| `NEG.BASELINE.INVALID_SELECTION_POLICY` | `selection_policy` is missing or empty; its content is not interpreted | SOFT_FAIL |
| `NEG.BASELINE.INVALID_CREATED_UTC` | `created_utc` is not an RFC 3339 `date-time` | SOFT_FAIL |

Not checked: whether the snapshot fits the run. Rules of the caller can compare both
(`SPECS/CONTRADICTION_RULES_DSL_v1.md`, "Rules in the run gate"), if the baseline is registered.

## Baseline registry
"No in-place mutation" and "baseline drift requires new baseline_id or version bump" cannot be seen from one
run: a changed baseline that was hashed again is as valid as before. The caller supplies the list of baselines
that count, `--baseline-registry FILE` (`SCHEMAS/baseline_registry.schema.json`):

    {"type": "ark.baseline_registry.v1", "baselines": [
      {"baseline_id": "...", "baseline_version": "...", "content_hash": "jcs-sha256:<64 lowercase hex>"}]}

For a selected baseline the gate `baseline.registry` takes the entries with the plan's `baseline_id` and, if the
plan fixes one, its `baseline_version`:

| NEG ID | When | Severity |
|---|---|---|
| `NEG.BASELINE.MULTIPLE_MATCHES` | more than one entry matches; the version that lies in the run does not decide which is meant ("no implicit baseline selection") | HARD_FAIL, non-downgradable |
| `NEG.BASELINE.REGISTRY_MISMATCH` | no entry matches, or `kernel.baseline.json` has another version or another content hash (recomputed, never its own claim) | SOFT_FAIL |

- A registry that is missing, unreadable or malformed is a tool error without a report, never a skipped check.
- The registry proves as much as the way it reached the caller: one taken from the run directory proves nothing.
  With `--contradiction-rules` it is refused (`CONTRADICTION_RULES_DSL_v1`).
- `REGISTRY_MISMATCH` can be softened, also by the `policy.json` of the run. A caller who does not want that
  passes an own `--policy`. The kernel set digest (`KERNEL_CONTENT_HASH_v1`, section 4) fixes one run
  completely; the registry fixes the baseline over many runs.
