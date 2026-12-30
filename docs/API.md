# ARK-Core — Tool API contracts

Input/output contracts of the deterministic tools in `TOOLS/` (ROADMAP Phase 3).
The contract source is `SPECS/`; this page states what the code does today and
where it enforces the spec. All tools are pure functions of their inputs: no clock
(except `validate_run`'s `created_utc`), no randomness, no network.

NEG IDs map to a severity via `severity_mapping` and to a run status by the
worst severity: any HARD_FAIL -> `REJECT`, else any SOFT_FAIL -> `REVIEW`,
else any WARNING / KNOWN_ISSUE / WAIVED_ISSUE -> `ACCEPT_WITH_NOTES`, else `ACCEPT`.

---

## `validate_run` — run gate

```python
validate_run(run_dir: str, policy: dict | None = None,
             require_content_hash: bool = False,
             expect_kernel_set: str | None = None,
             baseline_registry: dict | None = None,
             contradiction_rules: dict | None = None,
             require_provenance: bool = False,
             recompute_metrics: bool = False, *,
             require_recomputed_rules: bool = False) -> dict    # gate report
```
CLI: `python TOOLS/validate_run.py --run DIR [--out FILE] [--policy FILE] [--strict-exit]
[--require-content-hash] [--expect-kernel-set DIGEST] [--baseline-registry FILE] [--contradiction-rules FILE]
[--require-provenance] [--recompute-metrics] [--require-recomputed-rules]`
(default output `DIR/reports/gate_report.json`, prints the path; with `--out /dev/stdout` prints the report alone). Exit 0 when a
report was written, whatever its status. Exit 1 when the policy cannot be
established (the CLI then writes a REJECT report with `NEG.POLICY.UNREADABLE`
to the output path, #33), when the baseline registry or the contradiction rules cannot be used (no report), when the report or its
path on stdout cannot be written, or when the
validator fails internally (e.g. a schema file is missing; traceback on stderr,
no report). Exit 2 on a command-line usage error, also if `--out` is the policy, registry or rules file of the same call (it stays as
it is). A written report
replaces any older one at that path. When no report is written, the CLI removes
the older report where possible (not after a command line that it cannot read); if it cannot be removed either (e.g. a read-only
or locked file on Windows), the old report stays in place and only the exit code
signals the failure -- callers must check the exit code, not just the file.
Inside the run directory (the default path) the report replaces whatever is stored under its name and
no link is followed, also if a link of the caller leads there; a linked `reports/` is an error, and `reports/` must be
writable. An `--out` elsewhere is written as it is; if that fails and it is a link, the older report behind it stays
(`SPECS/REPORTING_POLICY_v1.md`).

`--strict-exit` (opt-in, #37) makes the exit code carry the verdict as well:

| Exit | Meaning |
|---|---|
| 0 | `ACCEPT` or `ACCEPT_WITH_NOTES` |
| 1 | `REJECT` |
| 2 | tool error: policy not established (REJECT report with `NEG.POLICY.UNREADABLE` still written), baseline registry or contradiction rules not usable (no report), report or stdout not writable, internal failure (no report), or an argparse usage error |
| 3 | `REVIEW` |

2 is argparse's own usage-error code, so every "the tool did not run cleanly"
case shares it and never reads as a verdict (same split as linters such as
Ruff: findings vs. tool failure). A status outside the schema enum maps to 1
(fail-closed). The default stays unchanged so callers that read only the report
keep working; switching the default is a later, separate decision. `REVIEW` (exit 3) comes from
a SOFT_FAIL finding on a selected baseline or on the events of the plan, `ACCEPT_WITH_NOTES` from a WARNING on
events or a finding that a policy softens. A policy can soften `NEG.EVENT.*`, the SOFT_FAIL `NEG.BASELINE.*` and
`NEG.BASELINE.INCOMPATIBLE_VERSION`; every other NEG ID of this tool is non-downgradable. The producer of a run may
write its `policy.json`: a caller who does not want that passes an own `--policy`. A finding of the caller's contradiction rules
has the severity its rule states and is softened by the caller's policy only.

Limits and caller rules:
- Codes are produced by `main()`. A failure before it runs (interpreter cannot
  start, `jsonschema` not installed -> `ImportError`) exits 1 by Python
  convention, which under `--strict-exit` is indistinguishable from REJECT by the
  code alone. Fail-closed either way (non-zero); a caller that must tell them
  apart deletes the output path first and treats "exit 1 and no report" as a
  tool error.
- Neither run time nor memory is bounded by a size limit: both grow linearly with the kernels. With
  `--recompute-metrics` the factor also grows with the number of different bins (at most 16 from the run, plus those of the rules):
  30,000 pairs with 10 bins take about a second, with bins and numbers chosen to be slow about ten times that. A caller
  who takes runs from strangers limits size and time around the process.
- Read the code of the validator itself, never of a pipeline: in
  `validate_run ... | tee log` the shell reports `tee`'s status. Use
  `python TOOLS/validate_run.py --run DIR --strict-exit > log 2>&1; rc=$?`
  (or `set -o pipefail` / `${PIPESTATUS[0]}` in bash).
- CI that should fail on REJECT/tool errors but only flag REVIEW:
  `rc=$?; [ "$rc" -eq 0 ] || [ "$rc" -eq 3 ]`.

**Consumer gate contract (normative for gating use).** Without `--strict-exit`
a REJECT report still exits 0. A consumer that gates a promotion, merge or
release on `validate_run` MUST therefore:
1. call it with `--strict-exit` and read the validator's own exit code;
2. promote only on exit 0, never on 1, 2 or 3 (3 = REVIEW needs a human);
3. additionally read the written report and require its `status` to be
   `ACCEPT` or `ACCEPT_WITH_NOTES` (the code and the report must agree).
A consumer that relies on unchanged kernels additionally passes `--require-content-hash` or
requires `PASS` for the gate `kernel.content_hash` (below). That does not notice a kernel that was
changed and hashed again, swapped with another or added. A consumer who knows from a trusted place
which kernels to expect passes `--expect-kernel-set` (`SPECS/KERNEL_CONTENT_HASH_v1.md`, section 4).
A consumer with limits of its own on the metrics passes `--contradiction-rules`; the values it judges are what the producer
claims. With `--recompute-metrics` the calibration metrics (`SPECS/CALIBRATION_v1.md`) are computed from the pairs in the
optional `kernel.predictions.json` instead; a run without usable pairs, or with a claim that differs, is a REJECT. A rule
on a reserved name such as `METRIC.ece` is refused like an unusable rule file, because it would judge the claim. A calibration number under a neutral name (`METRIC.score_3`)
is not recognised by its name; `--require-recomputed-rules` closes that: it implies `--recompute-metrics`, needs a rule file, and refuses every rule
on a run metric that is not recomputed, whatever it is called. Such a consumer
also sets a limit on `METRIC.pairs`: few or chosen pairs give any value.
A consumer that relies on the provenance of a run passes `--require-provenance`: the run is a REJECT unless
`provenance/prov.json` is usable and names exactly the kernels of the run with their recomputed content hashes. Faults of the graph itself stay
WARNING (exit 0); who wants them to stop a run raises them in an own `--policy` or requires `PASS` for the gate.
A consumer that checks only the exit code of a call without `--strict-exit`
fails open on REJECT. Making `--strict-exit` the default is a MAJOR change
under `SPECS/VERSIONING_POLICY_v1.md` section 3 and an owner decision.

**Input.** `run_dir/kernels/kernel.{model,plan,events,schema,env}.json`, each an
object with `content_hash`, `version` (SemVer 2.0.0) and `payload`. The plan may
pin the root-finding method as `payload.root.METHOD`; without `payload.root`
the default is `brentq`, a present `root` must carry an allowlisted `METHOD`. It may select the
baseline in `kernel.baseline.json` with `payload.baseline_id` (`SPECS/BASELINE_POLICY_v1.md`) and have the series in
`kernel.events.json` evaluated with `payload.events` (`SPECS/EVENT_FINDING_v1.md`, "Events of a run"):
```json
"events": {"threshold": 0.5, "hysteresis_delta": 0.1, "min_duration": 2, "t_unit": "ms"}
```
Of the payloads the gate reads only `root`, `baseline_id`, `baseline_version` and `events` in the plan, `t_grid`, `score`
and `t_unit` of the events, the fields of a selected baseline, with rules or `recompute_metrics` the `metric_snapshot` of the metrics,
and with `recompute_metrics` `p` and `y` of the predictions. What else a producer writes there is not checked.
`baseline_registry` is the parsed list of the baselines that count (`SCHEMAS/baseline_registry.schema.json`);
`load_baseline_registry(path)` reads one. Both raise `RegistryError` (a `ValueError`) if it is not usable.
`contradiction_rules` is the parsed rule document of the caller (`SCHEMAS/contradiction_rules.schema.json`), evaluated on
`payload.metric_snapshot` of the optional `kernel.metrics.json`; `baseline.METRIC.*` needs a `baseline_registry` as well
(`SPECS/CONTRADICTION_RULES_DSL_v1.md`, "Rules in the run gate"). `load_contradiction_rules(path, run_dir=None)` reads one; with
`run_dir` it refuses a file that lies in the run or is reached through it, and so do `load_policy(path, run_dir=None)` and
`load_baseline_registry(path, run_dir=None)`: pass it for every file if you evaluate rules, as the CLI does. Both raise `RulesError` (a
`ValueError`).
`expect_kernel_set` raises `ValueError` if it is not a `jcs-sha256:<64 lowercase hex>` digest.
Policy: `policy=None` (no `--policy`) loads `run_dir/policy.json` if present, else `{}`; an
explicit dict is validated the same way. See `docs/POLICY_LOADING.md`.

**Output.** A report valid against `SCHEMAS/gate_report.schema.json`:
`run_id`, `created_utc`, `status`, `hard_fail`, `soft_fail`, `warnings`,
`known_issues`, `metrics`, `gate_results`.
`gate_results` names every catalog step with `PASS`, `FAIL`, `NOT_VERIFIED`, `NOT_APPLICABLE` or
`NOT_EVALUATED` (`SPECS/REPORTING_POLICY_v1.md`, "Gate results"): `ACCEPT` covers only the gates
that are `PASS`. The registry is always
`NOT_EVALUATED` here, because other tools check it, metrics unless `recompute_metrics` is set, and provenance unless
`require_provenance` is set and the run has a kernel. The gate `events` carries the windows and findings. The gate
`contradictions` is `NOT_EVALUATED` without rules of the caller; with them it names their digest, every `rule_id` and the findings,
and `metrics` lists the values they refer to.
`run_id` is the last component of `run_dir` under the host path semantics
(`os.path.normpath`): trailing separators are ignored, so `run`, `run/` and, on
Windows, `run\` name the same run (#34). An empty `run_dir` keeps an empty id and
is therefore REJECTed by the report schema.

| NEG ID | When |
|---|---|
| `NEG.KERNEL.MISSING_<NAME>` | a required kernel file is not stored under its EXACT (case-sensitive) name (always HARD, not routable) |
| `NEG.KERNEL.NAME_CASE_MISMATCH` | a stored name differs from a canonical kernel name (the five required ones or the spec-defined `kernel.baseline.json`, `kernel.metrics.json` and `kernel.predictions.json`) only by case (`kernel.PLAN.json`, `kernel.BASELINE.json`, `KERNEL.plan.json`) or two kernel names collide case-insensitively; same verdict on case-sensitive and case-insensitive file systems (always HARD, not routable) |
| `NEG.KERNEL.UNREADABLE` | kernel file is not valid UTF-8 I-JSON (duplicate member name, `NaN`/`Infinity`, surrogate or noncharacter: `SPECS/STRICT_JSON_SCHEMA_HARDENING_v1.md`), not an object, or cannot be materialised (integer of more than 640 digits, nesting deeper than 512 levels), or is not a regular file (named pipe, device, directory); also when `kernels/` cannot be listed |
| `NEG.KERNEL.MISSING_HASH` / `MISSING_VERSION` / `MISSING_PAYLOAD` | field missing or empty (`payload`: missing or `null`; `{}` is content) |
| `NEG.KERNEL.HASH_MISMATCH` | `content_hash` claims the scheme `jcs-sha256`, but is malformed, differs from the recomputed value, or the kernel has no canonical form (`SPECS/KERNEL_CONTENT_HASH_v1.md`); always checked |
| `NEG.KERNEL.HASH_UNVERIFIABLE` | only with `--require-content-hash`: `content_hash` is a value of another, undefined scheme. Without the flag the file is named under `not_verified` and on stderr |
| `NEG.KERNEL.SET_MISMATCH` | only with `--expect-kernel-set`: names or contents of the kernel files are not the expected set, or the set has no digest |
| `NEG.BASELINE.NOT_FOUND` / `INCOMPATIBLE_VERSION` / `INVALID_SCOPE` / `INVALID_METRIC_SNAPSHOT` / `INVALID_TYPE` / `INVALID_SELECTION_POLICY` / `INVALID_CREATED_UTC` | only if the plan selects a baseline, see `SPECS/BASELINE_POLICY_v1.md`; the `INVALID_*` IDs are SOFT_FAIL |
| `NEG.BASELINE.MULTIPLE_MATCHES` / `REGISTRY_MISMATCH` | only with `--baseline-registry` and a selected baseline: the plan's choice is ambiguous in the registry (HARD_FAIL) / the baseline is not registered or differs in version or content hash (SOFT_FAIL) |
| `NEG.EVENT.NO_BRACKET` / `BOUNDARY_UNSTABLE` / `SHORT_WINDOW` / `HYSTERESIS_REQUIRED` / `MERGE_AMBIGUOUS` | only if the plan has `payload.events`: what the windows leave open (`SPECS/EVENT_FINDING_v1.md`); SOFT_FAIL for the first two, else WARNING |
| `NEG.EVENT.NOT_EVALUABLE` | the plan has `payload.events`, but parameters, units or series cannot be used (HARD_FAIL); `reason` in the gate `events` says why |
| `NEG.CALIB.*` / `CONTRADICTION.*` / `DYN.*` / `METRIC.*` / `QA.*` | only with `--contradiction-rules`: the `neg_id` of a rule whose `when` is true, with the severity of the rule |
| `NEG.CONTRADICTION.UNKNOWN_METRIC` / `MISSING_BASELINE` / `TYPE_MISMATCH` / `EVAL_ERROR` | only with `--contradiction-rules`: a rule could not be evaluated properly (metric left out, no registered baseline, value no finite number); severity of the rule |
| `NEG.RECOMPUTE.NOT_EVALUABLE` / `CLAIM_MISMATCH` | only with `--recompute-metrics`: no usable pairs, or claims for more than 16 different bins (`reason` in the gate `metrics` says which) / the run claims a metric that does not follow from its pairs (`SPECS/CALIBRATION_v1.md`); HARD_FAIL, not routable |
| `NEG.PROV.UNREADABLE` / `KERNEL_HASH_MISMATCH` / `KERNEL_NOT_COVERED` / `KERNEL_ABSENT` | only with `--require-provenance`: no usable `provenance/prov.json` (`reason` in the gate says why) / it states another hash for a kernel, also a malformed `jcs-sha256` value / it names a kernel not at all or without a verifiable hash / it names a kernel that the run does not have (`SPECS/PROVENANCE_MINIMAL_v1.md`); HARD_FAIL, not routable |
| other `NEG.PROV.*` | only with `--require-provenance`: the findings of `provenance_validate` about the graph (WARNING) |
| `NEG.KERNEL.INVALID_SEMVER` | `version` is not a SemVer 2.0.0 string |
| `NEG.ROOT.UNKNOWN_METHOD` | `kernel.plan.json` pins a malformed or non-allowlisted root method |
| `NEG.REPORT.SCHEMA_INVALID` | the report fails its own schema (forces `REJECT`) |
| `NEG.POLICY.UNREADABLE` | CLI only: the policy is missing/unreadable/malformed or the run dir cannot be listed (`PolicyError` below); always HARD, not routable |

**Errors.** `PolicyError` (fail-closed) for a missing/unreadable/malformed policy or a run dir that cannot be listed:
unknown keys, override values outside {HARD_FAIL, SOFT_FAIL, WARNING}, non-string
list entries, or any lever that names a non-downgradable id
(`is_non_downgradable`: the NON_DOWNGRADABLE set or any `NEG.KERNEL.*`). `RegistryError` and `RulesError` for an unusable
registry or rule document.

---

## `severity_mapping` — NEG ID -> severity

```python
classify_neg_id(neg_id, policy=None, known_issue_ids=(), waived_issue_ids=(),
                strict_mode=True) -> str
```
Returns one of `HARD_FAIL`, `SOFT_FAIL`, `WARNING`, `KNOWN_ISSUE`, `WAIVED_ISSUE`.

Precedence: non-downgradable ids (`is_non_downgradable(neg_id)`: the
NON_DOWNGRADABLE set or any `NEG.KERNEL.*`) skip every policy lever (spec
`NEG_SEVERITY_MAPPING_v1`) -> waiver -> known issue -> `severity_overrides`
-> built-in HARD / SOFT / WARNING tables -> unknown id (`HARD_FAIL` in strict
mode, `SOFT_FAIL` otherwise). Raises `ValueError` for an override value outside
{HARD_FAIL, SOFT_FAIL, WARNING}, and when `known_issue_ids` / `waived_issue_ids` is
not a list, tuple, set or frozenset (a bare string would match by substring, #35).

---

## `provenance_validate` — PROV minimal graph

```python
validate_prov_min(doc: dict) -> list[str]   # sorted, de-duplicated NEG IDs
```
Input shape: `SCHEMAS/prov_min.schema.json` (`entities`, `activities`, `agents`,
`edges` with `type`/`src`/`dst`). Edge directions follow PROV-DM, see
`SPECS/PROVENANCE_MINIMAL_v1.md`. Empty list = valid.

NEG IDs: `MISSING_CORE_NODE`, `MISSING_ID`, `DUPLICATE_ID`, `UNKNOWN_EDGE_TYPE`,
`BROKEN_REF`, `MISSING_GENERATION_EDGE` (entity with != 1 `wasGeneratedBy`),
`MISSING_ASSOCIATION_EDGE` (activity without `wasAssociatedWith`), `DERIVATION_CYCLE`,
`INVALID_TIME` (`start_utc`/`end_utc` that is no RFC 3339 date-time), `TIME_ORDER` (declared times that no order
of the events can meet); all prefixed `NEG.PROV.` and mapped to WARNING. The run time is linear in the graph.
This function sees the graph alone. Whether it speaks about the kernels of a run is checked by `validate_run` with
`require_provenance`.

---

## `contradiction_rules` — whitelist rule DSL

```python
evaluate_rules(rules: list[dict], metrics: dict[str, float],
               baseline: dict[str, float]) -> tuple[list[RuleHit], list[RuleIssue]]
validate_rule_structure(rule, known_metrics, known_baseline_metrics) -> list[RuleIssue]
```
A rule is `{rule_id, when, neg_id, severity, summary}` with `severity` in
{HARD_FAIL, SOFT_FAIL, WARNING}. `when` is a one-key expression:
comparisons `gt ge lt le eq ne` take exactly two operands (`METRIC.*`,
`baseline.METRIC.*` or a finite number — JSON booleans are not numbers);
`all`/`any` take a list of expressions; `not` takes one expression. The **whole
tree** is validated before evaluation, so validity never depends on metric
values. A rule with such an issue is not evaluated. A referenced value that is not a finite number is
`NEG.CONTRADICTION.TYPE_MISMATCH`, and the rule is evaluated nevertheless.

`RuleHit(rule_id, neg_id, severity, summary)` for every rule whose `when` is true.
`RuleIssue(code, message, rule_id)` codes: `NEG.CONTRADICTION.INVALID_STRUCTURE`,
`UNKNOWN_OPERATOR`, `INVALID_SEVERITY`, `TYPE_MISMATCH`, `UNKNOWN_METRIC`,
`MISSING_BASELINE`, `EVAL_ERROR`.

---

## `event_hysteresis` — two-threshold event windows

```python
hysteresis_windows(t_grid, score, threshold, delta, min_support=2,
                   min_duration=0.0) -> list[EventWindow]
find_events(t_grid, score, threshold, delta, min_support=2, min_duration=0.0,
            merge_gap=0.0, model_tol=0.0) -> EventReport      # windows, findings, neg_ids
```
FSM per `SPECS/HYSTERESIS_FSM_v1.md`: OUT -> IN at `s >= threshold + delta`,
IN -> OUT at `s <= threshold - delta`. A window is kept if it has at least
`min_support` samples and lasts at least `min_duration`.
`EventWindow(t_start, t_end, t_enter_detected, t_exit_detected, confidence,
reason, support_count)`; `t_exit_detected is None` for a window still open at
the end of the grid. `confidence` is `min(1, support_count / min_support)` and so always 1.0 for a returned
window; it is no probability. The state before the first sample is taken as "no event". `ValueError` on length
mismatch, a value that is not a finite number, times that do not strictly increase, a negative `delta`, `min_duration`, `merge_gap` or `model_tol`, or a `min_support` that is no integer >= 1.
Sums and durations are formed on the values the numbers state, so `0.1 + 0.2` is `0.3`; `Decimal`, `Fraction` and
the number types of NumPy are accepted and not rounded first.

`find_events` returns the same windows and what they leave open (`SPECS/EVENT_FINDING_v1.md`), each as
`EventFinding(neg_id, t, detail)`: `NEG.EVENT.NO_BRACKET`, `BOUNDARY_UNSTABLE`, `SHORT_WINDOW`,
`HYSTERESIS_REQUIRED`, `MERGE_AMBIGUOUS`.

---

## `root_finding` — bracketed root finding

```python
find_root_bracketed(g, bracket, method="brentq", xtol=1e-10, rtol=1e-8,
                    maxiter=100) -> RootResult
```
Methods: `bisect`, `brentq`, `brenth`, `ridder`, `toms748` (SciPy `root_scalar`).
Solver failures never raise: `RootResult(root, converged, iterations, method, message, residual)` with
`converged=False` for an unknown or non-string method (#35), a bracket without sign change, or a
solver exception. An exact zero at an endpoint returns that endpoint. Exceptions
raised by `g` itself at the bracket endpoints propagate to the caller. `residual` is `g(root)`, `None` without
a root: `converged` speaks about the bracket, and a pole has a sign change as well.

---

## `calibration` — reliability curve, ECE, MCE, Brier score

```python
calibrate(p, y, bins, strategy) -> CalibrationReport    # strategy: "uniform" | "quantile"
recompute(p, y, names) -> dict    # exact values: METRIC.pairs, Brier metrics, ECE and MCE for the bins in names
is_recomputable(name) -> bool
is_reserved(name) -> bool    # says it is such a metric, but is not recomputed: refused in rules with --recompute-metrics
```
Contract: `SPECS/CALIBRATION_v1.md`. `p`: forecast probabilities, `y`: outcomes 0 or 1. All sums and bin limits are
exact fractions. `CalibrationReport` has `curve` (occupied bins with `count`, `positive`, `mean_p`, `rate`, `gap`),
`exact_metrics` (fractions), `metrics` (doubles, for `evaluate_rules`), `spiegelhalter_z` and `as_dict()`, the artifact of
`SCHEMAS/calibration_report.schema.json`. `ValueError` for input without a meaning.
CLI: `python TOOLS/calibration.py --bins B --strategy uniform|quantile RUN/kernels/kernel.predictions.json` prints that artifact; its
`metrics` are what a run may claim in `kernel.metrics.json`. Exit 0 done; 2 usage error, unusable file or stdout.

The tool gives no verdict. A limit is a rule:
```python
report = calibrate(p, y, bins=10, strategy="quantile")
rule = {"rule_id": "CAL_1", "when": {"gt": ["METRIC.ece_quantile_10", "baseline.METRIC.ece_quantile_10"]},
        "neg_id": "NEG.CALIB.ECE_RISE", "severity": "SOFT_FAIL", "summary": "ECE above the baseline"}
hits, issues = evaluate_rules([rule], report.metrics, baseline["metric_snapshot"])
```
The names of ECE and MCE carry the bins, so values of different bins cannot be compared by accident.

---

## `freeze_manifest` — integrity gate (ARK-NG-002)

CLI: `python TOOLS/freeze_manifest.py [--manifest PATH] [--regenerate] [--add PATH ...]`.
Without flags it verifies every pinned file (SHA-256 + byte length) and the
coverage policy; exit code non-zero on drift, an unpinned required file
(`NEG.ARCHIVE.UNPINNED_REQUIRED_FILE`), or a manifest with undefined members, without a freeze time
(`NEG.ARCHIVE.SCHEMA_FAIL`) or with unordered entries (`NEG.ARCHIVE.SCHEMATRON_FAIL`). See `docs/FREEZE_COVERAGE_POLICY.md`.

---

## `release_bundle` — release bundle, the software subject (ARK-R8-001)

Contract: `SPECS/ARCHIVE_CONFORMANCE_v1.md`, "Release bundle". Stdlib only (`python -I -S`).

```python
build_bundle(root: Path) -> tuple[str, bytes]            # (file name, archive bytes); raises BundleError
verify_bundle_bytes(data: bytes, expect_sha256: str | None = None) -> BundleReport
extract_bundle(report: BundleReport, dest: Path) -> Path  # only for an accepted report
```
`BundleReport`: `negs` (sorted NEG IDs, empty = accepted), `details` (one line per finding),
`version`, `files` (path -> bytes, filled only when accepted), `ok`.

CLI (exactly one of `--out`, `--pin`, `--verify`):

| Command | Effect |
|---|---|
| `python TOOLS/release_bundle.py --out DIR [--sha256 HEX]` | build `DIR/ARK-Core_v<VERSION>_freeze.tar`; writes nothing unless the digest equals `artifacts/RELEASE_BUNDLE_v<VERSION>.sha256` (or `HEX`, for a rebuild from an unpacked bundle, which holds no pin) |
| `python TOOLS/release_bundle.py --pin` | build and (re)write the digest pin |
| `python TOOLS/release_bundle.py --verify FILE [--sha256 HEX] [--extract DIR]` | closed-world check of `FILE`; with `--extract`, unpack an accepted bundle to `DIR/ARK-Core_v<VERSION>_freeze/` (refused if that directory exists) |

Exit 0 OK; 1 check failed (tree not in sync with its manifest, digest differs from the pin,
bundle refused, extraction failed; findings on stderr); 2 usage error or unreadable `FILE`.
The build refuses a tree whose freeze gate is not in sync and never writes a bundle its own
verifier would refuse. The verifier never extracts a refused bundle and does not use `tarfile`.
Acceptance means canonical and internally consistent, not authentic (see the spec's claim ceiling).

## `ark_json` — the one JSON grammar (I-JSON, RFC 7493)

```python
loads(text: str) -> Any          # raises StrictJSONError (a ValueError) beyond I-JSON
load_path(path: str) -> Any      # UTF-8 file -> loads()
```
Refused: duplicate object member names (after escape processing), `NaN`/`Infinity`/`-Infinity`,
surrogate and noncharacter code points in names or strings. Every tool that decides on JSON uses it;
contract: `SPECS/STRICT_JSON_SCHEMA_HARDENING_v1.md` "Input grammar".

## `ark_time` — the one date-time grammar (RFC 3339)

```python
instant(text: str) -> tuple[int, str]   # orders exactly; raises ValueError
```
Whole seconds since 0001-01-01T00:00:00Z and the digits of the fraction. Accepted form:
`SPECS/STRICT_JSON_SCHEMA_HARDENING_v1.md`.

## `ark_cli` — the one command-line parser

`ArgumentParser` is `argparse.ArgumentParser`, except that an option with a value given a second time is a usage error (exit 2).
argparse keeps the last value, so a check that the caller asked for would silently not run. Every tool uses it.

## `kernel_hash` — verifiable `content_hash` (RFC 8785)

Contract: `SPECS/KERNEL_CONTENT_HASH_v1.md`. Stdlib only.

```python
content_hash(kernel: dict) -> str             # "jcs-sha256:<64 hex>", the present content_hash is ignored
check(kernel: dict) -> tuple[str, str]        # (VERIFIED | MISMATCH | UNVERIFIABLE | MISSING, reason)
canonical_bytes(value) -> bytes               # RFC 8785 encoding of a parsed I-JSON value
set_digest({file name: content hash}) -> str  # digest of a set of kernels
directory_set_digest(kernels_dir) -> str      # the same for the kernel files stored in a directory
directory_entities(kernels_dir) -> list       # the kernel entities of a provenance graph (prov_min)
```
`content_hash` and `canonical_bytes` raise `CanonicalizationError` (a `ValueError`) for a value without
canonical form.
CLI: `python TOOLS/kernel_hash.py [--check | --write] FILE...` prints, checks or stores the hash,
`--set DIR...` prints the set digest, `--entities DIR` the kernel entities for `provenance/prov.json` as a JSON list. `--write` rewrites the file with 2-space indentation, and only if
the hash changes; it follows a symbolic link, keeps the file mode and says on stderr when it replaces a
`jcs-sha256` value that did not match. Exit 0 done / all
verified; 1 `--check` found a hash that is not verified; 2 usage error or a file that cannot be
read, parsed or hashed, or a stdout that cannot be written. A verified hash does not show who computed it (claim ceiling in the spec).

## `version_bump` — release procedure (VERSIONING_POLICY §5)

CLI: `python TOOLS/version_bump.py NEW [--root DIR]` and `python TOOLS/version_bump.py V --check`.

```python
version_drift(root: Path, version: str | None = None) -> list[str]  # empty = every lockstep copy names version
is_newer(new: str, old: str) -> bool                                # SemVer 2.0.0 precedence (semver.org §11)
bump(root: Path, new: str) -> list[str]                             # raises BumpError before the first write
```
Refuses, writing nothing, when `NEW` is not strict SemVer, does not outrank `VERSION`, the tree has
lockstep drift, `CHANGELOG.md` lacks a `## [NEW]` section, or a manifest/pin for `NEW` already exists.
New paths are created exclusively. A failure after the first write restores what the bump wrote;
a path another writer created or changed in the meantime is kept and named in `ROLLBACK INCOMPLETE`
(a check before each restore, not a lock: run it in a clean, private checkout).
Exit codes: 0 bumped (or `--check` clean), 1 refused/failed/drift, 2 usage error.
