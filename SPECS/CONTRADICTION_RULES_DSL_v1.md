# CONTRADICTION_RULES_DSL_v1
Version: 1.8.0
Status: DRAFT

Whitelist-based JSON DSL.

Allowed comparison ops: gt, ge, lt, le, eq, ne
Allowed logical ops: all, any, not
Allowed operands: METRIC.*, baseline.METRIC.*, numeric literals

No free code execution is allowed.

## Values (normative)
- A metric or baseline value that is not a finite number (`NaN`, infinite, a boolean, a string, `null`) is
  `NEG.CONTRADICTION.TYPE_MISMATCH` for every rule that refers to it, reached by the evaluation or not. Every
  comparison with `NaN` except `ne` is false, so such a rule would look like one that found nothing.
  The rule is evaluated all the same, and a hit stays a hit.
- Two integers are compared exactly, also above 2^53. If one side is no integer, both are compared as doubles: a
  double stands for every number that rounds to it, so `1e23` equals `100000000000000000000000`.
- An empty `all` is true, an empty `any` is false.

## Rules in the run gate (normative)
The run gate evaluates rules only if its caller supplies them: `--contradiction-rules FILE`, or `contradiction_rules` in
the API. Nothing in a run can supply, change or switch off a rule. Whoever produced the run would otherwise choose
the limits it is judged by. Without rules the gate `contradictions` is `NOT_EVALUATED`.

### Rule file
`SCHEMAS/contradiction_rules.schema.json`; the format is closed, unknown members are refused.

    {"type": "ark.contradiction_rules.v1", "rules": [
      {"rule_id": "CAL_1", "when": {"gt": ["METRIC.ece_quantile_10", 0.05]},
       "neg_id": "NEG.CALIB.ECE_LIMIT", "severity": "SOFT_FAIL", "summary": "ECE above 0.05"}]}

- `rule_id`: ASCII letters, digits, `.`, `_`, `-`; unique in the file.
- `neg_id`: `NEG.CALIB.*`, `NEG.CONTRADICTION.*`, `NEG.DYN.*`, `NEG.METRIC.*` or `NEG.QA.*`, with one further part. All
  other namespaces belong to the checks of ARK: a rule cannot report `NEG.KERNEL.*`. The codes this tool uses itself
  (`INVALID_STRUCTURE`, `UNKNOWN_OPERATOR`, `INVALID_SEVERITY`, `TYPE_MISMATCH`, `UNKNOWN_METRIC`, `MISSING_BASELINE`,
  `EVAL_ERROR` under `NEG.CONTRADICTION.`) are refused as well.
- `when`: no empty `all` or `any`, two different operands per comparison, and at least one `METRIC.*` of the run. A rule that
  looks at nothing of the run, or compares a metric with itself because `baseline.` was forgotten, would pass for every run.
  Other rules that can never be true are not recognised.
- The document nests at most 40 levels of objects and lists, itself included.
- At least one rule. No rule is not "no contradiction".
- The document has a canonical form (`KERNEL_CONTENT_HASH_v1`), so the report can always state its digest. An integer
  literal beyond 2^53 - 1 is therefore refused; `1e16` is a double and allowed.
- A file that is missing, unreadable or malformed, that lies in the run directory or is an alternate data stream of it (`RUN:name`
  on NTFS, elsewhere an ordinary file beside the run), or that is reached through a link
  stored there is a tool error without a report, never a skipped check. The same holds for a path that leads to
  another file than the one judged, or whose target cannot be told for certain. That last comparison is about the
  identity of the open file: the bytes that are read come from the object that was judged. It says nothing about who
  wrote them. A copy or hard link of a file of the run cannot be recognised: the rules prove as much as the way they
  reached the caller.
- With rules, `--policy` and `--baseline-registry` must not name a file of the run either, by the same test: such a policy
  would soften a rule, such a registry would confirm a limit, both in the name of the caller. The policy is then one that
  cannot be established (`NEG.POLICY.UNREADABLE`), the registry a tool error without a report. The API takes parsed
  documents and cannot know where they come from; there this is the duty of the caller.

### Metrics of a run
A run states its metrics in the optional kernel `kernel.metrics.json`, as `payload.metric_snapshot`: an object of `METRIC.*`
names and finite numbers, the form of `metric_snapshot` in `BASELINE_POLICY_v1`. As a kernel it is covered by
`content_hash` and by the kernel set digest.
- **The values are claims of the producer.** The gate does not recompute them, so its gate `metrics` stays
  `NOT_EVALUATED`; `metrics` in the report marks them `claimed`. With `--recompute-metrics` the metrics of `CALIBRATION_v1` come
  from the pairs of the run instead ("Recomputed in the run gate"), and are marked `recomputed`; a rule on
  a name that is reserved there (`METRIC.ece`) makes the rules unusable. With `--require-recomputed-rules` every `METRIC.*` name
  that is not recomputed does.
- Only values that a rule refers to are read, with `--recompute-metrics` also every claim of a recomputed name. Names are compared code point by code point, without Unicode
  normalization: a name in another spelling is a missing metric.
- `kernel.metrics.json` without rules is a kernel like any other; its `metric_snapshot` is not looked at
  unless `--recompute-metrics` is set.
- The name is a canonical kernel name: another case (`kernel.METRICS.json`) is `NEG.KERNEL.NAME_CASE_MISMATCH`, with and
  without rules, as for `kernel.baseline.json`.

`baseline.METRIC.*` is the `metric_snapshot` of the baseline that the plan selects, and only if the gates `plan.baseline`
and `baseline.registry` are both `PASS`. Otherwise the producer would supply the limit: so these rules need
`--baseline-registry` as well. The plan can select any registered baseline that its entry admits; a caller who accepts
only one registers only that one.

### Outcome
- A rule whose `when` is true reports its `neg_id`.
- A rule that could not be evaluated properly (metric or baseline missing, value no finite number) reports the code
  above, and a gate with such a rule is never `PASS`.
- **Both count with the `severity` of the rule**, not with the table of `NEG_SEVERITY_MAPPING_v1`. Leaving out a metric
  is therefore never better for the producer than exceeding its limit. If several rules report one ID, the most severe counts.
- **The `policy.json` of the run has no effect on these findings**, neither waivers, known issues nor overrides. A
  policy the caller passes (`--policy`) applies to them as to all others.
- If the policy cannot be established, the report is a REJECT with `NEG.POLICY.UNREADABLE`, which nothing softens, and no
  gate is evaluated, this one included.
