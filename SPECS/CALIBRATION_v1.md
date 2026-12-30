# CALIBRATION_v1
Version: 1.8.0
Status: DRAFT

Required outputs:
- reliability curve artifact
- ECE
- MCE
- Brier score

Recommended:
- uniform and quantile binning support
- bootstrap confidence intervals

`TOOLS/calibration.py` measures `n` pairs of a forecast probability `p` and an outcome `y` (0 or 1). It gives no
verdict: what is good enough is a rule of the caller (see "Limits").

## Numbers (normative)
Every number stands for the value it states (`HYSTERESIS_FSM_v1`, "Numbers"); sums, bin limits and comparisons are
exact fractions, so 0.3 lies on the limit 3/10. Refused with an error, never read as "calibrated": no pairs, lists
of different length, a `p` outside [0, 1], a `y` other than 0 or 1, a boolean, a bin count that is no
integer from 1 to 1,000,000. In a JSON file a number is the double nearest to its text (`HYSTERESIS_FSM_v1`).

## Bins (normative)
ECE and MCE depend on the bins, so there is no default: the caller states their number `B` and the strategy.
Bins are numbered 1 to `B` and closed on the right.
- `uniform`: bin `k` holds `(k-1)/B < p <= k/B`; bin 1 also holds `p = 0`.
- `quantile`: sort by `p`. All pairs of the same `p` form one group. If `a` pairs lie before the group and `b` pairs
  up to its end, it goes to bin `k` with `(k-1)/B < (a+b)/(2n) <= k/B`. Equal forecasts are never
  separated, so the order of the input has no influence; with ties a bin can stay empty.

Bins without pairs are not listed and do not count.

## Measures (normative)
For an occupied bin with `n_k` pairs: `gap_k = |mean of p - share of y = 1|`.

| Metric | Value |
|---|---|
| `METRIC.ece_<strategy>_<B>` | sum of `n_k / n * gap_k` |
| `METRIC.mce_<strategy>_<B>` | largest `gap_k` |
| `METRIC.brier` | mean of `(p - y)^2` |
| `METRIC.brier_mcb`, `METRIC.brier_dsc`, `METRIC.brier_unc` | miscalibration, discrimination and uncertainty, see below |

- **The name carries the bins.** An ECE of 10 bins and one of 15 are different quantities. With one name for both, a rule
  would compare them; so it finds no value and reports `NEG.CONTRADICTION.UNKNOWN_METRIC` or `MISSING_BASELINE`.
  The caller answers for what a name cannot carry: same cohort, same outcome.
- **Without bins:** `brier = mcb - dsc + unc`, exactly. `unc = r (1 - r)` with the share `r` of `y = 1`; `mcb` is `brier`
  minus the Brier score after isotonic regression (pool adjacent violators), `dsc` is `unc` minus that score. None is
  negative. `mcb = 0` if and only if every forecast equals the share of its isotonic block. Source: Dimitriadis,
  Gneiting, Jordan, PNAS 118 (2021), e2016191118 (CORP).

## What the numbers do not say
- ECE and MCE can be 0 for a badly calibrated forecast: errors in one bin cancel out. With one bin, ECE only compares
  two means. `mcb` does not have this gap.
- ECE and `mcb` are biased upwards for few pairs: even the true probabilities usually give a positive value (Roelofs et al., AISTATS
  2022).
- `spiegelhalter_z` answers whether a deviation is more than chance, without bins and without random numbers:
  `sum (y - p)(1 - 2p) / sqrt(sum (1 - 2p)^2 p (1 - p))`, approximately standard normal for many independent pairs if every `p` is
  right; `null` if the denominator is 0 or the value no finite double. It does not see every miscalibration: a small value proves nothing. Source: Spiegelhalter,
  Statistics in Medicine 5 (1986), 421-433.
- No bootstrap interval: it needs random numbers, which `TOOLS/` does not use. Whoever needs one draws outside and
  states the generator and the seed.

## Recomputed in the run gate (normative)
A metric in `kernel.metrics.json` is a claim: whoever writes 0.01 there passes a limit of 0.05. `validate_run --recompute-metrics`
(API: `recompute_metrics`) computes the metrics of this spec from the pairs of the run instead. It is a requirement of the
caller; without it the gate `metrics` stays `NOT_EVALUATED` and nothing changes.

- **Pairs:** the optional kernel `kernel.predictions.json` with `payload.p` and `payload.y`, two lists as in "Numbers"; pair `i` is
  `p[i]`, `y[i]`. Other members of the payload are allowed and not read. As a kernel it is covered by `content_hash`, by the kernel
  set digest and by the provenance of the run. Its name is canonical: another case is `NEG.KERNEL.NAME_CASE_MISMATCH`, with and
  without the flag.
- **Recomputed names:** `METRIC.brier`, `METRIC.brier_mcb`, `METRIC.brier_dsc`, `METRIC.brier_unc`, `METRIC.ece_<strategy>_<B>`,
  `METRIC.mce_<strategy>_<B>` with `B` from 1 to 1,000,000 without leading zeros, and `METRIC.pairs`, the number of pairs `n`.
  Computed are `pairs` and the Brier metrics always, ECE and MCE for every name that the run claims or a rule of the caller uses.
- **Rules judge the recomputed value.** For these names the claim is never used, also not if the pairs cannot be
  used: then the metric is missing (`NEG.CONTRADICTION.UNKNOWN_METRIC` with the severity of the rule). In `metrics` of the
  report their `origin` is `recomputed`. All other names stay `claimed`.
- **Strict rule sources** (opt in with `--require-recomputed-rules`): require a rules document and imply
  `--recompute-metrics`. Refuse every referenced run metric without a registered computation before evaluating rules,
  including nested conditions and branches skipped at runtime. Registered baselines keep their separate checks.
  This is a restriction on rule inputs only. Unused claims do not acquire the status of computed values.
- **Reserved names:** a rule on a name that says it is one of these metrics, but is not recomputed (`METRIC.ECE_uniform_10`, `METRIC.ece`),
  would judge the claim again. With the flag such rules are unusable, whatever the run claims: `RulesError`, on the command line
  a tool error without a report. The list is closed. A name `METRIC.*` that is not recomputed is reserved if, with `METRIC.`
  and every character outside ASCII left out,
  - one of its words starts with `ece` or `mce`, or contains `brier`, `calib` or `spiegelhalter`. A word is a run of letters,
    compared without case; a capital after a small letter also starts one (`testECE`); or
  - its letters are `pair` or `pairs`, with at most `n`, `num`, `number`, `count`, `total` before or after it and `of` before it
    (`METRIC.n_pairs`).

  Other names go on (`METRIC.recency`, `METRIC.pairs_per_second`), and so does `baseline.METRIC.*`, for which the registry of the caller vouches.
  A calibration metric that this list misses is not recognised, and the report marks it `claimed`: a name that says nothing of it
  (`METRIC.score_3`), run together, abbreviated or split up (`METRIC.testece_uniform_2`, `METRIC.expected_cal_error`, `METRIC.E.C.E`), or in
  look-alike letters outside ASCII. A caller who does not want to rely on names uses `--require-recomputed-rules`.
- `NEG.RECOMPUTE.NOT_EVALUABLE`: there are no usable pairs (the kernel is missing, unreadable or not as above), or the run claims
  ECE and MCE for more than 16 different pairs of strategy and `B`. `reason` in the gate says which, and `not_verified` lists
  every claimed name. The bins of the caller's rules do not count.
- `NEG.RECOMPUTE.CLAIM_MISMATCH`: a claimed value of a recomputed name is no finite number, or differs from the exact value by more
  than 0.000001. The tolerance is for sums of doubles in other tools. It has no influence on a limit, because the rule sees
  the recomputed value. A claim rounded to fewer digits is a wrong claim.
- Both are HARD_FAIL and non-downgradable: the caller asked for the check, and the producer may write the `policy.json`.
- The gate is `NOT_VERIFIED` if nothing is wrong but the run claims a metric under a name that is not recomputed, or has a
  `kernel.metrics.json` without an object `payload.metric_snapshot` (`reason` says so): what it claims elsewhere was not compared.

**What it proves:** the metrics follow from the pairs that are in the run. It does not prove that the forecasts are those of the
model, that the outcomes are true, or that no pair was left out or stated twice. One pair `p = 1, y = 1` gives an ECE of 0. A caller therefore
also sets a limit on `METRIC.pairs`, and compares the pairs with a source outside the run if there is one (the expected number of
cases, `--expect-kernel-set`).

## Limits (NEG IDs)
`calibration` itself reports no NEG ID. A limit is a rule of `CONTRADICTION_RULES_DSL_v1` on the metrics above, against a number or
a baseline. For its `neg_id` the prefix `NEG.CALIB.` is reserved (SOFT_FAIL): `NEG.CALIB.<MEASURE>_LIMIT` against a number,
`NEG.CALIB.<MEASURE>_RISE` against the baseline, for example `NEG.CALIB.ECE_RISE`.
