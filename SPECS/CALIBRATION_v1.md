# CALIBRATION_v1
Version: 1.4.0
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
integer from 1 to 1,000,000.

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

## Limits (NEG IDs)
The tool reports no NEG ID. A limit is a rule of `CONTRADICTION_RULES_DSL_v1` on the metrics above, against a number or
a baseline. For its `neg_id` the prefix `NEG.CALIB.` is reserved (SOFT_FAIL): `NEG.CALIB.<MEASURE>_LIMIT` against a number,
`NEG.CALIB.<MEASURE>_RISE` against the baseline, for example `NEG.CALIB.ECE_RISE`.
