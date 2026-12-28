# EVENT_FINDING_v1
Version: 1.5.0
Status: DRAFT

Two-stage event finding:
1. window detection
2. boundary refinement

Policy fields:
- threshold
- debounce_n
- min_support
- min_duration
- merge_gap
- hysteresis_delta
- xtol
- rtol
- model_tol

## What a window list leaves open (normative)
A list of windows does not say what was dropped, cut off or decided by a hair. `find_events` in
`TOOLS/event_hysteresis.py` returns the windows of `HYSTERESIS_FSM_v1` together with these findings. A
finding never changes a window: nothing is merged, moved or restored. A *candidate* is a window of the state
machine before `min_support` and `min_duration` are applied.

| NEG ID | When | Severity |
|---|---|---|
| `NEG.EVENT.NO_BRACKET` | a boundary may lie outside the grid: a candidate is in state at the last sample, or the first sample is not below the band by more than `model_tol` (`s + model_tol > theta - delta`; with `delta = 0` also `=`), so that an event may have begun before it | SOFT_FAIL |
| `NEG.EVENT.BOUNDARY_UNSTABLE` | a decision of the state machine turns if its sample is off by at most `model_tol`, also where no window results | SOFT_FAIL |
| `NEG.EVENT.SHORT_WINDOW` | a candidate was dropped by `min_support` or `min_duration` | WARNING |
| `NEG.EVENT.HYSTERESIS_REQUIRED` | `hysteresis_delta <= model_tol` | WARNING |
| `NEG.EVENT.MERGE_AMBIGUOUS` | the pause between two consecutive candidates, from the last sample of one to the first of the next, is at most `merge_gap` | WARNING |

- `model_tol` is the largest absolute error a score may carry, `merge_gap` the longest pause within one event.
  Both default to 0: scores count as exact, no pause is short.
- **Guarantee.** Without `BOUNDARY_UNSTABLE` no error within `model_tol` changes a candidate, whatever
  combination of samples it hits. With it, an error in one sample changes the path of the state machine.
- **Why `delta <= model_tol`.** A constant true value can enter and leave exactly if two samples of it can
  differ by the width of the band, `2 * delta <= 2 * model_tol`. With `delta = 0` that is the case without any
  error: a sample on the threshold both enters and leaves.
- The state machine starts in OUT. **Guarantee.** Without `NO_BRACKET` at the first sample, a machine that
  starts in IN finds the same candidates, also under any error within `model_tol`: nothing before the grid matters.
- Without `NO_BRACKET` every boundary lies between two neighbouring samples, the bracket for
  `ROOT_FINDING_v1`: the sample before `t_start` and `t_start`; `t_end` and `t_exit_detected`. The root finder
  computes in doubles. If a sample lies on the threshold itself, rounding can hide the sign change; the
  boundary is then that sample.

Not part of the tool: `debounce_n` (no function reads it), `xtol` and `rtol` (parameters of the root finder).

## Events of a run (normative)
A run states its event parameters in `kernel.plan.json` as `payload.events`; the series is `t_grid` and `score` in
the payload of `kernel.events.json`. If the plan has `payload.events`, the run gate evaluates the series with
`find_events` and reports the findings above. A caller of the tool who states the same numbers gets the same
findings; a JSON number with a fraction or an exponent is a double (`KERNEL_CONTENT_HASH_v1`).

| Member of `payload.events` | Value |
|---|---|
| `threshold`, `hysteresis_delta` | number; required |
| `min_support` | integer >= 1; default 2 |
| `min_duration`, `merge_gap`, `model_tol` | number >= 0; default 0 |
| `t_unit` | unit of `min_duration` and `merge_gap`, a non-empty string; optional |

- **Units.** `payload.t_unit` of `kernel.events.json` is the unit of `t_grid`. The two `t_unit` must be the same
  string, or both absent. Nothing is converted: 5 in `ms` against times in `s` would answer a question nobody asked.
- **`NEG.EVENT.NOT_EVALUABLE`** (HARD_FAIL): the plan asks for an evaluation that cannot be made. `payload.events` is
  no object, lacks a required member or has another member than those above (it would be ignored without notice,
  `debounce_n` included), a value is unusable (see `HYSTERESIS_FSM_v1`, "Numbers"), the units differ, or `t_grid` and
  `score` are not two non-empty lists of the same length.
- If the plan or `kernel.events.json` cannot be read, the kernel gates say REJECT and `events` is `NOT_EVALUATED`.
- Without `payload.events` nothing is evaluated, and the report says so (`NOT_APPLICABLE`). That is not "no event":
  `windows` is then `null`, not an empty list. A series without parameters is no finding.
