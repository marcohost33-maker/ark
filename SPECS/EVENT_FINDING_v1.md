# EVENT_FINDING_v1
Version: 1.3.0
Status: DRAFT

Two-stage event finding:
1. window detection
2. boundary refinement

Policy fields:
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
The run gate does not evaluate events (`REPORTING_POLICY_v1`): no spec says yet where a run states its
threshold.
