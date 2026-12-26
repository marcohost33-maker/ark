# HYSTERESIS_FSM_v1
Version: 1.3.0
Status: DRAFT

State machine:
- OUT -> IN when s >= theta + delta
- IN -> OUT when s <= theta - delta
- otherwise hold state
- initial state: OUT (what that leaves open: `NEG.EVENT.NO_BRACKET`, `EVENT_FINDING_v1`)

Recommended semantics:
- t_start = first in-state sample
- t_end = last in-state sample
- t_enter_detected / t_exit_detected may be stored separately

## Numbers (normative)
- Every number stands for the decimal value it states: a double for the shortest decimal that reads back as
  it, which is also how `KERNEL_CONTENT_HASH_v1` writes it. `theta + delta`, `theta - delta` and durations
  are formed and compared exactly on these values. In binary arithmetic `0.1 + 0.2` lies above `0.3` and
  `0.3 - 0.1` below `0.2`: a sample on the threshold was missed, a window of exactly `min_duration` dropped.
- Refused with an error, never read as "no event": a value that is not a finite number (also a boolean or a
  string), times that do not strictly increase, `theta` or `delta` that is not finite, `delta < 0`.
