# HYSTERESIS_FSM_v1
Version: 1.5.0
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
- Every number stands for the value it states: a double for the shortest decimal that reads back as it, which
  is also how `KERNEL_CONTENT_HASH_v1` writes it, a floating-point number of another width likewise in its own
  format (0.7 in single precision states 0.7), an integer, `Decimal` or `Fraction` for itself. None is rounded first. `theta + delta`, `theta - delta` and durations
  are formed and compared exactly on these values. In binary arithmetic `0.1 + 0.2` lies above `0.3` and
  `0.3 - 0.1` below `0.2`: a sample on the threshold was missed, a window of exactly `min_duration` dropped.
- Refused with an error, never read as "no event": a value that is not a finite number (also a boolean or a
  string), a `Decimal` outside the range of a double, times that do not strictly increase, `theta` or `delta` that is not finite,
  `delta < 0`, a `min_support` that is no integer or below 1 (`2.0` is the integer 2).
