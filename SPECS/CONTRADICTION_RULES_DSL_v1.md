# CONTRADICTION_RULES_DSL_v1
Version: 1.3.0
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
