# ROOT_FINDING_v1
Version: 1.3.0
Status: DRAFT

Bracketed methods allowlist:
- bisect
- brentq
- brenth
- ridder
- toms748

Unknown methods are hard errors.

The method is pinned per run in `kernel.plan.json` as `payload.root.METHOD`
(REGISTRY_POLICY_v1: exact pinning in kernel.plan wins). Absent `payload.root`
selects the default `brentq`. A present entry that is not an object, or that
lacks METHOD, or whose METHOD is not an allowlisted string, raises `NEG.ROOT.UNKNOWN_METHOD`
(non-downgradable). The gate policy does not select the method.

A bracketed method finds a sign change, not a zero. `converged` says that the bracket shrank to the
tolerance; at a pole or a jump it does so too. The result therefore carries `residual`, the value of the
function at the reported root, and whoever needs a zero compares it with a limit of their own.
