# ARK-Core Architecture Overview

Flow:

Kernels -> Registry/Contracts -> Events -> Metrics -> Contradictions -> Provenance -> Gates -> Reports

Core kernels:
- kernel.model
- kernel.plan
- kernel.events
- kernel.schema
- kernel.env
- optional kernel.policy
- optional kernel.baseline
- optional kernel.metrics
- optional kernel.predictions
- optional kernel.known_issues
- optional kernel.registry

Who performs which step: `validate_run` checks kernels and events, contradictions if the caller supplies rules
(`--contradiction-rules`), calibration metrics if the caller wants them recomputed (`--recompute-metrics`) and provenance if the
caller requires it (`--require-provenance`). Registry contracts are the work of other tools; the report says `NOT_EVALUATED` for everything that was not looked at.

See also:
- `docs/POLICY_LOADING.md` — explicit policy loading + enforced `format: date-time` (issue #18).
- `docs/RELEASE_HARDENING.md` — release/governance hardening: rulesets, SBOM, attestation, pinning (issue #19).
- `examples/README.md` — minimal end-to-end pipeline run.
