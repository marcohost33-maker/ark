# NEG_SEVERITY_MAPPING_v1
Version: 1.8.0
Status: DRAFT

Central mapping from NEG IDs to severity:
- HARD_FAIL
- SOFT_FAIL
- WARNING
- KNOWN_ISSUE
- WAIVED_ISSUE

Unknown NEG IDs are errors by themselves.

## Policy levers and non-downgradable IDs (clarification, hardening wave 2)
A policy can soften a NEG ID through three levers: `severity_overrides`,
`known_issues` (-> KNOWN_ISSUE) and `waivers` (-> WAIVED_ISSUE). All three are
downgrades. Non-downgradable IDs — the NON_DOWNGRADABLE set plus every
`NEG.KERNEL.*` ID (kernel integrity) — are immune to every lever: they keep
their mapped severity, and a policy that names one of them in any lever is
rejected as malformed (fail-closed). Override values must be one of
HARD_FAIL, SOFT_FAIL, WARNING.

## NEG.POLICY.UNREADABLE (clarification, issue #33)
When the effective policy cannot be established -- policy file missing,
unreadable or malformed, or the run directory cannot be listed so the presence
of a `policy.json` cannot be decided, or the stored `policy.json` is not a regular file (a directory,
a dangling link, a named pipe) -- the run-gate CLI reports REJECT with
`NEG.POLICY.UNREADABLE`. The ID is HARD_FAIL and non-downgradable: no policy can
waive the absence of a readable policy.

## NEG.ARCHIVE.NONCANONICAL, NEG.ARCHIVE.UNSAFE_MEMBER (release bundle, ARK-R8-001)
Reported by the release-bundle verifier (`SPECS/ARCHIVE_CONFORMANCE_v1.md`, "Release bundle"):
`NEG.ARCHIVE.NONCANONICAL` when the archive is not the canonical encoding of its members,
`NEG.ARCHIVE.UNSAFE_MEMBER` for a non-regular member, an unsafe member path or an oversized
archive. Both are HARD_FAIL in every mode (listed explicitly, not left to the strict-mode
default for unknown IDs).

## NEG.KERNEL.HASH_MISMATCH, HASH_UNVERIFIABLE, SET_MISMATCH (content hash, kernel set)
Reported by the run gate (`SPECS/KERNEL_CONTENT_HASH_v1.md`): `HASH_MISMATCH` when a `jcs-sha256`
claim is not confirmed by recomputing it (always checked), `HASH_UNVERIFIABLE` when the caller
requires a verified hash and the value belongs to an undefined scheme, `SET_MISMATCH` when the caller
expects another set of kernels. All are HARD_FAIL and non-downgradable through the `NEG.KERNEL.` prefix.

## NEG.BASELINE.* reported by the run gate
`NOT_FOUND`, `INCOMPATIBLE_VERSION`, `INVALID_SCOPE`, `INVALID_METRIC_SNAPSHOT`, `INVALID_TYPE`,
`INVALID_SELECTION_POLICY`, `INVALID_CREATED_UTC`, only for a baseline the plan selects, and `MULTIPLE_MATCHES`,
`REGISTRY_MISMATCH` only against a registry of the caller (`SPECS/BASELINE_POLICY_v1.md`). The `INVALID_*` IDs
and `REGISTRY_MISMATCH` are SOFT_FAIL: they lead to `REVIEW`, and a policy can soften them.
`INCOMPATIBLE_VERSION` can be softened as well; a caller who does not want that passes an own `--policy`.

## NEG.EVENT.*
The conditions are in `SPECS/EVENT_FINDING_v1.md`. The run gate reports them if the plan states `payload.events`.
`NEG.EVENT.NOT_EVALUABLE` is HARD_FAIL. A policy can soften all of them; since the producer of a run may write its
`policy.json`, a caller who does not want that passes an own `--policy`.

## Findings of the caller's rules
With contradiction rules of the caller (`SPECS/CONTRADICTION_RULES_DSL_v1.md`, "Rules in the run gate") the run gate reports the
`neg_id` of a rule, or `NEG.CONTRADICTION.UNKNOWN_METRIC`, `MISSING_BASELINE`, `TYPE_MISMATCH` or `EVAL_ERROR` for a rule that
could not be evaluated properly. These findings differ from all others in two ways:
- The severity is that of the rule, not that of the table above (`NEG.CALIB.` and `NEG.CONTRADICTION.` are SOFT_FAIL there).
- Only a policy of the caller softens them. The `policy.json` of the run has no effect on them: it is written by the
  producer the rules are meant for.

A rule may use `NEG.CALIB.*`, `NEG.CONTRADICTION.*`, `NEG.DYN.*`, `NEG.METRIC.*` and `NEG.QA.*`. No other check of the run gate reports
an ID from these namespaces, so the origin of a finding is never in doubt.

## NEG.RECOMPUTE.*
`NEG.RECOMPUTE.NOT_EVALUABLE` and `NEG.RECOMPUTE.CLAIM_MISMATCH` (`SPECS/CALIBRATION_v1.md`, "Recomputed in the run gate"), only if the
caller asks for it. Both are HARD_FAIL and non-downgradable. The namespace is one of its own because `NEG.METRIC.*` and
`NEG.CALIB.*` belong to the rules of the caller.

## NEG.PROV.*, NEG.ARCHIVE.SCHEMA_FAIL and SCHEMATRON_FAIL
The conditions are in `SPECS/PROVENANCE_MINIMAL_v1.md` and `SPECS/ARCHIVE_CONFORMANCE_v1.md`. The run gate reports
`NEG.PROV.*` only if its caller requires provenance, and `NEG.ARCHIVE.*` never. The findings about the graph itself are
WARNING. `NEG.PROV.UNREADABLE`, `KERNEL_HASH_MISMATCH`, `KERNEL_NOT_COVERED` and `KERNEL_ABSENT` are HARD_FAIL and non-downgradable: they say
that the run has no provenance, and the producer who left it out may not waive that.

## Declared, not emitted
IDs that have a severity, but that no tool in `TOOLS/` reports, would be listed here: the absence of such an ID
means that nobody looked. `tests/test_gate_coverage.py` keeps the list equal to the code. Since 1.3.0 it is
empty.
