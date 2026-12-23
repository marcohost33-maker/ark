# NEG_SEVERITY_MAPPING_v1
Version: 1.3.0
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
`NOT_FOUND`, `INCOMPATIBLE_VERSION`, `INVALID_SCOPE`, `INVALID_METRIC_SNAPSHOT`, only for a baseline the
plan selects (`SPECS/BASELINE_POLICY_v1.md`). The last two are SOFT_FAIL: they are the first findings of
the run gate that lead to `REVIEW` and that a policy can soften. `INCOMPATIBLE_VERSION` can be softened
as well; a caller who does not want that passes an own `--policy`.

## Declared, not emitted
These IDs have a severity, but no tool in `TOOLS/` reports them. The mapping serves callers that do
their own checks; the absence of such an ID in a report of `validate_run` means that nobody looked.
`tests/test_gate_coverage.py` keeps the list equal to the code.

- `NEG.ARCHIVE.SCHEMATRON_FAIL`
- `NEG.ARCHIVE.SCHEMA_FAIL`
- `NEG.BASELINE.MULTIPLE_MATCHES`
- `NEG.BASELINE.REGISTRY_MISMATCH`
- `NEG.EVENT.BOUNDARY_UNSTABLE`
- `NEG.EVENT.HYSTERESIS_REQUIRED`
- `NEG.EVENT.MERGE_AMBIGUOUS`
- `NEG.EVENT.NO_BRACKET`
- `NEG.EVENT.SHORT_WINDOW`
