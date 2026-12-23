# RESEARCH_CONTRACT_NORMALIZATION_v1
Version: 1.3.0
Status: DRAFT

Contract of the candidate integration `integration/research_contract_v1/`. This specification and the
vectors in `TESTVECTORS/research_contract/` are pinned by the freeze manifest. The implementation, its
policies and its pins are **not** (see "Trust / release boundary").

## Purpose

Normalize Research Contract evidence into deterministic ARK audit/provenance records without changing source objects or laundering audit success into scientific truth.

## Core invariants

1. Source IDs, digests and all source identity fields are preserved losslessly under `source_object`; selected identity fields are also surfaced in a normalized `identity` summary.
2. Canonical output ordering is deterministic. The project-local JSON encoding is **not** claimed as RFC 8785/JCS.
3. `output_digest` is SHA-256 over the normalized payload before `output_digest` is added.
4. Promoted evidence must be referenced, PASS/VERIFIED, explicitly fresh, claim/run-bound, digest-bound and accepted by an **externally selected evidence identity policy**.
5. Required-oracle coverage counts only identity-authorized evidence; a free-form `oracle_id` is never sufficient by itself.
6. A PASS GateReport is blocking-invalid when the promoted claim has any blocking evidence contradiction.
7. Failing/stale SupersessionReports remain blocking.
8. `UNAVAILABLE`, `UNVERIFIED`, `INDETERMINATE`, `ERROR`, and `FAIL` are never promoted.
9. ARK normalization PASS is audit/provenance evidence only, not scientific truth.

## Evidence identity policy

The CLI requires `--identity-policy <path>`. The policy is supplied out-of-band from the evidence bundle so evidence cannot self-authorize its own revision/oracle semantics.

The current DDE v1.0 compatibility policy is:

`integration/research_contract_v1/policies/dde_producer_local_legacy_v1.json`

It is intentionally narrow:

- `legacy_mode = DDE_PRODUCER_LOCAL_EXPLICIT`;
- source repository must be the declared DDE producer;
- `source_revision == RunPlan.code_revision` is required **only in this compatibility profile**;
- legacy verifier ID/version must be allowlisted by the policy;
- legacy oracle coverage requires direct `oracle_id == verifier.id`;
- switching legacy v1.0 to `INDEPENDENT_ALLOWED` fails closed.

The policy is content-bound. `policy_digest` is SHA-256 over deterministic JSON of the policy with the `policy_digest` member omitted, preventing a self-referential hash definition and detecting post-approval mutation.

## EvidenceAttestation v1.1

ARK also accepts the new explicit identity shape when a matching trusted policy is selected:

- `provenance.run_producer.{id,revision}` must bind the RunPlan producer revision;
- `provenance.evidence_producer.{id,revision}` may differ under `INDEPENDENT_ALLOWED`;
- `verifier.id` is separate from `verifier.implementation.{id,version,revision}`;
- `oracle_binding.mode = DIRECT` requires `oracle_id == verifier.id`;
- `oracle_binding.mode = POLICY` requires a matching policy ID/version/digest and an authorization tuple `(oracle_id, verifier_id, verifier_implementation_id)`.

This supports genuinely independent solver, measurement, formal-check and human-review evidence without falsely forcing all revisions to equal the run producer.

## Fail-closed migration boundary

Research Contract v1.0 does not contain enough fields to reconstruct generic independent-evidence identity. ARK therefore does **not** reinterpret a legacy v1.0 attestation as independent v1.1 evidence. Outside the explicitly selected DDE producer-local compatibility profile, v1.0 identity is blocking-unverified.

## Consumer gate pin

Material newer than v1.0 (an EvidenceAttestation or GateReport whose `schema_version` is not `1.0.0`, or
any `gate_input_profiles` member) is normalized only behind a consumer pin (`ARKTrustedGatePin` 2.0.0):

- every entry point requires the pin; the command lines also require `--expected-pin-sha256`, the digest
  of the exact pin file bytes from independent configuration;
- the v1.0 entry point (`normalize.py`) refuses such material with `pin:required`. v1.0 itself has no
  gate input profile a pin could fix, so v1.0 results are never pin-backed.

## Input and output rules (every command line)

1. Input files are read once and parsed as I-JSON by `TOOLS/ark_json.py`; a byte order mark, more than
   8 MiB (bundle), 1 MiB (identity policy) or 64 KiB (pin), a depth above 100, an integer of more than
   640 digits or more than 100 000 nodes is refused. So is an input that is empty or not a regular file
   (named pipe, device, directory). API functions apply the same grammar to a private copy of their arguments.
2. Before the first input is read, `--out` is replaced by `{"status": "REJECT", "blocking": true, ...}`.
   Unless the exit code is 3, `--out` holds the result of that run or a REJECT afterwards. This includes
   a wrong command line, an exception and an abort.
3. `--out` must not be an input file under any name (path, case, hard link, symbolic link, stream), nor
   a directory or device. A link stored under its name is replaced, not followed.
4. A command line names one output. Decided by the directory entry, not by the spelling:

   | Command line | Effect |
   |---|---|
   | one output, call invalid | the output is replaced by a REJECT where this is safe; exit 2 |
   | the same output more than once (also as `./x`, `sub/../x`, another case) | treated as one output |
   | two different outputs (also two links to one file), valid or not | exit 3, warning on stderr, no file changed |
   | help (`-h`, `--help`) together with `--out` | exit 3, warning on stderr, no file changed |
   | `--out` without a usable path, and no other output | exit 3, warning on stderr, no file changed |
   | help alone | exit 0, no file accessed |

   Tokens after `--` are never options, so they name no output.
5. Not covered: a failure before the program starts (interpreter or import error), and an `--out` that the
   operating system refuses to change. The latter ends with exit 3 and a message that an earlier output
   may remain. A directory on the way to `--out` may be a link; that path is the caller's choice.

**Callers MUST check the exit code.** After exit 3 a file at an output path may be the verdict of an earlier
run, and nothing in the file says so. Callers MUST also use a new output path for every run, so that such a
file cannot exist.

## Normalized record classes

- `provenance.evidence_attestation`
- `event.gate_report`
- `event.supersession_report`
- `contradiction`

## Exit codes

- `0`: normalization completed with no blocking contradictions, or help was printed.
- `2`: blocking contradictions were emitted, or a REJECT was written (pin, wrong command line, unusable shape).
  A wrong command line without any `--out` ends with `2`, too; then there is no file to write to.
- `3`: `--out` is ambiguous or cannot be used or written; no result of this run exists, and an earlier file
  may still be there. Do not read it.
- `66`: the bundle or the identity policy is not one readable I-JSON object (REJECT written). The gate
  preflight (`trusted_gate_pin_r2.py`) reports this case as `2`.

## Trust / release boundary

The implementation under `integration/` is outside the ARK-Core freeze manifest and release bundle. A green core freeze gate covers this text and the vectors, not the adapter. Promotion requires an explicit adapter freeze/package integrity decision, regenerated DDE→ARK→USK fixtures, adversarial CI, independent review and authenticated release provenance.
