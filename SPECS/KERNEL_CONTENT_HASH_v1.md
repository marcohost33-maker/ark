# KERNEL_CONTENT_HASH_v1
Version: 1.3.0
Status: DRAFT

Every kernel object carries `content_hash` (`docs/API.md`, `SPECS/BASELINE_POLICY_v1.md`). Up to
1.2.0 no spec said what is hashed or how, and the run gate only checked that the member is not
empty: a changed payload next to an unchanged or invented hash was accepted. This spec defines one
verifiable scheme and what the run gate states about every other value.

## 1. Scheme `jcs-sha256`

    content_hash = "jcs-sha256:" + lowercase hex SHA-256( JCS(kernel object without content_hash) )

- **Subject:** the whole kernel object minus its top-level `content_hash` member. `version` and any
  further member are covered, not only `payload`. A nested member named `content_hash` is payload
  and stays in.
- **Encoding:** JSON Canonicalization Scheme, RFC 8785 (JCS), as UTF-8 bytes: no whitespace, member
  names sorted by UTF-16 code units, strings with the minimal escapes, numbers as ECMAScript
  writes an IEEE 754 double. Layout, member order, escapes and number spelling (`1.0`, `1`,
  `10e-1`) therefore do not change the hash. No Unicode normalization: `é` as one or as two code
  points are different documents.
- **Domain:** I-JSON (`SPECS/STRICT_JSON_SCHEMA_HARDENING_v1.md`). A document has no canonical form
  here, and so no verifiable hash, when it holds an integer literal beyond ±(2^53 - 1), which
  readers round differently, or a number literal that overflows a double (`1e400`). Such a value
  belongs in a string.

`TOOLS/kernel_hash.py` is the implementation (stdlib only).

## 2. What the run gate does

A string starting with `jcs-sha256` in any letter case, leading white space ignored, is a **claim**
in this scheme and is always checked, without a flag. Everything else that is not empty is a value
of an **undefined** scheme.

| `content_hash` | Outcome | Default | `--require-content-hash` |
|---|---|---|---|
| missing or empty | `NEG.KERNEL.MISSING_HASH` | REJECT | REJECT |
| claim, equals the recomputed value | verified | pass | pass |
| claim, anything else: other digest, malformed, object without canonical form | `NEG.KERNEL.HASH_MISMATCH` | REJECT | REJECT |
| undefined scheme (`sha256:...`, `x`, `true`) | not verified | pass, named in `gate_results` | REJECT, `NEG.KERNEL.HASH_UNVERIFIABLE` |

- A near miss (`JCS-SHA256:...`, a short digest) is a mismatch, never an undefined scheme: a typo
  must not turn the check off.
- The default keeps the verdict for kernels written before this spec, but the report no longer
  hides it (`SPECS/REPORTING_POLICY_v1.md`, "Gate results").
- The requirement is a caller parameter, deliberately not a key of `policy.json`: that file lies
  in the run directory and is written by the producer the check is meant for.
- Both IDs are HARD_FAIL and non-downgradable like every `NEG.KERNEL.*`.

## 3. Claim ceiling

- A verified hash shows that the object is the one the hash was computed from. It does **not** show
  who computed it: whoever changes a kernel can recompute the hash. Authenticity needs the digest
  from outside the run (a pin, a signature, an attestation).
- The file name is not part of the subject. A model stored as `kernel.env.json` keeps a valid hash,
  and an added `kernel.*.json` file has one too.
- Nothing is said about whether the content is right.
- A number is hashed as the double a reader gets, not as the text in the file: `2.00000000000000001` and `2.0`
  have the same hash. A value that needs more digits than a double holds belongs in a string.

Section 4 closes the first two points for a caller who has the digest from outside the run.

## 4. Kernel set digest

    set digest = "jcs-sha256:" + lowercase hex SHA-256( JCS({
        "type": "ark.kernel_set.v1",
        "kernels": { file name: content hash as in section 1, ... } }) )

- **Subject:** every stored file whose name starts with `kernel.` and ends with `.json`, with its
  exact name. The hash is always the recomputed one, never the stored claim; a kernel with an
  undefined scheme is therefore covered as well. `type` separates the domains: a set digest is never
  the `content_hash` of an object that has the `version` and `payload` of a kernel.
- **No digest** exists when there is no such file, when one cannot be read or has no canonical form,
  or when a file name is not valid Unicode.
- The run gate always reports the digest (`gate_results`, gate `kernel.set`, member `digest`).
  `TOOLS/kernel_hash.py --set DIR` prints the same value for a kernels directory.
- With `--expect-kernel-set DIGEST` the run gate compares. Any other set (changed, renamed, swapped,
  added or removed kernel) or a set without digest is `NEG.KERNEL.SET_MISMATCH`, HARD_FAIL and
  non-downgradable. An expectation that is not a well-formed digest, also an empty one, is a usage
  error, never a skipped check. Without an expectation the gate is `NOT_EVALUATED`.
- The expectation proves as much as the way it reached the caller. Copied from the report or the
  directory of the same run it proves nothing.
- `policy.json`, `reports/` and all files the gate names under `ignored` are not covered. A policy
  cannot soften a `NEG.KERNEL.*` finding, but it can soften others: pass `--policy` to fix it.
