# Research Contract -> ARK normalization candidate

This integration layer maps shared Research Contract evidence into deterministic ARK-style provenance/event/contradiction records without modifying the frozen ARK-Core decision surface. Contract: `SPECS/RESEARCH_CONTRACT_NORMALIZATION_v1.md`; vectors: `TESTVECTORS/research_contract/`.

## Guarantees in this candidate

- exact JSON input is bound by a SHA-256 `input_digest`;
- ClaimCard and RunPlan content are independently bound inside `contract_bindings`;
- source evidence objects are preserved losslessly, including verifier/oracle/provenance identities;
- promoted evidence fails closed when stale/freshness is absent, non-PASS, dangling, duplicate, unbound, provenance-incomplete, digest-malformed, or rejected by the selected identity policy;
- **revision equality is no longer a generic invariant**: v1.0 equality exists only in the named producer-local DDE compatibility profile; v1.1 independent evidence may carry a different evidence-producer revision;
- required-oracle coverage counts only current, bound, digest-valid, **identity-authorized** positive evidence;
- a free-form legacy `oracle_id` cannot self-authorize coverage: the compatibility profile requires direct `oracle_id == verifier.id`;
- v1.1 oracle aliases require an out-of-band policy ID/version/content-digest match plus an authorization tuple;
- PASS gates require claim binding, canonical SHA-256 digest syntax and evaluator revision metadata;
- supersession FAIL/stale-dependency findings are blocking contradictions;
- output is deterministic for identical JSON input plus identical selected policy and emits a SHA-256 `output_digest`.

- unless the exit code is 3, `--out` never keeps an earlier verdict; it is never an input file, and every input is read once by the one ARK JSON grammar (specification, "Input and output rules").

## Callers must check exit 3

Two different `--out` paths, or `--out` together with `--help`, end with exit 3 and change **no** file: the tool
does not guess which one was meant. An earlier `PASS` may therefore still be there. Callers MUST

1. check the exit code before they open the file, and treat 3 as "no result";
2. use a new output path for every run.

```sh
out="$(mktemp -d)/result.json"
python integration/research_contract_v1/normalize.py bundle.json --identity-policy policy.json --out "$out" || exit 1
```

## Identity policy is a consumer input

The CLI now requires:

```text
--identity-policy integration/research_contract_v1/policies/<policy>.json
```

The policy is not accepted from the evidence bundle itself. This prevents an evidence producer from choosing a permissive oracle/revision policy and thereby authorizing its own claim.

The current real DDE fixture uses `dde_producer_local_legacy_v1.json`, a compatibility-only policy for `EvidenceAttestation v1.0.0`. Independent solver/measurement/human-review evidence must be regenerated into the v1.1 identity shape before generic promotion.

Policy bytes are content-bound: `policy_digest` is SHA-256 over deterministic JSON with the `policy_digest` member omitted. Any policy mutation without an explicit repin fails closed.

## Consumer gate pin is mandatory for v1.1 (ARK-F-001)

A producer can edit the GateInputMaterializationProfile, the GateReport manifest and its
`input_digest` together; the bundle then re-checks as consistent. `normalize_v1_1` therefore
runs `trusted_gate_pin_r2.verify_bundle_r2` as a mandatory preflight before any normalization:

```text
normalize_v1_1.py <bundle> --identity-policy <policy> \
  --trusted-pin <pin.json> --expected-pin-sha256 sha256:<hex over exact pin file bytes> --out <out>
```

The pin (`ARKTrustedGatePin` 2.0.0) fixes gate/claim/run identity, the profile digest, the exact
input manifest, the input digest and the GateReport digest, and requires `result == "PASS"`.
A missing or failing pin raises `TrustedPinError` (Python API) or writes a `REJECT` verdict and
exits 2 (CLI). `normalize.py` accepts v1.0 material only and refuses anything newer with `pin:required`.
`checked_normalize.py` is the stricter reference seam that additionally pins the
identity-policy digest and re-checks the normalizer output; it calls
`normalizer(bundle, identity_policy, trusted_pin)`, the signature of `normalize_v1_1.normalize`.

`pins/dde_v1_1_pilot_pin.json` was derived from the producer bundle of the DDE pilot.
It is a regression fixture, **not** an independently adjudicated consumer pin, and a SHA-256 pin
does not authenticate its origin. Signed pins, trust roots and key governance are out of scope here.

## Deterministic encoding boundary

The exact JSON input includes array order. Record output is normalized by record type/source ID, but the `input_digest` intentionally changes if input array order changes. The project-local `json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)` encoding is deterministic for the supported domain but is **not claimed to implement RFC 8785/JCS**.

## Trust boundary

`blocking=false` means the candidate ARK normalization rules found no configured audit/provenance contradiction. It does **not** prove scientific truth, general DDE correctness, numerical stability, bifurcation results, SLSA conformance, signer authenticity, or malicious-author independence.

A downstream receipt that merely repeats this candidate's revision and digests is not an independent trust anchor. Release-grade assurance requires independently protected expected identities plus actual cryptographic verification of any signed provenance/attestation and its trusted signer/root policy.

## Freeze and promotion boundary

`integration/research_contract_v1/` remains outside the ARK-Core freeze manifest and release bundle while this work is a Draft PR; only its specification and vectors are pinned. A freeze PASS must not be interpreted as integrity coverage of this candidate adapter.

Before promotion choose one explicit path:

1. include implementation/spec/tests/policies in a new freeze-manifest release and re-freeze deliberately; or
2. keep the adapter as a separately versioned package with its own release integrity/provenance policy.

Do not silently extend the meaning of the freeze.
