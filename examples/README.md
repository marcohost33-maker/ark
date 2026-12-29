# ARK examples

## `minimal_run/` — minimal end-to-end pipeline (issue #17)

A deterministic, minimal ARK flow so the repo can be *run*, not only inspected:

```
validate_run (kernels, then provenance)  ->  report / evidence profile
```

### Inputs (committed)

| Path | Role |
|---|---|
| `minimal_run/kernels/kernel.{model,plan,events,schema,env}.json` | the five required kernel files, each payload-valid (semver + payload) with a `content_hash` that verifies (`python TOOLS/kernel_hash.py --check`) |
| `minimal_run/provenance/prov.json` | PROV graph of the run: the five kernels with their content hashes, used by `validate_run`, which generated the gate report |
| `minimal_run/expected/gate_report.json` | golden gate report (all fields fixed except `created_utc`) |
| `minimal_run/expected/evidence_profile.json` | golden evidence profile |

### Canonical command sequence

```sh
# One-shot orchestrator (validate_run with provenance -> evidence profile):
python examples/run_pipeline.py --run examples/minimal_run

# The gate alone:
python TOOLS/validate_run.py --run examples/minimal_run --require-provenance \
    --out examples/minimal_run/reports/gate_report.json
```

On Windows use `py` instead of `python`.

The gate judges kernels and provenance together. `--require-provenance` rejects a run whose `prov.json` is missing or
unusable, states another hash for a kernel, does not cover one or names one that is not there (`SPECS/PROVENANCE_MINIMAL_v1.md`); without the flag the
gate says `NOT_EVALUATED` about provenance. To write such a graph for an own run, take its kernel
entities from `python TOOLS/kernel_hash.py --entities <run>/kernels`. The exit code of the orchestrator follows `validate_run --strict-exit` (0 `ACCEPT`/`ACCEPT_WITH_NOTES`, 1 `REJECT`,
3 `REVIEW`, 2 a stage could not run and no artifact is left).

### Expected output

```
STATUS=ACCEPT hard=0 soft=0 warn=0 prov_neg=0
artifacts -> examples/minimal_run/reports/gate_report.json, examples/minimal_run/reports/evidence_profile.json
```

The written `reports/gate_report.json` matches `expected/gate_report.json` and
`reports/evidence_profile.json` matches `expected/evidence_profile.json` on every
field except `created_utc` (wall-clock timestamp).

### Deterministic replay

`reports/` is generated and git-ignored. Re-running the command is a pure replay:
outputs are byte-identical modulo the `created_utc` timestamp. The golden test
`tests/test_example_minimal_run.py` normalizes that single field and asserts
equality with the committed `expected/` artifacts.
