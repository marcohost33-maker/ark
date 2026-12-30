# REPORTING_POLICY_v1
Version: 1.8.0
Status: DRAFT

Required outputs:
- reports/gate_report.json
- optional reports/evidence_profile.json when status != ACCEPT

Reports must be self-validated against JSON Schema before a run is considered finalized.

CLI exit codes (validate_run):
- Default: 0 whenever a report was written, whatever its status; 1 when the policy cannot
  be established (REJECT report with NEG.POLICY.UNREADABLE is still written), the baseline registry or the contradiction rules cannot be used (no report), the report
  or its path on stdout cannot be written, or the validator fails internally (no report); 2 on a command-line
  usage error. An option with a value that is given more than once is one, in every tool: the last value would silently replace a
  check that the caller asked for.
- Whenever no report is written, an older report at the output path is removed where the
  file system allows it, so a stale verdict is never left behind silently. Only a regular file
  outside the run directory is removed, never a device or the target of a link. A command line that cannot be read
  (unknown option, an option given twice) names no path for certain: nothing is removed, only exit code 2 tells.
- The report never takes the place of a file that the same call reads (policy, also the default `policy.json` of the run, registry,
  rules): such an `--out` is a usage error and the file stays as it is.
- **The run directory is untrusted.** Its producer may have planted anything in it. An output path
  inside it (the default) is therefore replaced in one step: a link, hard link or named pipe under
  the name of the report is not followed or opened. This holds as well if a link of the caller, to the file or to a
  directory, leads there. If the way to the report passes a link that is
  stored in the run, no report is written (tool error). Whether a path is inside is decided by the
  identity of the directories, not by their spelling, and links are followed as the operating system follows them. A
  path that the tool and the system resolve differently, or that is too long to look at, is a tool error. The directory of the report must be writable
  there; a single mounted file belongs outside. A path outside the run is the caller's choice and is
  written as it is (`/dev/stdout`, a link to a place outside, a mounted file). If that place is standard output, the report is all
  that is printed; otherwise the path of the report is printed. A producer who still writes while the gate
  runs is out of scope.
- Opt-in `--strict-exit` (issue #37): the exit code carries the verdict.
  - 0 = ACCEPT or ACCEPT_WITH_NOTES
  - 1 = REJECT
  - 2 = tool error: policy not established (report still written, fail-closed), baseline registry or contradiction rules not usable (no report), report or
    stdout not writable, internal failure (no report), or a command-line usage error (argparse's own code)
  - 3 = REVIEW
- Any status outside the gate_report status enum maps to 1 (fail-closed).
- A message that stderr cannot take is lost; the exit code stays the same.
- Golden vectors: TESTVECTORS/exit/*.json (`expected.outputs.strict_exit`).

## Gate results (normative)
A verdict covers only what was looked at. `gate_results` therefore names every step of
`SPECS/ALGORITHM_CATALOG_v1.md`, always in the same order, and what became of it:

| `gate` | Catalog step |
|---|---|
| `policy` | 7, the policy that severity mapping applied |
| `kernel.files`, `kernel.structure`, `kernel.content_hash`, `kernel.set`, `plan.root_method`, `plan.baseline`, `baseline.registry` | 1 validate kernels |
| `events` | 3 event detection, if the plan states `payload.events` (`SPECS/EVENT_FINDING_v1.md`) |
| `report.schema` | 9 self-schema validation |
| `contradictions` | 5 contradiction scan, if the caller supplies rules (`SPECS/CONTRADICTION_RULES_DSL_v1.md`, "Rules in the run gate") |
| `provenance` | 6 provenance validation, if the caller requires it (`SPECS/PROVENANCE_MINIMAL_v1.md`, "Provenance of a run") |
| `metrics` | 4 compute metrics, those of `SPECS/CALIBRATION_v1.md`, if the caller asks for it ("Recomputed in the run gate") |
| `registry.contracts` | 2, performed by other tools |

Report generation (8) is the act of writing the report. Each entry has
`gate`, `result` and `neg_ids` (sorted, unique); `policy` adds `source` (`caller`: `--policy` or the
API argument; `run`: `policy.json` in the run directory, written by its producer; `none`) and `digest`
(`jcs-sha256` over the whole policy document as in `SPECS/KERNEL_CONTENT_HASH_v1.md`, or `null`), so a
reader can tell whose waivers led to `ACCEPT_WITH_NOTES`; `kernel.structure` adds `files`,
`kernel.content_hash` adds `verified`, `mismatched` and `not_verified` (file names), `kernel.files`
adds `ignored` (entries of `kernels/` that are no kernel files and were not opened), `kernel.set` adds
`digest` (string or `null`), `events` adds `windows` (list of `t_start`, `t_end`, `t_exit_detected`,
`support_count`), `findings` (list of `neg_id`, `t`, `detail`) and `reason` (why nothing could be evaluated); all three
are `null` if nothing was evaluated, except `reason` with `NEG.EVENT.NOT_EVALUABLE`. `baseline.registry` adds `digest` (`jcs-sha256` of the registry document, or
`null`). `contradictions` adds, only if the caller supplied rules and they were evaluated, `digest` (`jcs-sha256` of the rule
document), `rules` (every `rule_id`, in the order of the file) and `findings` (list of `rule_id`, `neg_id`, `severity` as the rule
states it, `detail`); without rules the entry has no further member. `provenance` adds, only if the caller requires it and there is a kernel,
`digest` (`jcs-sha256` of the graph, or `null`), `reason` (why there is no usable graph, or `null`), `verified`, `mismatched`,
`not_covered` and `absent` (kernel file names) and `unchecked` (ids of the entities whose stated `hash` was not compared). `metrics` adds, only if the caller
asks for it, `reason` (why nothing could be recomputed, or no claim compared, or `null`), `recomputed` (list of `name`, `value`, `claimed`: the number the
run claims, or `null`), `mismatched` (names whose claim is wrong) and `not_verified` (claimed names that are not recomputed). In file names and `run_id`, code points that
I-JSON excludes (surrogates, for a name that is not UTF-8, and noncharacters) are written as escapes.

| `result` | Meaning |
|---|---|
| `PASS` | the check ran on at least one object and found nothing |
| `FAIL` | the check found the listed `neg_ids`; exactly the entries with a non-empty list |
| `NOT_VERIFIED` | `kernel.content_hash` and `metrics` only: at least one value could not be checked, none is wrong |
| `NOT_APPLICABLE` | the run holds nothing to check (no root method pinned: the default applies; no baseline selected; no event parameters stated; no policy) |
| `NOT_EVALUATED` | the check did not run, because its input is missing (for `kernel.set`, `baseline.registry`, `contradictions`, `provenance` and `metrics`: the caller asks for nothing) or it is another tool's step |

- `metrics` of the report lists the values that the caller's rules refer to, sorted by `name`: `name` as in the rule, `value`, and
  `origin`: `claimed` (stated by the producer in `kernel.metrics.json`, not recomputed), `recomputed` (from
  the pairs of the run) or `registered` (from the baseline that the caller's registry fixes). A value that is no finite number is not listed but a finding. Without rules the list is empty.
- The union of all `neg_ids` equals the findings of the report.
- `ACCEPT` says nothing about a gate that is not `PASS`. A consumer that relies on a step requires
  `PASS` for that gate, and treats an absent gate like `NOT_EVALUATED`.
- `gate_results` states coverage; the status is still derived from the findings alone.
