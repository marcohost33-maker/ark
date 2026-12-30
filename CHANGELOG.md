# Changelog

All notable changes to ARK-Core. Format: [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/);
versions follow [SemVer 2.0.0](https://semver.org/spec/v2.0.0.html) with the verdict-aware bump rules of
`SPECS/VERSIONING_POLICY_v1.md` section 3: a validator's output is its API, so every change that can alter a
verdict for some input is at least MINOR, and every loosening is named below as **verdict-loosening**.

A version is released when the tag `v<VERSION>` exists and the release workflow attested its bundle
(`ARK-Core_v<VERSION>_freeze.tar`); until then its date reads "unreleased".

## [Unreleased]

## [1.8.0] - unreleased

**Classification (VERSIONING_POLICY section 3): MINOR.** Two tightenings for callers with rules of their own, one new flag, one refused `--out`. No new NEG ID, no
schema changed, no verdict-loosening. Without `--contradiction-rules` and the new flag report and exit code of `validate_run` are the same as in
1.7.0, except for an `--out` that names an input of the same call ("Fixed").

**Verdict-tightening** (inputs that passed before and fail now):
- `validate_run --recompute-metrics --contradiction-rules`: a rule on a reserved name is a tool error without a report. Reserved is a
  name that says it is a calibration metric but is not recomputed, such as `METRIC.ECE_uniform_10`, `METRIC.ece` or
  `METRIC.ece_uniform_10` with a space (`SPECS/CALIBRATION_v1.md`, "Reserved names"). Until now such a rule silently judged the
  number that the producer wrote down. Correct the name in the rule; names of other metrics and `baseline.METRIC.*` are not affected.
- `validate_run --contradiction-rules`: an alternate data stream of the run directory (`RUN:name` on NTFS) belongs to the run, so it is refused as
  rules, policy or registry of the caller. Its path names a file beside the run, so it was accepted. On other file systems
  `RUN:name` is an ordinary file beside the run, as before.

### Added
- `validate_run --require-recomputed-rules` (API: keyword `require_recomputed_rules`): every run metric that a rule refers to must be one that
  the gate recomputes, also in a branch that is not reached; else the rules are unusable (tool error without a report). Implies
  `--recompute-metrics` and needs `--contradiction-rules`. The list of reserved names cannot know a calibration number under a neutral name
  (`METRIC.score_3`, `METRIC.valece`); this flag does not look at what a name says. `baseline.METRIC.*` stays allowed.
- `calibration.is_reserved(name)`.

### Fixed
- `validate_run --out` on a file that the same call reads (`--policy`, `--baseline-registry`, `--contradiction-rules`, or the default `policy.json` of
  the run) wrote the report over that file, or removed it as a stale report if it was unusable. Now a usage error (exit 2), the file stays. Also
  under another name of the same file. In 1.7.0 and before.
- A refused `--expect-kernel-set` value (such as an unset CI variable) left an older report at the output path, against
  `SPECS/REPORTING_POLICY_v1.md`. It is removed now. The policy says as well what holds for a command line that cannot be read: nothing is removed.

## [1.7.0] - 2026-12-29

**Classification (VERSIONING_POLICY section 3): MINOR.** One new flag, two new NEG IDs of the gate `metrics`, one new command line. No
verdict-loosening, no changed default, no schema changed. Without `--recompute-metrics` report and exit code of `validate_run` are
the same as in 1.6.0, except for the tightening below and for a policy that names one of the new IDs as waived, known or with another
severity, which is refused as for every non-downgradable ID.

**Verdict-tightening** (inputs that passed before and fail now):
- `validate_run`: `kernel.predictions.json` is a canonical kernel name, so another case of it (`kernel.PREDICTIONS.json`) is
  `NEG.KERNEL.NAME_CASE_MISMATCH`, as for `kernel.baseline.json` and `kernel.metrics.json`.

### Added
- `validate_run --recompute-metrics` (API: `recompute_metrics`): the run gate computes ECE, MCE, the Brier metrics and the number of
  pairs from the forecasts and outcomes in the optional `kernel.predictions.json` (`SPECS/CALIBRATION_v1.md`, "Recomputed in the run
  gate"). Until now a rule of the caller judged the number that the producer wrote down: an ECE of 0.25 stated as 0.01 passed a limit of
  0.05. Rules judge the recomputed value now, and never fall back to the claim. New, HARD_FAIL and non-downgradable:
  - `NEG.RECOMPUTE.NOT_EVALUABLE`: no usable pairs, or claims for more than 16 different bins; the gate states the `reason`;
  - `NEG.RECOMPUTE.CLAIM_MISMATCH`: a claimed value differs from the recomputed one by more than 0.000001.

  It does not prove that the pairs are the right ones or all of them; `METRIC.pairs` lets a rule demand a minimum. Test vectors:
  `TESTVECTORS/run_recompute/`.
- `calibration.py --bins B --strategy S FILE` prints the calibration report of such a kernel, so that a producer states the same numbers.

### Changed
- `calibration` adds in integers per denominator: two to four times faster, the same exact results.

## [1.6.0] - unreleased

**Classification (VERSIONING_POLICY section 3): MINOR.** One new flag and four new NEG IDs of the gate `provenance`, one new option of `kernel_hash`. No
verdict-loosening, no changed default, no schema changed. Without `--require-provenance` report and exit code of
`validate_run` are the same as in 1.5.0, with two exceptions: a policy that
names one of the new IDs as waived, known or with another severity is refused, as for every non-downgradable ID; and the
abbreviation `--require` is ambiguous now (exit 2), it stood for `--require-content-hash`. Write options in full.

**Verdict-tightening** (only for callers of the example):
- `examples/run_pipeline.py` requires the provenance of the run. A graph that does not cover every kernel with its content
  hash is a REJECT; so is a missing or unusable `prov.json`, which ended without a report before (exit 2, now 1).

### Added
- `validate_run --require-provenance` (API: `require_provenance`): the run gate checks `provenance/prov.json` and ties it to the
  kernels it judged (`SPECS/PROVENANCE_MINIMAL_v1.md`, "Provenance of a run"). Until now a graph that was complete in itself
  passed next to kernels it does not name, or with the hash of other content: the example pipeline printed `ACCEPT` and "minimal
  graph is complete". New, HARD_FAIL and non-downgradable:
  - `NEG.PROV.UNREADABLE`: no usable graph under exactly this name; the gate states the `reason`;
  - `NEG.PROV.KERNEL_HASH_MISMATCH`: an entity states another hash for a kernel than the gate recomputes, also a
    malformed one (`JCS-SHA256:...`);
  - `NEG.PROV.KERNEL_NOT_COVERED`: a kernel is named by no entity, or only without a comparable hash;
  - `NEG.PROV.KERNEL_ABSENT`: an entity names a kernel that the run does not have. An optional kernel (baseline, metrics) that was
    removed later shows nowhere else.

  The gate lists the kernels `verified`, `mismatched`, `not_covered` and `absent`, and the entities it did not compare (`unchecked`). It does not
  prove who wrote the graph. Test vectors: `TESTVECTORS/run_provenance/`.
- `kernel_hash --entities DIR` (API: `directory_entities`) prints the kernel entities of such a graph for the producer of a run.
- The example run states the provenance of its five kernels. `version_bump` keeps the digest of that graph in the golden report
  in lockstep.

### Fixed
- `examples/run_pipeline.py`: with `--out-dir` the profile referred to `reports/gate_report.json` in the run, which may be an older
  report or one planted there; a run too large for the memory ended in a traceback (exit 1) and left an older `ACCEPT` in place; an
  option given twice took the last value.
- `validate_prov_min`: a document that is no object, or `edges` that is no list, raised `AttributeError` or `TypeError`; it has
  findings now.
- `find_root_bracketed`: `toms748` returned its root as a NumPy scalar, every other method as a `float`.

### Documentation
- `SPECS/CONTRADICTION_RULES_DSL_v1.md`: the comparison of the file that is read with the one that was judged concerns the identity
  of the open file, not who wrote its bytes.

## [1.5.0] - unreleased

**Classification (VERSIONING_POLICY section 3): MINOR.** One new flag, one new schema, the gate `contradictions` of the run
gate. No verdict-loosening, no new NEG ID, no changed default, no existing schema changed. Without `--contradiction-rules` report
and exit code are the same as in 1.4.0, except for the tightenings and the fixes below.

**Verdict-tightening** (inputs that passed before and fail now):
- `validate_run`: `kernel.metrics.json` is a canonical kernel name, so another case of it (`kernel.METRICS.json`) is
  `NEG.KERNEL.NAME_CASE_MISMATCH`, as for `kernel.baseline.json`.
- Every tool: an option with a value given more than once is a usage error (exit 2), by the one parser `TOOLS/ark_cli.py`.
  argparse kept the last value and nobody was told: of two `--expect-kernel-set` or `--policy` the first had no effect,
  `release_bundle --verify BAD --verify GOOD` was "ok", and `freeze_manifest --add A --add B` pinned `B` alone.

### Security
- `validate_run --out`: a path through a *relative* link of the caller (`latest -> ../run/reports`) was taken for one outside the
  run. The report was then written through a link that the producer of the run had planted there, over any file the caller may
  write (CWE-59; the protection of 1.3.0 held for absolute links only). On Windows `link\..\` was read as on POSIX, with the same
  effect behind a junction. Links are now followed as the system follows them, and a path that the tool and the system
  resolve differently is a tool error. Found by a test against the operating system on random paths, which stays.
- `validate_run --out`: the same through a link of the caller to the *file* (`latest.json -> run/reports/gate_report.json`). Only
  the directory of `--out` was judged, not its last name. Such a report now replaces the entry in the run, and after a
  failure the older report there is removed.
- `validate_run`: a link that is stored in the run was taken for a file if its absolute path was longer than the system
  allows (`os.path.islink` answers `False` to every error; compare CVE-2025-4517). What cannot be looked at is a tool error now.

### Fixed
- `validate_run --out /dev/stdout`: the path of the report was printed as well, in a file over the start of the report, in a pipe
  behind its end, with exit code 0. Standard output now holds the report and nothing else, and `>>` keeps what was there.
- `release_bundle --verify ""` (an unset variable) ended in a traceback; it is an unreadable file (exit 2).

### Added
- `validate_run --contradiction-rules FILE` (API: `contradiction_rules`, `load_contradiction_rules`): the run gate evaluates rules
  of its caller (`SPECS/CONTRADICTION_RULES_DSL_v1.md`, "Rules in the run gate"). The report names their digest, every
  `rule_id`, the findings and the values they refer to. The producer of a run cannot
  - supply rules: a file in the run directory, or reached through a link stored there, is a tool error; with rules this holds for
    `--policy` and `--baseline-registry` too, and the file that is read is compared with the one that was judged;
  - soften them: the `policy.json` of the run has no effect on their findings, only a policy of the caller has;
  - starve them: a rule whose metric is missing or no finite number counts with its own severity, like a hit;
  - choose the limit: `baseline.METRIC.*` exists only for a baseline that `--baseline-registry` confirms.

  A rule cannot report the IDs of other checks (`NEG.KERNEL.*` and the like).
- `kernel.metrics.json`, an optional kernel: the metrics a run claims, as `payload.metric_snapshot`, in the form of a baseline. It is
  covered by the kernel set digest. The gate does not recompute them.
- `SCHEMAS/contradiction_rules.schema.json`, the closed format of the rule file. An unusable file is a tool error without a
  report. Test vectors: `TESTVECTORS/run_rules/`.

## [1.4.0] - unreleased

**Classification (VERSIONING_POLICY section 3): MINOR.** One new NEG ID, one new tool, one new schema, the gate `events`
of the run gate. No verdict-loosening, no new flag, no changed default or exit code, no existing schema changed.

**Verdict-tightening** (inputs that passed before and fail now):
- `validate_run`: a plan with `payload.events`. The member was ignored; now its events are evaluated and
  `NEG.EVENT.*` counts. A producer who uses the name for something else gets `NEG.EVENT.NOT_EVALUABLE`. Runs without
  the member keep their verdict; their gate `events` says `NOT_APPLICABLE` instead of `NOT_EVALUATED`.
- `event_hysteresis`: a `min_support` that is no integer (`1.5`, `inf`, `True`) is a `ValueError`.

### Added
- The run gate evaluates events. A plan states threshold, `hysteresis_delta` and the optional parameters in
  `payload.events` (`SPECS/EVENT_FINDING_v1.md`, "Events of a run"); the gate `events` of the report lists windows and
  findings. Every vector in `TESTVECTORS/event/` gives the same status as a run. New vectors: `TESTVECTORS/run_events/`.
- `NEG.EVENT.NOT_EVALUABLE` (HARD_FAIL): the plan asks for an evaluation that cannot be made. Unknown parameters are
  refused, not ignored. `t_unit` of plan and series must agree: a `min_duration` of 0.005 (seconds) against
  times in milliseconds would let every event pass without a notice.
- `TOOLS/calibration.py` with `SCHEMAS/calibration_report.schema.json`: reliability curve, ECE, MCE and Brier score in exact
  fractions, with the bin limits fixed in `SPECS/CALIBRATION_v1.md`; the bin-free split of the Brier score into
  miscalibration, discrimination and uncertainty, and Spiegelhalter's z. `NEG.CALIB.` is reserved for limits on them.
- `TOOLS/ark_number.py`: the reading of a number as an exact fraction, moved out of `event_hysteresis` for both tools.

### Changed
- `validate_run` imports `event_hysteresis` and `ark_number`. Whoever copies single files of `TOOLS/` needs them too.
- `examples/minimal_run` states event parameters; its kernel set digest changed.

## [1.3.0] - unreleased

**Classification (VERSIONING_POLICY section 3): MINOR.** New NEG IDs, three new flags, one new tool, one new
schema, filled `gate_results`, tightened checks, three verdict-loosenings. No existing schema or default changed; exit
codes changed only for output that cannot be written, a linked report directory and an unusable `--policy` or
`policy.json`.

**Verdict-loosening** (VERSIONING_POLICY section 3.1): inputs that failed before and pass now.
- `contradiction_rules`: a rule with `eq`, `ge` or `le` (or `not` around `ne`, `lt`, `gt`) no longer fires for two
  different integers above 2^53 that are the same double: `9007199254740993` was "equal" to `9007199254740992`.
  Affected IDs: the `neg_id` of such a rule. In the other direction `gt`, `lt` and `ne` now fire where they stayed
  silent. An integer and a double are compared as doubles, as before. The run gate does not evaluate rules.
- `event_hysteresis`: windows that existed only through binary rounding are gone. With `threshold=0.3, delta=0.1` a
  score of `0.2` kept the state, because `0.3 - 0.1` was `0.19999999999999998`; the other way round, a time computed
  as `7 * 0.1` states `0.7000000000000001`, and a window from there to `1.1` is now shorter than `min_duration=0.4`.
  The tool reports windows, not NEG IDs; a caller that rejects on a window accepts such an input now.
- `contradiction_rules`: a `Decimal`, a `Fraction` or a real number of NumPy as a literal of a rule is evaluated. It was
  `NEG.CONTRADICTION.TYPE_MISMATCH`. Python callers only: no JSON file can hold one.

**Verdict-tightening** (inputs that passed before and fail now):
- `validate_run`: a kernel whose `content_hash` claims the new scheme `jcs-sha256` and is not confirmed.
  Values of any other form keep their verdict, unless the caller passes `--require-content-hash`.
- `format: date-time`: ISO 8601 forms outside RFC 3339 (see Fixed).
- `validate_run --policy ""` (an unset CI variable) is `NEG.POLICY.UNREADABLE`. Before, the option was dropped and
  the `policy.json` of the run applied, whose waivers the caller wanted to exclude.
- All tools, JSON input: nesting deeper than 512 levels and integers of more than 640 digits are refused (see Fixed).
- `validate_run`: a stored `policy.json` that is not a regular file (directory, dangling link, named pipe) is
  `NEG.POLICY.UNREADABLE`. Before, it was treated as absent, and with it any severity it raises.
- `validate_run`: a link stored in the run on the way to the report is a tool error (see Security). So is a report path
  in the run that can only be written in place (single mounted file, directory without write permission).
- `validate_run`: `"payload": null` is `NEG.KERNEL.MISSING_PAYLOAD`. `{}` and `[]` keep passing.
- `validate_run`: a plan with `payload.baseline_id` needs a matching, usable `kernel.baseline.json`. Before, the
  member was ignored, although `TESTVECTORS/baseline/baseline_missing.json` has always asked for a REJECT. A plan with
  `payload.baseline_version` alone is `NEG.BASELINE.NOT_FOUND`: the missing id must not switch the check off.
- `validate_run`: `baseline_type`, `selection_policy` and `created_utc` of a selected baseline are checked (REVIEW).
- `provenance_validate`: derivation cycles, times that are none and impossible times (see Added); `ACCEPT_WITH_NOTES`.
- `contradiction_rules`: a referenced value that is not a finite number is `NEG.CONTRADICTION.TYPE_MISMATCH` (see Fixed).
- `event_hysteresis`: `ValueError` for values that are not finite numbers and times that do not strictly increase.
- `freeze_manifest`, `release_bundle --verify`: undefined manifest members, a `created_utc` that is no date-time and
  unordered entries are refused, by `freeze_manifest` also a missing or foreign `artifact` and a length such as `6.0`,
  which the bundle verifier refused already. `--regenerate` repairs the form. All manifests of ARK since 1.0.5 have
  the required form.

### Added
- `SPECS/KERNEL_CONTENT_HASH_v1.md` and `TOOLS/kernel_hash.py`: a defined, verifiable `content_hash`, SHA-256
  over the RFC 8785 (JCS) encoding of the kernel without that member. Print, `--check`, `--write`.
- `NEG.KERNEL.HASH_MISMATCH` (always checked) and `NEG.KERNEL.HASH_UNVERIFIABLE` (only with
  `--require-content-hash` / `require_content_hash=True`); both HARD_FAIL and non-downgradable.
- Kernel set digest: `validate_run --expect-kernel-set` / `expect_kernel_set=`, `kernel_hash --set` and
  `NEG.KERNEL.SET_MISMATCH` (HARD_FAIL, non-downgradable). A `content_hash` cannot show that two kernels were
  swapped, one was added, or one was changed and hashed again; a digest over names and hashes that the caller
  got from outside the run can.
- `NEG.BASELINE.NOT_FOUND`, `INCOMPATIBLE_VERSION`, `INVALID_SCOPE` and `INVALID_METRIC_SNAPSHOT` are now reported
  by `validate_run` (gate `plan.baseline`). With them `REVIEW` and `ACCEPT_WITH_NOTES` are reachable.
- `gate_results` of `validate_run`, until now always `[]`, names every catalog step with `PASS`, `FAIL`,
  `NOT_VERIFIED`, `NOT_APPLICABLE` or `NOT_EVALUATED` (`SPECS/REPORTING_POLICY_v1.md`). `ACCEPT` no longer
  hides that events, metrics, contradictions, provenance and registry are not checked by this tool.
- `event_hysteresis.find_events`: the windows and what a list of windows leaves open, `NEG.EVENT.NO_BRACKET`,
  `BOUNDARY_UNSTABLE`, `SHORT_WINDOW`, `HYSTERESIS_REQUIRED`, `MERGE_AMBIGUOUS` (`SPECS/EVENT_FINDING_v1.md`). Without
  `BOUNDARY_UNSTABLE` no error within `model_tol` changes a window.
- `validate_run --baseline-registry FILE` / `baseline_registry=`, gate `baseline.registry`,
  `SCHEMAS/baseline_registry.schema.json`: `NEG.BASELINE.MULTIPLE_MATCHES` and `REGISTRY_MISMATCH`. A baseline that was
  changed in place and hashed again could not be told from the original.
- `NEG.BASELINE.INVALID_TYPE`, `INVALID_SELECTION_POLICY`, `INVALID_CREATED_UTC` (SOFT_FAIL) for the required fields
  that had no ID.
- `NEG.PROV.DERIVATION_CYCLE`, `INVALID_TIME`, `TIME_ORDER` (WARNING): provenance whose events cannot have happened,
  after the ordering rules of W3C PROV-CONSTRAINTS (`SPECS/PROVENANCE_MINIMAL_v1.md`).
- `NEG.ARCHIVE.SCHEMA_FAIL` and `SCHEMATRON_FAIL` are reported for the form of the freeze manifest. With them every ID
  of the severity mapping is reported by a tool; nine were declared only.
- `RootResult.residual`: `converged` was also reported for a pole, where no root is.
- `ark_time`: one RFC 3339 grammar for all tools; instants are compared exactly, `datetime` cuts them at six digits.
- Tests: number encoding against the SHA-256 the JCS project publishes for its ES6 test file, an expectation that
  does not come from this repository.
- Tests: every NEG ID of the run gate has an input that triggers it; IDs that are mapped but emitted by no
  tool are listed in `SPECS/NEG_SEVERITY_MAPPING_v1.md`; `TOOLS/` may import only listed modules, so the rule
  "no random, no ML" of `AGENTS.md` is a gate instead of a convention.

- `gate_results` starts with the gate `policy`: whose policy was applied (`caller`, `run`, `none`) and its digest.
  Waivers written by the producer of a run looked the same as waivers of the caller.

### Changed
- `event_hysteresis` computes with exact fractions: about 1.7 s for 200,000 samples instead of 0.02 s.
- `kernel_hash`: long arrays of numbers take less than half the memory and less time (measured: integers about half,
  fractions about three quarters); an array of 400,000 empty arrays takes about 1.5 times as long.

### Security
- `validate_run` wrote its report through links that the producer of a run had planted at
  `reports/gate_report.json` or `reports/`, and so could overwrite any file the caller may write (CWE-59).
- `validate_run --out PATH`: after a failed write, `PATH` was deleted even if it was a device; `--out /dev/full` as
  root removed `/dev/full`. Only a regular file is removed now.
- `validate_run`, `kernel_hash --set`: a named pipe as `kernel.*.json` or as the report, or a link to `/proc/kmsg`, made
  the tool wait forever. A FILE argument of `kernel_hash` is the caller's choice and may still be a pipe.

### Fixed
- `contradiction_rules`: a rule on a metric that is `NaN` stayed silent, without a hit and without an issue, like a rule
  that looked and found nothing. `true` and `"5"` counted as numbers.
- `event_hysteresis`: thresholds and durations were rounded in binary. With `threshold=0.1, delta=0.2` a score of `0.3`
  did not enter; a window from `0.1` to `0.3` was shorter than `min_duration=0.2`. The windows of decimal inputs now
  equal those of integer arithmetic (test). A `NaN` score inside a window counted as support.
- `examples/run_pipeline.py` printed `STATUS=ACCEPT` and "provenance minimal graph is complete" next to a provenance
  finding, "five kernel files present" with one missing, and exited 0 on REJECT. The profile now carries the worst status
  of all stages, and the exit code follows `--strict-exit`. A stage that cannot run leaves no older verdict behind;
  a named pipe as `prov.json` blocked it for ever.
- `contradiction_rules`: the order of the issues of one rule depended on `PYTHONHASHSEED`.
- The verdict on deeply nested JSON depended on the interpreter: 20,000 levels were `ACCEPT` with Python 3.14 and
  `REJECT` with 3.12 and 3.13, which also crashed (SIGSEGV, no report) on a 512 KiB stack. With
  `PYTHONINTMAXSTRDIGITS=0` an integer of 5,000 digits passed that is refused by default. Both limits are now fixed
  in `ark_json`.
- `validate_run`: `content_hash` was only checked for presence. A run with a changed payload, under the old
  hash or under `"x"`, was accepted with exit 0, and none of the five hashes in `examples/minimal_run`
  matched its file. The example now carries verified hashes.
- `format: date-time` was documented as RFC 3339 but accepted what `datetime.fromisoformat` accepts: basic
  format, week dates, a space for `T`, missing minutes, `+0000`. That set also depends on the Python version.
- `validate_run`: a stdout that cannot be written (`/dev/full`, closed pipe) ended in a traceback with exit 1, which
  `--strict-exit` defines as REJECT. It is now a tool error: 2 with `--strict-exit`, 1 without. A path that stdout
  cannot encode is printed with escapes instead of ending in exit 1. An unwritable stderr changes no exit code.
- `validate_run`: a run directory whose name is not UTF-8 or holds a noncharacter gave a report that `ark_json`
  itself refuses. Such names are now written with escapes.
- `examples/run_pipeline.py` read JSON with Python's lax parser instead of `ark_json`.

## [1.2.0] - 2026-12-05

**Classification (VERSIONING_POLICY section 3): MINOR**, because of the one verdict-loosening below.
No NEG ID, CLI flag, schema or exit code changed.

**Verdict-loosening** (VERSIONING_POLICY section 3.1): inputs that failed before and pass now.
- `release_bundle`: a release whose `VERSION` carries SemVer build metadata (`1.2.0+build.1`) could not be
  built, pinned or verified, because the `+` in its own `artifacts/FREEZE_MANIFEST_v<VERSION>.json` was
  refused. That one path is now accepted, by exact equality; `+` stays refused in every other member
  (Codex P2 on #44). Affected ID: `NEG.ARCHIVE.UNSAFE_MEMBER`.

### Fixed
- `version_bump`: the rollback after a failed bump removed every path that had not existed before the
  bump, including one the bump never created. A bundle pin for the new version that appeared while
  `freeze_manifest --regenerate` ran (before the bump's own `release_bundle --pin` step) was deleted, and
  the bump still reported "every file the bump touched was restored". Now a path absent before is removed
  only if the bump wrote it or started the tool step that writes it; any other is kept and reported as
  `ROLLBACK INCOMPLETE` (GPT-6 R5 NR-ARK-R5-001, still present at `main` 2834a28; red before, green
  after). Release tooling only: no validator, NEG ID, CLI flag, schema or exit code changed.
- `version_bump`: the fix above still decided "absent before" once, before the first write. A new manifest
  or bundle pin of unknown origin that appeared after that look was overwritten without a word, and a
  later failure deleted it and reported a full restore. Both paths are now created exclusively: a path
  that is already taken stops the bump and the file is kept (red at `main` 6f067d5, green after).
- `version_bump`: the rollback restored every path the bump had written, also one another writer changed
  after the bump's write (a replaced new pin, an edited lockstep file), and reported a full restore. The
  bump now remembers the bytes it left at each path, as written, not read back (a read-back can pick up
  a foreign write that lands right after the bump closed the file), and the rollback keeps and names a
  path that no longer holds them (GPT-6.2 R2 NR-R2-ARK-01/02; red before, green after). A path a failed
  tool step was writing is still the bump's own and is restored. Release tooling only.
- `version_bump`: the rewrite of a lockstep line replaced every occurrence of the old version, so another
  number starting with it changed too (`ruff 0.15.18` became `0.16.08` for 0.15.1 -> 0.16.0). Now every
  occurrence that is the version as a whole token, and nothing else (`0.15.1-rc.1` and `0.15.1+build.2` are
  other versions). An intermediate fix (first occurrence
  only, never on `main`) left `AGENTS.md` naming the previous version's freeze manifest after a bump,
  because that line names the version twice; `version_drift` now refuses a stale manifest path on the `AGENTS.md`
  and `README.md` lockstep lines, and a lockstep line that does not name the old version stops the bump. Release tooling only.
- `release_bundle` tests and `SPECS/ARCHIVE_CONFORMANCE_v1.md`: the single-byte property claimed that
  every change of a valid bundle fails the closed-world check. A change inside the manifest's
  `created_utc` member passes it, as the spec's claim ceiling allows: the check reads only the
  manifest's `artifact` value and its `files` entries, so no hash binds that member; only the expected
  digest does. Found when a bumped 1.3.0 copy moved a seeded position onto it. An exhaustive probe
  (every bit of the bundled manifest, one seeded bit of every byte of every header block, every
  byte of the end-of-archive padding) found accepted single-bit changes in that member's name and
  value only. The test now requires every change to fail against the digest and every change
  outside that member to fail without it; new tests pin the rest of the boundary (layout, order,
  extra keys, a missing `created_utc`), and the spec names what the check reads. The verifier is
  unchanged.
- `freeze_manifest`: `--regenerate` and `--add` stamped a new `created_utc` even when no frozen file had
  changed. That changed the manifest bytes and so the pinned bundle digest without any content change.
  A re-freeze of unchanged content now leaves the manifest byte-identical; a changed file list still gets
  a new freeze time. No verdict changes: `created_utc` is not read by the freeze gate.

## [1.1.0] - 2026-11-22

First tagged release. Baseline: the frozen origin archive `ARK-Core_v1.0.5_freeze.zip`
(SHA-256 `3f515f30…`, `SOURCES.md`), imported as commit `b746b6d`; 1.0.5 itself was never tagged.

**Classification (VERSIONING_POLICY section 3): MINOR.** Measured against `b746b6d`: 9 NEG IDs added and
none removed or renamed; CLI flags only added; no schema in `SCHEMAS/` changed; the default exit-code
contract of `validate_run` unchanged (0 = report written, 1 = failure; exit 2 exists only under the new
opt-in `--strict-exit`); no non-downgradable ID became downgradable. Hence not MAJOR. Several
tightenings and exactly one verdict-loosening (below) make it more than PATCH.

### Added
- `validate_run --policy FILE`: explicit policy loading with shape validation before use (#18,
  `docs/POLICY_LOADING.md`).
- `validate_run --strict-exit` (opt-in): the exit code carries the verdict — 0 ACCEPT/ACCEPT_WITH_NOTES,
  1 REJECT, 2 tool error, 3 REVIEW (#37, `SPECS/REPORTING_POLICY_v1.md`, golden vectors `TESTVECTORS/exit/`).
- NEG IDs: `NEG.KERNEL.UNREADABLE`, `NEG.KERNEL.NAME_CASE_MISMATCH`, `NEG.POLICY.UNREADABLE`,
  `NEG.PROV.DUPLICATE_ID`, `NEG.PROV.MISSING_ID`, `NEG.PROV.UNKNOWN_EDGE_TYPE`,
  `NEG.ARCHIVE.UNPINNED_REQUIRED_FILE`, `NEG.ARCHIVE.NONCANONICAL`, `NEG.ARCHIVE.UNSAFE_MEMBER`
  (the `NEG.KERNEL.MISSING_<NAME>` family already existed in 1.0.5; only its matching changed, below).
- Integrity and release tools (stdlib only): `freeze_manifest` (NG-002 freeze gate with a required
  coverage policy), `release_gate` (tag == `v<VERSION>`), `release_sbom` (runtime + build CycloneDX SBOMs
  checked against the hash-locked pins), `release_bundle` (canonical, byte-identical software bundle with a
  closed-world `--verify`), `version_bump` (this release procedure as one command; a failure after its
  first write restores every file it touched or reports `ROLLBACK INCOMPLETE`), and the shared grammars
  `ark_semver` (SemVer 2.0.0) and `ark_json` (I-JSON, RFC 7493).
- Release workflow: build-provenance attestation over bundle, SBOMs and manifest; tag job runs every
  `ci.yml` gate first (#39, #42, #43, #44).
- Single source of truth `VERSION` with a lockstep gate on every PR (#39); `CHANGELOG.md`.

### Changed
Tightenings: inputs that passed before and are refused now.
- Policy levers can no longer downgrade a non-downgradable ID: `waivers`/`known_issues` were a bypass
  (#32); all `NEG.KERNEL.*` and `NEG.POLICY.UNREADABLE` are non-downgradable.
- Kernel files are matched by exact, case-sensitive name on every file system: `kernels/kernel.PLAN.json`
  was counted as the plan on Windows/macOS while its root method went unchecked (#32).
- Kernel `version` must be strict SemVer 2.0.0 with ASCII digits and no trailing newline (#6, #39).
- The root method is read from `kernel.plan.json` `payload.root.METHOD`; an unknown or missing method is
  `NEG.ROOT.UNKNOWN_METHOD` instead of a silent `brentq` fallback (#32).
- `format: date-time` is enforced, closed-world: the set of checked formats no longer depends on which
  optional packages are installed (#18, #43). The schemas use no other format, so no verdict loosened.
- Provenance: `used`/`wasDerivedFrom` edges are reference-checked in PROV-DM direction; unknown edge
  types, nodes without a string id and duplicate ids are refused (were ignored) (#32).
- Contradiction DSL: the whole expression tree is shape-checked (no short-circuit loophole); a JSON
  boolean is not a number (#32).
- Event hysteresis: `delta >= 0`, `min_support >= 1`, `min_duration >= 0` are enforced (#32).
- Severity levers `waived_issue_ids`/`known_issue_ids` must be collections; a string waived every ID it
  contained as a substring (#35, not reachable through the CLI).
- All JSON that decides a verdict is parsed as I-JSON: duplicate member names, `NaN`/`Infinity` and
  surrogate/noncharacter code points are refused (kernel -> `NEG.KERNEL.UNREADABLE`, policy ->
  `NEG.POLICY.UNREADABLE`, manifest -> `NEG.ARCHIVE.MANIFEST_MISMATCH`) (#45).
- Python floor 3.12 (#23); CI tests Windows and macOS with 3.12 and Ubuntu with 3.13.

**Verdict-loosening** (VERSIONING_POLICY section 3.1): inputs that failed before and pass now.
- `validate_run`: a run directory given with a trailing path separator (`--run "...\run\"` on Windows,
  `run/`) produced an empty `run_id` and REJECT (`NEG.REPORT.SCHEMA_INVALID`); the same run is now judged
  like its canonical path, i.e. ACCEPT when it is valid (#34). Affected ID: `NEG.REPORT.SCHEMA_INVALID`
  for that input only.

### Fixed
Crash-to-report fixes that keep the documented verdict (PATCH class).
- Malformed or unmaterialisable kernel JSON (bad syntax, int-digit limit, recursion limit) and an
  unlistable `kernels/` crashed `validate_run`; they are now REJECT reports (#32).
- A policy that cannot be established ended in a traceback with no report, leaving an older ACCEPT report
  in place; the CLI now writes a REJECT report with `NEG.POLICY.UNREADABLE` (#33). An internal crash
  removes a stale report where possible (#37).
- `--out report.json` without a directory part crashed (#33).
- `find_root_bracketed(method=<non-string>)` raised instead of returning an unknown-method result (#35).
- Release path: the SBOM step called an invalid `cyclonedx-py` option and would have failed the first tag
  (#42).

### Security
- Hash-locked dependencies (`--require-hashes --only-binary=:all:`) for CI and release; GitHub Actions
  pinned by commit SHA and audited by zizmor on every PR (#3, #43).
- The release bundle verifier never parses untrusted archives with `tarfile`; members are restricted to
  safe, case-unique, non-device paths (`COM0`-`COM9`, `LPT0`-`LPT9` included) (#44, #45).

## [1.0.5] - 2026-03-11 (origin freeze, never tagged)

The frozen origin archive `ARK-Core_v1.0.5_freeze.zip` (code date 2026-03-11, SHA-256 `3f515f30…`),
imported unchanged as commit `b746b6d` on 2026-06-03 (`SOURCES.md`): 4 JSON Schemas, 14 specs, 6 Python
validators (`validate_run`, `provenance_validate`, `event_hysteresis`, `severity_mapping`, `root_finding`,
`contradiction_rules`), test vectors and a per-file SHA-256 manifest. No tag or attested artifact exists
for 1.0.5; it is the baseline that 1.1.0 is classified against.

[Unreleased]: https://github.com/marcohost33-maker/ark/compare/v1.2.0...HEAD
[1.7.0]: https://github.com/marcohost33-maker/ark/compare/29681f9...HEAD
[1.6.0]: https://github.com/marcohost33-maker/ark/compare/24285ad...29681f9
[1.5.0]: https://github.com/marcohost33-maker/ark/compare/ebdb976...24285ad
[1.4.0]: https://github.com/marcohost33-maker/ark/compare/7f13c83...ebdb976
[1.3.0]: https://github.com/marcohost33-maker/ark/compare/v1.2.0...7f13c83
[1.2.0]: https://github.com/marcohost33-maker/ark/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/marcohost33-maker/ark/releases/tag/v1.1.0
