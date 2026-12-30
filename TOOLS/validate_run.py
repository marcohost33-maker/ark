#!/usr/bin/env python3
"""Deterministic run-gate validator.

Hardening (issue #18):
- Policy is loaded **explicitly** from a deterministic file location
  (``<run_dir>/policy.json``) or an explicit ``--policy PATH`` CLI parameter,
  instead of an internal ``policy = {}``. A malformed policy fails closed
  (``PolicyError``) rather than being silently ignored.
- Report self-validation uses ``Draft202012Validator`` + an explicit
  ``FormatChecker`` that enforces ``format: date-time`` (RFC 3339, timezone
  required). The stock ``jsonschema`` install ships no ``date-time`` checker,
  so the format is registered here deterministically (stdlib only) — otherwise
  ``format: date-time`` in the schemas would never actually be enforced.

Default behaviour is preserved: when no policy file is present, the effective
policy is ``{}`` and classification is identical to the pre-hardening tool.
"""
import json
import os
import sys
from datetime import datetime, timezone
from fractions import Fraction

from jsonschema import Draft202012Validator, FormatChecker, ValidationError

# Official SemVer 2.0.0 regex, ASCII-only and anchored with \Z: one grammar for the
# kernel check here and the release gate (TOOLS/ark_semver.py, ARK-EQ-01/02).
import ark_cli  # the one command-line parser: no option twice
import ark_json  # the one JSON grammar (I-JSON, RFC 7493): no duplicate names, NaN, surrogates
import ark_time  # the one date-time grammar (RFC 3339)
import calibration
import contradiction_rules
import event_hysteresis
import kernel_hash
from ark_number import exact
from ark_semver import SEMVER_RE
from provenance_validate import validate_prov_min
from severity_mapping import classify_neg_id, is_non_downgradable

ROOT_ALLOWED_METHODS = {"bisect", "brentq", "brenth", "ridder", "toms748"}

ALLOWED_SEVERITIES = {"HARD_FAIL", "SOFT_FAIL", "WARNING"}
# Deterministic default policy location, relative to the run directory.
DEFAULT_POLICY_FILENAME = "policy.json"
_ALLOWED_POLICY_KEYS = {"severity_overrides", "known_issues", "waivers"}
# CLI verdict when the policy cannot be established (issue #33); HARD and
# non-downgradable in severity_mapping -- a policy cannot waive its own absence.
POLICY_UNREADABLE = "NEG.POLICY.UNREADABLE"
# Opt-in CLI exit codes (``--strict-exit``, issue #37). 2 matches argparse's own
# usage-error code, so every "the tool did not run cleanly" case shares one code
# and the verdicts keep theirs.
EXIT_OK = 0
EXIT_REJECT = 1
EXIT_TOOL_ERROR = 2
EXIT_REVIEW = 3
_STRICT_EXIT_BY_STATUS = {
    "ACCEPT": EXIT_OK,
    "ACCEPT_WITH_NOTES": EXIT_OK,
    "REJECT": EXIT_REJECT,
    "REVIEW": EXIT_REVIEW,
}


# Gate results (SPECS/REPORTING_POLICY_v1.md): a verdict covers only what was looked at, so the
# report names every step of ALGORITHM_CATALOG_v1 and what became of it.
PASS = "PASS"
FAIL = "FAIL"
NOT_VERIFIED = "NOT_VERIFIED"
NOT_APPLICABLE = "NOT_APPLICABLE"
NOT_EVALUATED = "NOT_EVALUATED"
# In this order in every report.
GATES = ("policy", "kernel.files", "kernel.structure", "kernel.content_hash", "kernel.set", "plan.root_method",
         "plan.baseline", "baseline.registry", "report.schema", "registry.contracts", "events", "metrics",
         "contradictions", "provenance")
# Catalog steps this tool does not perform. ACCEPT says nothing about them.
FOREIGN_GATES = ("registry.contracts",)

# BASELINE_POLICY_v1, "Required fields".
BASELINE_TYPES = ("run-local", "release", "project", "gold-standard")

# EVENT_FINDING_v1, "Events of a run": member of payload.events -> parameter of find_events.
EVENT_PARAMETERS = {"threshold": "threshold", "hysteresis_delta": "delta", "min_support": "min_support",
                    "min_duration": "min_duration", "merge_gap": "merge_gap", "model_tol": "model_tol"}

# CONTRADICTION_RULES_DSL_v1, "Rule file": levels of objects and lists. Far below what any interpreter can recurse into.
MAX_RULES_DEPTH = 40
# CALIBRATION_v1, "Recomputed in the run gate". The names a run claims decide how much is computed.
CLAIM_TOLERANCE = Fraction(1, 10 ** 6)
MAX_CLAIMED_BINNINGS = 16
# PROVENANCE_MINIMAL_v1, "Provenance of a run": where the graph lies.
PROVENANCE_FILE = ("provenance", "prov.json")
# A graph names a few kernels. Without a limit a sparse file of the producer takes the memory of the caller.
MAX_PROVENANCE_BYTES = 64 * 1024 * 1024
_BY_SEVERITY = ("WARNING", "SOFT_FAIL", "HARD_FAIL")


class PolicyError(ValueError):
    """Raised when a policy document is structurally invalid (fail-closed)."""


class RegistryError(ValueError):
    """Raised when the caller's baseline registry cannot be used. Never a skipped check."""


class RulesError(ValueError):
    """Raised when the caller's contradiction rules cannot be used. Never a skipped check."""


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def read_json(path):
    """Kernels, policy and schemas are parsed as I-JSON (``ark_json``).

    A duplicate member name would make the verdict depend on which JSON parser reads
    the kernel; it raises ``ValueError`` like any other malformed JSON, so a kernel
    maps to ``NEG.KERNEL.UNREADABLE`` and a policy to ``NEG.POLICY.UNREADABLE``.
    """
    return ark_json.load_path(path)


def _check_date_time(value):
    """RFC 3339 date-time check (``ark_time``). Raises ValueError if invalid."""
    if isinstance(value, str):  # non-strings are rejected by the schema's `type` keyword
        ark_time.instant(value)
    return True


def strict_format_checker():
    """FormatChecker that enforces exactly ``date-time`` (closed world), stdlib only.

    ``FormatChecker()`` enables every format whose optional third-party checker
    happens to be importable: 8 formats in a runtime-only install, 20 in the CI
    env (``cyclonedx-bom`` pulls ``jsonschema[format]`` extras such as
    ``rfc3339-validator``, ``fqdn``, ``rfc3987-syntax``). A schema ``format`` other
    than ``date-time`` would then be enforced in CI and ignored at a consumer: the
    verdict would depend on the environment. Starting from ``formats=()`` makes the
    enforced set a property of this code, not of site-packages; ``date-time`` is
    registered explicitly so the schemas' ``format: date-time`` is load-bearing.
    A new format must be added here deliberately (with a test).
    """
    checker = FormatChecker(formats=())
    checker.checks("date-time", raises=(ValueError,))(_check_date_time)
    return checker


def report_schema_validator():
    """Draft 2020-12 validator for gate reports with date-time format enforcement."""
    schema_path = os.path.join(
        os.path.dirname(__file__), "..", "SCHEMAS", "gate_report.schema.json"
    )
    schema = read_json(schema_path)
    return Draft202012Validator(schema, format_checker=strict_format_checker())


def validate_policy_shape(policy):
    """Validate a policy document; raise ``PolicyError`` on any malformed shape.

    Allowed keys: ``severity_overrides`` (map neg_id -> severity in
    {HARD_FAIL, SOFT_FAIL, WARNING}), ``known_issues`` (list[str]),
    ``waivers`` (list[str]). Overriding, waiving or known-issue-listing a
    non-downgradable neg id (NON_DOWNGRADABLE set or ``NEG.KERNEL.*``) is
    refused (fail-closed): such ids must never be softened by policy.
    """
    if not isinstance(policy, dict):
        raise PolicyError(f"policy must be an object, got {type(policy).__name__}")
    unknown = set(policy) - _ALLOWED_POLICY_KEYS
    if unknown:
        raise PolicyError(f"unknown policy key(s): {sorted(unknown)}")

    overrides = policy.get("severity_overrides", {})
    if not isinstance(overrides, dict):
        raise PolicyError("severity_overrides must be an object")
    for neg_id, severity in overrides.items():
        if not isinstance(neg_id, str) or not neg_id:
            raise PolicyError(f"severity_overrides key must be a non-empty string: {neg_id!r}")
        if not isinstance(severity, str) or severity not in ALLOWED_SEVERITIES:
            raise PolicyError(
                f"severity_overrides[{neg_id}] = {severity!r} not in {sorted(ALLOWED_SEVERITIES)}"
            )
        if is_non_downgradable(neg_id):
            raise PolicyError(f"refusing non-downgradable override of {neg_id}")

    for key in ("known_issues", "waivers"):
        value = policy.get(key, [])
        if not isinstance(value, list) or not all(isinstance(x, str) and x for x in value):
            raise PolicyError(f"{key} must be a list of non-empty strings")
        locked = sorted(x for x in set(value) if is_non_downgradable(x))
        if locked:
            raise PolicyError(f"refusing {key} entry for non-downgradable id(s): {locked}")
    return policy


def _read_caller_file(path, run_dir):
    """``read_json`` for a file of the caller; with ``run_dir``, ``OSError`` if the file belongs to that run.

    The path is judged, but the content comes from an open file. That both are the same file is checked on the open
    files: a spelling that this module reads differently from the system is refused, not trusted.
    """
    if run_dir is None:
        return read_json(path)
    real, _ = _report_path(run_dir, path)
    # From the file itself, not from its directory: on NTFS `RUN:name` is a stream of the run directory, with its identity.
    if _inside_run(run_dir, real):
        raise OSError("the file belongs to the run directory")
    with open(path, encoding="utf-8") as f:
        # A pipe has no path of its own to compare, nor has a deleted file (a shell's here-document).
        if os.path.isfile(f.fileno()) and os.fstat(f.fileno()).st_nlink:
            with open(real, "rb") as judged:
                if not os.path.sameopenfile(f.fileno(), judged.fileno()):
                    raise OSError(f"the path leads to another file than {real}")
        return ark_json.loads(f.read())


def load_policy(path, run_dir=None):
    """Load + validate a policy file. Fail-closed on missing/malformed input, with ``run_dir`` also on a file of the run."""
    try:
        doc = _read_caller_file(path, run_dir)
    except FileNotFoundError:
        raise PolicyError(f"policy file not found: {path}")
    except (OSError, ValueError, RecursionError) as exc:
        # ValueError: JSONDecodeError, UnicodeDecodeError, StrictJSONError (also its limits);
        # RecursionError: the caller's own stack is nearly used up.
        raise PolicyError(f"policy file unreadable ({path}): {type(exc).__name__}: {exc}")
    return validate_policy_shape(doc)


def _resolve_policy(run_dir, policy):
    """Return ``(policy, source)``: an effective, validated policy dict and who supplied it.

    ``source`` is ``caller``, ``run`` (the producer's ``policy.json``) or ``none``.

    ``policy is None`` -> load ``<run_dir>/policy.json`` if it is stored with
    exactly that name, else {}. An explicit dict is validated defensively.

    Presence is decided against the stored names (``os.listdir``), not with
    ``os.path.isfile``: on NTFS/APFS ``isfile`` says yes for ``policy.json`` when
    only ``POLICY.json`` is stored, so the effective policy -- and with it the
    waivers -- would depend on the host file system (same class as A1).
    """
    if policy is None:
        default_path = os.path.join(run_dir, DEFAULT_POLICY_FILENAME)
        try:
            stored = os.listdir(run_dir) if os.path.isdir(run_dir) else []
        except OSError as exc:
            # Cannot tell whether a policy (with waivers) exists: fail closed.
            raise PolicyError(f"run dir not listable ({run_dir}): {exc}")
        if DEFAULT_POLICY_FILENAME not in stored:
            return {}, "none"
        try:
            kernel_hash.require_regular_file(default_path)
        except OSError as exc:  # a directory, dangling link or pipe: a policy nobody can read, not an absent one
            raise PolicyError(f"policy unreadable: {exc}")
        return load_policy(default_path), "run"
    return validate_policy_shape(policy), "caller"


def validate_json_against_schema(instance, schema_path):
    schema = read_json(schema_path)
    Draft202012Validator(schema, format_checker=strict_format_checker()).validate(instance)


def check_root_plan(plan):
    """Check the root-finding method pinned in ``kernel.plan.json``.

    The method is part of the run's reproducible execution plan (REGISTRY_POLICY:
    exact pinning in kernel.plan wins), not of the gate policy. Absent
    ``payload.root`` keeps the default ``brentq``; a present entry without METHOD, a malformed or
    non-allowlisted entry is a hard error (ROOT_FINDING_v1).
    """
    payload = plan.get("payload") if isinstance(plan, dict) else None
    if not isinstance(payload, dict) or "root" not in payload:
        return []
    root = payload["root"]
    method = root.get("METHOD") if isinstance(root, dict) else None
    return [] if isinstance(method, str) and method in ROOT_ALLOWED_METHODS else ["NEG.ROOT.UNKNOWN_METHOD"]


def _is_metric_snapshot(value):
    """What ``contradiction_rules`` can resolve: a non-empty map ``METRIC.*`` -> finite number."""
    return isinstance(value, dict) and bool(value) and all(
        name.startswith("METRIC.") and contradiction_rules._is_numeric_literal(number)
        for name, number in value.items())


def _baseline_pin(plan):
    """The plan's payload if it selects a baseline, else ``None``."""
    pin = plan.get("payload") if isinstance(plan, dict) else None
    return pin if isinstance(pin, dict) and ("baseline_id" in pin or "baseline_version" in pin) else None


def check_baseline(plan, baseline):
    """``(selected, neg_ids)`` of the baseline pinned in ``kernel.plan.json`` (BASELINE_POLICY_v1).

    Only a plan that names ``payload.baseline_id`` selects one ("no implicit baseline selection").
    A plan that fixes only ``baseline_version`` wants one and does not say which: a selection that
    finds nothing. ``baseline`` is the parsed ``kernel.baseline.json`` or ``None``.
    """
    pin = _baseline_pin(plan)
    if pin is None:
        return False, []
    found = baseline.get("payload") if isinstance(baseline, dict) else None
    wanted = pin.get("baseline_id")
    if not isinstance(wanted, str) or not wanted or not isinstance(found, dict) or found.get("baseline_id") != wanted:
        return True, ["NEG.BASELINE.NOT_FOUND"]
    neg = []
    version = found.get("baseline_version")
    if not isinstance(version, str) or not version or pin.get("baseline_version", version) != version:
        neg.append("NEG.BASELINE.INCOMPATIBLE_VERSION")
    if not found.get("baseline_scope"):
        neg.append("NEG.BASELINE.INVALID_SCOPE")
    if not _is_metric_snapshot(found.get("metric_snapshot")):
        neg.append("NEG.BASELINE.INVALID_METRIC_SNAPSHOT")
    if found.get("baseline_type") not in BASELINE_TYPES:
        neg.append("NEG.BASELINE.INVALID_TYPE")
    if not found.get("selection_policy"):
        neg.append("NEG.BASELINE.INVALID_SELECTION_POLICY")
    try:
        ark_time.instant(found.get("created_utc"))
    except ValueError:
        neg.append("NEG.BASELINE.INVALID_CREATED_UTC")
    return True, neg


def check_baseline_registry(plan, baseline, recomputed, registry):
    """NEG IDs of the selected baseline against the caller's ``registry`` (BASELINE_POLICY_v1).

    ``recomputed`` is the content hash of ``kernel.baseline.json``, computed here and not its own
    claim. An id with several registered versions and a plan that fixes none is ambiguous: the tool
    does not choose, not even the version that happens to lie in the run.
    """
    pin = _baseline_pin(plan)
    matches = [entry for entry in registry["baselines"]
               if entry["baseline_id"] == pin.get("baseline_id")
               and entry["baseline_version"] == pin.get("baseline_version", entry["baseline_version"])]
    if len(matches) > 1:
        return ["NEG.BASELINE.MULTIPLE_MATCHES"]
    found = baseline.get("payload") if isinstance(baseline, dict) else None
    version = found.get("baseline_version") if isinstance(found, dict) else None
    if not matches or (matches[0]["baseline_version"], matches[0]["content_hash"]) != (version, recomputed):
        return ["NEG.BASELINE.REGISTRY_MISMATCH"]
    return []


def validate_baseline_registry(registry):
    """Validate a parsed registry document; raise ``RegistryError`` on any malformed shape."""
    try:
        validate_json_against_schema(
            registry, os.path.join(os.path.dirname(__file__), "..", "SCHEMAS", "baseline_registry.schema.json"))
    except ValidationError as exc:
        raise RegistryError(f"baseline registry: {exc.message}")
    except (ValueError, RecursionError) as exc:  # a value the validator cannot even print, API only
        raise RegistryError(f"baseline registry: {exc}")
    return registry


def load_baseline_registry(path, run_dir=None):
    """Load + validate a baseline registry file. Raises ``RegistryError``, with ``run_dir`` also for a file of the run."""
    try:
        doc = _read_caller_file(path, run_dir)
    except (OSError, ValueError, RecursionError) as exc:
        raise RegistryError(f"baseline registry unreadable ({path}): {type(exc).__name__}: {exc}")
    return validate_baseline_registry(doc)


def check_events(stated, series):
    """``(neg_ids, members)`` of the evaluation that ``payload.events`` of the plan asks for (EVENT_FINDING_v1).

    ``stated`` is that object, ``series`` the payload of ``kernel.events.json``; ``members`` are those of the gate.
    """
    try:
        if not isinstance(stated, dict) or not isinstance(series, dict):
            raise ValueError("payload.events of the plan and the payload of kernel.events.json must be objects")
        unknown = sorted(stated.keys() - EVENT_PARAMETERS.keys() - {"t_unit"})
        if unknown:
            raise ValueError(f"unknown parameter(s): {', '.join(unknown)}")
        missing = [name for name in ("threshold", "hysteresis_delta") if name not in stated]
        if missing:
            raise ValueError(f"missing parameter(s): {', '.join(missing)}")
        units = [holder["t_unit"] for holder in (stated, series) if "t_unit" in holder]
        if units and not (len(units) == 2 and isinstance(units[0], str) and units[0] and units[0] == units[1]):
            raise ValueError("t_unit of the plan and of the series are not the same non-empty string")
        t_grid, score = series.get("t_grid"), series.get("score")
        if not (isinstance(t_grid, list) and t_grid and isinstance(score, list)):
            raise ValueError("t_grid and score must be non-empty lists")
        found = event_hysteresis.find_events(
            t_grid, score, **{EVENT_PARAMETERS[name]: value for name, value in stated.items() if name != "t_unit"})
    except ValueError as exc:
        return ["NEG.EVENT.NOT_EVALUABLE"], {**_gate_members("events"), "reason": str(exc)}
    return found.neg_ids, {
        "reason": None,
        "windows": [{"t_start": w.t_start, "t_end": w.t_end, "t_exit_detected": w.t_exit_detected,
                     "support_count": w.support_count} for w in found.windows],
        "findings": [{"neg_id": f.neg_id, "t": f.t, "detail": f.detail} for f in found.findings],
    }


def _nests_deeper(value, limit):
    level = [value]
    for _ in range(limit):
        level = [member for holder in level if isinstance(holder, (dict, list))
                 for member in (holder.values() if isinstance(holder, dict) else holder)]
    return any(isinstance(member, (dict, list)) for member in level)


def _metric_refs(rule):
    refs = set()
    contradiction_rules._collect_metric_refs(rule["when"], refs)
    return sorted(refs)


def validate_contradiction_rules(rules):
    """Validate a parsed rule document (CONTRADICTION_RULES_DSL_v1, "Rule file"); raise ``RulesError``."""
    try:
        if _nests_deeper(rules, MAX_RULES_DEPTH):
            raise ValueError(f"more than {MAX_RULES_DEPTH} levels of objects and lists")
        kernel_hash.digest(rules)  # the report states it; also refuses what is no finite number
        validate_json_against_schema(
            rules, os.path.join(os.path.dirname(__file__), "..", "SCHEMAS", "contradiction_rules.schema.json"))
    except ValidationError as exc:
        raise RulesError(f"contradiction rules: {exc.json_path}: {exc.message}")
    except (ValueError, RecursionError) as exc:
        raise RulesError(f"contradiction rules: {exc}")
    seen = set()
    for rule in rules["rules"]:
        if rule["rule_id"] in seen:
            raise RulesError(f"contradiction rules: rule_id {rule['rule_id']} is used twice")
        seen.add(rule["rule_id"])
        if not any(ref.startswith("METRIC.") for ref in _metric_refs(rule)):
            raise RulesError(f"contradiction rules: {rule['rule_id']} refers to no metric of the run")
    return rules


def _require_recomputed_rules(rules):
    """Only compare reproducible run inputs. Baseline provenance is checked independently."""
    for rule in rules["rules"]:
        for ref in _metric_refs(rule):
            if ref.startswith("METRIC.") and not calibration.is_recomputable(ref):
                raise RulesError(f"contradiction rules: {rule['rule_id']} refers to {ref!a}: "
                                 "no registered recomputation for this run metric")


def _refuse_reserved_names(rules):
    """``RulesError`` for a rule that would judge what the run says about its calibration, beside the recomputed values."""
    for rule in rules["rules"]:
        for ref in _metric_refs(rule):
            if calibration.is_reserved(ref):
                raise RulesError(f"contradiction rules: {rule['rule_id']} refers to {ref!a}: reserved for calibration metrics, "
                                 "but no name that is recomputed (SPECS/CALIBRATION_v1.md)")


def load_contradiction_rules(path, run_dir=None):
    """Load + validate a rule file. Raises ``RulesError``, with ``run_dir`` also for a file that belongs to the run."""
    try:
        doc = _read_caller_file(path, run_dir)
    except (OSError, ValueError, RecursionError) as exc:
        raise RulesError(f"contradiction rules unreadable ({path}): {type(exc).__name__}: {exc}")
    return validate_contradiction_rules(doc)


def _metric_snapshot(kernel):
    payload = kernel.get("payload") if isinstance(kernel, dict) else None
    found = payload.get("metric_snapshot") if isinstance(payload, dict) else None
    return found if isinstance(found, dict) else None


def _recomputed(predictions, claims, rule_names, claims_stored=False):
    """``(neg_ids, members, values)`` of the metrics that follow from the pairs of the run (CALIBRATION_v1).

    ``claims`` is the metric snapshot of the run or ``None``; ``claims_stored``: there is a ``kernel.metrics.json``, so
    ``None`` means that its claims could not be read. ``values`` maps every recomputed name to a number for the
    rules, and is empty if the pairs cannot be used: a claim never takes the place of a value that could not be computed.
    """
    unread = "kernel.metrics.json has no payload.metric_snapshot object, no claim was compared"
    unread = unread if claims_stored and claims is None else None
    claims = claims or {}
    names = [name for name in claims if calibration.is_recomputable(name)]
    members = {"reason": unread, "recomputed": [], "mismatched": [],
               "not_verified": sorted(claims.keys() - set(names))}
    payload = predictions.get("payload") if isinstance(predictions, dict) else None
    try:
        if not isinstance(payload, dict):
            raise ValueError("the run has no usable kernel.predictions.json")
        if len({calibration.binning(name) for name in names} - {None}) > MAX_CLAIMED_BINNINGS:
            raise ValueError(f"the run claims ECE and MCE for more than {MAX_CLAIMED_BINNINGS} different bins")
        found = calibration.recompute(payload.get("p"), payload.get("y"), [*names, *rule_names])
    except ValueError as exc:
        return ["NEG.RECOMPUTE.NOT_EVALUABLE"], {**members, "reason": str(exc), "not_verified": sorted(claims)}, {}
    values = {name: int(value) if name == "METRIC.pairs" else float(value) for name, value in found.items()}
    for name in sorted(found):
        claim = claims.get(name)
        number = contradiction_rules._is_numeric_literal(claim)
        if name in claims and not (number and abs(exact(claim, name) - found[name]) <= CLAIM_TOLERANCE):
            members["mismatched"].append(name)
        members["recomputed"].append({"name": name, "value": values[name], "claimed": claim if number else None})
    return ["NEG.RECOMPUTE.CLAIM_MISMATCH"] if members["mismatched"] else [], members, values


def check_contradictions(rules, metrics, baseline, recomputed=None):
    """``(findings, used)`` of the caller's ``rules``.

    ``metrics`` and ``baseline`` are metric snapshots, ``None`` if there is none a rule may use. ``used``: the values the
    rules refer to, for ``report["metrics"]``. A finding of a rule that could not be evaluated carries the
    severity of the rule too: a producer must not gain from leaving a metric out. ``recomputed``: values that replace the
    claims of every recomputable name, ``None`` if the caller did not ask for them.
    """
    absent = {}
    if metrics is None:
        absent["NEG.CONTRADICTION.UNKNOWN_METRIC"] = "; the run has no kernel.metrics.json with a payload.metric_snapshot"
    if baseline is None:
        absent["NEG.CONTRADICTION.MISSING_BASELINE"] = "; the gates plan.baseline and baseline.registry are not both PASS"
    findings, used = [], {}
    for rule in rules["rules"]:
        # Only what this rule names: the producer decides how many metrics there are.
        own, base = {}, {}
        for ref in _metric_refs(rule):
            name = ref.removeprefix("baseline.")
            values, source, origin = (own, metrics, "claimed") if name == ref else (base, baseline, "registered")
            if name == ref and recomputed is not None and calibration.is_recomputable(name):
                source, origin = recomputed, "recomputed"
            if source is not None and name in source:
                values[name] = source[name]
                if contradiction_rules._is_numeric_literal(source[name]):
                    used[ref] = {"name": ref, "value": source[name], "origin": origin}
        hits, issues = contradiction_rules.evaluate_rules([rule], own, base)
        found = [(hit.neg_id, hit.summary) for hit in hits]
        why = {f"Unknown metric: {ref}": "; the gate metrics could not recompute it from kernel.predictions.json"
               for ref in _metric_refs(rule) if recomputed is not None and calibration.is_recomputable(ref)}
        # A failed evaluation only repeats the unusable value, with the text the producer put there.
        found += [(issue.code, issue.message + why.get(issue.message, absent.get(issue.code, ""))) for issue in issues
                  if len(issues) == 1 or issue.code != "NEG.CONTRADICTION.EVAL_ERROR"]
        findings += [{"rule_id": rule["rule_id"], "neg_id": neg_id, "severity": rule["severity"], "detail": detail}
                     for neg_id, detail in found]
    return findings, [used[ref] for ref in sorted(used)]


def _read_provenance(run_dir):
    """The graph of the run. ``ValueError`` with a reason that holds neither a path nor text of the producer."""
    path = run_dir
    try:
        for name in PROVENANCE_FILE:  # the stored spelling, as for kernels: the verdict must not depend on the file system
            if name not in os.listdir(path or os.curdir):
                raise ValueError(f"{'/'.join(PROVENANCE_FILE)} is not stored under exactly this name")
            path = os.path.join(path, name)
        kernel_hash.require_regular_file(path)
        size = os.path.getsize(path)
    except OSError:
        raise ValueError("not a readable, non-empty regular file") from None
    if size > MAX_PROVENANCE_BYTES:
        raise ValueError(f"larger than {MAX_PROVENANCE_BYTES} bytes")
    try:
        doc = read_json(path)
    except (OSError, ValueError, RecursionError) as exc:
        raise ValueError(f"not readable as I-JSON: {type(exc).__name__}") from None
    try:
        validate_json_against_schema(
            doc, os.path.join(os.path.dirname(__file__), "..", "SCHEMAS", "prov_min.schema.json"))
    except ValidationError as exc:
        raise ValueError(f"not a prov_min document: {exc.validator} at {exc.json_path}") from None
    return doc


def _names_a_kernel_file(ref):
    """``kernels/<name>`` in the exact spelling, with a name that the gate would read as a kernel."""
    folder, _, name = (ref or "").partition("/")
    return folder == "kernels" and "/" not in name and _is_kernel_name(name)


def check_provenance(run_dir, hashes):
    """``(neg_ids, members)`` of the graph in ``provenance/prov.json`` (PROVENANCE_MINIMAL_v1, "Provenance of a run").

    ``hashes`` maps every kernel file name to its recomputed content hash, or to ``None`` if it has none.
    """
    members = {"digest": None, "reason": None, "verified": [], "mismatched": [], "not_covered": [], "absent": [],
               "unchecked": []}
    try:
        doc = _read_provenance(run_dir)
    except ValueError as exc:
        return ["NEG.PROV.UNREADABLE"], {**members, "reason": str(exc)}
    kernels = {f"kernels/{name}": name for name in hashes}
    covered, wrong, absent = set(), set(), set()
    for entity in doc["entities"]:
        ref, stated = entity.get("location_ref"), entity.get("hash")
        name = kernels.get(ref)
        if name is not None and kernel_hash.claims_scheme(stated):
            (covered if stated == hashes[name] else wrong).add(name)
        elif name is None and _names_a_kernel_file(ref):
            absent.add(ref.partition("/")[2])
        elif stated is not None:
            members["unchecked"].append(entity["id"])
    neg = validate_prov_min(doc)
    if wrong:
        neg.append("NEG.PROV.KERNEL_HASH_MISMATCH")
    missing = hashes.keys() - covered - wrong
    if missing:
        neg.append("NEG.PROV.KERNEL_NOT_COVERED")
    if absent:
        neg.append("NEG.PROV.KERNEL_ABSENT")
    for member, names in (("verified", covered - wrong), ("mismatched", wrong), ("not_covered", missing),
                          ("absent", absent)):
        members[member] = [kernel_hash.printable(name) for name in sorted(names)]
    return neg, {**members, "digest": kernel_hash.digest(doc)}


REQUIRED_KERNEL_FILES = (
    "kernel.model.json", "kernel.plan.json", "kernel.events.json", "kernel.schema.json", "kernel.env.json",
)


_is_kernel_name = kernel_hash.is_kernel_name

# Spec-defined kernel names beyond the required five (BASELINE_POLICY_v1:
# ``kernel.baseline.json``; CONTRADICTION_RULES_DSL_v1: ``kernel.metrics.json``).
# Their exact spelling is enforced like the required
# ones, so ``kernel.BASELINE.json`` cannot pass as a merely "other" kernel.
OPTIONAL_KERNEL_FILES = ("kernel.baseline.json", "kernel.metrics.json", "kernel.predictions.json")
CANONICAL_KERNEL_FILES = REQUIRED_KERNEL_FILES + OPTIONAL_KERNEL_FILES
_CANONICAL_FOLDED = {f.casefold() for f in CANONICAL_KERNEL_FILES}


def _is_kernel_case_variant(fn):
    """True for a stored name that deviates from a kernel name only by case.

    Covers (a) a case variant of a canonical name (``kernel.PLAN.json``,
    ``kernel.BASELINE.json``) and
    (b) a name that is a kernel file only when case is ignored
    (``KERNEL.plan.json``, ``kernel.x.JSON``), which the payload loop would skip.
    """
    folded = fn.casefold()
    if folded in _CANONICAL_FOLDED:
        return fn not in CANONICAL_KERNEL_FILES
    return folded.startswith("kernel.") and folded.endswith(".json") and not _is_kernel_name(fn)


def list_kernel_dir(run_dir):
    """Return the stored names in ``<run_dir>/kernels`` (``[]`` if absent).

    Names come from ``os.listdir``, i.e. with the spelling stored on disk. Presence
    checks must compare against this list, NOT use ``os.path.exists``: on
    case-insensitive file systems (Windows NTFS, macOS APFS default) ``exists`` says
    yes for ``kernel.plan.json`` when only ``kernel.PLAN.json`` is stored, while the
    payload loop compares names case-sensitively -> the plan would count as present
    but its root method would never be checked (gate bypass). Raises ``OSError``
    if the directory exists but cannot be listed.
    """
    kernels_dir = os.path.join(run_dir, "kernels")
    if not os.path.isdir(kernels_dir):
        return []
    # Same rule for the directory itself: ``Kernels/`` must not pass on NTFS/APFS
    # while it is absent on Linux (the verdict must not depend on the host FS).
    if "kernels" not in os.listdir(run_dir):
        return []
    return sorted(os.listdir(kernels_dir))


def check_kernel_files(run_dir, names=None):
    """Structural kernel-file checks against the EXACT (case-sensitive) stored names.

    - a required name not stored with exactly that spelling -> ``NEG.KERNEL.MISSING_<X>``
    - any stored name that is a kernel file only when case is ignored
      (``kernel.PLAN.json``, ``KERNEL.plan.json``, ``Kernel.Plan.JSON``, also next
      to an exact-name file on a case-sensitive FS) -> ``NEG.KERNEL.NAME_CASE_MISMATCH``
    """
    if names is None:
        names = list_kernel_dir(run_dir)
    stored = set(names)
    neg = []
    for f in REQUIRED_KERNEL_FILES:
        if f not in stored:
            neg.append("NEG.KERNEL.MISSING_" + f.split(".")[1].upper())
    kernelish = [fn for fn in stored if fn.casefold().startswith("kernel.") and fn.casefold().endswith(".json")]
    case_duplicates = len({fn.casefold() for fn in kernelish}) < len(kernelish)
    if case_duplicates or any(_is_kernel_case_variant(fn) for fn in kernelish):
        neg.append("NEG.KERNEL.NAME_CASE_MISMATCH")
    return neg


def check_kernel_payload(obj):
    if not isinstance(obj, dict):
        return ["NEG.KERNEL.UNREADABLE"]
    neg = []
    if not obj.get("content_hash"):
        neg.append("NEG.KERNEL.MISSING_HASH")
    if not obj.get("version"):
        neg.append("NEG.KERNEL.MISSING_VERSION")
    elif not isinstance(obj["version"], str) or not SEMVER_RE.match(obj["version"]):
        neg.append("NEG.KERNEL.INVALID_SEMVER")
    if obj.get("payload") is None:  # {} and [] are content, null is none
        neg.append("NEG.KERNEL.MISSING_PAYLOAD")
    return neg


def check_content_hash(obj, require=False, recomputed=None):
    """``(state, neg_ids)`` of ``content_hash`` (SPECS/KERNEL_CONTENT_HASH_v1.md).

    A ``jcs-sha256`` claim is always recomputed. A value of an undefined scheme is a finding
    only with ``require``. A missing value is reported by :func:`check_kernel_payload`.
    """
    if not isinstance(obj, dict):
        return kernel_hash.MISSING, []
    state, _reason = kernel_hash.check(obj, recomputed)
    if state == kernel_hash.MISMATCH:
        return state, ["NEG.KERNEL.HASH_MISMATCH"]
    if state == kernel_hash.UNVERIFIABLE and require:
        return state, ["NEG.KERNEL.HASH_UNVERIFIABLE"]
    return state, []


def _recompute(obj):
    """Content hash of a parsed kernel, ``None`` if it is no object or has no canonical form."""
    try:
        return kernel_hash.content_hash(obj)
    except kernel_hash.CanonicalizationError:
        return None


def _document_digest(document):
    """Digest of a caller's document, ``None`` for a string that no JSON file, only a dict of an API caller can hold."""
    try:
        return kernel_hash.digest(document)
    except kernel_hash.CanonicalizationError:
        return None


def _set_digest(hashes):
    """Digest over ``{file name: content hash}``, ``None`` if a kernel has no hash or there is none."""
    if not hashes or None in hashes.values():
        return None
    try:
        return kernel_hash.set_digest(hashes)
    except kernel_hash.CanonicalizationError:  # a file name that is not valid Unicode
        return None


def _gate(name, result, neg_ids=(), **details):
    return {"gate": name, "result": result, "neg_ids": sorted(set(neg_ids)), **details}


def _gate_members(name):
    """What a gate reports besides result and neg_ids, as it stands before it ran (new objects per call)."""
    return {
        "policy": {"source": "none", "digest": None},
        "kernel.files": {"ignored": []},
        "kernel.structure": {"files": []},
        "kernel.content_hash": {"verified": [], "mismatched": [], "not_verified": []},
        "kernel.set": {"digest": None},
        "baseline.registry": {"digest": None},
        "events": {"reason": None, "windows": None, "findings": None},  # null: not evaluated, not "none found"
    }.get(name, {})


def _not_run(name):
    return _gate(name, NOT_EVALUATED, **_gate_members(name))


def _run_id(run_dir, _path=os.path):
    """Run id = last component of ``run_dir`` under the HOST path semantics.

    ``normpath`` drops trailing separators -- on Windows both ``\\`` and ``/``
    -- so ``run``, ``run/`` and ``run\\`` name the same run (issue #34: a
    trailing backslash used to yield an empty id and a REJECT). It stays a pure
    function of the argument string (no cwd lookup, unlike ``abspath``), so the
    id is reproducible. ``PureWindowsPath`` is deliberately NOT used: on POSIX a
    backslash is a legal file-name character, and the id must name the
    directory that is actually opened, i.e. follow ``os.path``.
    ``_path`` exists only so tests can pin both ``ntpath`` and ``posixpath``.

    An empty ``run_dir`` stays an empty id (``normpath("")`` would be ``"."``),
    so it keeps failing the report schema (``minLength: 1``) -> REJECT, instead
    of silently validating the current working directory as run ``"."``.
    """
    raw = os.fspath(run_dir)
    if not raw:
        return ""
    return kernel_hash.printable(_path.basename(_path.normpath(raw)))


def validate_run(run_dir, policy=None, require_content_hash=False, expect_kernel_set=None, baseline_registry=None,
                 contradiction_rules=None, require_provenance=False, recompute_metrics=False, *,
                 require_recomputed_rules=False):
    """Gate report of a run directory. Raises ``PolicyError`` for an unusable policy.

    ``expect_kernel_set`` is the kernel set digest the caller got from outside the run; any other
    set of kernels, names or contents is a REJECT. ``ValueError`` if it is not such a digest.

    ``require_content_hash`` turns a ``content_hash`` that cannot be verified into a REJECT. It is
    a parameter of the caller, not a policy key: the producer of the run writes ``policy.json``.

    ``baseline_registry`` is the caller's parsed list of the baselines that count
    (``SCHEMAS/baseline_registry.schema.json``). ``RegistryError`` if it is malformed.

    ``contradiction_rules`` is the caller's parsed rule document (``SCHEMAS/contradiction_rules.schema.json``).
    ``RulesError`` if it is malformed, or with ``recompute_metrics`` if a rule uses a reserved name (CALIBRATION_v1).

    ``require_provenance`` turns a run without a usable ``provenance/prov.json`` that names exactly its kernels into a REJECT.

    ``recompute_metrics`` computes the metrics of CALIBRATION_v1 from ``kernel.predictions.json``: rules judge these values,
    and a run without usable pairs, or that claims other values, is a REJECT.

    ``require_recomputed_rules`` implies ``recompute_metrics`` and needs ``contradiction_rules``: ``RulesError`` for a rule on a
    run metric that is not recomputed, whatever its name says.
    """
    if expect_kernel_set is not None and not kernel_hash.is_digest(expect_kernel_set):
        raise ValueError(f"expect_kernel_set is not a {kernel_hash.SCHEME}:<64 lowercase hex> digest")
    if baseline_registry is not None:
        validate_baseline_registry(baseline_registry)
    if contradiction_rules is not None:
        validate_contradiction_rules(contradiction_rules)
        if require_recomputed_rules:
            _require_recomputed_rules(contradiction_rules)
            recompute_metrics = True
        elif recompute_metrics:
            _refuse_reserved_names(contradiction_rules)
    elif require_recomputed_rules:
        raise RulesError("strict metric origin requires a rules document")
    policy, policy_source = _resolve_policy(run_dir, policy)
    hard_fail = []
    soft_fail = []
    warnings = []
    known_issues = []
    gate_results = []
    report = {
        "run_id": _run_id(run_dir),
        "created_utc": utc_now(),
        "status": "ACCEPT",
        "hard_fail": hard_fail,
        "soft_fail": soft_fail,
        "warnings": warnings,
        "known_issues": known_issues,
        "metrics": [],
        "gate_results": gate_results,
    }

    def route(neg_id, levers=policy):
        cls = classify_neg_id(neg_id, levers, levers.get("known_issues", []), levers.get("waivers", []))
        if cls == "HARD_FAIL":
            hard_fail.append(neg_id)
        elif cls == "SOFT_FAIL":
            soft_fail.append(neg_id)
        elif cls == "WARNING":
            warnings.append(neg_id)
        else:  # KNOWN_ISSUE / WAIVED_ISSUE
            known_issues.append(neg_id)

    policy_digest = None if policy_source == "none" else _document_digest(policy)
    gate_results.append(_gate(
        "policy", NOT_APPLICABLE if policy_source == "none" else PASS, source=policy_source, digest=policy_digest))

    kernels_dir = os.path.join(run_dir, "kernels")
    try:
        names = list_kernel_dir(run_dir)
    except OSError:
        # Unlistable kernels dir: fail closed with a report, not a crash.
        names = []
        hard_fail.append("NEG.KERNEL.UNREADABLE")

    # Missing / case-mismatched kernel files are structural HARD failures by definition.
    hard_fail.extend(check_kernel_files(run_dir, names))
    shown = kernel_hash.printable
    gate_results.append(_gate("kernel.files", FAIL if hard_fail else PASS, hard_fail,
                              ignored=[shown(fn) for fn in names if not _is_kernel_name(fn)]))

    structure_negs = []
    hash_negs = []
    hash_files = {"verified": [], "mismatched": [], "not_verified": []}
    hashes = {}
    root_negs = []
    root_pinned = False
    plan = baseline = events = metrics = predictions = None
    for fn in names:
        if _is_kernel_name(fn):
            path = os.path.join(kernels_dir, fn)
            try:
                kernel_hash.require_regular_file(path)
                obj = read_json(path)
            except (OSError, ValueError, RecursionError):
                # Fail closed with a report instead of crashing without one.
                # ValueError covers JSONDecodeError, UnicodeDecodeError and
                # StrictJSONError with its limits on nesting and integer digits;
                # RecursionError a caller whose own stack is nearly used up.
                obj = None
            found = check_kernel_payload(obj)
            structure_negs += found
            hashes[fn] = _recompute(obj)
            state, hash_found = check_content_hash(obj, require_content_hash, hashes[fn])
            hash_negs += hash_found
            hash_files[{kernel_hash.VERIFIED: "verified", kernel_hash.MISMATCH: "mismatched"}.get(
                state, "not_verified")].append(shown(fn))
            found = found + hash_found
            if fn == "kernel.baseline.json":
                baseline = obj
            if fn == "kernel.events.json":
                events = obj
            if fn == "kernel.metrics.json":
                metrics = obj
            if fn == "kernel.predictions.json":
                predictions = obj
            if fn == "kernel.plan.json":
                plan = obj
                payload = obj.get("payload") if isinstance(obj, dict) else None
                root_pinned = isinstance(payload, dict) and "root" in payload
                root_negs = check_root_plan(obj)
                found = found + root_negs
            for neg in found:
                route(neg)

    digest = _set_digest(hashes)
    set_negs = [] if expect_kernel_set in (None, digest) else ["NEG.KERNEL.SET_MISMATCH"]
    baseline_selected, baseline_negs = check_baseline(plan, baseline)
    registry_negs = []
    if baseline_registry is not None and baseline_selected:
        registry_negs = check_baseline_registry(plan, baseline, hashes.get("kernel.baseline.json"), baseline_registry)
    # "The plan pins nothing" can only be said of a plan that was read.
    plan_known, events_known = (isinstance(k, dict) and k.get("payload") is not None for k in (plan, events))
    events_stated = plan_known and isinstance(plan["payload"], dict) and "events" in plan["payload"]
    event_negs, event_members = [], _gate_members("events")
    if events_stated and events_known:  # without a series the kernel gates have already said REJECT
        event_negs, event_members = check_events(plan["payload"]["events"], events["payload"])
    for neg in set_negs + baseline_negs + registry_negs + event_negs:
        route(neg)

    metrics_gate, recomputed = _not_run("metrics"), None
    if recompute_metrics:
        rule_names = [] if contradiction_rules is None else [
            ref for rule in contradiction_rules["rules"] for ref in _metric_refs(rule)]
        metric_negs, metric_members, recomputed = _recomputed(predictions, _metric_snapshot(metrics), rule_names,
                                                              "kernel.metrics.json" in hashes)
        for neg in metric_negs:
            route(neg)
        metrics_gate = _gate("metrics", FAIL if metric_negs else NOT_VERIFIED
                             if metric_members["not_verified"] or metric_members["reason"] else PASS,
                             metric_negs, **metric_members)

    contradictions = _not_run("contradictions")
    if contradiction_rules is not None:
        # A baseline the caller did not register is a limit the producer chose.
        registered = baseline_registry is not None and baseline_selected and not baseline_negs + registry_negs
        findings, report["metrics"] = check_contradictions(
            contradiction_rules, _metric_snapshot(metrics), _metric_snapshot(baseline) if registered else None,
            recomputed)
        severities = {}
        for found in findings:
            severities[found["neg_id"]] = max(
                severities.get(found["neg_id"], "WARNING"), found["severity"], key=_BY_SEVERITY.index)
        # The caller's rule states the severity, and only the caller's own policy can change it.
        levers = policy if policy_source == "caller" else {}
        for neg, severity in severities.items():
            route(neg, {**levers, "severity_overrides": {neg: severity, **levers.get("severity_overrides", {})}})
        contradictions = _gate("contradictions", FAIL if findings else PASS, severities, findings=findings,
                               digest=_document_digest(contradiction_rules),
                               rules=[rule["rule_id"] for rule in contradiction_rules["rules"]])

    provenance = _not_run("provenance")
    if require_provenance and hashes:  # without a kernel there is nothing to cover, and the kernel gates have said REJECT
        provenance_negs, provenance_members = check_provenance(run_dir, hashes)
        for neg in provenance_negs:
            route(neg)
        provenance = _gate("provenance", FAIL if provenance_negs else PASS, provenance_negs, **provenance_members)

    kernels = [shown(fn) for fn in names if _is_kernel_name(fn)]
    # Nothing looked at is not a PASS: without a kernel file these gates were not evaluated.
    gate_results.append(_gate(
        "kernel.structure",
        FAIL if structure_negs else PASS if kernels else NOT_EVALUATED, structure_negs, files=kernels))
    gate_results.append(_gate(
        "kernel.content_hash",
        FAIL if hash_negs else NOT_VERIFIED if hash_files["not_verified"] else PASS if kernels
        else NOT_EVALUATED, hash_negs, **hash_files))
    gate_results.append(_gate(
        "kernel.set", FAIL if set_negs else NOT_EVALUATED if expect_kernel_set is None else PASS, set_negs,
        digest=digest))
    gate_results.append(_gate(
        "plan.root_method",
        FAIL if root_negs else PASS if root_pinned else NOT_APPLICABLE if plan_known
        else NOT_EVALUATED, root_negs))
    gate_results.append(_gate(
        "plan.baseline",
        FAIL if baseline_negs else PASS if baseline_selected else NOT_APPLICABLE if plan_known
        else NOT_EVALUATED, baseline_negs))
    gate_results.append(_gate(
        "baseline.registry",
        NOT_EVALUATED if baseline_registry is None or not plan_known else FAIL if registry_negs
        else PASS if baseline_selected else NOT_APPLICABLE, registry_negs,
        digest=None if baseline_registry is None else _document_digest(baseline_registry)))
    gate_results.append(_gate("report.schema", PASS))
    gate_results.append(_gate(
        "events",
        FAIL if event_negs else NOT_EVALUATED if not plan_known or events_stated and not events_known
        else PASS if events_stated else NOT_APPLICABLE, event_negs, **event_members))
    gate_results += [metrics_gate, contradictions, provenance]
    gate_results.extend(_not_run(name) for name in FOREIGN_GATES)
    gate_results.sort(key=lambda gate: GATES.index(gate["gate"]))

    if hard_fail:
        report["status"] = "REJECT"
    elif soft_fail:
        report["status"] = "REVIEW"
    elif warnings or known_issues:
        report["status"] = "ACCEPT_WITH_NOTES"

    try:
        report_schema_validator().validate(report)
    except ValidationError:
        report["status"] = "REJECT"
        report["hard_fail"].append("NEG.REPORT.SCHEMA_INVALID")
        gate_results[GATES.index("report.schema")] = _gate(
            "report.schema", FAIL, ["NEG.REPORT.SCHEMA_INVALID"])
    return report


def policy_unreadable_report(run_dir, source="run"):
    """REJECT report for a run whose policy cannot be established (issue #33).

    ``validate_run`` raises ``PolicyError`` when the policy is missing, unreadable
    or malformed, or when ``run_dir`` cannot be listed (so the presence of a
    ``policy.json`` with waivers cannot be decided). The API keeps raising; the
    CLI turns it into this report so a caller always gets a verdict on disk and
    a previous report at the same path is replaced when that write succeeds
    (see ``main`` for the write-failure case). ``source``: whose policy it was, ``run`` or ``caller``.
    """
    report = {
        "run_id": _run_id(run_dir),
        "created_utc": utc_now(),
        "status": "REJECT",
        "hard_fail": [POLICY_UNREADABLE],
        "soft_fail": [],
        "warnings": [],
        "known_issues": [],
        "metrics": [],
        # No check of the run itself was done, and the report says so.
        "gate_results": [_gate(name, PASS) if name == "report.schema" else _not_run(name) for name in GATES],
    }
    report["gate_results"][GATES.index("policy")] = _gate(
        "policy", FAIL, [POLICY_UNREADABLE], source=source, digest=None)
    try:
        report_schema_validator().validate(report)
    except ValidationError:
        report["hard_fail"].append("NEG.REPORT.SCHEMA_INVALID")
        report["gate_results"][GATES.index("report.schema")] = _gate(
            "report.schema", FAIL, ["NEG.REPORT.SCHEMA_INVALID"])
    return report


def strict_exit_code(status):
    """Exit code of a report status under ``--strict-exit`` (issue #37).

    Fail-closed: a status outside the report schema's enum -- including a
    non-string such as a list -- maps to REJECT instead of raising.
    """
    if not isinstance(status, str):
        return EXIT_REJECT
    return _STRICT_EXIT_BY_STATUS.get(status, EXIT_REJECT)


def _is_link(path):
    """True for a link. ``OSError`` if the entry cannot be looked at: ``islink`` says False then, for a path that is
    too long (PATH_MAX) as for a file, while the system follows the link on a shorter relative path.
    """
    try:
        os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return False
    return os.path.islink(path) or os.path.isjunction(path)


def _inside_run(run_dir, directory):
    """True if ``directory`` (free of links) is the run directory or lies in it, i.e. in a tree its producer wrote.

    Compared by file identity: one directory has several spellings (case, 8.3 names, ``/tmp`` and
    ``/private/tmp``, a caller's link).
    """
    while True:
        try:
            if os.path.samefile(directory, run_dir or "."):
                return True
        except OSError:
            pass  # not created yet
        parent = os.path.dirname(directory)
        if parent == directory:
            return False
        directory = parent


def _final_path(path):
    """``realpath`` for a comparison: without the prefix that Windows puts before the target of a junction."""
    real = os.path.normcase(os.path.realpath(path))
    if real.startswith("\\\\?\\unc\\"):
        return "\\\\" + real[8:]
    return real.removeprefix("\\\\?\\")


def _report_path(run_dir, out):
    """``(path, inside)``: where ``out`` leads, free of links, and whether that entry belongs to the run.

    Walks the path like the operating system does, link by link. The last name is an entry like any other: a link of
    the caller is followed. A link that is stored in the run is not: under the last name it is itself the entry (to
    be replaced), on the way there it is an ``OSError``: its producer would decide where the caller writes (CWE-59).

    ``link/..`` is the parent of the link's target on POSIX. Windows shortens the text before it follows
    any link, so there it is the directory of the link, and a trailing dot of a name is dropped.
    The result is compared with ``realpath``, on Windows the answer of the system for an open handle: a
    path that the two read differently (such as a relative symbolic link behind a junction) is an ``OSError``.
    """
    def split(path):
        drive, root, tail = os.path.splitroot(path)
        return drive + root, tail.replace(os.altsep or os.sep, os.sep).split(os.sep)[::-1]

    if os.path.basename(out) in ("", os.curdir, os.pardir):  # below, `x.json/` would be the file `x.json`
        raise IsADirectoryError(f"names a directory: {out}")
    path, pending = split(os.path.abspath(out) if os.name == "nt" else os.path.join(os.getcwd(), out))
    links = 0
    while pending:
        name = pending.pop()
        if name in ("", os.curdir):
            continue
        if name == os.pardir:
            path = os.path.dirname(path)
            continue
        entry = os.path.join(path, name)
        if not _is_link(entry):
            path = entry
            continue
        if _inside_run(run_dir, path):
            if not pending:
                path = entry
                break
            raise OSError(f"the run directory redirects the report through a link: {entry}")
        links += 1
        if links > 40:
            raise OSError(f"too many links: {out}")
        anchor, names = split(os.readlink(entry))
        if anchor:  # joining "" would end the directory with a separator, and ".." would then stay in it
            path = os.path.join(path, anchor)
        pending += names
    if _final_path(path) != _final_path(out):
        raise OSError(f"cannot tell for certain where this path leads: {out}")
    return path, _inside_run(run_dir, os.path.dirname(path))


def _create_beside(path):
    """Open a new file next to ``path``. Mode ``x`` follows no link and leaves the permissions to the umask."""
    for i in range(100):
        name = f"{path}.{i}.tmp"
        try:
            return name, open(name, "x", encoding="utf-8")
        except FileExistsError:  # a run at the same time, or left over from a killed one
            pass
    raise OSError(f"too many temporary files beside {path}")


def _is_stdout(f):
    """True if the open file is where standard output goes (``/dev/stdout``, or the file or pipe behind it).

    Not decided by the path: macOS gives ``/dev/fd/1`` an identity of its own.
    """
    try:
        there, stdout = os.fstat(f.fileno()), os.fstat(sys.stdout.fileno())
    except (OSError, ValueError, AttributeError):  # no real stream, or none at all
        return False
    return there.st_ino != 0 and os.path.samestat(there, stdout)  # 0: Windows, not a file on a disk


def _write_report(report, run_dir, out):
    """Write the report; raises on failure. ``True`` if it went to standard output, which then holds nothing else.

    The producer of the run chose what lies in the run directory. There the report replaces the
    directory entry in one step, so a link, hard link or named pipe planted under its name is neither
    followed nor opened, also if a link of the caller leads there. Any other path is the caller's choice
    (``/dev/stdout``, a mounted file) and is written as it is.
    """
    target, inside = _report_path(run_dir, out)
    if not inside:
        if os.path.dirname(out):  # "--out report.json" has no directory part
            os.makedirs(os.path.dirname(out), exist_ok=True)
        # Opened once (the reader of a pipe takes a close for the end) and cut only if it is not standard output,
        # where `>>` has something to keep.
        with open(out, "w", encoding="utf-8", opener=lambda name, flags: os.open(name, flags & ~os.O_TRUNC, 0o666)) as f:
            if _is_stdout(f):
                if not kernel_hash.emit(json.dumps(report, indent=2, sort_keys=True)):
                    raise OSError("standard output takes no report")
                return True
            if os.path.isfile(f.fileno()):
                f.truncate()
            json.dump(report, f, indent=2, sort_keys=True)
        return False
    os.makedirs(os.path.dirname(target), exist_ok=True)
    fresh, f = _create_beside(target)
    try:
        with f:
            json.dump(report, f, indent=2, sort_keys=True)
        os.replace(fresh, target)
    except BaseException:
        os.remove(fresh)
        raise
    return False


def _is_an_input(run_dir, out, inputs):
    """True if a report at ``out`` would cost the caller one of ``inputs``: written over, or removed as a stale report.

    Outside the run the file counts, whatever its name is (hard link, link). Inside it an entry is replaced and a file
    behind it stays, so only the entry itself counts: a link that the producer planted must not stop the gate.
    """
    try:
        target, inside = _report_path(run_dir, out)
    except OSError:  # no report can be written or removed there
        return False
    for path in inputs:
        try:
            if _final_path(path) == _final_path(target) if inside else os.path.samefile(path, target):
                if not (inside and _is_link(target)):
                    return True
        except OSError:  # one of them does not exist
            pass
    return False


def _discard_stale_report(run_dir, out):
    """Remove a report left at ``out`` by an earlier run, where the FS allows it.

    Only a regular file can be one; a device or a link outside the run is not ours to delete.
    """
    try:
        target, inside = _report_path(run_dir, out)
        if inside or os.path.isfile(target) and not _is_link(out):
            os.remove(target)
    except OSError:
        pass


def main(argv=None):
    """CLI entry point. Returns the process exit code.

    With ``--contradiction-rules``, no file of the caller may belong to the run: neither the rules nor the
    policy or registry, which could soften a rule or choose its limit.

    0: a report was written (whatever its status). 1: the policy could not be
    established -- a REJECT report with ``NEG.POLICY.UNREADABLE`` was written --
    the caller's registry or rules are unusable, the report itself could not be written, or the validator failed internally
    (e.g. a missing schema file; no report is written). 2: usage error, also if ``--out`` is a file that the call reads.
    When no report is written, a stale report at the output path is removed
    where possible; if it cannot be removed either (read-only or locked file on
    Windows) it stays and only the exit code signals the failure.

    With ``--strict-exit`` the code also carries the verdict (issue #37):
    0 ACCEPT/ACCEPT_WITH_NOTES, 1 REJECT, 2 tool error (policy error, report
    not written, internal failure; same code as an argparse usage error),
    3 REVIEW.
    """
    import traceback

    def complain(text):
        kernel_hash.emit(text, "stderr")  # a message that cannot be delivered does not change the exit code

    ap = ark_cli.ArgumentParser(description="ARK run-gate validator (deterministic).")
    ap.add_argument("--run", required=True)
    ap.add_argument("--out", default=None)
    ap.add_argument(
        "--policy",
        default=None,
        help="Explicit policy file (severity_overrides/known_issues/waivers). "
        "Defaults to <run>/policy.json if present.",
    )
    ap.add_argument(
        "--strict-exit",
        action="store_true",
        help="Exit code carries the verdict: 0 ACCEPT/ACCEPT_WITH_NOTES, 1 REJECT, "
        "2 tool error, 3 REVIEW. Default: 0 whenever a report was written.",
    )
    ap.add_argument(
        "--require-content-hash",
        action="store_true",
        help="REJECT a kernel whose content_hash cannot be verified (scheme other than jcs-sha256). "
        "A wrong jcs-sha256 value is always a REJECT.",
    )
    ap.add_argument(
        "--expect-kernel-set",
        metavar="DIGEST",
        default=None,
        help="REJECT unless the kernels (names and contents) are exactly the set with this digest, "
        "taken from outside the run (TOOLS/kernel_hash.py --set DIR).",
    )
    ap.add_argument(
        "--baseline-registry",
        metavar="FILE",
        default=None,
        help="Check the selected baseline against this list of registered baselines (id, version, content hash), "
        "taken from outside the run.",
    )
    ap.add_argument(
        "--contradiction-rules",
        metavar="FILE",
        default=None,
        help="Evaluate these rules on the metrics the run claims in kernel.metrics.json "
        "(SPECS/CONTRADICTION_RULES_DSL_v1.md). A file of the run is refused, here and for --policy and "
        "--baseline-registry.",
    )
    ap.add_argument(
        "--require-provenance",
        action="store_true",
        help="REJECT unless provenance/prov.json of the run is usable and names exactly the kernels of the run with their recomputed "
        "content hash (SPECS/PROVENANCE_MINIMAL_v1.md).",
    )
    ap.add_argument(
        "--recompute-metrics",
        action="store_true",
        help="Compute ECE, MCE, Brier score and the number of pairs from kernel.predictions.json of the run. Rules judge "
        "these values; REJECT without usable pairs or if the run claims others (SPECS/CALIBRATION_v1.md).",
    )
    ap.add_argument("--require-recomputed-rules", action="store_true",
                    help="Imply --recompute-metrics and require a registered computation for every run metric in every rule.")
    args = ap.parse_args(argv)
    out = args.out or os.path.join(args.run, "reports", "gate_report.json")
    inputs = [args.policy or os.path.join(args.run, "policy.json"), args.baseline_registry, args.contradiction_rules]
    if _is_an_input(args.run, out, [path for path in inputs if path]):
        ap.error(f"--out: is a file that this call reads: {out}")
    if args.expect_kernel_set is not None and not kernel_hash.is_digest(args.expect_kernel_set):
        _discard_stale_report(args.run, out)
        # Also an empty value (an unset CI variable): it must not switch the check off.
        ap.error(f"--expect-kernel-set: not a {kernel_hash.SCHEME}:<64 lowercase hex> digest")
    tool_error = EXIT_TOOL_ERROR if args.strict_exit else 1
    rc = 0
    try:
        try:
            apart = None if args.contradiction_rules is None else args.run
            registry = None if args.baseline_registry is None else load_baseline_registry(args.baseline_registry, apart)
            rules = None if args.contradiction_rules is None else load_contradiction_rules(
                args.contradiction_rules, args.run)
            loaded_policy = load_policy(args.policy, apart) if args.policy is not None else None
            report = validate_run(args.run, policy=loaded_policy,
                                  require_content_hash=args.require_content_hash,
                                  expect_kernel_set=args.expect_kernel_set, baseline_registry=registry,
                                  contradiction_rules=rules, require_provenance=args.require_provenance,
                                  recompute_metrics=args.recompute_metrics,
                                  require_recomputed_rules=args.require_recomputed_rules)
        except PolicyError as exc:
            complain(f"validate_run: policy error -> REJECT: {exc}")
            report = policy_unreadable_report(args.run, "run" if args.policy is None else "caller")
            rc = tool_error
    except (RegistryError, RulesError) as exc:  # the caller's file, not the run: no verdict, and no older one either
        complain(f"validate_run: no report written: {exc}")
        _discard_stale_report(args.run, out)
        return tool_error
    except Exception:  # noqa: BLE001 - a crash is a tool error, never a verdict
        # Without this an uncaught exception exits 1 (= REJECT under
        # --strict-exit) and leaves an older report -- possibly ACCEPT -- in place.
        complain(traceback.format_exc() + "validate_run: internal error, no report written")
        _discard_stale_report(args.run, out)
        return tool_error
    try:
        on_stdout = _write_report(report, args.run, out)
    except Exception as exc:  # noqa: BLE001 - OSError, or a partial dump
        complain(f"validate_run: cannot write report {out}: {exc}")
        _discard_stale_report(args.run, out)
        return tool_error
    if not on_stdout and not kernel_hash.emit(out):
        complain("validate_run: cannot write to stdout")
        return tool_error
    for gate in report["gate_results"]:
        if gate.get("not_verified"):
            what = "metrics not recomputed" if gate["gate"] == "metrics" else "content_hash not verified"
            complain(f"validate_run: {what}: {', '.join(map(ascii, gate['not_verified']))}")
    if args.strict_exit and rc == 0:
        return strict_exit_code(report["status"])
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
