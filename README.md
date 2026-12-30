# ARK-Core

**Audit & Research Kernel — Core.** Ein globaler Audit-, Provenance-, Validierungs-, Event-, Metrik-,
Contradiction- und Governance-Kernel für **reproduzierbare wissenschaftliche und Engineering-Pipelines**.
Deterministische Python-Tools + JSON-Schemas. Coworker-Research Governance-Stack (Säule 2/4).

**Status:** v1.8.0 (Release-Kandidat, noch nicht getaggt; letzter Release: der höchste Tag `v*`; Release-Notes: `CHANGELOG.md`). Lokal geprüft: `compileall` OK, Freeze-Manifest-Gate (NG-002) in sync, `ruff check .` clean, `pytest` am Stand `ebdb976` 1147 passed, 2 skipped (für den aktuellen Stand gilt der CI-Lauf; verifiziert lokal 2026-12-26, Linux, Python 3.12.3, 3.13.18 und 3.14.6, je eigenes venv; Skips: 0444-Datei bleibt für root schreibbar, Test für Dateisysteme ohne Gross-/Kleinschreibung; hash-verifiziert aus `requirements-ci.txt`, ruff 0.15.18).

## Inhalt
- `SCHEMAS/` — 7 JSON-Schemas (gate_report, prov_min, report_evidence_profile, testvector, baseline_registry, calibration_report, contradiction_rules).
- `SPECS/` — 16 Spezifikationen (Archive-Conformance, Baseline-Policy, Hysteresis-FSM, Provenance-Minimal,
  Contradiction-Rules-DSL, Reporting-Policy, Strict-JSON-Schema-Hardening, …).
- `docs/API.md` — Ein-/Ausgabe-Verträge aller Tools.
- `TOOLS/` — 7 deterministische Python-Werkzeuge: `validate_run`, `provenance_validate`,
  `event_hysteresis`, `severity_mapping`, `root_finding`, `contradiction_rules`, `calibration`;
  plus `freeze_manifest` (Integritäts-Tool, NG-002-Gate), `release_gate` + `ark_semver` (Tag-/SemVer-Gate),
  `kernel_hash` (prüfbarer `content_hash` je Kernel, RFC 8785 + SHA-256),
  `ark_json` (eine JSON-Grammatik, I-JSON/RFC 7493), `ark_time` (eine Zeit-Grammatik, RFC 3339), `ark_number` (exakter Wert einer Zahl), `ark_cli` (ein Parser für alle Aufrufe, kein Schalter doppelt), `release_sbom` (Runtime- + Build-SBOM, ARK-R8-002),
  `release_bundle` (Release-Bundle = attestiertes Software-Subject, Closed-World-Verifier, ARK-R8-001) und
  `version_bump` (Release-Ablauf VERSIONING_POLICY §5 als ein Befehl).
- `requirements-runtime.txt` / `requirements-ci.txt` — Hash-Locks (sha256 je Artefakt), erzeugt aus
  `requirements-*.in`; installiert nur mit `--require-hashes` (Ablauf: `docs/RELEASE_HARDENING.md` §4).
- `TESTVECTORS/` — Testfälle je Werkzeug (baseline, calibration, contradiction, event, exit, kernel_hash, provenance, report, run_events, run_provenance, run_recompute, run_rules, severity).
- `artifacts/FREEZE_MANIFEST_v<VERSION>.json` — SHA-256 je Datei (Integritäts-Anker); Manifeste früherer
  Versionen bleiben als historischer Datensatz liegen.
- `artifacts/RELEASE_BUNDLE_v<VERSION>.sha256` — gepinnter SHA-256 des Release-Bundles
  `ARK-Core_v<VERSION>_freeze.tar` (bytegleich auf Linux/Windows/macOS; `docs/RELEASE_HARDENING.md` §3a).
- `VERSION` — einzige Quelle der Release-Version; Regeln in `SPECS/VERSIONING_POLICY_v1.md`.
- `CHANGELOG.md` — Release-Notes je Version mit §3-Klassifikation und jeder Verdikt-Lockerung.

## Quickstart
```bash
python TOOLS/validate_run.py --help
# Kernel-Hash setzen, dann ein Run-Gate, das geänderte oder nicht prüfbare Kernel ablehnt:
python TOOLS/kernel_hash.py --write RUN/kernels/kernel.*.json
python TOOLS/validate_run.py --run RUN --strict-exit --require-content-hash
# Empfänger, der die erwarteten Kernel aus sicherer Quelle kennt (Ausgabe von: kernel_hash.py --set RUN/kernels):
python TOOLS/validate_run.py --run RUN --strict-exit --expect-kernel-set jcs-sha256:...
# Herkunft des Laufs verlangen: provenance/prov.json nennt genau seine Kernel (SPECS/PROVENANCE_MINIMAL_v1.md).
# Der Erzeuger bekommt die Einträge für den Graphen vom ersten Aufruf:
python TOOLS/kernel_hash.py --entities RUN/kernels
python TOOLS/validate_run.py --run RUN --strict-exit --require-provenance
# Gewählte Baseline gegen eine eigene Liste gültiger Baselines prüfen (SPECS/BASELINE_POLICY_v1.md):
python TOOLS/validate_run.py --run RUN --strict-exit --baseline-registry baselines.json
# Eigene Grenzwerte auf die Metriken anwenden, die der Lauf angibt (SPECS/CONTRADICTION_RULES_DSL_v1.md):
python TOOLS/validate_run.py --run RUN --strict-exit --contradiction-rules rules.json
# Dieselben Grenzwerte auf nachgerechnete statt behauptete Werte anwenden (ECE, MCE, Brier; SPECS/CALIBRATION_v1.md).
# Der Erzeuger legt die Paare in kernel.predictions.json ab und bekommt seine Kennzahlen vom ersten Aufruf:
python TOOLS/calibration.py --bins 10 --strategy quantile RUN/kernels/kernel.predictions.json
python TOOLS/validate_run.py --run RUN --strict-exit --recompute-metrics --contradiction-rules rules.json
# Streng: Regeln auf Metriken, die nicht nachgerechnet werden, sind ein Fehler (schliesst --recompute-metrics ein):
python TOOLS/validate_run.py --run RUN --strict-exit --require-recomputed-rules --contradiction-rules rules.json
# Release-Bundle bauen (nur wenn es dem gepinnten Digest entspricht) und als Konsument prüfen:
python TOOLS/release_bundle.py --out dist
python TOOLS/release_bundle.py --verify "dist/ARK-Core_v$(cat VERSION)_freeze.tar" --extract ./unpacked
```

## Provenance
Quelle + SHA-Dedup-Record: siehe `SOURCES.md`. Herkunft: Coworker-Research Drive
(`ARK-Core_v1.0.5_freeze.zip`, SHA `3f515f30…`, 3 identische Kopien → eine übernommen).

## Lizenz
Apache-2.0. Attribution: Coworker Research / Coworkerz (keine Einzelnamen).
