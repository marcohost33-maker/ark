# ARK-Core — Roadmap

> Initial-Draft (2026-06-02), Stand aktualisiert 2026-12-22. Abgeleitet aus dem Freeze-Stand v1.0.5.
> Reihenfolge = Vorschlag, nicht Zusage. Richtung entscheidet Coworker-Research.

## Stand
- **v1.3.0 (Release-Kandidat, nicht getaggt; letzter Release v1.2.0, 2026-12-05):** 4 JSON-Schemas, 16 Specs,
  6 deterministische Python-Validatoren (`validate_run`, `provenance_validate`, `event_hysteresis`,
  `severity_mapping`, `root_finding`, `contradiction_rules`) + Integritäts-/Release-Tools
  (`freeze_manifest`, `release_gate`, `ark_semver`, `ark_json`, `kernel_hash`, `release_sbom`, `release_bundle`,
  `version_bump`), Testvektoren, `FREEZE_MANIFEST_v1.3.0.json` (SHA-256 je Datei),
  `RELEASE_BUNDLE_v1.3.0.sha256` (gepinnter Digest des Release-Bundles), `CHANGELOG.md`.
- **CI-Gates aktiv (verifiziert 2026-09-28; Zählung lokal 2026-11-18):** `ruff check .` clean · `compileall`
  aller TOOLS/tests · Freeze-Manifest-Gate (NG-002, fail-closed) · `pytest` **783 passed, 2 skipped** (lokal 2026-12-22, Linux, py3.13) ·
  Release-SBOM-Pfad (`release_sbom.py`, jeder PR) · Release-Bundle gegen Digest-Pin (`release_bundle.py`, jeder PR, alle 4 Plattform-Jobs) ·
  zizmor Workflow-Audit (required) · Dependabot (github-actions, weekly, SHA-Pins).

## Phase 1 — Repo-Init & CI-Härtung
- [x] Initial-Push, CI grün (`ruff F,E9` + `compileall` aller TOOLS/tests). _(verifiziert 2026-06-30)_
- [x] CI erweitern: Schema-Validierung der TESTVECTORS gegen SCHEMAS bei jedem Push. _(PR #20, `tests/test_schema_fixtures.py`)_
- [x] `ruff check .` (DoD) statt nur `F,E9` als CI-Gate; 13 E70x-Befunde in `TOOLS/` behoben. _(Hardening-Welle 2)_
- [x] `pytest`-Smoke je Validator + je 1 Positiv- + 1 Negativ-Behavioral-Testvektor **pro** Tool
  (`tests/test_tool_behaviors.py` + `TESTVECTORS/{provenance,severity,contradiction}/`). _(issue #16)_

## Phase 2 — Provenance & Integrität
- [x] Freeze-Manifest-Check als CI-Gate (Datei-SHA gegen Manifest verifizieren). _(NG-002 enforced, PR #8)_
- [x] Provenance-Minimal-Spec gegen einen echten End-to-End-Pipeline-Lauf geprüft (`examples/minimal_run`). _(issue #17)_
- [x] Explizites Policy-Laden + `format: date-time`-Enforcement in `validate_run.py`. _(issue #18, `docs/POLICY_LOADING.md`)_

## Phase 3 — Konsumierbarkeit
- [x] `examples/` mit lauffähigem Minimal-Pipeline-Run (validate_run → provenance → report). _(issue #17)_
- [x] Release-Härtung: Release-Workflow + SBOM + Attestation-Design + Dependency-Pinning. _(issue #19, `docs/RELEASE_HARDENING.md`)_
- [x] API-Doku der Validatoren (Ein-/Ausgabe-Verträge) in `docs/API.md`. _(Hardening-Welle 2)_

## Phase 2b — Spec-vs-Code-Härtung (Hardening-Welle 2)
- [x] NON_DOWNGRADABLE-IDs gegen **alle** Policy-Hebel gesperrt (Waiver/Known-Issue waren ein Bypass).
- [x] Kaputtes Kernel-JSON -> `NEG.KERNEL.UNREADABLE` (REJECT mit Report statt Absturz), auch bei Int-Ziffernlimit (`ValueError`), Verschachtelung über das Rekursionslimit (`RecursionError`) und nicht listbarem `kernels/`.
- [x] Kernel-Dateinamen exakt (case-sensitiv) gegen die `os.listdir`-Menge statt `os.path.exists`: `kernel.PLAN.json` wurde auf Windows/macOS als vorhandener Plan gezählt, ohne dass die Root-Methode geprüft wurde. Neu `NEG.KERNEL.NAME_CASE_MISMATCH` (HARD); Urteil unabhängig vom Dateisystem.
- [x] Contradiction-DSL: Ganzbaum-Strukturprüfung (kein Crash, kein Short-Circuit-Schlupfloch, JSON-bool ist keine Zahl).
- [x] Provenance: `used`/`wasDerivedFrom` referenzgeprüft in PROV-DM-Richtung; `UNKNOWN_EDGE_TYPE`, `DUPLICATE_ID`, `MISSING_ID`.
- [x] Hysterese: `delta >= 0`, `min_support >= 1`, `min_duration >= 0` erzwungen.
- [x] Root-Methode aus `kernel.plan.json` (`payload.root.METHOD`) statt totem Policy-Pfad: `NEG.ROOT.UNKNOWN_METHOD` ist wieder erreichbar.
- [x] `NEG.KERNEL.*` non-downgradable (Kernel-Integrität = Reproduzierbarkeits-Anker).
- [x] Nicht ladbare Policy / nicht listbares Run-Verzeichnis: CLI schreibt REJECT-Report mit `NEG.POLICY.UNREADABLE` (HARD, non-downgradable), Exit 1, alter Report wird ersetzt. _(#33)_
- [x] `run_id` unabhängig vom Pfad-Trenner am Ende (`run\` auf Windows). _(#34)_
- [x] Opt-in `--strict-exit`: Exitcode trägt das Verdikt (0 ACCEPT/ACCEPT_WITH_NOTES, 1 REJECT, 2 Werkzeugfehler = argparse-Usage-Code, 3 REVIEW); Default unverändert. Vertrag in `SPECS/REPORTING_POLICY_v1.md`, Golden-Vektoren `TESTVECTORS/exit/`. _(#37)_
- [x] Interner Absturz (z. B. fehlendes Schema) = Werkzeugfehler statt Traceback-Exit 1 (unter `--strict-exit` sonst als REJECT gelesen); ein alter Report am Ausgabepfad wird dabei entfernt, damit kein veraltetes ACCEPT liegen bleibt. End-to-End-Test auf echtem Prozess-Exitcode. _(#37)_

## Phase 4 — Versionierung (`SPECS/VERSIONING_POLICY_v1.md`, Status PROPOSED)
- [x] `VERSION` als einzige Quelle; Lockstep-Kopien (14+1 Spec-Header, Manifest-Name + `artifact`, `CITATION.cff`, `AGENTS.md`, README-Status, Beispiel-Provenance) per Gate in jedem PR geprüft (`tests/test_version_consistency.py`).
- [x] Release-Gate: Tag muss `v<VERSION>` sein, Manifest-Pfad aus `VERSION` statt hart kodiert; Gate-Skript mit 7 Szenarien unter `bash` und `bash -eo pipefail` getestet.
- [x] Bump-Ablauf end-to-end in einer Repo-Kopie getestet (1.0.5 -> 1.1.0, Freeze-Gate danach in sync).
- [x] `VERSION` im Freeze-Manifest Pflicht (Coverage-Policy).

## Phase 4b — Release-Pfad (GPT-6 R8, 2026-10-21)
- [x] **Release-Blocker behoben:** `release.yml` rief `cyclonedx-py environment --outfile …` — keine gültige Option (Exit 2); der erste Tag wäre nach den Gates und vor der Attestation gescheitert. Unentdeckt, weil der Schritt nur auf Tags lief. Jetzt `TOOLS/release_sbom.py`, in jedem PR von `ci.yml` ausgeführt.
- [x] ARK-R8-002: Runtime-SBOM (`sbom.runtime.cdx.json`) aus sauberer venv nur mit `requirements-runtime.txt`, exakt gegen die Pins geprüft (fail-closed); Build-SBOM separat benannt. Test: jeder Drittanbieter-Import in `TOOLS/` ist gepinnt, CI testet unter genau den attestierten Versionen.
- [x] ARK-R8-003: Tag-Job führt `ruff` + `compileall` wie `ci.yml` (#41 übernommen); struktureller Test verlangt jedes `ci.yml`-Gate auch im Tag-Job.
- [x] Hash-Locks (OpenSSF Scorecard *Pinned-Dependencies*): `requirements-*.in` → `uv pip compile --generate-hashes`; jede Installation mit `--require-hashes --only-binary=:all:`, kein ungepinntes `pip --upgrade` mehr.
- [x] Determinismus: `validate_run` FormatChecker closed-world (`formats=()` + `date-time`) — vorher hing die Menge geprüfter Schema-Formate an installierten Zusatzpaketen (8 bei Konsumenten, 20 in CI).
- [x] Python-Floor-Drift (Doku ≥3.10/≥3.11 vs. CI 3.12) behoben und per Test an die Workflows gebunden.
- [x] ARK-R8-009: CI-Job `portability` (Windows + macOS mit Python 3.12, Ubuntu mit 3.13 und, seit 2026-12-05, 3.14): hash-gelockte Installation, Freeze-Gate (byte-identischer Checkout je OS), volle Testsuite. Pflicht-Check `gate` unverändert.
- [x] ARK-R8-001 (Quellstand, 2026-11-18): Software-Subjekt im Release. `TOOLS/release_bundle.py` baut `ARK-Core_v<VERSION>_freeze.tar` — exakt die Manifest-Dateien + Manifest, eine kanonische unkomprimierte ustar-Kodierung (keine Uhr, keine Umgebungsvariable, kein zlib), bytegleich auf Linux/Windows/macOS. Digest im Repo gepinnt (`artifacts/RELEASE_BUNDLE_v<VERSION>.sha256`); `ci.yml` und `release.yml` verweigern einen abweichenden Build; `release.yml` attestiert das Bundle als Subject. Vertrag: `SPECS/ARCHIVE_CONFORMANCE_v1.md`.
- [x] ARK-R8-004: Closed-World-Prüfung des ausgelieferten Bundles, getrennt von der bewusst selektiven Freeze-Policy: `release_bundle.py --verify` (eigener strikter Parser, kein `tarfile` auf fremden Bytes; Re-Encoding muss die Eingabe bytegenau ergeben). Negativmatrix in `tests/test_release_bundle.py` (Links, fremde/fehlende Dateien, Metadaten, Pfade, Casing, Anhänge, jede geprüfte Ein-Byte-Änderung); Konsumenten-Probe: prüfen → entpacken → entpackte Tools laufen → Rebuild bytegleich.
- [x] Falsifikation R8-004 am Kopf `ff29b7a` (2026-11-20): ein Bundle-Manifest mit doppeltem JSON-Key (zweites `files`/`artifact`) wurde akzeptiert — Python liest den letzten Wert, andere Parser den ersten (Parser-Differenzial im Closed-World-Verifier). Jetzt I-JSON (RFC 7493) im Bundle-Verifier, im Build und im Freeze-Gate: Duplikat-Keys und `NaN`/`Infinity` -> `NEG.ARCHIVE.MANIFEST_MISMATCH`; Freeze-Gate verweigert auch ein Nicht-Objekt (vorher `AttributeError`). Member-Pfade: `COM0`/`LPT0` reserviert (OneDrive/SharePoint). 11 neue Tests, alle am alten Kopf rot. Verschärfung = MINOR (deckt sich mit dem fälligen 1.1.0).
- [x] Selbstkritik #45 (2026-11-20): Duplikat-Keys galten nur für das Manifest; `validate_run` (Kernel/Policy), `release_gate`, `release_sbom` lasen weiter lax, und RFC 7493 verbietet zusätzlich Surrogate/Nicht-Zeichen (auch escaped). Jetzt **eine** JSON-Grammatik `TOOLS/ark_json.py` (I-JSON, stdlib, Muster `ark_semver`) für alle Entscheidungspfade; Struktur-Test verbietet `json.load(s)` sonst in `TOOLS/`. Abbildung auf bestehende IDs (`NEG.KERNEL.UNREADABLE`, `NEG.POLICY.UNREADABLE`, `NEG.ARCHIVE.MANIFEST_MISMATCH`), keine neue NEG-ID. 32 Tests, 9/9 Mutanten erkannt. Vertrag: `SPECS/STRICT_JSON_SCHEMA_HARDENING_v1.md` „Input grammar“.
- [ ] ARK-R8-001 Rest (**nicht** durch Quellcode erfüllbar): erster echter Tag-Lauf mit Attestation und unabhängigem `gh attestation verify` inkl. Negativprobe (falsches Repo/Ref, verändertes Byte); Attestation-Speicher für das private Repo; geschützte Tags/Ruleset. Owner-/Vero-Schritte, Ablauf in `docs/RELEASE_HARDENING.md` §3a.
- [ ] Wheel/sdist auf einem Index: weiterhin Owner-Entscheid (braucht importierbaren Paketnamen/Layout = Public-Surface-Entscheid; wäre zusätzliches Subject, kein Ersatz).
- [ ] ARK-R8-005 echter Consumer-Receipt DDE→ARK→USK — Owner-Entscheid / Cross-Repo.

## Phase 5 — Release 1.1.0 vorbereitet (2026-11-20)
- [x] Öffentliche Oberfläche seit Origin `b746b6d` **gemessen** statt erinnert: 11 NEG-IDs neu, keine entfernt/umbenannt; CLI-Flags nur ergänzt (`--policy`, `--strict-exit`); Schemas unverändert; Default-Exitvertrag unverändert (Exit 2 nur unter Opt-in) -> MINOR. Lockerungen gezielt gesucht: Closed-World-FormatChecker ist keine (Schemas nutzen nur `date-time`), Provenance ist reine Verschärfung (Origin ignorierte unbekannte Kanten/fehlende IDs); einzige Lockerung #34.
- [x] `CHANGELOG.md` (Keep a Changelog 1.1.0) mit §3-Klassifikation, `verdict-loosening` benannt; Basis-Eintrag 1.0.5 (Origin, nie getaggt). Lockstep-Pflicht + Freeze-Coverage.
- [x] `TOOLS/version_bump.py`: §5 als ein Befehl (alles-oder-nichts-Vorbedingungen: SemVer-Präzedenz nach semver.org §11, keine Drift vorher, Changelog-Abschnitt vorhanden, kein Manifest/Pin für NEW), Freeze/Pin als frische Prozesse (`freeze_manifest` liest seinen Pfad beim Import). Lockstep-Regeln nur noch dort, Test importiert sie.
- [x] Prozesslücken geschlossen: E2E-Bump-Test ließ Bundle-Pin aus (Bundle-Bau wäre nach Bump gescheitert); `tests/test_freeze_manifest.py` hatte `FREEZE_MANIFEST_v1.0.5.json` fest codiert (hätte nach Bump das alte Manifest geprüft, ein Test wäre aus falschem Grund grün geblieben); README/Coverage-Doku versionsneutral. E2E-Test läuft jetzt Bump → Freeze-Gate → Bundle-Bau gegen neuen Pin → Closed-World-Verify → Release-Gate `v<NEW>` → versionsgebundene Tests.
- [x] Bump 1.0.5 -> 1.1.0 mit dem Werkzeug selbst durchgeführt (Dogfooding).

## Phase 5b — Release 1.2.0 vorbereitet (2026-12-03)
- [x] #49: SemVer-Build-Metadaten im eigenen Manifest-Pfad (Codex P2 an #44) = die eine Verdikt-Lockerung von 1.2.0.
- [x] #50: NR-ARK-R5-001, Rollback löscht keinen neuen Pfad unbekannter Herkunft mehr; VERSIONING_POLICY §5 Schritt 5 (getaggte Version geschlossen).
- [x] #51 + #52: neue Pfade exklusiv angelegt; Rollback behält fremd geänderte Pfade (GPT-6.2 R2, NR-R2-ARK-01/02); Lockstep-Zeilen je ganzem Versions-Token umgeschrieben (#51 allein liess `AGENTS.md` nach einem Bump auf das alte Manifest zeigen, nachgestellt 1.2.0 -> 1.3.0); `version_drift` verweigert einen veralteten Manifestpfad in `AGENTS.md`/`README.md`; Re-Freeze ohne Inhaltsänderung bytegleich (kein Pin-Wechsel ohne Grund). Je Befund Test rot-vorher/grün-nachher.
- [x] Bundle-Einzelbyte-Test überbehauptete: eine Änderung im `created_utc`-Mitglied des gebündelten Manifests besteht den Closed-World-Check (spec-konform, Claim ceiling); exhaustive Probe belegt, dass nur dieses Mitglied (Name und Wert) betroffen ist. Test gegen Digest verschärft, Grenze als Tests und in `SPECS/ARCHIVE_CONFORMANCE_v1.md` benannt; Verifier unverändert.

## Phase 6 — Vorwärtskompatibilität und Interop-Eingang (2026-12-05)
- [x] Python 3.14 (CPython im Bugfix-Support) gemessen statt angenommen: hash-gelockte Installation aus dem unveränderten `requirements-ci.txt`, `pytest -W error::DeprecationWarning` **546 passed, 1 skipped**, Release-Bundle bytegleich zum Pin `3ee0d57e…` (lokal 2026-12-05, Linux, 3.14.6). Als vierter `portability`-Job in `ci.yml`. Keine eingefrorene Datei geändert, Manifest und Bundle-Pin des Kandidaten 1.2.0 unverändert. Python 3.15 nicht gemessen (lokal nur Beta verfügbar; `--only-binary` braucht Wheels der gepinnten Versionen).
- [ ] Interop #28/#30, PR #29 (Codex-Draft, Kopf `d1efbe0`, Stand 2026-10-15): auf `main` `5025266` gemergt nachgemessen 2026-12-05, **nicht merge-reif**. Befunde (Zeugen in der 007acc2-Antwort vom 2026-12-05):
  - DoD rot: `tests/test_release_sbom.py::test_every_workflow_pip_install_requires_hashes` scheitert am neuen Workflow (`pip install pytest==9.1.1 ruff==0.14.0`, ohne Hashes, andere Versionen als der Lock); Action-Pins älter als `main`.
  - Parser-Differenzial (Klasse #45): `normalize.py`, `normalize_v1_1.py`, `trusted_gate_pin.py` lesen Bundle und Identity-Policy mit `json.loads`; ein Bundle bzw. eine Policy mit doppeltem Schlüssel ergibt denselben `output_digest` und Exit 0. Nur der Pin läuft durch eine eigene strikte Grammatik (zweite Grammatik neben `TOOLS/ark_json.py`).
  - Veraltetes PASS bleibt liegen: unlesbare Eingabe (kaputtes JSON Exit 66, Nicht-UTF-8 und tiefe Verschachtelung Traceback Exit 1) lässt einen früheren akzeptierenden `--out` unangetastet; ersetzt wird er nur bei `TrustedPinError` (in `validate_run` seit #37 behoben).
  - Ausserhalb jedes Netzes: `integration/**` steht weder in der Freeze-Coverage-Policy noch im Release-Bundle noch im Struktur-Test der JSON-Grammatik (alle drei sind auf `TOOLS/` bzw. feste Globs begrenzt).
- [ ] Folge für `main`, sobald Entscheidungscode ausserhalb `TOOLS/` einzieht (Owner-Entscheid über den Release-Umfang; ändert eingefrorene Dateien): Struktur-Test der JSON-Grammatik auf jede Nicht-Test-`.py` im Repo ausweiten; Freeze-Coverage um die neue Dateiklasse ergänzen oder den Ordner ausdrücklich als nicht ausgeliefert ausweisen.

## Phase 7 — Kein PASS ohne Prüfung (1.3.0, 2026-12-22)
Leitfrage: Wo meldet ARK Sicherheit, die niemand geprüft hat? Drei Fehlerklassen, je am eigenen Code gesucht.
- [x] **`content_hash` war nur Zierde:** geänderter Payload unter altem Hash oder unter `"x"` -> ACCEPT, Exit 0; keiner der fünf Beispiel-Hashes passte zu seiner Datei. Jetzt definiertes, nachrechenbares Verfahren (`SPECS/KERNEL_CONTENT_HASH_v1.md`, RFC 8785 + SHA-256), falsche Angabe immer REJECT, unbekanntes Verfahren benannt und mit `--require-content-hash` REJECT. Kanonisierung gegen zwei fremde Implementierungen geprüft (Node.js: 1,5 Mio. Zahlen; `rfc8785`: 120 000 Dokumente; 6 Referenzdateien des JCS-Projekts): 0 Abweichungen.
- [x] **ACCEPT sagte nicht, was geprüft wurde:** `gate_results` war immer `[]`. Jetzt je Katalogschritt PASS/FAIL/NOT_VERIFIED/NOT_APPLICABLE/NOT_EVALUATED; leerer Input ist nie PASS.
- [x] **Befunde, die nie feuern können:** jede NEG-ID des Run-Gates hat einen auslösenden Test; 9 zugeordnete, aber von keinem Werkzeug gemeldete IDs stehen in `SPECS/NEG_SEVERITY_MAPPING_v1.md`, Test hält die Liste aktuell.
- [x] `date-time` ist RFC 3339 statt „was die Python-Version gerade parst“.
- [x] „Kein Zufall, kein ML in `TOOLS/`“ ist ein Test (geschlossene Importliste) statt nur eine Regel.
- [x] **Selbstangriff auf den eigenen Stand** (gleicher Tag): Rollentausch zweier Kernel, zusätzlicher Kernel und neu gehashter Payload gingen trotz gültiger Hashes durch. Jetzt Set-Digest über Namen und Hashes, vom Aufrufer mit `--expect-kernel-set` fixierbar.
- [x] `NEG.BASELINE.NOT_FOUND`, `INCOMPATIBLE_VERSION`, `INVALID_SCOPE`, `INVALID_METRIC_SNAPSHOT` werden gemeldet, sobald der Plan eine Baseline wählt. Damit sind REVIEW und ACCEPT_WITH_NOTES erstmals erreichbar.
- [x] Zahlenkodierung gegen die veröffentlichte Prüfsumme der ES6-Testdatei des JCS-Projekts: 10 Mio. Zeilen gleich (lokal 2026-12-22), die ersten 10 000 dauerhaft im Test.
- [x] **Fremdes Laufverzeichnis** (Selbstprüfung nach dem Merge von #55): Link oder Named Pipe im Lauf konnte den Report umlenken oder das Gate endlos warten lassen; `--out` auf ein Gerät löschte es nach einem Schreibfehler. Pfade werden jetzt nach Identität geprüft, nicht nach Schreibweise.
- [x] **Urteil hing vom Interpreter ab:** 20 000 Ebenen JSON waren auf Python 3.14 ACCEPT, auf 3.12/3.13 REJECT oder Absturz. Feste Grenzen in `ark_json` (512 Ebenen, 640 Ziffern).
- [x] Der Report nennt die angewandte Policy, ihre Herkunft und ihren Digest (Gate `policy`).
- [ ] Nächster Schritt: die 9 nicht gemeldeten IDs umsetzen oder streichen (Streichen = MAJOR). Für `baseline_type`, `selection_policy` und `created_utc` fehlt noch eine NEG-ID (Spec-Entscheid).

## Offen / zu entscheiden
- **Release 1.3.0 freigeben** (Owner): Tag `v1.3.0` auf `main` (#55 ist gemergt). `v1.2.0` ist seit 2026-12-05 getaggt (`39d752b`) und geschlossen.
- `--require-content-hash` als Default (Owner, Verschärfung): erst wenn die Kernel-Erzeuger `jcs-sha256` schreiben. Bis dahin steht ein nicht prüfbarer Hash im Report und auf stderr.
- Unabhängiges `gh attestation verify` für `v1.1.0`/`v1.2.0` inkl. Negativprobe (falsches Ref, verändertes Byte): braucht einen Rechner mit Sigstore-Zugang (in der Cloud-Umgebung gesperrt), Ablauf `docs/RELEASE_HARDENING.md` §3a.
- VERSIONING_POLICY von PROPOSED auf ACCEPTED (Owner-Entscheid), inkl. Bump-Regel „Lockerung nie PATCH“.
- Phase 2 Schema-Versionen (§4): `schema_version` + `tool{name,version}` im Gate-Report (SARIF-Modell) — bricht Konsumenten mit dem alten Schema (`additionalProperties: false`), braucht Migrationsplan (USK-Adapter).
- `--strict-exit` als Default (#37, Schritt 2): erst wenn alle Aufrufer (CI, USK-Adapter, Skripte) migriert sind; offen, ob REVIEW CI rot färben soll.
- Optional (Owner, Verdikt-Verschärfung = MINOR): Closed-World-Check verlangt ein kanonisch geschriebenes Manifest (bindet Layout, Reihenfolge, Zusatzschlüssel; der Wert von `created_utc` bliebe ungebunden, Authentizität weiter nur über Digest/Attestierung).
- Verhältnis zu den übrigen Governance-Stack-Säulen (Cross-Referenz-Specs).
