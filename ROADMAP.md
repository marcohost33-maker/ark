# ARK-Core — Roadmap

> Initial-Draft (2026-06-02), Stand aktualisiert 2026-12-29. Abgeleitet aus dem Freeze-Stand v1.0.5.
> Reihenfolge = Vorschlag, nicht Zusage. Richtung entscheidet Coworker-Research.

## Stand
- **v1.8.0 (Release-Kandidat, nicht getaggt; zuletzt getaggt v1.7.0, 2026-12-29):** 7 JSON-Schemas, 16 Specs,
  7 deterministische Python-Werkzeuge (`validate_run`, `provenance_validate`, `event_hysteresis`,
  `severity_mapping`, `root_finding`, `contradiction_rules`, `calibration`) + Integritäts-/Release-Tools
  (`freeze_manifest`, `release_gate`, `ark_semver`, `ark_json`, `ark_time`, `ark_number`, `ark_cli`, `kernel_hash`, `release_sbom`, `release_bundle`,
  `version_bump`), Testvektoren, `FREEZE_MANIFEST_v1.8.0.json` (SHA-256 je Datei),
  `RELEASE_BUNDLE_v1.8.0.sha256` (gepinnter Digest des Release-Bundles), `CHANGELOG.md`.
- **CI-Gates aktiv (verifiziert 2026-09-28; Zählung lokal 2026-11-18):** `ruff check .` clean · `compileall`
  aller TOOLS/tests · Freeze-Manifest-Gate (NG-002, fail-closed) · `pytest` **1147 passed, 2 skipped** (Stand `ebdb976`, lokal 2026-12-26, Linux, py3.12/3.13/3.14) ·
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
- [x] ARK-R8-001, unabhängige Prüfung (Vero, 2026-12-28, gh 2.92.0, Windows): `gh attestation verify` für `v1.1.0` (Bundle `5d5c4e90…`) und `v1.2.0` (`3ee0d57e…`) mit `--signer-workflow` release.yml, `--source-ref` des Tags und `--deny-self-hosted-runners`: rc 0, je vier weitere Release-Dateien rc 0. Negativproben rc 1: Ref des anderen Tags (die Meldung nennt beide), Workflow `ci.yml` statt `release.yml` (`v1.2.0`, sonst gleicher Aufruf), fremdes Repo (HTTP 404), ein geändertes Byte (HTTP 404; `release_bundle.py --verify` meldet dazu `NEG.ARCHIVE.CHECKSUM_FAIL`). Aufrufe nacheinander, siehe `docs/RELEASE_HARDENING.md` §3a.
- [ ] ARK-R8-001 Rest (**nicht** durch Quellcode erfüllbar): Tag-Schutz. Gemessen 2026-12-29: unveränderliche Releases sind im Repo ausgeschaltet (`immutable-releases`: `enabled: false`), das einzige Ruleset gilt für den Branch `main`, `v1.1.0` und `v1.2.0` sind nicht unveränderlich. Zwei Owner-Einstellungen: unveränderliche Releases einschalten; Tag-Ruleset für `v*` gegen Verschieben und Löschen. Die Attestierung selbst ist geprüft (Punkt darüber, wiederholt 2026-12-29); Ablauf für jedes Release: `docs/RELEASE_HARDENING.md` §3b.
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
- [ ] Python 3.15 in `portability` (Owner-Entscheid über den Pin; gemessen 2026-12-29 am Paketindex): für Linux x86_64, Windows x86_64 und macOS arm64 haben 40 von 41 Pins aus `requirements-ci.txt` ein passendes Wheel mit gelocktem Hash, nur `scipy==1.17.1` hat keines. Kleinste Änderung: `scipy==1.18.1` (erste Version mit 3.15-Wheels, weiterhin auch für 3.12 bis 3.14); ein Probe-Re-Lock ändert in beiden Locks nur diesen Pin. Suite unter 3.15 noch nicht gefahren.
- [ ] Interop #28/#30, PR #29 (Codex-Draft, Kopf `6de772c`, Stand 2026-12-26): die Befunde vom 2026-12-05 am Kopf `d1efbe0` (rotes DoD, laxer JSON-Leser, liegengebliebenes PASS, `integration/**` ausserhalb jedes Netzes) sind dort laut Verlauf bearbeitet, `main` mit #57 ist eingemischt. Offen bleibt der Entscheid über den Release-Umfang (nächster Punkt). Nach jeder Änderung an 1.3.0 braucht der Branch neues Manifest und neuen Pin: `main` und #29 tragen sonst dieselbe Version mit verschiedenem Inhalt.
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
- [x] Die 9 nicht gemeldeten IDs umgesetzt, NEG-IDs für `baseline_type`, `selection_policy`, `created_utc`: Phase 8.

## Phase 8 — Eingang der ChatGPT-Runden R1–R9 am Kern geprüft (1.3.0, 2026-12-26)
Die neun Runden lagen nur lokal vor. Jeder Befund wurde am Stand `cc99af8` nachgestellt, bevor etwas geändert wurde.

| Befund | Am Kern | Ergebnis |
|---|---|---|
| Beispielpipeline: ACCEPT, „vollständiger Graph“ und Exit 0 neben Befunden (R1, R6) | bestätigt | Status und Exitcode über alle Stufen |
| 9 zugeordnete IDs meldet niemand (R2) | bestätigt | alle 9 umgesetzt, Bedingungen in den Specs |
| 3 Pflichtfelder der Baseline ungeprüft (R1) | bestätigt | 3 neue IDs, SOFT_FAIL |
| Ableitungszyklus, Ende vor Beginn, unmögliche Zeiten (R2, R7) | bestätigt | 3 neue IDs; vollständige Prüfung statt Einzelregeln |
| `0.1 + 0.2` gegen `0.3`, Dauer `0.3 - 0.1` (R4) | bestätigt | exakte Dezimalwerte, gegen Ganzzahlrechnung geprüft |
| `2.0` und `2.00000000000000001` haben denselben Hash (R6) | bestätigt, kein Fehler | Grenze in `KERNEL_CONTENT_HASH_v1` benannt |
| Aktivität nutzt, was sie erzeugt | kein Fehler | nach PROV gültig, als Test festgehalten |
| Rolle und Inhalt der Kernel (Steigung als Bool, falscher `kind`, unbekannter Schritt; R8, R9) | trifft zu, aber kein Vertrag verletzt | kein Spec definiert den Payload; siehe unten |
| Offene Felder in `gate_results` (R6) | gewollt | Schliessen wäre MAJOR (`VERSIONING_POLICY_v1` §3) |

- [x] Beim Nachstellen selbst gefunden: Regeln auf `NaN` schwiegen ohne Hinweis; Ganzzahlen über 2^53 galten als gleich; `converged` auch an einer Polstelle; `created_utc` und Zusatzfelder im gebündelten Manifest waren frei; Vergleichslinks im Changelog zeigten auf die falsche Version.
- [x] Unabhängige Gegenprüfung des eigenen Stands vor dem Commit: 10 Befunde, alle behoben. Der schwerste war selbst eingebaut: Ganzzahl gegen Gleitkommazahl exakt verglichen, damit entging derselbe Wert in zwei Schreibweisen einer Regel. Reihenfolgeprüfung, `BOUNDARY_UNSTABLE`-Garantie und Zeitgrammatik hielten je zehntausenden Gegenbeispielen stand.
- [x] Codex-Prüfung von PR #58: 2 Befunde, beide nachgestellt und behoben (`Decimal` wurde vor dem Vergleich gerundet; `--regenerate` liess die Länge `1.0` stehen). Die Suche nach Geschwistern fand den häufigeren Fall: `float32`-Messwerte verloren Fenster, die `main` fand. Jetzt jeder Zahltyp gegen Ganzzahlrechnung geprüft.
- [x] Zweite unabhängige Prüfung: komplexe Zahlen und Zeitdauern mit Einheit (`timedelta64`) gelten weder in Regeln noch in Ereignisfenstern als Zahl; dritte Lockerung im CHANGELOG benannt.
- [x] Ereignisse im Run-Gate, Kalibrierung: Phase 9.

## Phase 9 — Ereignisse im Run-Gate, Kalibrierung (1.4.0, 2026-12-26)
- [x] **Ereignisse im Run-Gate:** Der Plan nennt seine Parameter in `payload.events`, das Gate wertet `kernel.events.json` aus. Alle 8 Ereignis-Vektoren ergeben als Lauf denselben Status (Test). Unbrauchbare Parameter, Einheiten oder Messreihen sind `NEG.EVENT.NOT_EVALUABLE` mit Grund, nie „kein Ereignis“.
- [x] **Einheiten** (Transfer aus R10): Plan und Messreihe nennen dieselbe `t_unit` oder beide keine. Umgerechnet wird nichts.
- [x] **Kalibrierung:** `TOOLS/calibration.py`. Bin-Grenzen in `CALIBRATION_v1` festgelegt (rechts geschlossen wie Guo et al. und scikit-learn; gleiche Prognosen bleiben zusammen wie in R3), Name der Metrik trägt die Bins, `NEG.CALIB.` für Grenzwerte. Gegengerechnet: 20 Einstellungen aus R3 bruchgleich, scikit-learn 1.10.0 bis 1e-15.
- [x] Dazu ohne Bins: Zerlegung des Brier-Scores nach Dimitriadis et al. 2021 und Spiegelhalters z. ECE hängt an der Wahl der Bins; mit einem Bin ist das R3-Beispiel perfekt kalibriert.
- [ ] Bootstrap-Intervalle (in `CALIBRATION_v1` empfohlen): brauchen Zufallszahlen, also nicht in `TOOLS/`. Offen, ob ein Skript ausserhalb des Kerns dazugehört.

| ChatGPT-Runden R10, R11 | Am Kern | Ergebnis |
|---|---|---|
| Abstände ohne Umrechnung der Einheit verglichen (R10) | Kern kannte keine Einheit | `t_unit`, siehe oben |
| Beispielpipeline: Exit 0 bei REJECT, positiver Status neben Provenienz-Befund (R11) | bestätigt an `cc99af8` | behoben mit `7f13c83` (Phase 8) |
| Steigung als Bool, unbestätigter Planschritt (R11) | kein Vertrag verletzt | Payload-Verträge, siehe unten |
| 3D-Geometrie, DDE-/USK-Belege (R10, R11) | ausserhalb des Kerns | nicht übernommen |

- [ ] **Übrige Payload-Verträge je Kernel** (R8/R9/R11): Das Gate liest `root`, `baseline_id`, `baseline_version`, `events` im Plan, `t_grid`, `score`, `t_unit` in den Ereignissen und die Baseline-Felder; alles andere ist frei. Erst Spec (Pflichtfelder je Rolle), dann Prüfung. Verschärfung; Kernel fremder Erzeuger vorher sichten.
- [x] Widerspruchsregeln im Run-Gate: Phase 10.

## Phase 10 — Widerspruchsregeln im Run-Gate (1.5.0, 2026-12-28)
Leitfrage: Wie kann der Erzeuger eines Laufs einer Regel entgehen, die der Empfänger stellt? Vertrag: `SPECS/CONTRADICTION_RULES_DSL_v1.md`, „Rules in the run gate“.
- [x] **Regeln nur vom Empfänger** (`--contradiction-rules`), mit Digest im Report. Eine Regeldatei aus dem Lauf, auch über einen Link, ist ein Werkzeugfehler.
- [x] **Metriken haben einen Ort:** `kernel.metrics.json`, `payload.metric_snapshot`, dieselbe Form wie in der Baseline und vom Kernel-Set-Digest gedeckt. Sie sind Angaben des Erzeugers, nicht nachgerechnet; der Report sagt das (`origin: claimed`, Gate `metrics` bleibt `NOT_EVALUATED`). Verworfen: ein Mitglied in `kernel.events.json` (zwei Rollen in einer Datei, der Name kann bei fremden Erzeugern belegt sein).
- [x] **Weglassen lohnt sich nicht:** Eine nicht auswertbare Regel zählt mit ihrer eigenen Schwere. Mit der Tabelle wäre eine HARD-Regel durch eine fehlende Metrik zu REVIEW geworden.
- [x] **`policy.json` des Laufs wirkt nicht auf Regelbefunde**, nur `--policy` des Empfängers.
- [x] **Grenze aus der Baseline nur mit `--baseline-registry`**, sonst liefert der Erzeuger sie selbst.
- [x] **Angriffsrunde auf den Kandidaten** (2026-12-28), jeder Befund nachgestellt und mit Test behoben:

| Befund | Ergebnis |
|---|---|
| Relativer Link des Aufrufers (`latest -> ../run/reports`) galt als „ausserhalb des Laufs“, auf jedem System; betraf `--contradiction-rules` und, seit 1.3.0, `--out` | Links werden verfolgt wie vom System; Zufallstest mit dem System als Orakel |
| Windows: `Junktion\..\` als Text gekürzt, das Gate folgte erst dem Link; ehrliche Dateien wurden so auch abgelehnt | gleiche Lesart wie Windows; dazu muss `realpath` zustimmen, sonst Werkzeugfehler |
| Schalter zweimal: der erste Wert verfiel still | Aufruffehler, für alle Schalter mit Wert |
| Selbstprüfung der Behebung: Link des Aufrufers auf die *Datei* im Lauf (`latest.json -> run/reports/…`) überschrieb weiter fremde Dateien | der letzte Name wird behandelt wie jeder andere |
| Selbstprüfung: gelegter Link in einem Pfad über `PATH_MAX` galt als Datei | was sich nicht ansehen lässt, ist ein Werkzeugfehler |
| Selbstprüfung: doppelter Schalter in den übrigen Werkzeugen (`release_bundle --verify SCHLECHT --verify GUT` = „ok“) | ein Parser für alle (`ark_cli`), ein Test verbietet den der Standardbibliothek |
| Selbstprüfung: `--out /dev/stdout` zerstörte den Report, Exit 0 | auf stdout steht nur der Report |
| `--policy` und `--baseline-registry` aus dem Lauf wirkten auf Regeln wie die des Empfängers | mit Regeln abgelehnt |
| `kernel.METRICS.json` ohne Regeln ACCEPT | `NEG.KERNEL.NAME_CASE_MISMATCH` |

- [ ] Ohne Regeln nehmen `--policy` und `--baseline-registry` weiter eine Datei aus dem Lauf an; der Report nennt die Policy dann `caller`. Ablehnen wäre eine Verschärfung für bestehende Aufrufer (MINOR), Owner-Entscheid.
- [x] Metriken nachrechnen (Kalibrierung aus den Rohpaaren): Phase 12.

## Phase 11 — Provenienz an den Lauf gebunden (1.6.0, 2026-12-29)
Leitfrage: Beweist ein vollständiger Graph etwas über *diese* Kernel? Bis 1.5.0 nicht: Die Beispielpipeline nahm einen Graphen mit einem beliebigen falschen Kernel-Hash an (`ACCEPT`, „minimal graph is complete“). Vertrag: `SPECS/PROVENANCE_MINIMAL_v1.md`, „Provenance of a run“.
- [x] **`--require-provenance`:** Jeder Kernel muss mit seinem neu berechneten `content_hash` im Graphen stehen, wie bei in-toto und SLSA das Subject über den Digest. Vier NEG-IDs, HARD und nicht herabstufbar.
- [x] **Weglassen lohnt sich nicht:** Fehlende Datei, fehlende Entität und fehlender Hash sind REJECT wie ein falscher Hash. Eine falsche Entität genügt, auch neben einer richtigen.
- [x] **Vollständig in beide Richtungen** (Selbstprüfung am ersten Kandidaten `3c1c9dc`): Ein Kernel, den der Graph nennt und der Lauf nicht hat, stand nur unter `unchecked`. Eine später entfernte Baseline fiel so nicht auf. Jetzt `NEG.PROV.KERNEL_ABSENT`, wie bei einem BagIt-Manifest (RFC 8493, §3).
- [x] **Gegenprüfung durch eine zweite Instanz desselben Modells** (2026-12-29, ohne Kenntnis der Selbstprüfung): Ein Beinahe-Hash (`JCS-SHA256:000…`, 63 Stellen, Leerzeichen) neben einer richtigen Entität ergab `PASS`. Jetzt `KERNEL_HASH_MISMATCH`, dieselbe Regel wie für `content_hash` im Kernel. Dazu: Grössengrenze für den Graphen, drei falsche Angaben im Profil der Beispielpipeline, sechs Testlücken.
- [x] **Der Erzeuger bekommt die Einträge vom Werkzeug** (`kernel_hash.py --entities RUN/kernels`); vorher waren die Hashes von Hand zu übertragen.
- [x] **Der Report sagt, was nicht verglichen wurde** (`unchecked`) und warum ein Graph unbrauchbar ist (`reason`, ohne Pfad und ohne Text des Erzeugers).
- [x] Beispiellauf und Beispielpipeline nutzen es; der Graph des Beispiels nannte bis dahin keinen Kernel.
- [x] Nebenbefunde: Traceback von `validate_prov_min` bei einem Nicht-Graphen; `toms748` lieferte einen NumPy-Skalar.
- [x] Hinweis aus der ChatGPT-Runde R8 (2026-12-28) zum Regelvertrag übernommen: verglichen wird das geöffnete Objekt, nicht der Urheber der Bytes.
- [ ] `--require-provenance` als Default: Verschärfung, erst wenn die Erzeuger solche Graphen schreiben (Owner-Entscheid).
- [ ] Abkürzungen von Schaltern abschalten (`allow_abbrev=False` in `ark_cli`): Mit jedem neuen Schalter kann eine Abkürzung mehrdeutig werden, zuletzt `--require`. Bricht Aufrufer, die abkürzen (Owner-Entscheid).
- [ ] Wer den Graphen geschrieben hat, bleibt offen. Das braucht eine Signatur oder einen Digest von ausserhalb des Laufs (`--expect-kernel-set`).

## Phase 12 — Metriken nachgerechnet (1.7.0, 2026-12-29)
Leitfrage: Worüber urteilt eine Regel des Empfängers? Bis 1.6.0 über die Zahl, die der Erzeuger hinschreibt: Ein ECE von 0,25, als 0,01 angegeben, bestand die Grenze 0,05. Vertrag: `SPECS/CALIBRATION_v1.md`, „Recomputed in the run gate“.
- [x] **`--recompute-metrics`:** ECE, MCE, Brier-Zerlegung und Anzahl der Paare aus `kernel.predictions.json` (`payload.p`, `payload.y`), exakt wie `calibration`. Der Name der Metrik trägt die Bins, deshalb braucht es keine weitere Angabe.
- [x] **Regeln urteilen über den nachgerechneten Wert** (`origin: recomputed`) und fallen nie auf die Angabe zurück. Eine falsche Angabe ist zusätzlich ein eigener Befund.
- [x] **Eigener Namensraum `NEG.RECOMPUTE.*`:** `NEG.METRIC.*` und `NEG.CALIB.*` gehören den Regeln des Empfängers.
- [x] **`METRIC.pairs`:** Ein einziges Paar `p = 1, y = 1` hat ECE 0; mit einer Regel verlangt der Empfänger eine Mindestzahl.
- [x] **Werkzeug für den Erzeuger:** `calibration.py --bins B --strategy S DATEI`.
- [ ] Ob die Paare echt und vollständig sind, zeigt das Gate nicht (weggelassene oder doppelte Paare). Nächste Stufe: Kennungen je Fall und eine Fallliste des Empfängers. Braucht die Sicht eines echten Erzeugers.
- [ ] Weitere Metriken (Trefferquote, Log-Loss): Log-Loss ist nicht exakt rechenbar und bei `p = 0` unendlich; erst Vertrag, dann Code.

## Phase 13 — Befunde aus der Prüfung von #62 (1.8.0, 2026-12-29)
- [x] **Beinahe-Namen:** Eine Regel auf `METRIC.ECE_uniform_10` oder `METRIC.ece` urteilte trotz `--recompute-metrics` über die Angabe des Erzeugers. Solche Namen sind jetzt reserviert, die Regeldatei wird abgelehnt (`SPECS/CALIBRATION_v1.md`, „Reserved names“).
- [x] **NTFS-Strom am Laufordner:** `RUN:name` galt als Datei neben dem Lauf und damit als Datei des Empfängers. Entschieden wird jetzt an der Datei selbst, nicht an ihrem Ordner.
- [x] **Neutrale Namen:** `METRIC.score_3` oder `METRIC.valece` erkennt keine Namensliste. `--require-recomputed-rules` lässt nur Regeln auf nachgerechnete Metriken zu, egal wie die anderen heissen (Vorschlag aus der Gegenprüfung vom 2026-12-30).

## Offen / zu entscheiden
- **`v1.7.0` ist getaggt** (2026-12-29, `eb479b8`), das Bundle attestiert und von aussen geprüft (`docs/RELEASE_HARDENING.md` §3b). 1.3.0 bis 1.6.0 wurden nicht einzeln getaggt und sind darin enthalten. Das GitHub-Release zu `v1.7.0` ist seit 2026-12-30 mit genau den geprüften Dateien veröffentlicht. `v1.2.0` überschreibt schon ohne `--out` eine fremde Datei, wenn der Erzeuger im Lauf `reports/gate_report.json` als Link anlegt (CWE-59, nachgestellt 2026-12-29, behoben ab 1.5.0). Fremde Läufe nicht mit `v1.2.0` prüfen.
- `--require-content-hash` als Default (Owner, Verschärfung): erst wenn die Kernel-Erzeuger `jcs-sha256` schreiben. Bis dahin steht ein nicht prüfbarer Hash im Report und auf stderr.
- VERSIONING_POLICY von PROPOSED auf ACCEPTED (Owner-Entscheid), inkl. Bump-Regel „Lockerung nie PATCH“.
- Phase 2 Schema-Versionen (§4): `schema_version` + `tool{name,version}` im Gate-Report (SARIF-Modell) — bricht Konsumenten mit dem alten Schema (`additionalProperties: false`), braucht Migrationsplan (USK-Adapter).
- `--strict-exit` als Default (#37, Schritt 2): erst wenn alle Aufrufer (CI, USK-Adapter, Skripte) migriert sind; offen, ob REVIEW CI rot färben soll.
- Optional (Owner, Verdikt-Verschärfung = MINOR): Closed-World-Check verlangt ein kanonisch geschriebenes Manifest. Zusatzfelder und Reihenfolge der Einträge sind seit Phase 8 gebunden; es bliebe das Layout und die Reihenfolge der Felder.
- Verhältnis zu den übrigen Governance-Stack-Säulen (Cross-Referenz-Specs).
