# Changelog

All notable changes to this project will be documented in this file.

## [10.0.0]

- Recursive folder auto-discovery (`forensix <folder>`): automatically discovers nested `.pcap`, `.cap`, and `.pcapng` captures, ForensiX and Volatility 3 JSON memory exports, and raw memory images (invoking `VolatilityAdapter` when Volatility 3 is installed, or surfacing a non-fatal notice in Stage 6 when unavailable), strictly read-only with symlink-escape guards.
- Real-world network & memory formats: pure-stdlib PCAP-NG (`0x0A0D0D0A`) parser with microsecond/nanosecond resolution (`network_pcap_parser.py`) and native Volatility 3 `vol -r json` support (`memory_cli.py`).
- Host & log hardening: yearless BSD syslog year inference with explicit inferred-year warning (`triage_orchestrator.py`), top-level `auth.log`/`syslog`/`messages` recognition (`identifier.py`), deduplicated `auth`/`logs` host summaries (`pipeline_engine.py`), `PersistenceRecord` timeline adaptation enabling `RULE-4-PERSISTENCE-FOLLOWUP` (`artifact_adapters.py`), and non-fatal warnings for corrupt browser SQLite databases and broken symlinks.
- Chain-of-custody & V1 polish: pipeline custody ledgers (`REP8-*`/`MANIFEST-*`) pass `forensix custody audit -l` cleanly (`custody_transfer.py`) and display inline `Custody Audit` verification in `-v`; single-file V1 CLI now displays `SHA-512` alongside `MD5` and `SHA-256`.
- Streamlined reporting & CLI output: removed the local HTTP dashboard server (`forensix dashboard` / `127.0.0.1:8080`, `dashboard_cli.py`, `dashboard_service.py`, `dashboard_ui.py`, and `src/forensix/ui/`) in favor of standalone static HTML/JSON reports, DNS/HTTP/TLS highlights and timeline UTC range in `-v`, clean Section 11 (`Generated Reports`), and placeholder-folder guidance when running on an empty `./evidence/` directory (`RC=0`).

## 9.6.0

- "forensix <folder>" is the default command. It runs the full analysis and prints one plain summary.
- "forensix <folder> -v" shows the full results view, in 11 ordered sections.
- The summary shows the dashboard command as an optional browser view. Nothing opens automatically.
- "forensix --help" explains which commands run separately and why.
- Each run writes to a new timestamped folder under forensix-results/, so it never overwrites or fails on existing output.
- Evidence paths in the summary are shown relative to the evidence folder.
- Timeline search has a --limit option.

## 9.5.0

- Memory process command lines are captured, and commands that open a shell or connect out are flagged as high severity.
- Terminal findings (--show-findings) are listed highest severity first, with a count per severity and the file and line for each finding.
- Incident sequences group linked events into one ordered story. A sequence needs at least one identity or cross-domain link (same user, same session, login to privilege, or host to network).
- The folder shortcut (forensix <folder>) does not read case.json. Use forensix case --config <file> for the full setup.

## 9.4.0

- Each detection rule has a severity: critical, high, medium, or low.
- Findings in the report and dashboard are listed highest severity first, with counts per severity.
- Severity is shown for each finding, and older reports without a severity still load.

## 9.3.0

- New user accounts, password changes, and SSH key changes are detected from log lines.
- SSH key findings say "modified" only when the log shows a change, and "referenced" otherwise.
- Each finding shows its source file and line number in the report and dashboard.
- Log-based detection rules are in src/forensix/account_rules.py.

## 9.2.0

- Browser history (Firefox and Chromium) is now analyzed in the case pipeline.
- Browser discovery is strict: only real profile paths for Linux, Windows, and macOS are matched.
- Correlation is much faster, with time windows and a per-run cap of 50,000 links. The report and dashboard state when the cap is reached.
- Dashboard labels are clearer: separate counts for artifacts and timeline events, a "Cases" heading, and one consistent cap message.
- Running `forensix <evidence-folder>` runs a full case with default settings.
- Output folders (`reports/`, `reports-clean/`, `reports-small/`, `reports-browser/`) are ignored by git.

## 9.1.0 — 2026-11-09

- Fixed: authentication and log timeline events use evidence-relative source_path (no analyst home directory in output).
- Changed: timeline --source-path expects evidence-relative paths; absolute-path filters return no results.
- Changed: SAME_PATH correlation can now link authentication and filesystem events that share a relative path. Sample count unchanged (152); may differ on other evidence.
- Timeline now keeps one event per source log line. Sample detections change from 7 to 5: the sudo rule previously counted the same login and command three times.
- `3c9b26d` feat: add SHA-512 to the hashing module
- `b0d7a97` docs: document forensix case and --show-findings in README
- `a9ce242` feat: add --show-findings terminal output for run and case
- `e05e317` feat: dashboard reads Schema 8.0 reports and adds forensix case command
- `b3e97a6` docs: rewrite README for V1 to V9 in plain language
- `e755823` docs: replace outdated development roadmap

## v9.0.0 (2026-10-21)

- `74ed0e3` docs: regenerate V9 sample outputs under version 9.0.0

## v8.0.0 (2026-10-21)

- `9f35484` Release ForensiX v8.0.0

## v7.0.0 (2026-10-19)

- `c7f59fa` feat: add V7 forensic dashboard

## v5.0.0 (2026-10-12)

- `f8896f8` release: ForensiX v5.0.0
- Note: V6 has no separate tag and is commit `5e327da` (feat: add memory forensics pipeline V6.1-V6.8).

## v4.0.0 (2026-10-04)

- `0f98da9` release: ForensiX v4.0.0

## v3.0.0 (2026-10-02)

- `78aa76d` Release ForensiX V3 Timeline Reconstruction

## v2.0.1 (2026-10-01)

- `d31f930` Release ForensiX v2.0.1

## v2.0.0 (2026-09-30)

- `c346f12` Release ForensiX V2.0.0

## v1.0.0 (2026-09-30)

- `89d5750` Clean up generated package metadata
