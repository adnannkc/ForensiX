# ForensiX Project State

- **Version:** `10.0.0` (uncommitted v10.0.0 release-candidate changes in working tree)
- **Latest Verified Full Test Run:** `1808` tests passed in `PYTHONPATH=src python3 -m unittest discover -s tests` (`OK`)

---

## 1. Folder Structure

- `src/forensix/` — Core package (`main.py` CLI entry point, domain analyzers, pipeline engine, reporting, notes/custody/manifest modules).
- `tests/` — Unit, CLI, pipeline, hardening, and synthetic integration test suite (`test_*.py`).
- `examples/` — Synthetic multi-domain sample case (`examples/case-synthetic/`, `generate_synthetic_case.py`).
- `docs/` — Version design specs (`V1_REVIEW.md` through `V8_7_ENGINEERING_AUDIT_RECORD.md`, `v9-pipeline.md`) and `docs/examples/case-synthetic/`.
- `evidence/`, `reports/`, `reports-clean/`, `reports-browser/`, `reports-small/`, `forensix-results/` — Evidence placeholder and local report output directories.
- Root metadata & docs: `pyproject.toml`, `README.md`, `CHANGELOG.md`, `SECURITY.md`.

---

## 2. Tech Stack

- **Language / Packaging:** Python (`requires-python >= 3.9` in `pyproject.toml`; CLI uses Python standard library only, `setuptools>=61` build backend, console script `forensix = forensix.main:main`).
- **Offline Data / Parsing:** Python `stdlib` (`argparse`, `hashlib`, `json`, `struct`, `sqlite3` URI read-only mode, `ipaddress`, `re`, `os`, `pathlib`).
- **Reporting:** Standalone static Schema 8.0 JSON/HTML/CSV reports (`advanced_report_builder.py`, `report_reader.py`).
- **Testing:** `pytest` / `unittest` (`PYTHONPATH=src pytest -q`).
- **Optional External Tool:** Volatility 3 integration layer in `volatility_adapter.py` (invoked automatically when `vol`/`volatility3` is on `PATH`, or surfaced as a non-fatal Stage 6 notice if absent).

---

## 3. Completed Features (Through `v10.0.0`)

- **V1 Single-File Evidence Analysis & Hashing (`main.py`, `analyzer.py`, `hasher.py`):** Read-only metadata extraction and streaming MD5, SHA-256, and SHA-512 hashing (CLI + JSON report).
- **V2 Linux Host Triage (`scanner.py`, `identifier.py`, `log_parser.py`, `auth_analyzer.py`, `account_analyzer.py`, `persistence_analyzer.py`, `browser_analyzer.py`):** Recursive read-only scan with symlink-escape guards, yearless BSD syslog year inference (with explicit non-fatal warnings), top-level `auth.log`/`syslog`/`messages` recognition, deduplicated `auth`/`logs` summaries, user/group/shadow/sudo/SSH-key inspection, cron/systemd persistence cataloging, and Firefox/Chromium SQLite history extraction with corrupt-DB/broken-symlink warnings.
- **V3 Unified Timeline & Querying (`timestamp_normalizer.py`, `artifact_adapters.py`, `timeline_reconstruction.py`, `timeline_query.py`, `timeline_cli.py`):** Deduplicated UTC timeline reconstruction including `PersistenceRecord` events (`cron_job_scheduled` / `<mechanism>_configured`), earliest/latest UTC range tracking, `--limit`, and filterable search.
- **V4 Correlation, Rules & Sequences (`correlation_engine.py`, `detection_engine.py`, `initial_rules.py`, `account_rules.py`, `sequence_builder.py`):** Bounded correlation linking (50,000 cap with clear truncation disclosure), rule-based findings including `RULE-4-PERSISTENCE-FOLLOWUP` ranked by severity (`critical`/`high`/`medium`/`low`), and ordered multi-event incident sequences.
- **V5 Network PCAP & PCAP-NG Analysis (`network_pcap_parser.py`, `network_metadata.py`, `network_events.py`, `network_rules.py`):** Classic microsecond/nanosecond PCAP and pure-stdlib PCAP-NG (`0x0A0D0D0A`) parsing plus DNS, HTTP, and TLS metadata extraction and protocol highlights.
- **V6 Memory Artifact Triage (`memory_cli.py`, `memory_process.py`, `memory_module.py`, `memory_network.py`, `memory_rules.py`, `volatility_adapter.py`):** ForensiX JSON and native Volatility 3 `vol -r json` ingestion (`pslist`, `dlllist`, `netscan`, `sockstat`), plus automatic raw memory image handling when Volatility 3 is installed (or non-fatal Stage 6 notice when unavailable).
- **V7 Schema 8.0 Report Ingestion (`report_reader.py`):** Offline read-only report ingestion and verification (HTTP web server dashboard removed in v10.0.0 in favor of `-v` terminal output and standalone HTML/JSON reports).
- **V8 Integrity, Custody & Notes (`manifest_*`, `custody_*`, `notes_*`, `advanced_*`):** Cryptographic manifests, hash-chained custody ledgers verified cleanly by `audit_custody_ledger()` (`VERIFIED` / `Overall Valid: YES`) and displayed inline in `-v`, Schema 8.0 JSON/HTML/CSV reports, and standalone investigator notes.
- **V9/V10 Controlled Pipeline & Default CLI (`pipeline_engine.py`, `pipeline_cli.py`, `case_cli.py`, `case_config.py`, `main.py`):** 12-stage orchestrated execution with recursive folder auto-discovery (`.pcap`/`.cap`/`.pcapng`, ForensiX/Vol3 memory JSON, raw memory images) and single-file `.pcap`/`.pcapng`/memory JSON routing, non-clobber `forensix-results/<timestamp>/` outputs, placeholder-folder guidance (`RC=0`), and 11-section `-v` full view ending with `11. Generated Reports`.

---

## 4. Database & Data Schemas

ForensiX has **no internal RDBMS or ORM**. Data is modeled with frozen Python `@dataclass` structures, persisted as immutable JSON files, and queried read-only from external SQLite files:

| Store / Schema | Format & Version | Key Identifiers & Top-Level Fields |
|---|---|---|
| **External Browser Evidence** (`browser_analyzer.py`) | Read-only SQLite (`?mode=ro`) | **Firefox** (`places.sqlite`): `moz_places`, `moz_historyvisits`<br>**Chromium** (`History`): `urls`, `visits` |
| **Schema 8.0 Advanced Report** (`advanced_report_models.py`) | JSON (`report_schema: "8.0"`) | `report_id` (`REP8-<UUIDv4>`), `created_at`, `forensix_version`, `case_metadata`, `evidence_inventory`, `findings_summary`, `limitations`, `custody_summary`, `details` (`detections`, `severity_counts`, `incident_sequences`, `total_correlations`, `correlations_truncated`, `correlations_skipped`, `total_timeline_events`, `memory_processes`, etc.) |
| **Chain-of-Custody Ledger** (`custody_ledger.py`, `custody_models.py`) | JSON (`schema_version: "8.0"`) | `ledger_id` (`COCLEDGER-<UUIDv4>`), `created_at`, `case_id`, `description`, `total_events`, `terminal_hash`, `ledger_digest`, `events`, `evidentiary_notice` |
| **Integrity Manifest** (`manifest_models.py`) | JSON (`manifest_version: "8.0"`) | `manifest_id` (`MANIFEST-<UUIDv4>`), `created_at`, `forensix_version`, `case_id`, `investigator`, `entry_count`, `entries` (`sha256` / `md5`) |
| **Pipeline Run Manifest** (`pipeline_models.py`) | JSON (`pipeline_manifest.json`) | `run_id` (`RUN-<UUIDv4>`), `forensix_version`, `started_at`, `completed_at`, `total_duration_seconds`, `run_status`, `case_id`, `stages` (12 `StageRecord` items), `generated_files`, `evidence_digests` |
| **Investigator Notes** (`notes_models.py`) | JSON (`schema_version: "1.0"`) | `case_id`, `schema_version`, `notes` (`note_id` `NOTE-<UUIDv4>`, `created_at`, `author`, `target`, `text`) |
| **Memory Artifacts** (`memory_models.py`) | JSON (`schema_version: "1.0.0"`) | `MEMPROC-`, `MEMMOD-`, `MEMNET-` records for processes, modules, sockets (`MemoryEvidenceRecord`, `format`) |
| **Case Config** (`case_config.py`) | JSON (`case.json`) | `case_id`, `evidence_host_dir`, `evidence_pcap_files`, `evidence_mem_files`, `manifest_path`, `custody_ledger_path`, `output_dir`, `report_formats`, `enabled_domains`, `log_year`, `allow_symlinks`, `overwrite`, `fail_fast` |

---

## 5. What Is Still Pending

All V1–V10 real-world hardening items from the pre-release audit (recursive PCAP/PCAP-NG & Volatility 3 JSON/raw auto-discovery, BSD syslog year inference, `PersistenceRecord` Rule-4 timeline wiring, host warning surfacing, inline custody audit verification, single-file SHA-512 output, and removal of the local HTTP dashboard in favor of standalone HTML/JSON reports) are resolved in the working tree. Remaining future/set-aside backlog items:

- **Deferred Optional Enhancements:** External-tool CLI orchestration wrappers, automated file profiling/triage, cross-run baseline diffing, and `analyse` CLI alias.
- **Release Gate:** Awaiting manual user verification before creating any commit or `v10.0.0` tag.

