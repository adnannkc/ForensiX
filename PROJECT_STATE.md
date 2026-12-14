# ForensiX Project State

- **Version:** `9.6.0` (base tag `v9.6.0`, plus commit `06b4f56`)
- **Latest Verified Full Test Run:** `1930` tests passed in `PYTHONPATH=src python3 -m unittest discover -s tests` (and `1930 passed, 302 subtests passed` in `PYTHONPATH=src pytest -q`)

---

## 1. Folder Structure

- `src/forensix/` — Core package (`main.py` CLI entry point, domain analyzers, pipeline engine, reporting, dashboard, notes/custody/manifest modules):
  - `src/forensix/ui/` — Static loopback dashboard assets (`index.html`, `dashboard.js`, `dashboard.css`).
- `tests/` — Unit, CLI, pipeline, hardening, and synthetic integration test suite (`test_*.py`).
- `examples/` — Synthetic multi-domain sample case (`examples/case-synthetic/`, `generate_synthetic_case.py`).
- `docs/` — Version design specs (`V1_REVIEW.md` through `V8_7_ENGINEERING_AUDIT_RECORD.md`, `v9-pipeline.md`) and `docs/examples/case-synthetic/`.
- `evidence/`, `reports/`, `reports-clean/`, `reports-browser/`, `reports-small/`, `forensix-results/` — Evidence placeholder and local report output directories.
- Root metadata & docs: `pyproject.toml`, `README.md`, `CHANGELOG.md`, `SECURITY.md`.

---

## 2. Tech Stack

- **Language / Packaging:** Python (`requires-python >= 3.9` in `pyproject.toml`; CLI uses Python standard library only, `setuptools>=61` build backend, console script `forensix = forensix.main:main`).
- **Offline Data / Parsing:** Python `stdlib` (`argparse`, `hashlib`, `json`, `struct`, `sqlite3` URI read-only mode, `ipaddress`, `re`, `os`, `pathlib`).
- **Web Dashboard:** Loopback-only (`127.0.0.1` / `localhost`) read-only `http.server` API (`dashboard_service.py`) serving static HTML/CSS/JS (`src/forensix/ui/`).
- **Testing:** `pytest` / `unittest` (`PYTHONPATH=src pytest -q`).
- **Optional External Tool (Library Adapter Only):** Volatility 3 integration layer in `volatility_adapter.py` (not yet wired into CLI raw-image execution).

---

## 3. Completed Features (Through `v9.6.0`)

- **V1 Single-File Evidence Analysis & Hashing (`main.py`, `analyzer.py`, `hasher.py`):** Read-only metadata extraction and streaming MD5 / SHA-256 (plus library-level SHA-512) hashing.
- **V2 Linux Host Triage (`scanner.py`, `identifier.py`, `log_parser.py`, `auth_analyzer.py`, `account_analyzer.py`, `persistence_analyzer.py`, `browser_analyzer.py`):** Recursive read-only scan with symlink-escape guards, syslog/auth log parsing, user/group/shadow/sudo/SSH-key inspection, cron/systemd persistence cataloging, and Firefox/Chromium SQLite history extraction.
- **V3 Unified Timeline & Querying (`timestamp_normalizer.py`, `artifact_adapters.py`, `timeline_reconstruction.py`, `timeline_query.py`, `timeline_cli.py`):** Deduplicated UTC timeline reconstruction with `--limit` and filterable search.
- **V4 Correlation, Rules & Sequences (`correlation_engine.py`, `detection_engine.py`, `initial_rules.py`, `account_rules.py`, `sequence_builder.py`):** Bounded correlation linking (50,000 cap with truncation tracking), rule-based findings ranked by severity (`critical`/`high`/`medium`/`low`), and ordered multi-event incident sequences.
- **V5 Network PCAP Analysis (`network_pcap_parser.py`, `network_metadata.py`, `network_events.py`, `network_rules.py`):** Classic microsecond/nanosecond PCAP parsing plus DNS, HTTP, and TLS metadata extraction.
- **V6 Memory Artifact Triage (`memory_cli.py`, `memory_process.py`, `memory_module.py`, `memory_network.py`, `memory_rules.py`):** Pre-extracted JSON process (including command lines), module, and socket analysis plus `volatility_adapter.py`.
- **V7 Local Dashboard (`dashboard_cli.py`, `dashboard_service.py`, `src/forensix/ui/`):** Offline loopback-only web viewer with cross-domain pivoting and path sanitization.
- **V8 Integrity, Custody & Notes (`manifest_*`, `custody_*`, `notes_*`, `advanced_*`):** Cryptographic manifests, hash-chained custody ledgers, Schema 8.0 JSON/HTML/CSV reports, and standalone investigator notes.
- **V9 Controlled Pipeline & Default CLI (`pipeline_engine.py`, `pipeline_cli.py`, `case_cli.py`, `case_config.py`, `main.py`):** 12-stage orchestrated execution (`forensix <folder-or-case.json>`), non-clobber `forensix-results/<timestamp>/` outputs, plain-language summary, 11-section `-v` full view, and updated `--help` / `README.md`.
- **Post-`9.6.0` Folder PCAP & Summary Improvements (`06b4f56`, `src/forensix/main.py`, `src/forensix/pipeline_cli.py`, `tests/test_default_command.py`):** Automatic folder `.pcap`/classic-PCAP discovery when `case.json` is absent, unreadable-capture notices in both default and `-v` summaries, and clearer truncated correlation wording (`"Found 50,000 links (the list was capped, so some were not shown)."`).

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

### Open Functional Gaps & Bugs Identified in Audit
1. **Folder & single-file routing gaps:** `forensix <folder>` (without `case.json`) still ignores `memory_artifacts.json`, and `forensix <file.pcap>` / `forensix <mem.json>` fall back to V1 binary hash mode instead of network/memory analysis.
2. **Real-world log/artifact gaps:**
   - Yearless BSD syslog (`Oct 21 ...`) without `--log-year` drops timestamps to `No time recorded` with no user warning, missing SSH/sudo detections; top-level `auth.log` is not parsed.
   - `PersistenceRecord` (`etc/crontab`, systemd) is cataloged in Host Analysis but excluded from timeline adaptation (`artifact_adapters.py`), so `RULE-4-PERSISTENCE-FOLLOWUP` never triggers.
   - `HostArtifact` double-counts `auth.log` lines under both `auth` and `logs`.
   - Corrupt browser SQLite DBs and broken symlinks fail silently (`RC=0`, no warning).
3. **Custody audit mismatch:** `forensix custody audit -l` reports `INCOMPLETE_HISTORY` (`RC=2`) on ledgers produced by the pipeline itself (`REP8-*` missing an intake event).
4. **CLI vs README mismatches:** CLI does not expose SHA-512 hashing or Volatility 3 raw-image extraction (`memory_cli.py` rejects `.raw` images); `-v` wraps long `forensix dashboard ...` commands mid-path; PCAP-NG capture format is unsupported (`PcapUnsupportedError`).
5. **Real-world validation & set-aside backlog:** End-to-end validation against real datasets (`~/realtest-realworld/`), plus deferred features (external tool CLI orchestration, file profiling/triage, baseline diffing, `analyse` alias).

