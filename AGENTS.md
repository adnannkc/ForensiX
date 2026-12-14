# ForensiX Agent Guidelines & Architectural Guardrails

Read [PROJECT_STATE.md](PROJECT_STATE.md) before making architectural or feature changes. All changes in this repository must follow the strict guardrails below.

---

## Core Architectural Rules

1. **Zero-Dependency Standard Library Only**
   - ForensiX (Python `>=3.9`, `pyproject.toml`) must remain **100% Python standard-library only** across `src/forensix/` and static assets in `src/forensix/ui/`.
   - Never add third-party `pip` dependencies, `requirements.txt` external libraries, CDN links, network calls, or external binary wrappers unless explicitly instructed by the user.

2. **No Internal Database or ORM**
   - Never introduce SQLite, PostgreSQL, SQLAlchemy, or any internal RDBMS/ORM for storing ForensiX state, indexes, or reports.
   - All persisted outputs, reports, manifests, and custody records must use immutable `frozen=True` `@dataclass` models serialized to versioned JSON schemas:
     - **Schema 8.0 Advanced Report** (`advanced_report_models.py`, `report_schema: "8.0"`)
     - **Schema 8.0 Chain-of-Custody Ledger** (`custody_ledger.py`, `custody_models.py`, `schema_version: "8.0"`)
     - **Schema 8.0 Integrity Manifest** (`manifest_models.py`, `manifest_version: "8.0"`)
     - **V9 Pipeline Run Manifest** (`pipeline_models.py`, `pipeline_manifest.json`)
     - **Investigator Notes** (`notes_models.py`, `schema_version: "1.0"`)
     - **Memory Artifacts** (`memory_models.py`, `schema_version: "1.0.0"`)
     - **Case Configuration** (`case_config.py`, `case.json`)

3. **Read-Only Evidence Handling**
   - Target evidence directories and files must only ever be opened strictly read-only (`"rb"` / `"r"`, `followlinks=False` unless `--allow-symlinks` is explicitly permitted).
   - External SQLite browser databases (Firefox `places.sqlite`, Chromium `History` in `browser_analyzer.py`) must only be opened strictly read-only using `sqlite3` URI mode (`?mode=ro`).
   - Never create temporary files, lock files, reports, notes, or modified timestamps inside evidence directories, and enforce output-path isolation via `validate_case_config()`.

4. **Forensic Integrity & Audit Trail**
   - Every ingestion, hashing, analysis, note, or export step must preserve SHA-256 / SHA-512 integrity verification and append tamper-evident events to the chain-of-custody ledger (`custody_ledger.py`).
   - Keep findings, correlations, and reports strictly factual and non-speculative (report observations, not claims of compromise), and never leak analyst host machine paths in sanitized outputs or dashboard APIs (`dashboard_service.py` stays loopback-only `GET`).
   - Keep `examples/case-synthetic` outputs, severities, and rule behavior stable unless explicitly asked to update them.

5. **Verification Requirement**
   - After any code change, run the existing test suite:
     ```bash
     PYTHONPATH=src python3 -m unittest discover -s tests
     ```
     (or `PYTHONPATH=src pytest -q`) and confirm all tests pass.
   - Always check `git status` before finishing to ensure no unintended files, output artifacts, or uncommitted real evidence data remain.

---

## Repository Conventions

- **Package & Entry Point:** `src/forensix/` (`forensix = "forensix.main:main"`), static dashboard UI in `src/forensix/ui/`, tests in `tests/`.
- **Non-Clobber Outputs:** Default CLI runs write into timestamped subfolders under `forensix-results/` so prior reports are never overwritten.
- **Documentation Integrity:** Preserve existing comments/docstrings and keep `CHANGELOG.md` and `README.md` factual without inventing test counts or unsupported CLI capabilities.

