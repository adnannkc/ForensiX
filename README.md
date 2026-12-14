# ForensiX

**ForensiX** is a zero-dependency, read-only digital forensics and incident response (DFIR) command-line tool written in pure Python.

Point it at an evidence folder or file, run `forensix <folder> -v`, and get a clear terminal summary along with ready-to-share HTML and JSON reports—without installing third-party libraries, running a web server, or ever modifying your evidence.

---

## Why ForensiX?

- **One command does the work:** Run `forensix <folder> -v` to automatically find and analyze host logs, network captures, and memory artifacts in a single pass.
- **Strictly read-only:** Evidence files and folders are never altered. Browser SQLite databases are opened in read-only mode, and unsafe symlinks are blocked.
- **Zero dependencies:** Runs anywhere with **Python 3.9+** using only the Python standard library. Works completely offline and in air-gapped environments.
- **Built-in integrity:** Automatically hashes evidence, writes a tamper-evident chain-of-custody ledger, and verifies it inline during every run.
- **Clean static reports:** Saves a standalone HTML report (open directly in any browser), a structured JSON report, a custody ledger, and a run manifest.

---

## Installation

ForensiX requires **Python 3.9 or newer** and nothing else.

```bash
git clone https://github.com/adnannkc/ForensiX.git
cd ForensiX
python3 -m venv .venv
source .venv/bin/activate
pip install .
```

Verify the installation:

```bash
forensix --version
forensix --help
```

---

## Quick Start

### 1. Analyze an evidence folder
Point ForensiX at any folder containing your evidence (subfolders are scanned automatically):

```bash
# Full 11-section breakdown in your terminal
forensix <folder> -v

# Short plain-language summary
forensix <folder>

# Save reports to a specific folder
forensix <folder> -v -o <output-folder>
```

> **Tip:** If you are analyzing Linux logs with yearless timestamps (like `Jun 14 15:16:01`), ForensiX infers the year automatically and lets you know. To pin an exact year, pass `--log-year`:
> ```bash
> forensix <folder> -v --log-year 2025
> ```

### 2. Try the included sample case
Test ForensiX right away on the bundled synthetic investigation:

```bash
forensix examples/case-synthetic -v
```

---

## What ForensiX Automatically Analyzes

When you run `forensix <folder> -v`, it recursively scans subdirectories and runs every matching analyzer automatically:

- **Linux Host Artifacts:** System and auth logs (`auth.log`, `secure`, `syslog`, `messages`), local accounts, groups, sudo rules, SSH keys, persistence mechanisms (`cron`, `systemd`), and Firefox/Chromium browser history.
- **Network Captures:** Classic **PCAP** (`.pcap`, `.cap`) and modern **PCAP-NG** (`.pcapng`), extracting packet totals, protocols, DNS queries, HTTP requests, and TLS SNI hostnames.
- **Memory Artifacts:** ForensiX memory JSON exports and native offline **Volatility 3 (`vol -r json`)** exports (processes, command lines, loaded modules, and network sockets). Raw memory images (`.raw`, `.mem`, `.dmp`, `.vmem`, `.lime`) automatically use Volatility 3 if installed on your `PATH`, or display a clear notice if it is not installed.
- **Timeline, Correlations & Detections:** Merges events across all sources into UTC order, links related activity, builds ordered incident sequences, and ranks rule detections by severity (`critical`, `high`, `medium`, `low`).

---

## Analyzing a Single File

ForensiX also detects individual files and routes them automatically:

```bash
# Network capture (.pcap / .pcapng) -> runs network triage
forensix <file.pcapng> -v

# Memory export (ForensiX or Volatility 3 .json) -> runs memory triage
forensix <memory.json> -v

# Any regular file -> prints file info + MD5, SHA-256, and SHA-512 hashes
forensix <file>
```

---

## Output Files

By default, every run saves its outputs into a fresh timestamped folder under `forensix-results/` so previous runs are never overwritten:

| File | Description |
| :--- | :--- |
| `report_<case>.html` | Human-readable static HTML report (open directly in your browser). |
| `report_<case>.json` | Complete structured report (Schema 8.0 JSON). |
| `ledger_<case>.json` | Hash-chained chain-of-custody ledger verified inline during the run. |
| `pipeline_manifest.json` | Stage timings, warnings, generated files, and evidence SHA-256 hashes. |

---

## Useful Extra Commands

For day-to-day triage, `forensix <folder> -v` is all you need. Optional targeted commands are also available when you want to inspect a specific artifact:

```bash
# Verify a saved chain-of-custody ledger independently
forensix custody audit -l forensix-results/<run>/ledger_case.json

# Filter or search a saved timeline
forensix timeline <timeline.json>

# Check version or full CLI options
forensix --version
forensix --help
```

---

## Running Tests

To run the full test suite from the repository root:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
```

---

## Note on Findings

ForensiX reports observed artifacts, correlations, and rule matches to help investigators triage evidence faster. Findings are observations for human review, not automated legal conclusions.
