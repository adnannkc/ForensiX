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
from forensix.pipeline_cli import format_findings_verdict, pipeline_main, print_default_summary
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

        # Summary header, exact synthetic verdict, findings, sequences, dashboard cmd, closing note
        self.assertIn("ForensiX Summary (CASE-2026-SYNTHETIC-001)", output)
        self.assertIn("Verdict: 6 findings need review (2 high, 2 medium, 2 low).", output)
        self.assertIn("Findings (highest severity first)", output)
        self.assertIn("Incident sequences (1)", output)
        self.assertIn("Linked by:", output)
        self.assertIn("Reports", output)
        self.assertIn("Browser view (optional): run this command, then open the address it prints", output)
        self.assertIn("forensix dashboard forensix-results/", output)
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

    def test_no_dashboard_started_automatically(self):
        with patch("forensix.dashboard_cli.execute_dashboard_cli") as mock_dash, \
             patch("sys.stdout", io.StringIO()):
            rc = main([str(self.sample_dir), "-o", str(self.work_dir / "no-dash")])
        self.assertEqual(rc, 0)
        mock_dash.assert_not_called()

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

    def test_help_shows_optional_browser_view_section(self):
        stdout_buf = io.StringIO()
        with patch("sys.stdout", stdout_buf):
            with self.assertRaises(SystemExit) as cm:
                main(["--help"])
        self.assertEqual(cm.exception.code, 0)
        help_out = stdout_buf.getvalue()
        self.assertIn("usage: forensix <evidence-folder-or-case.json> [options]", help_out)
        self.assertIn("-v, --verbose", help_out)
        self.assertIn("--version", help_out)
        self.assertIn("Viewing results in a browser (optional):", help_out)
        self.assertIn("http://127.0.0.1:8080/", help_out)
        self.assertIn("Nothing opens automatically.", help_out)

    def test_default_command_never_opens_webbrowser(self):
        with patch("webbrowser.open") as mock_open, patch("sys.stdout", io.StringIO()):
            rc = main([str(self.sample_dir), "-o", str(self.work_dir / "no-browser")])
        self.assertEqual(rc, 0)
        mock_open.assert_not_called()


if __name__ == "__main__":
    unittest.main()
