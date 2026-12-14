"""
Unit and integration tests for ForensiX Command-Line Interface (main.py).
"""

import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from forensix.hasher import compute_hashes
from forensix.main import main


class TestCLI(unittest.TestCase):
    """Test suite for CLI execution and argument parsing in src/forensix/main.py."""

    def setUp(self):
        """Create a temporary workspace for test evidence and reports."""
        self.test_dir = tempfile.TemporaryDirectory()
        self.test_dir_path = Path(self.test_dir.name)

        self.evidence_file = self.test_dir_path / "triage_sample.log"
        self.sample_content = b"2026-09-29T21:40:00Z [SECURITY] Privilege escalation detected\n"
        self.evidence_file.write_bytes(self.sample_content)

        self.reports_dir = self.test_dir_path / "cli_reports"

    def tearDown(self):
        """Clean up temporary directory."""
        self.test_dir.cleanup()

    def test_help_flag_via_subprocess(self):
        """Verify python3 -m forensix --help outputs usage description and exits with 0."""
        env = dict(os.environ, PYTHONPATH="src")
        proc = subprocess.run(
            [sys.executable, "-m", "forensix", "--help"],
            capture_output=True,
            text=True,
            env=env,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn("ForensiX - Automated Digital Forensics", proc.stdout)
        self.assertIn("evidence_file", proc.stdout)
        self.assertIn("--output-dir", proc.stdout)

    def test_version_flag_outputs_10_0_0_via_subprocess(self):
        """Verify python3 -m forensix --version reports ForensiX 10.0.0 cleanly."""
        env = dict(os.environ, PYTHONPATH="src")
        proc = subprocess.run(
            [sys.executable, "-m", "forensix", "--version"],
            capture_output=True,
            text=True,
            env=env,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), "ForensiX 10.0.0")
        self.assertEqual(proc.stderr, "")

    def test_successful_cli_execution_via_main_function(self):
        """Verify successful end-to-end execution through main()."""
        stdout_capture = io.StringIO()
        stderr_capture = io.StringIO()

        orig_stdout, orig_stderr = sys.stdout, sys.stderr
        try:
            sys.stdout = stdout_capture
            sys.stderr = stderr_capture
            ret = main([str(self.evidence_file), "-o", str(self.reports_dir)])
        finally:
            sys.stdout, sys.stderr = orig_stdout, orig_stderr

        self.assertEqual(ret, 0)
        output = stdout_capture.getvalue()

        # Check required terminal summary elements
        self.assertIn("ForensiX Analysis Complete", output)
        self.assertIn("Evidence ID : EV-", output)
        self.assertIn("File        : triage_sample.log", output)
        self.assertIn("Type        : text/plain", output)
        self.assertIn(f"Size        : {len(self.sample_content)} bytes", output)
        self.assertIn("MD5         :", output)
        self.assertIn("SHA-256     :", output)
        self.assertIn("SHA-512     :", output)
        self.assertIn("Report      :", output)

        # Verify JSON report was created on disk
        reports = list(self.reports_dir.glob("*.json"))
        self.assertEqual(len(reports), 1)
        report_data = json.loads(reports[0].read_text(encoding="utf-8"))
        self.assertEqual(report_data["file"]["filename"], "triage_sample.log")
        self.assertEqual(len(report_data["hashes"]["sha512"]), 128)

    def test_successful_cli_execution_via_module_subprocess(self):
        """Verify python3 -m forensix <file> runs via subprocess end-to-end."""
        env = dict(os.environ, PYTHONPATH="src")
        proc = subprocess.run(
            [sys.executable, "-m", "forensix", str(self.evidence_file), "-o", str(self.reports_dir)],
            capture_output=True,
            text=True,
            env=env,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn("ForensiX Analysis Complete", proc.stdout)
        self.assertIn("SHA-256", proc.stdout)
        self.assertIn("EV-", proc.stdout)

    def test_missing_evidence_file_returns_nonzero_exit_status(self):
        """Verify non-existent file produces concise error and non-zero exit status."""
        missing = self.test_dir_path / "does_not_exist.raw"
        stderr_capture = io.StringIO()

        orig_stderr = sys.stderr
        try:
            sys.stderr = stderr_capture
            ret = main([str(missing)])
        finally:
            sys.stderr = orig_stderr

        self.assertNotEqual(ret, 0)
        err_output = stderr_capture.getvalue()
        self.assertIn("Error: Evidence file does not exist", err_output)
        self.assertNotIn("Traceback", err_output)

    def test_directory_supplied_runs_case_pipeline(self):
        """Verify supplying an existing directory runs the case pipeline with default settings."""
        sub_dir = self.test_dir_path / "evidence_folder"
        etc_dir = sub_dir / "etc"
        etc_dir.mkdir(parents=True)
        (etc_dir / "passwd").write_text("root:x:0:0:root:/root:/bin/bash\n", encoding="utf-8")

        stdout_capture = io.StringIO()
        stderr_capture = io.StringIO()

        orig_cwd = os.getcwd()
        orig_stdout, orig_stderr = sys.stdout, sys.stderr
        try:
            # Run inside temp workspace so default reports/ writes inside temp dir
            os.chdir(self.test_dir_path)
            sys.stdout = stdout_capture
            sys.stderr = stderr_capture
            ret = main([str(sub_dir)])
        finally:
            os.chdir(orig_cwd)
            sys.stdout, sys.stderr = orig_stdout, orig_stderr

        self.assertEqual(ret, 0)
        err_output = stderr_capture.getvalue()
        self.assertEqual(err_output, "")
        out = stdout_capture.getvalue()
        self.assertIn("ForensiX Summary", out)
        self.assertIn("No findings to review.", out)
        self.assertIn("HTML report :", out)
        self.assertIn("JSON report :", out)

        results_root = self.test_dir_path / "forensix-results"
        run_dirs = [p for p in results_root.iterdir() if p.is_dir()]
        self.assertEqual(len(run_dirs), 1)
        default_reports = run_dirs[0]
        self.assertTrue((default_reports / "report_case.json").exists())
        self.assertTrue((default_reports / "report_case.html").exists())
        self.assertTrue((default_reports / "ledger_case.json").exists())
        self.assertTrue((default_reports / "pipeline_manifest.json").exists())

    def test_directory_supplied_forwards_case_flags(self):
        """Verify forensix <evidence-folder> accepts case flags such as -o and --case-id."""
        sub_dir = self.test_dir_path / "evidence_folder_flags"
        sub_dir.mkdir()
        env = dict(os.environ, PYTHONPATH="src")
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "forensix",
                str(sub_dir),
                "--case-id",
                "CASE-QUICK-01",
                "-o",
                str(self.reports_dir),
            ],
            capture_output=True,
            text=True,
            env=env,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn("CASE-QUICK-01", proc.stdout)
        self.assertTrue((self.reports_dir / "report_CASE-QUICK-01.json").exists())
        self.assertTrue((self.reports_dir / "report_CASE-QUICK-01.html").exists())

    def test_original_evidence_remains_unchanged_after_cli_run(self):
        """Verify CLI execution leaves evidence bytes and metadata completely untouched."""
        pre_hashes = compute_hashes(self.evidence_file)
        pre_stat = self.evidence_file.stat()

        stdout_capture = io.StringIO()
        orig_stdout = sys.stdout
        try:
            sys.stdout = stdout_capture
            _ = main([str(self.evidence_file), "-o", str(self.reports_dir)])
        finally:
            sys.stdout = orig_stdout

        post_hashes = compute_hashes(self.evidence_file)
        post_stat = self.evidence_file.stat()

        self.assertEqual(pre_hashes["sha256"], post_hashes["sha256"])
        self.assertEqual(pre_hashes["md5"], post_hashes["md5"])
        self.assertEqual(pre_stat.st_size, post_stat.st_size)
        self.assertEqual(pre_stat.st_mtime, post_stat.st_mtime)


if __name__ == "__main__":
    unittest.main()
