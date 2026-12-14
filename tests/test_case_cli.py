"""
Unit and Integration Tests for ForensiX Case CLI (forensix case).

Validates:
1. --help lists pipeline arguments without removed dashboard server options.
2. forensix.main:main dispatches 'case' subcommand cleanly.
3. case runs pipeline to completion and returns exit code 0 on synthetic case.
4. Exit 1, 2, 3, and 4 pipeline exit codes are preserved cleanly.
5. --show-findings prints the findings summary block.
"""

from datetime import datetime, timezone
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from forensix.case_cli import build_case_parser, case_main, execute_case_cli
from forensix.main import main
from forensix.pipeline_engine import PipelineExecutionResult
from forensix.pipeline_models import (
    PipelineRunManifest,
    PipelineRunStatus,
)


class TestCaseCLI(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.base_dir = Path(self.temp_dir.name)
        self.synth_case_config = Path("examples/case-synthetic/case.json")

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_case_help_omits_removed_serve_options(self):
        """Verify --help displays case options without --serve, --port, or --host."""
        stdout_buf = io.StringIO()
        with patch("sys.stdout", stdout_buf):
            with self.assertRaises(SystemExit) as cm:
                case_main(["--help"])
            self.assertEqual(cm.exception.code, 0)
        output = stdout_buf.getvalue()
        self.assertIn("forensix case", output)
        self.assertIn("--config", output)
        self.assertNotIn("--serve", output)
        self.assertNotIn("--port", output)
        self.assertNotIn("bind dashboard", output)

    def test_main_routes_case(self):
        """Verify forensix.main:main correctly routes 'case' subcommand."""
        stdout_buf = io.StringIO()
        with patch("sys.stdout", stdout_buf):
            with self.assertRaises(SystemExit) as cm:
                main(["case", "--help"])
            self.assertEqual(cm.exception.code, 0)
        output = stdout_buf.getvalue()
        self.assertIn("forensix case", output)
        self.assertIn("--config", output)

    def test_case_runs_pipeline_and_returns_exit_zero(self):
        """Verify case executes pipeline to completion and returns exit code 0."""
        out_dir = self.base_dir / "reports_case_run"
        stdout_buf = io.StringIO()
        with patch("sys.stdout", stdout_buf):
            exit_code = case_main([
                "--config", str(self.synth_case_config),
                "-o", str(out_dir),
                "--overwrite",
            ])
        self.assertEqual(exit_code, 0)
        self.assertTrue((out_dir / "pipeline_manifest.json").exists())
        self.assertTrue((out_dir / "report_CASE-2026-SYNTHETIC-001.json").exists())
        self.assertTrue((out_dir / "report_CASE-2026-SYNTHETIC-001.html").exists())
        self.assertTrue((out_dir / "ledger_CASE-2026-SYNTHETIC-001.json").exists())
        self.assertIn("Execution Summary", stdout_buf.getvalue())
        self.assertIn("CASE-2026-SYNTHETIC-001", stdout_buf.getvalue())

    def test_exit1_returned_on_missing_config(self):
        """Verify pipeline exit 1 (config/validation error) is returned cleanly."""
        stderr_buf = io.StringIO()
        with patch("sys.stderr", stderr_buf):
            exit_code = execute_case_cli([
                "--config", str(self.base_dir / "nonexistent.json"),
            ])
        self.assertEqual(exit_code, 1)

    def test_pipeline_nonzero_exit_codes_preserved(self):
        """Verify pipeline exit 2, 3, and 4 codes are returned without alteration."""
        for code, status in (
            (2, PipelineRunStatus.PARTIAL_SUCCESS.value),
            (3, PipelineRunStatus.FAILURE.value),
            (4, PipelineRunStatus.FAILURE.value),
        ):
            dummy_manifest = PipelineRunManifest(
                run_id=f"RUN-TEST-{code}",
                forensix_version="10.0.0",
                started_at=datetime.now(timezone.utc).isoformat(),
                completed_at=datetime.now(timezone.utc).isoformat(),
                total_duration_seconds=0.1,
                run_status=status,
            )
            mock_result = PipelineExecutionResult(
                run_manifest=dummy_manifest,
                exit_code=code,
            )
            with patch("forensix.case_cli.run_pipeline", return_value=mock_result):
                stdout_buf = io.StringIO()
                with patch("sys.stdout", stdout_buf):
                    ret = execute_case_cli([
                        "--config", str(self.synth_case_config),
                        "-o", str(self.base_dir / f"out_{code}"),
                        "--overwrite",
                    ])
                self.assertEqual(ret, code)

    def test_case_show_findings_forwarded(self):
        """Verify forensix case --show-findings prints the findings block."""
        out_dir = self.base_dir / "reports_case_findings"
        stdout_buf = io.StringIO()
        with patch("sys.stdout", stdout_buf):
            exit_code = case_main([
                "--config", str(self.synth_case_config),
                "-o", str(out_dir),
                "--overwrite",
                "--show-findings",
            ])
        self.assertEqual(exit_code, 0)
        output = stdout_buf.getvalue()
        self.assertIn("ForensiX - What was found", output)
        self.assertIn("Matches are observations to review, not conclusions about compromise.", output)


if __name__ == "__main__":
    unittest.main()
