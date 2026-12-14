"""Tests for IncidentSequence construction, severity ranking, capping, HTML, and dashboard output."""

from datetime import datetime, timezone
import json
from pathlib import Path
import tempfile
import unittest

from forensix.case_config import load_case_config_from_file
from forensix.correlation_models import CorrelationType, create_correlation
from forensix.detection_engine import DetectionResult
from forensix.pipeline_engine import EXIT_SUCCESS, run_pipeline
from forensix.sequence_builder import build_incident_sequences
from forensix.timeline_models import TimelineCategory, TimelineEvent


class TestIncidentSequences(unittest.TestCase):
    """Verify multi-event correlation sequence construction and rendering."""

    def setUp(self):
        self.repo_root = Path(__file__).resolve().parent.parent

    def _ev(self, hour: int, minute: int, etype: str, path: str, desc: str) -> TimelineEvent:
        return TimelineEvent(
            category=TimelineCategory.LOG,
            event_type=etype,
            description=desc,
            timestamp=datetime(2026, 10, 21, hour, minute, 0, tzinfo=timezone.utc),
            source_path=path,
            source_line=minute + 1,
        )

    def test_joins_components_orders_chronologically_and_filters_lt_3(self):
        # 5-step story joined pairwise (even given out of chronological order)
        e1 = self._ev(10, 0, "ssh_login_success", "var/log/auth.log", "SSH login")
        e2 = self._ev(10, 1, "sudo_command", "var/log/auth.log", "sudo ran")
        e3 = self._ev(10, 2, "file_created", "etc/cron.d/job", "New file")
        e4 = self._ev(10, 3, "cron_job_scheduled", "etc/crontab", "Cron modified")
        e5 = self._ev(10, 4, "tcp_packet", "capture.pcap", "Outbound TCP")

        # 3-event medium story
        m1 = self._ev(9, 0, "user_added", "var/log/auth.log", "User created")
        m2 = self._ev(9, 1, "password_changed", "var/log/auth.log", "Password changed")
        m3 = self._ev(9, 2, "ssh_key_modified", "var/log/auth.log", "Key added")

        # 2-event component (must be excluded since < 3 events)
        p1 = self._ev(8, 0, "dns_query", "capture.pcap", "DNS 1")
        p2 = self._ev(8, 1, "http_request", "capture.pcap", "HTTP 2")

        corrs = [
            create_correlation(CorrelationType.AUTHENTICATION_PRIVILEGE, [e1, e2], "login to sudo"),
            create_correlation(CorrelationType.TEMPORAL, [e2, e3], "sudo to file"),
            create_correlation(CorrelationType.SAME_USER, [e3, e4], "file to cron"),
            create_correlation(CorrelationType.HOST_NETWORK, [e4, e5], "cron to net"),
            create_correlation(CorrelationType.SAME_USER, [m1, m2], "user to pw"),
            create_correlation(CorrelationType.TEMPORAL, [m2, m3], "pw to key"),
            create_correlation(CorrelationType.TEMPORAL, [p1, p2], "two-only"),
        ]
        dets = [
            DetectionResult(
                rule_id="RULE-CRIT",
                rule_name="Persistence Followup",
                matched_event_ids=[e4.event_id],
                explanation="Observed persistence change.",
                severity="critical",
            ),
            DetectionResult(
                rule_id="RULE-MED",
                rule_name="Password Rule",
                matched_event_ids=[m2.event_id],
                explanation="Observed password change.",
                severity="medium",
            ),
        ]

        seqs = build_incident_sequences(corrs, [e5, m3, p1, e2, e1, m1, p2, e4, m2, e3], dets)
        self.assertEqual(len(seqs), 2)

        # Highest severity sequence (critical) comes first
        s0 = seqs[0]
        self.assertTrue(s0.sequence_id.startswith("SEQ-"))
        self.assertEqual(s0.highest_severity, "critical")
        self.assertEqual(s0.event_count, 5)
        self.assertEqual(s0.correlation_count, 4)
        self.assertEqual(
            [ev.event_type for ev in s0.events],
            ["ssh_login_success", "sudo_command", "file_created", "cron_job_scheduled", "tcp_packet"],
        )
        self.assertEqual(s0.start_timestamp, "2026-10-21T10:00:00+00:00")
        self.assertEqual(s0.end_timestamp, "2026-10-21T10:04:00+00:00")
        self.assertEqual(
            s0.relationship_types,
            ("AUTHENTICATION_PRIVILEGE", "HOST_NETWORK", "SAME_USER", "TEMPORAL"),
        )
        self.assertEqual(s0.matched_rule_names, ("Persistence Followup",))

        # Determinism regardless of input order
        seqs_rev = build_incident_sequences(list(reversed(corrs)), [p2, e1, e2, e3, e4, e5, m1, m2, m3, p1], dets)
        self.assertEqual([s.sequence_id for s in seqs], [s.sequence_id for s in seqs_rev])

    def test_sequence_caps(self):
        events = [self._ev(12, i, f"ev_{i}", "var/log/syslog", f"step {i}") for i in range(6)]
        corrs = [
            create_correlation(
                CorrelationType.SAME_USER if i == 0 else CorrelationType.TEMPORAL,
                [events[i], events[i + 1]],
                f"link {i}",
            )
            for i in range(5)
        ]
        seqs = build_incident_sequences(corrs, events, max_events_per_sequence=4)
        self.assertEqual(len(seqs), 1)
        self.assertEqual(seqs[0].event_count, 6)
        self.assertEqual(len(seqs[0].events), 4)
        self.assertTrue(seqs[0].events_truncated)

    def test_excludes_temporal_only_component(self):
        events = [self._ev(11, i, f"ev_{i}", "var/log/syslog", f"step {i}") for i in range(4)]
        corrs = [
            create_correlation(CorrelationType.TEMPORAL, [events[i], events[i + 1]], f"time link {i}")
            for i in range(3)
        ]
        seqs = build_incident_sequences(corrs, events)
        self.assertEqual(seqs, ())

    def test_includes_component_with_one_same_user_link(self):
        events = [self._ev(11, i, f"ev_{i}", "var/log/auth.log", f"step {i}") for i in range(3)]
        corrs = [
            create_correlation(CorrelationType.TEMPORAL, [events[0], events[1]], "time link"),
            create_correlation(CorrelationType.SAME_USER, [events[1], events[2]], "same user link"),
        ]
        seqs = build_incident_sequences(corrs, events)
        self.assertEqual(len(seqs), 1)
        self.assertEqual(seqs[0].event_count, 3)
        self.assertEqual(seqs[0].relationship_types, ("SAME_USER", "TEMPORAL"))

    def test_case_synthetic_sequences_in_pipeline_html_and_dashboard(self):
        case_json = self.repo_root / "examples" / "case-synthetic" / "case.json"
        with tempfile.TemporaryDirectory() as tmp_dir:
            cfg = load_case_config_from_file(case_json)
            object.__setattr__(cfg, "output_dir", Path(tmp_dir) / "reports")
            res = run_pipeline(cfg)
            self.assertEqual(res.exit_code, EXIT_SUCCESS)

            json_path = next(p for p in res.output_files if p.name.startswith("report_") and p.suffix == ".json")
            html_path = next(p for p in res.output_files if p.name.startswith("report_") and p.suffix == ".html")
            raw_report = json.loads(json_path.read_text(encoding="utf-8"))
            details = raw_report["details"]

            sequences = details["incident_sequences"]
            self.assertEqual(len(sequences), 1)
            self.assertEqual([s["event_count"] for s in sequences], [15])
            self.assertEqual(sequences[0]["highest_severity"], "high")
            self.assertEqual(
                sequences[0]["relationship_types"],
                ["AUTHENTICATION_PRIVILEGE", "SAME_PATH", "SAME_SOURCE", "SAME_USER", "TEMPORAL"],
            )

            # HTML lists Incident Sequences after Matched Detections
            html_text = html_path.read_text(encoding="utf-8")
            self.assertIn("Incident Sequences", html_text)
            self.assertIn(sequences[0]["sequence_id"], html_text)
            self.assertLess(html_text.index("Matched Detections"), html_text.index("Incident Sequences"))


if __name__ == "__main__":
    unittest.main()

