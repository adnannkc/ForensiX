"""
ForensiX V9 - Controlled Investigation Pipeline Command-Line Interface.

Provides CLI entry points for orchestrating multi-domain digital forensics triage
across Host, Network, and Memory evidence with Schema 8.0 reporting and custody tracking.
"""

import argparse
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
import re
import sys
import textwrap
import time
from typing import Iterable, List, Optional, Sequence, Tuple

from forensix import __version__
from forensix.case_config import (
    ALL_DOMAINS,
    SUPPORTED_REPORT_FORMATS,
    CaseConfig,
    load_case_config_from_file,
    validate_case_config,
)
from forensix.detection_engine import sort_detection_dicts_by_severity
from forensix.pipeline_engine import (
    EXIT_CONFIG_ERROR,
    InvestigationPipeline,
    PipelineExecutionResult,
    run_pipeline,
)
from forensix.pipeline_models import PipelineRunStatus
from forensix.rule_models import DEFAULT_RULE_SEVERITY, SEVERITY_RANK, VALID_SEVERITIES


def build_pipeline_parser() -> argparse.ArgumentParser:
    """Build command-line parser for the investigation pipeline."""
    parser = argparse.ArgumentParser(
        prog="forensix run",
        description="ForensiX V9 - Controlled Multi-Domain Investigation Pipeline",
        epilog=(
            "Accepts a case configuration file or explicit evidence flags, executes "
            "all 12 investigation stages in strict dependency order, and generates "
            "Schema 8.0 reports, custody ledgers, and pipeline_manifest.json.\n\n"
            "Exit Codes:\n"
            "  0: SUCCESS (All stages and verifications passed)\n"
            "  1: CONFIG_ERROR / VALIDATION_FAILURE (Invalid inputs, paths, or schema)\n"
            "  2: VERIFICATION_OR_PARTIAL (Manifest discrepancy or partial domain success)\n"
            "  3: CUSTODY_FAILURE (Custody chain verification or lock failed)\n"
            "  4: FILESYSTEM_IO_ERROR (Output clobber protection or I/O failure)"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    # Configuration file option
    parser.add_argument(
        "--config",
        "-c",
        type=Path,
        default=None,
        help="Path to case configuration file (JSON or YAML format).",
    )

    # Case metadata
    parser.add_argument(
        "--case-id",
        default=None,
        help="Incident tracking identifier (e.g. CASE-2026-001).",
    )
    parser.add_argument(
        "--case-name",
        default=None,
        help="Human-readable incident title.",
    )
    parser.add_argument(
        "--investigator",
        default=None,
        help="Lead forensic investigator name.",
    )
    parser.add_argument(
        "--actor-role",
        default="Forensic Analyst",
        help="Role designation of the active custodian (default: 'Forensic Analyst').",
    )
    parser.add_argument(
        "--actor-org",
        default=None,
        help="Forensic laboratory or organization name.",
    )

    # Evidence inputs
    parser.add_argument(
        "--evidence-host-dir",
        "--host-dir",
        type=Path,
        default=None,
        help="Path to evidence directory containing host filesystem and logs.",
    )
    parser.add_argument(
        "--evidence-pcap",
        "--pcap",
        type=Path,
        nargs="+",
        default=None,
        help="One or more PCAP capture files for network evidence analysis.",
    )
    parser.add_argument(
        "--evidence-mem",
        "--mem",
        type=Path,
        nargs="+",
        default=None,
        help="One or more memory artifact JSON files or directories.",
    )

    # Custody and verification
    parser.add_argument(
        "--manifest",
        type=Path,
        default=None,
        help="Path to preflight evidence manifest JSON for integrity verification.",
    )
    parser.add_argument(
        "--custody-ledger",
        type=Path,
        default=None,
        help="Path to existing custody ledger JSON to resume.",
    )

    # Output options
    parser.add_argument(
        "-o",
        "--output-dir",
        type=Path,
        default=None,
        help="Destination directory for reports, ledgers, and manifest (default: reports/).",
    )
    parser.add_argument(
        "--format",
        nargs="+",
        choices=list(SUPPORTED_REPORT_FORMATS),
        default=None,
        help="Report formats to generate (choices: json, html; default: both).",
    )
    parser.add_argument(
        "--domains",
        nargs="+",
        choices=list(ALL_DOMAINS),
        default=None,
        help="Specific analysis domains to enable (default: all available).",
    )
    parser.add_argument(
        "--log-year",
        type=int,
        default=None,
        help="Explicit calendar year for yearless BSD syslog timestamps.",
    )

    # Operational flags
    parser.add_argument(
        "--allow-symlinks",
        action="store_true",
        help="Follow symlinks when inspecting evidence directories.",
    )
    parser.add_argument(
        "--overwrite",
        action="store_true",
        help="Overwrite existing output files if destination directory contains reports.",
    )
    parser.add_argument(
        "--fail-fast",
        action="store_true",
        help="Halt pipeline on first domain failure rather than attempting remaining domains.",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Enable detailed diagnostic messages during execution.",
    )
    parser.add_argument(
        "--show-findings",
        action="store_true",
        default=False,
        help="Print detailed observed rule matches in the terminal following the execution summary.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"ForensiX {__version__}",
    )

    return parser


def format_stage_name(stage_id: str) -> str:
    """Format stage_id to uppercase for terminal display."""
    return stage_id.upper()


def print_pipeline_summary(result: PipelineExecutionResult) -> None:
    """Render a clean, professional terminal summary box for the pipeline execution."""
    manifest = result.run_manifest
    print("\n" + "=" * 78)
    print("ForensiX V9 - Controlled Investigation Pipeline Execution Summary")
    print("=" * 78)
    print(f"Case ID      : {manifest.case_id or 'UNSPECIFIED'}")
    print(f"Case Name    : {manifest.case_name or 'UNSPECIFIED'}")
    print(f"Investigator : {manifest.investigator or 'UNSPECIFIED'}")
    print(f"Run ID       : {manifest.run_id}")
    print(f"Run Status   : {manifest.run_status}")
    print(f"Duration     : {manifest.total_duration_seconds:.4f}s")
    print(f"Version      : ForensiX {manifest.forensix_version}")
    print("-" * 78)
    print("Stage Execution Summary:")

    total_stages = len(manifest.stages)
    for idx, st in enumerate(manifest.stages, start=1):
        num_str = f"[{idx:02d}/{total_stages:02d}]"
        st_name = format_stage_name(st.stage_id)
        pad = 26 - len(st_name)
        dots = "." * max(pad, 2)
        dur_str = f"{st.duration_seconds:.4f}s"
        rec_str = f"{st.records_produced} records" if st.records_produced > 0 else "-"
        print(f"  {num_str} {st_name} {dots} {st.status:<9} ({dur_str}, {rec_str})")

        for err in st.errors:
            print(f"        [ERROR]   {err}")
        for warn in st.warnings:
            print(f"        [WARNING] {warn}")

    print("-" * 78)
    if manifest.generated_files:
        print("Generated Artifacts & Cryptographic Digests:")
        for gf in manifest.generated_files:
            size_kb = gf.size_bytes / 1024.0
            print(f"  • {gf.relative_path:<36} ({size_kb:.1f} KB, {gf.file_type})")
            print(f"    SHA-256: {gf.sha256}")
    elif result.output_files:
        print("Output Files:")
        for out_p in result.output_files:
            print(f"  • {out_p.name}")
    else:
        print("Output Files: None written")

    print("=" * 78)
    print(f"Final Exit Code : {result.exit_code} (Status: {manifest.run_status})")
    print("=" * 78 + "\n")


def _parse_iso_timestamp(ts: Optional[str]) -> Optional[datetime]:
    """Parse an ISO-8601 timestamp string into a timezone-aware UTC datetime."""
    if not ts:
        return None
    clean = str(ts).strip()
    if clean.endswith("Z"):
        clean = clean[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(clean)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def _format_dt(dt: datetime) -> str:
    """Format datetime as YYYY-MM-DD HH:MM:SS with microseconds truncated."""
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def _normalize_finding_severity(raw_val: object) -> str:
    """Normalize a detection severity label to critical/high/medium/low."""
    if isinstance(raw_val, str):
        clean = raw_val.strip().lower()
        if clean in SEVERITY_RANK:
            return clean
    return DEFAULT_RULE_SEVERITY


def _format_detection_location(det: Mapping) -> Optional[str]:
    """Format 'source_file:line_number' when recorded on a detection dict."""
    attrs = det.get("attributes") if isinstance(det.get("attributes"), Mapping) else {}
    src_file = det.get("source_file") or attrs.get("source_file") or attrs.get("source_path")
    line_num = det.get("line_number")
    if line_num is None:
        line_num = attrs.get("line_number")
    if src_file:
        return f"{src_file}:{line_num}" if line_num is not None else str(src_file)
    if line_num is not None:
        return f"line {line_num}"
    return None


def print_pipeline_findings(result: PipelineExecutionResult) -> None:
    """Render observed rule matches to the terminal when --show-findings is enabled."""
    if result.report is None:
        print("No report findings were generated for this run.")
        return

    details = result.report.details if isinstance(result.report.details, Mapping) else {}
    detections = details.get("detections", [])
    matched_dets = sort_detection_dicts_by_severity(
        [d for d in detections if isinstance(d, Mapping) and d.get("matched", True)]
    )

    sev_counts = {s: 0 for s in VALID_SEVERITIES}
    for d in matched_dets:
        sev_counts[_normalize_finding_severity(d.get("severity"))] += 1

    # Group matches by rule_name in highest-severity-first order
    grouped: dict = {}
    for d in matched_dets:
        r_name = d.get("rule_name") or "Unknown Rule"
        grouped.setdefault(r_name, []).append(d)

    total_rules = len(grouped)
    total_matches = len(matched_dets)

    # Derived overall timeline range: timeline_events if present, otherwise detections start/end
    timeline_events = details.get("timeline_events", [])
    collected_dts = []
    if timeline_events:
        for ev in timeline_events:
            ts = ev.get("timestamp")
            parsed = _parse_iso_timestamp(ts)
            if parsed is not None:
                collected_dts.append(parsed)
    else:
        for d in matched_dets:
            for k in ("start_timestamp", "end_timestamp"):
                ts = d.get(k)
                parsed = _parse_iso_timestamp(ts)
                if parsed is not None:
                    collected_dts.append(parsed)

    if collected_dts:
        earliest_dt = min(collected_dts)
        latest_dt = max(collected_dts)
        matched_range_str = f"{_format_dt(earliest_dt)} to {_format_dt(latest_dt)} UTC"
    else:
        matched_range_str = "None observed"

    border = "  " + "=" * 69
    print("\n" + border)
    print("  ForensiX - What was found")
    print(border)
    print("  Times are shown to the second. Full precision is kept in the JSON report.")
    manifest = result.run_manifest
    if manifest:
        print(f"  Case      : {manifest.case_id or 'UNSPECIFIED'}")
        print(f"  Status    : {manifest.run_status}")
    print()

    kind_noun = "kind" if total_rules == 1 else "kinds"
    match_noun = "time" if total_matches == 1 else "times"
    print(f"  {total_rules} {kind_noun} of pattern matched, {total_matches} {match_noun} in total.")
    print(
        f"  Findings: critical {sev_counts['critical']}, high {sev_counts['high']}, "
        f"medium {sev_counts['medium']}, low {sev_counts['low']}\n"
    )

    if not grouped:
        print("  No rule matches observed.\n")
    else:
        displayed_rules = list(grouped.items())[:25]
        for idx, (rule_name, matches) in enumerate(displayed_rules, start=1):
            count = len(matches)
            rule_time_str = "time" if count == 1 else "times"
            rule_sev = min(
                (_normalize_finding_severity(m.get("severity")) for m in matches),
                key=lambda s: SEVERITY_RANK[s],
            )

            parsed_dts = []
            unparsed_count = 0
            for m in matches:
                raw_ts = m.get("start_timestamp")
                parsed = _parse_iso_timestamp(raw_ts)
                if parsed is not None:
                    parsed_dts.append(parsed)
                else:
                    unparsed_count += 1

            if parsed_dts:
                start_dt = min(parsed_dts)
                end_dt = max(parsed_dts)
                if start_dt == end_dt:
                    time_line = f"     At {_format_dt(start_dt)} UTC."
                else:
                    time_line = f"     Between {_format_dt(start_dt)} and {_format_dt(end_dt)} UTC."
            else:
                time_line = "     Time: None recorded"

            locations = list(
                dict.fromkeys(
                    loc for loc in (_format_detection_location(m) for m in matches) if loc
                )
            )
            if locations:
                time_line = f"{time_line} | {', '.join(locations)}"

            explanation = ""
            for m in matches:
                if m.get("explanation"):
                    explanation = str(m["explanation"])
                    break

            print(f"  {idx}. {rule_name} ({count} {rule_time_str}) [{rule_sev}]")
            print(time_line)
            if explanation:
                print(f"     {explanation}")
            print()

        if total_rules > 25:
            remaining = total_rules - 25
            print(f"  ... and {remaining} more kinds not shown. See the report for the full list.\n")

    print(f"  Matched range: {matched_range_str}\n")

    html_path = None
    json_path = None
    for p in result.output_files:
        p_str = str(p)
        if p_str.endswith(".html"):
            html_path = p_str
        elif p_str.endswith(".json") and "report" in Path(p_str).name:
            json_path = p_str

    print("  Where to look next")
    print(f"     HTML report : {html_path or 'Not generated'}")
    print(f"     JSON report : {json_path or 'Not generated'}\n")
    print("  Matches are observations to review, not conclusions about compromise.")
    print(border + "\n")


PLAIN_RELATIONSHIP_LABELS = {
    "SAME_USER": "same user",
    "SAME_SESSION": "same session",
    "AUTHENTICATION_PRIVILEGE": "login to privilege",
    "HOST_NETWORK": "host to network",
    "SAME_PATH": "same file",
    "SAME_SOURCE": "same source",
    "TEMPORAL": "close in time",
}

_PLAIN_RELATIONSHIP_ORDER: Tuple[str, ...] = (
    "SAME_USER",
    "SAME_SESSION",
    "AUTHENTICATION_PRIVILEGE",
    "HOST_NETWORK",
    "SAME_PATH",
    "SAME_SOURCE",
    "TEMPORAL",
)


def _format_plain_relationship_type(raw_rel: object) -> str:
    """Translate an internal correlation relationship type into a plain label."""
    key = str(raw_rel or "").strip().upper()
    if key in PLAIN_RELATIONSHIP_LABELS:
        return PLAIN_RELATIONSHIP_LABELS[key]
    return key.lower().replace("_", " ") if key else "related"


def _format_plain_relationships(rel_types: Iterable[object]) -> str:
    """Format relationship types as a short plain-language comma-separated list."""
    raw_set = {str(r).strip().upper() for r in rel_types if str(r or "").strip()}
    ordered_keys = [k for k in _PLAIN_RELATIONSHIP_ORDER if k in raw_set]
    extra_keys = sorted(k for k in raw_set if k not in _PLAIN_RELATIONSHIP_ORDER)
    labels: List[str] = []
    for k in ordered_keys + extra_keys:
        lbl = _format_plain_relationship_type(k)
        if lbl not in labels:
            labels.append(lbl)
    return ", ".join(labels) if labels else "related events"


def _format_relative_evidence_path(
    raw_path: object,
    evidence_roots: Sequence[Path] = (),
) -> Optional[str]:
    """Return an evidence path relative to its evidence root without machine prefixes."""
    if not raw_path:
        return None
    raw_str = str(raw_path).strip()
    if not raw_str:
        return None
    if raw_str.startswith("memory:"):
        return raw_str

    p = Path(raw_str)
    if not p.is_absolute():
        return raw_str.replace("\\", "/")

    try:
        resolved = p.resolve()
    except OSError:
        resolved = p

    best_rel: Optional[Path] = None
    for root in evidence_roots:
        try:
            r_resolved = root.resolve()
        except OSError:
            r_resolved = root
        candidates = [r_resolved.parent] if r_resolved.is_file() else [r_resolved]
        for cand in candidates:
            try:
                rel = resolved.relative_to(cand)
                if best_rel is None or len(rel.parts) < len(best_rel.parts):
                    best_rel = rel
            except ValueError:
                continue

    if best_rel is not None and best_rel.parts:
        return best_rel.as_posix()
    return p.name or raw_str


def _format_detection_location_relative(
    det: Mapping,
    evidence_roots: Sequence[Path] = (),
) -> Optional[str]:
    """Format '<relative_source>:<line>' for a detection dict."""
    attrs = det.get("attributes") if isinstance(det.get("attributes"), Mapping) else {}
    raw_file = det.get("source_file") or attrs.get("source_file") or attrs.get("source_path")
    src_file = _format_relative_evidence_path(raw_file, evidence_roots=evidence_roots)
    line_num = det.get("line_number")
    if line_num is None:
        line_num = attrs.get("line_number")
    if src_file:
        return f"{src_file}:{line_num}" if line_num is not None else src_file
    if line_num is not None:
        return f"line {line_num}"
    return None


def _format_display_output_path(path: Path) -> str:
    """Format an output path relative to cwd when inside cwd, avoiding home prefixes."""
    try:
        resolved = path.resolve()
        cwd_resolved = Path.cwd().resolve()
        if resolved.is_relative_to(cwd_resolved):
            return resolved.relative_to(cwd_resolved).as_posix()
    except OSError:
        pass
    return str(path)


def format_findings_verdict(sev_counts: Mapping[str, int]) -> str:
    """Build the plain-language severity verdict line."""
    ordered = ("critical", "high", "medium", "low")
    counts = {s: max(0, int(sev_counts.get(s, 0) or 0)) for s in ordered}
    total = sum(counts.values())
    if total == 0:
        return "No findings to review."
    parts = [f"{counts[s]} {s}" for s in ordered if counts[s] > 0]
    noun = "finding" if total == 1 else "findings"
    verb = "needs" if total == 1 else "need"
    return f"{total} {noun} {verb} review ({', '.join(parts)})."


def print_default_summary(
    result: PipelineExecutionResult,
    evidence_roots: Sequence[Path] = (),
) -> None:
    """Render the plain-language terminal summary for 'forensix <evidence>'."""
    manifest = result.run_manifest
    case_label = (manifest.case_id if manifest and manifest.case_id else None) or "case"

    border = "=" * 70
    print("\n" + border)
    print(f"ForensiX Summary ({case_label})")
    print(border)

    if result.report is None:
        print("Verdict: Analysis did not produce a report.")
        if manifest:
            for st in manifest.stages:
                for err in st.errors:
                    print(f"  Error ({st.stage_id}): {err}")
        print(border + "\n")
        return

    details = result.report.details if isinstance(result.report.details, Mapping) else {}
    detections = details.get("detections", [])
    matched_dets = sort_detection_dicts_by_severity(
        [d for d in detections if isinstance(d, Mapping) and d.get("matched", True)]
    )

    sev_counts = {s: 0 for s in VALID_SEVERITIES}
    for d in matched_dets:
        sev_counts[_normalize_finding_severity(d.get("severity"))] += 1

    print(f"Verdict: {format_findings_verdict(sev_counts)}\n")

    if isinstance(result.verbose_overview, Mapping) and result.verbose_overview.get("is_placeholder_only"):
        print("This folder has no forensic evidence files yet (placeholder only).")
        print("Try: forensix examples/case-synthetic\n")

    if matched_dets:
        grouped: dict = {}
        for d in matched_dets:
            r_name = d.get("rule_name") or "Unknown Rule"
            grouped.setdefault(r_name, []).append(d)

        print("Findings (highest severity first)\n")
        displayed_rules = list(grouped.items())[:25]
        for idx, (rule_name, matches) in enumerate(displayed_rules, start=1):
            count = len(matches)
            rule_time_str = "time" if count == 1 else "times"
            rule_sev = min(
                (_normalize_finding_severity(m.get("severity")) for m in matches),
                key=lambda s: SEVERITY_RANK[s],
            )

            parsed_dts = []
            for m in matches:
                parsed = _parse_iso_timestamp(m.get("start_timestamp"))
                if parsed is not None:
                    parsed_dts.append(parsed)

            if parsed_dts:
                start_dt = min(parsed_dts)
                end_dt = max(parsed_dts)
                if start_dt == end_dt:
                    time_line = f"     At {_format_dt(start_dt)} UTC"
                else:
                    time_line = f"     Between {_format_dt(start_dt)} and {_format_dt(end_dt)} UTC"
            else:
                time_line = "     Time not recorded"

            locations = list(
                dict.fromkeys(
                    loc
                    for loc in (
                        _format_detection_location_relative(m, evidence_roots=evidence_roots)
                        for m in matches
                    )
                    if loc
                )
            )
            if locations:
                time_line = f"{time_line} | {', '.join(locations)}"

            explanation = ""
            for m in matches:
                if m.get("explanation"):
                    explanation = str(m["explanation"])
                    break

            print(f"  {idx}. {rule_name} ({count} {rule_time_str}) [{rule_sev}]")
            print(time_line)
            if explanation:
                print(f"     {explanation}")
            print()

        if len(grouped) > 25:
            remaining = len(grouped) - 25
            print(f"  ... and {remaining} more kinds not shown. See the report for the full list.\n")

    sequences = details.get("incident_sequences", [])
    if isinstance(sequences, Sequence) and not isinstance(sequences, (str, bytes)):
        seq_list = [s for s in sequences if isinstance(s, Mapping)]
    else:
        seq_list = []

    print(f"Incident sequences ({len(seq_list)})\n")
    if not seq_list:
        print("  No multi-event incident sequences identified.\n")
    else:
        for seq_idx, seq in enumerate(seq_list[:15], start=1):
            sev = _normalize_finding_severity(seq.get("highest_severity")) if seq.get("highest_severity") else "info"
            ev_count = int(seq.get("event_count") or len(seq.get("events", [])))
            start_dt = _parse_iso_timestamp(seq.get("start_timestamp"))
            end_dt = _parse_iso_timestamp(seq.get("end_timestamp"))
            if start_dt and end_dt:
                if start_dt == end_dt:
                    span_str = f"{_format_dt(start_dt)} UTC"
                else:
                    span_str = f"{_format_dt(start_dt)} to {_format_dt(end_dt)} UTC"
            else:
                span_str = "time not recorded"
            ev_word = "event" if ev_count == 1 else "events"
            print(f"  {seq_idx}. [{sev}] {span_str} ({ev_count} {ev_word})")

            rel_str = _format_plain_relationships(seq.get("relationship_types", ()))
            print(f"     Linked by: {rel_str}")

            steps = seq.get("events", [])
            if isinstance(steps, Sequence):
                for step_idx, st in enumerate(steps, start=1):
                    if not isinstance(st, Mapping):
                        continue
                    st_dt = _parse_iso_timestamp(st.get("timestamp"))
                    st_time = f"{_format_dt(st_dt)} UTC" if st_dt else "No time recorded   "
                    desc = str(st.get("description") or st.get("event_type") or "Event").strip()
                    rel_src = _format_relative_evidence_path(st.get("source_path"), evidence_roots=evidence_roots)
                    s_line = st.get("source_line")
                    if rel_src and s_line is not None:
                        loc_suffix = f" ({rel_src}:{s_line})"
                    elif rel_src:
                        loc_suffix = f" ({rel_src})"
                    else:
                        loc_suffix = ""
                    print(f"     {step_idx:>2}) {st_time}  {desc}{loc_suffix}")
            print()

    host_warnings = _get_stage_messages(manifest, "host_analysis", "warnings")
    if host_warnings:
        print("Host log notice")
        for warn in host_warnings:
            _emit_wrapped(
                _sanitize_plain_text(warn, evidence_roots=evidence_roots),
                indent="    ",
                first_indent="  - ",
            )
        print()

    net_errors = _get_stage_errors(manifest, "network_analysis")
    if net_errors:
        print("Network capture notice")
        for err in net_errors:
            _emit_wrapped(
                f"Could not read capture: {_sanitize_plain_text(err, evidence_roots=evidence_roots)}",
                indent="    ",
                first_indent="  - ",
            )
        print()

    mem_warnings = _get_stage_messages(manifest, "memory_analysis", "warnings")
    mem_errors = _get_stage_errors(manifest, "memory_analysis")
    if mem_warnings or mem_errors:
        print("Memory analysis notice")
        for msg in list(mem_warnings) + list(mem_errors):
            _emit_wrapped(
                _sanitize_plain_text(msg, evidence_roots=evidence_roots),
                indent="    ",
                first_indent="  - ",
            )
        print()

    html_path: Optional[str] = None
    json_path: Optional[str] = None
    for p in result.output_files:
        p_obj = Path(p)
        if p_obj.suffix.lower() == ".html":
            html_path = _format_display_output_path(p_obj)
        elif p_obj.suffix.lower() == ".json" and "report" in p_obj.name:
            json_path = _format_display_output_path(p_obj)

    print("Reports")
    print(f"  HTML report : {html_path or 'Not generated'}")
    print(f"  JSON report : {json_path or 'Not generated'}")
    print("\nFindings are observations to review, not conclusions about compromise.")
    print(border + "\n")


_STAGE_PLAIN_NAMES = {
    "config_validation": "Config check",
    "preflight_verification": "Preflight check",
    "custody_initialization": "Custody start",
    "host_analysis": "Host analysis",
    "network_analysis": "Network analysis",
    "memory_analysis": "Memory analysis",
    "timeline_reconstruction": "Timeline",
    "correlation": "Correlation",
    "detection": "Detection",
    "report_synthesis": "Report writing",
    "custody_finalization": "Custody finalize",
    "run_manifest": "Run manifest",
}

_HOST_CATEGORY_LABELS = {
    "authentication": "auth",
    "credential_metadata": "credentials",
    "filesystem": "filesystem",
    "account": "accounts",
    "group": "groups",
    "privilege": "privileges",
    "persistence": "persistence",
    "log": "logs",
    "browser": "browser",
}


def _get_stage_messages(manifest: Any, stage_id: str, attr: str) -> List[str]:
    """Return recorded message strings ('errors' or 'warnings') for a pipeline stage ID."""
    if manifest is None:
        return []
    for st in getattr(manifest, "stages", ()) or ():
        if getattr(st, "stage_id", None) == stage_id:
            return [str(msg) for msg in (getattr(st, attr, ()) or ()) if msg]
    return []


def _get_stage_errors(manifest: Any, stage_id: str) -> List[str]:
    """Return recorded error strings for a given pipeline stage ID."""
    return _get_stage_messages(manifest, stage_id, "errors")


def _emit_wrapped(text: str, indent: str = "", first_indent: Optional[str] = None, max_len: int = 99) -> None:
    """Print text wrapped cleanly onto lines strictly under 100 characters without '...'."""
    if not text:
        print()
        return
    clean = " ".join(str(text).splitlines()).strip() if "\n" in str(text) else str(text).rstrip()
    init_ind = indent if first_indent is None else first_indent
    if len(init_ind + clean) <= max_len:
        print(f"{init_ind}{clean}")
        return
    wrapped = textwrap.wrap(
        clean,
        width=max_len,
        initial_indent=init_ind,
        subsequent_indent=indent,
        break_long_words=True,
        break_on_hyphens=False,
    )
    for line in wrapped:
        print(line)


_RE_PACKET_DESC = re.compile(
    r"^Observed\s+(?P<proto>[A-Za-z0-9]+)\s+packet\s+from\s+(?P<src>\S+)\s+to\s+(?P<dst>\S+)(?:\s+\[(?P<flags>[^\]]+)\])?$"
)


_RE_CORR_WINDOW = re.compile(
    r"^Events occurred within (\d+(?:\.\d+)?s) \(configured window: (\d+)(?:\.\d+)?s\)$"
)


def _format_correlation_description(
    raw_desc: object,
    evidence_roots: Sequence[Path] = (),
) -> str:
    """Format correlation descriptions into plain language without internal phrasing."""
    text = _sanitize_plain_text(raw_desc, evidence_roots=evidence_roots)
    m = _RE_CORR_WINDOW.match(text)
    if m:
        return f"Events occurred within {m.group(1)}, inside the {m.group(2)}s window."
    return text


def _format_network_description(raw_desc: object) -> str:
    """Format packet descriptions as 'A -> B (dst port P), flags F' when applicable."""
    text = _sanitize_plain_text(raw_desc)
    m = _RE_PACKET_DESC.match(text)
    if not m:
        return text
    src = m.group("src")
    dst = m.group("dst")
    flags = m.group("flags")
    dst_part = dst
    if ":" in dst:
        dst_port = dst.rsplit(":", 1)[1]
        if dst_port.isdigit():
            dst_part = f"{dst} (dst port {dst_port})"
    base = f"{src} -> {dst_part}"
    if flags:
        return f"{base}, flags {flags}"
    return base


def _sanitize_plain_text(
    text: object,
    evidence_roots: Sequence[Path] = (),
) -> str:
    """Ensure raw enum tokens and host root prefixes do not leak into terminal text."""
    s = " ".join(str(text or "").split())
    for raw_key, plain_lbl in PLAIN_RELATIONSHIP_LABELS.items():
        if raw_key in s:
            s = s.replace(raw_key, plain_lbl)
    prefixes: List[str] = []
    for root in evidence_roots:
        try:
            r_str = root.resolve().as_posix().rstrip("/")
        except OSError:
            r_str = str(root).rstrip("/")
        if r_str:
            prefixes.append(r_str + "/")
            prefixes.append(r_str.lstrip("/") + "/")
    for pref in sorted(set(prefixes), key=len, reverse=True):
        if pref in s:
            s = s.replace(pref, "")
    return s


def _wrap_kv_lines(prefix: str, items: Sequence[str], max_len: int = 99) -> List[str]:
    """Pack comma-separated 'label: count' items onto lines under max_len."""
    if not items:
        return [f"{prefix}none"]
    lines: List[str] = []
    cur = prefix
    cont_indent = " " * 4
    for item in items:
        sep = ", " if cur not in (prefix, cont_indent) else ""
        candidate = f"{cur}{sep}{item}"
        if len(candidate) > max_len and cur not in (prefix, cont_indent):
            lines.append(cur + ",")
            cur = f"{cont_indent}{item}"
        else:
            cur = candidate
    if cur:
        lines.append(cur)
    return lines


def _read_case_notes_readonly(
    case_id: Optional[str],
    output_files: Sequence[Path],
    requested_output_dir: Optional[Path] = None,
) -> List[Any]:
    """Load saved investigator notes for case_id without modifying or creating files."""
    if not case_id or case_id == "case":
        return []
    from forensix.notes_storage import get_notes_filename, load_notes

    search_dirs: List[Path] = []
    for p in output_files:
        parent = Path(p).parent
        if parent not in search_dirs:
            search_dirs.append(parent)
    if requested_output_dir is not None:
        req = Path(requested_output_dir)
        if req not in search_dirs:
            search_dirs.append(req)

    seen_ids = set()
    collected: List[Any] = []
    fname = get_notes_filename(case_id)
    for d in search_dirs:
        if not d.is_dir():
            continue
        notes_file = d / fname
        if not notes_file.is_file():
            continue
        try:
            doc = load_notes(notes_file, case_id=case_id)
        except Exception:
            continue
        for note in doc.notes:
            nid = getattr(note, "note_id", None) or (note.created_at, note.text)
            if nid not in seen_ids:
                seen_ids.add(nid)
                collected.append(note)
    return collected


def print_verbose_summary(
    result: PipelineExecutionResult,
    evidence_roots: Sequence[Path] = (),
    requested_output_dir: Optional[Path] = None,
) -> None:
    """Render the ordered 11-section plain-language full results view for 'forensix <evidence> -v'."""
    manifest = result.run_manifest
    raw_case_id = manifest.case_id if manifest and manifest.case_id else None
    case_label = raw_case_id or "case"
    overview = result.verbose_overview if isinstance(result.verbose_overview, Mapping) else {}

    def emit(line: str = "", indent: str = "  ") -> None:
        if not line:
            print()
            return
        _emit_wrapped(line, indent=indent, first_indent="")

    border = "=" * 70
    print()
    print(border)
    print(f"ForensiX Summary ({case_label}) - Full Results")
    if manifest and manifest.case_name:
        _emit_wrapped(f"Case name : {manifest.case_name}", indent="            ", first_indent="")
    ver_str = manifest.forensix_version if (manifest and manifest.forensix_version) else __version__
    print(f"Version   : ForensiX {ver_str}")
    print(border)

    details = result.report.details if (result.report is not None and isinstance(result.report.details, Mapping)) else {}

    # 1. Verdict and Findings
    print()
    print("1. Verdict and Findings")
    print("-" * 23)
    if result.report is None:
        emit("The run did not produce a report.")
    else:
        detections = details.get("detections", [])
        matched_dets = sort_detection_dicts_by_severity(
            [d for d in detections if isinstance(d, Mapping) and d.get("matched", True)]
        )
        sev_counts = {s: 0 for s in VALID_SEVERITIES}
        for d in matched_dets:
            sev_counts[_normalize_finding_severity(d.get("severity"))] += 1
        total_matched = len(matched_dets)
        if total_matched == 0:
            emit("No findings need review.")
            if overview.get("is_placeholder_only"):
                emit("This folder has no forensic evidence files yet (placeholder only).")
                emit("Try: forensix examples/case-synthetic -v")
        else:
            ordered_sev = ("critical", "high", "medium", "low")
            parts = [f"{sev_counts[s]} {s}" for s in ordered_sev if sev_counts[s] > 0]
            thing_word = "thing" if total_matched == 1 else "things"
            emit(f"Found {total_matched} {thing_word} that need a look ({', '.join(parts)}).")
            grouped: dict = {}
            for d in matched_dets:
                r_name = d.get("rule_name") or "Unknown Rule"
                grouped.setdefault(r_name, []).append(d)
            print()
            displayed_rules = list(grouped.items())[:25]
            for idx, (rule_name, matches) in enumerate(displayed_rules, start=1):
                count = len(matches)
                rule_time_str = "time" if count == 1 else "times"
                rule_sev = min(
                    (_normalize_finding_severity(m.get("severity")) for m in matches),
                    key=lambda s: SEVERITY_RANK[s],
                )
                parsed_dts = [
                    p for p in (_parse_iso_timestamp(m.get("start_timestamp")) for m in matches) if p is not None
                ]
                if parsed_dts:
                    s_dt, e_dt = min(parsed_dts), max(parsed_dts)
                    if s_dt == e_dt:
                        time_line = f"At {_format_dt(s_dt)} UTC"
                    else:
                        time_line = f"Between {_format_dt(s_dt)} and {_format_dt(e_dt)} UTC"
                else:
                    time_line = "Time not recorded"
                locs = list(
                    dict.fromkeys(
                        loc
                        for loc in (
                            _format_detection_location_relative(m, evidence_roots=evidence_roots)
                            for m in matches
                        )
                        if loc
                    )
                )
                if locs:
                    time_line = f"{time_line} | {', '.join(locs)}"
                raw_expl = next((str(m["explanation"]) for m in matches if m.get("explanation")), "")
                explanation = _sanitize_plain_text(raw_expl, evidence_roots=evidence_roots)
                _emit_wrapped(f"{idx}. {rule_name} ({count} {rule_time_str}) [{rule_sev}]", indent="     ", first_indent="  ")
                _emit_wrapped(time_line, indent="     ", first_indent="     ")
                if explanation:
                    _emit_wrapped(explanation, indent="     ", first_indent="     ")
            if len(grouped) > 25:
                emit(f"  (showing first 25 of {len(grouped)} - see the full report)")

    # 2. Incident Sequences
    print()
    sequences = details.get("incident_sequences", []) if result.report is not None else []
    seq_list = [s for s in sequences if isinstance(s, Mapping)] if isinstance(sequences, Sequence) else []
    print(f"2. Incident Sequences ({len(seq_list)})")
    print("-" * (22 + len(str(len(seq_list)))))
    if not seq_list:
        emit("No linked multi-event stories were found on this case.")
    else:
        story_word = "story" if len(seq_list) == 1 else "stories"
        emit(f"Built {len(seq_list)} ordered incident {story_word} from linked events.")
        shown_seqs = seq_list[:5]
        for seq_idx, seq in enumerate(shown_seqs, start=1):
            sev = _normalize_finding_severity(seq.get("highest_severity")) if seq.get("highest_severity") else "info"
            ev_count = int(seq.get("event_count") or len(seq.get("events", [])))
            s_dt = _parse_iso_timestamp(seq.get("start_timestamp"))
            e_dt = _parse_iso_timestamp(seq.get("end_timestamp"))
            if s_dt and e_dt:
                span = f"{_format_dt(s_dt)} UTC" if s_dt == e_dt else f"{_format_dt(s_dt)} to {_format_dt(e_dt)} UTC"
            else:
                span = "time not recorded"
            ev_word = "event" if ev_count == 1 else "events"
            _emit_wrapped(f"{seq_idx}. [{sev}] {span} ({ev_count} {ev_word})", indent="     ", first_indent="  ")
            _emit_wrapped(
                f"Linked by: {_format_plain_relationships(seq.get('relationship_types', ()))}",
                indent="     ",
                first_indent="     ",
            )
            steps = [st for st in seq.get("events", []) if isinstance(st, Mapping)] if isinstance(seq.get("events"), Sequence) else []
            shown_steps = steps[:15]
            for step_idx, st in enumerate(shown_steps, start=1):
                st_dt = _parse_iso_timestamp(st.get("timestamp"))
                st_time = f"{_format_dt(st_dt)} UTC" if st_dt else "No time recorded"
                raw_step_desc = st.get("description") or st.get("event_type") or "Event"
                desc = _sanitize_plain_text(raw_step_desc, evidence_roots=evidence_roots)
                if _RE_PACKET_DESC.match(desc):
                    desc = _format_network_description(desc)
                rel_src = _format_relative_evidence_path(st.get("source_path"), evidence_roots=evidence_roots)
                s_line = st.get("source_line")
                loc_suffix = f" ({rel_src}:{s_line})" if (rel_src and s_line is not None) else (f" ({rel_src})" if rel_src else "")
                step_prefix = f"     {step_idx:>2}) "
                _emit_wrapped(f"{st_time}  {desc}{loc_suffix}", indent="         ", first_indent=step_prefix)
            if ev_count > len(shown_steps) or seq.get("events_truncated"):
                emit(f"     (showing first {len(shown_steps)} of {ev_count} - see the full report)", indent="     ")
        if len(seq_list) > len(shown_seqs):
            emit(f"  (showing first {len(shown_seqs)} of {len(seq_list)} - see the full report)")

    # 3. Host Analysis
    print()
    print("3. Host Analysis")
    print("-" * 16)
    host_info = overview.get("host") if isinstance(overview.get("host"), Mapping) else {}
    host_total = int(
        host_info.get(
            "total",
            result.report.findings_summary.total_host_artifacts
            if (result.report is not None and result.report.findings_summary is not None)
            else 0,
        )
    )
    browser_cnt = int(host_info.get("browser_history_count", details.get("browser_history_count", 0) or 0))
    if host_total == 0:
        emit("No host artifacts were found in this evidence.")
    else:
        art_word = "artifact" if host_total == 1 else "artifacts"
        emit(f"Read {host_total} host {art_word} from system files and logs.")
    emit(f"  Total host artifacts: {host_total}")
    host_cats = host_info.get("by_category") if isinstance(host_info.get("by_category"), Mapping) else {}
    cat_items = [
        f"{_HOST_CATEGORY_LABELS.get(k, k.replace('_', ' '))}: {v}"
        for k, v in sorted(host_cats.items(), key=lambda kv: (-kv[1], kv[0]))
        if v > 0
    ]
    for line in _wrap_kv_lines("  By type: ", cat_items):
        emit(line, indent="    ")
    if browser_cnt == 0:
        emit("  No browser history found on this case.")
    else:
        emit(f"  Browser history: {browser_cnt} {'record' if browser_cnt == 1 else 'records'}")
    for warn in _get_stage_messages(manifest, "host_analysis", "warnings"):
        _emit_wrapped(
            f"Warning: {_sanitize_plain_text(warn, evidence_roots=evidence_roots)}",
            indent="    ",
            first_indent="  - ",
        )
    host_samples = list(host_info.get("samples", ()))[:3]
    if host_samples:
        emit("  First entries:")
        for s in host_samples:
            rel_p = _format_relative_evidence_path(s.get("source_path"), evidence_roots=evidence_roots) or "unknown"
            line_no = s.get("line_number")
            loc = f"{rel_p}:{line_no}" if line_no is not None else rel_p
            atype = str(s.get("artifact_type") or "artifact").replace("_", " ")
            raw = _sanitize_plain_text(s.get("raw_data") or "", evidence_roots=evidence_roots)
            entry = f"[{atype}] {loc}" + (f" | {raw}" if raw else "")
            _emit_wrapped(entry, indent="    ", first_indent="  - ")
        if host_total > len(host_samples):
            emit(f"  (showing first {len(host_samples)} of {host_total} - see the full report)")

    # 4. Network Results
    print()
    print("4. Network Results")
    print("-" * 18)
    net_info = overview.get("network") if isinstance(overview.get("network"), Mapping) else {}
    net_total = int(net_info.get("total_packets", details.get("network_packets_analyzed", 0) or 0))
    net_protos = net_info.get("by_protocol") if isinstance(net_info.get("by_protocol"), Mapping) else {}

    net_errors = _get_stage_errors(manifest, "network_analysis")
    if net_total == 0:
        if net_errors:
            emit("Found network capture file(s), but could not read packets from them.")
        else:
            emit("No network traffic was in the capture.")
    else:
        pkt_word = "packet" if net_total == 1 else "packets"
        emit(f"Read {net_total} {pkt_word} from the network capture.")
    emit(f"  Total packets: {net_total}")
    proto_items = [
        f"TCP: {int(net_protos.get('TCP', 0))}",
        f"DNS: {int(net_protos.get('DNS', 0))}",
        f"HTTP: {int(net_protos.get('HTTP', 0))}",
        f"TLS: {int(net_protos.get('TLS', 0))}",
        f"UDP: {int(net_protos.get('UDP', 0))}",
    ]
    for extra_p in sorted(net_protos):
        if extra_p not in ("TCP", "DNS", "HTTP", "TLS", "UDP") and int(net_protos[extra_p]) > 0:
            proto_items.append(f"{extra_p}: {int(net_protos[extra_p])}")
    for line in _wrap_kv_lines("  Protocols: ", proto_items):
        emit(line, indent="    ")
    dns_hl = [str(x) for x in net_info.get("dns_highlights", ()) if x]
    http_hl = [str(x) for x in net_info.get("http_highlights", ()) if x]
    tls_hl = [str(x) for x in net_info.get("tls_highlights", ()) if x]
    if dns_hl:
        _emit_wrapped("DNS queries: " + ", ".join(dns_hl), indent="    ", first_indent="  ")
    if http_hl:
        _emit_wrapped("HTTP targets: " + ", ".join(http_hl), indent="    ", first_indent="  ")
    if tls_hl:
        _emit_wrapped("TLS SNI: " + ", ".join(tls_hl), indent="    ", first_indent="  ")
    for err in net_errors:
        _emit_wrapped(
            f"Capture could not be read: {_sanitize_plain_text(err, evidence_roots=evidence_roots)}",
            indent="    ",
            first_indent="  - ",
        )
    net_samples = list(net_info.get("samples", ()))[:3]
    if net_samples:
        emit("  First entries:")
        for ns in net_samples:
            ns_dt = _parse_iso_timestamp(ns.get("timestamp"))
            ts = f"{_format_dt(ns_dt)} UTC" if ns_dt else "No time"
            desc = _format_network_description(ns.get("description") or ns.get("event_type") or "packet")
            _emit_wrapped(f"{ts}  {desc}", indent="    ", first_indent="  - ")
        if net_total > len(net_samples):
            emit(f"  (showing first {len(net_samples)} of {net_total} - see the full report)")

    # 5. Memory Results
    print()
    print("5. Memory Results")
    print("-" * 17)
    mem_info = overview.get("memory") if isinstance(overview.get("memory"), Mapping) else {}
    mem_total = int(mem_info.get("total", details.get("memory_artifacts_analyzed", 0) or 0))
    proc_list = [p for p in details.get("memory_processes", ()) if isinstance(p, Mapping)]
    proc_count = int(mem_info.get("process_count", len(proc_list)))
    mod_count = int(mem_info.get("module_count", 0))
    sock_count = int(mem_info.get("socket_count", 0))
    if mem_total == 0:
        emit("No memory artifacts were found on this case.")
    else:
        p_word = "process" if proc_count == 1 else "processes"
        m_word = "module" if mod_count == 1 else "modules"
        s_word = "socket" if sock_count == 1 else "sockets"
        emit(
            f"Found {mem_total} memory items ({proc_count} {p_word}, {mod_count} {m_word}, "
            f"{sock_count} {s_word})."
        )
    emit(f"  Total artifacts: {mem_total} (processes: {proc_count}, modules: {mod_count}, sockets: {sock_count})")
    shown_procs = proc_list[:3]
    if shown_procs:
        emit("  Processes:")
        for pr in shown_procs:
            pid = pr.get("pid")
            ppid = pr.get("ppid")
            pname = pr.get("process_name") or "unknown"
            cmd = _sanitize_plain_text(pr.get("cmdline") or "none", evidence_roots=evidence_roots)
            ppid_str = f" (ppid {ppid})" if ppid is not None else ""
            _emit_wrapped(f"PID {pid}{ppid_str}: {pname} | cmdline: {cmd}", indent="    ", first_indent="  - ")
        if proc_count > len(shown_procs):
            emit(f"  (showing first {len(shown_procs)} of {proc_count} processes - see the full report)")
    other_mem = list(mem_info.get("other_samples", ()))[:3]
    if other_mem:
        emit("  Modules & sockets:")
        for om in other_mem:
            if om.get("kind") == "module":
                mpath = om.get("driver_path") or om.get("module_name") or "module"
                _emit_wrapped(
                    f"Module: {mpath} (base {om.get('base_address')}, size {om.get('size_bytes')})",
                    indent="    ",
                    first_indent="  - ",
                )
            else:
                la = om.get("local_address") or "*"
                lp = om.get("local_port")
                ra = om.get("remote_address") or "*"
                rp = om.get("remote_port")
                lstr = f"{la}:{lp}" if lp is not None else la
                rstr = f"{ra}:{rp}" if rp is not None else ra
                _emit_wrapped(
                    f"Socket: {om.get('protocol')} {lstr} -> {rstr} ({om.get('state')}, PID {om.get('pid')})",
                    indent="    ",
                    first_indent="  - ",
                )
        other_total = mod_count + sock_count
        if other_total > len(other_mem):
            emit(f"  (showing first {len(other_mem)} of {other_total} modules/sockets - see the full report)")
    for warn in _get_stage_messages(manifest, "memory_analysis", "warnings"):
        _emit_wrapped(
            f"Notice: {_sanitize_plain_text(warn, evidence_roots=evidence_roots)}",
            indent="    ",
            first_indent="  - ",
        )
    for err in _get_stage_errors(manifest, "memory_analysis"):
        _emit_wrapped(
            f"Error: {_sanitize_plain_text(err, evidence_roots=evidence_roots)}",
            indent="    ",
            first_indent="  - ",
        )

    # 6. Timeline
    print()
    print("6. Timeline")
    print("-" * 11)
    tl_info = overview.get("timeline") if isinstance(overview.get("timeline"), Mapping) else {}
    tl_total = int(tl_info.get("total", details.get("total_timeline_events", 0) or 0))
    if tl_total == 0:
        emit("No timeline events were built from the evidence.")
    else:
        emit(f"Placed {tl_total} events into time order across all sources.")
    emit(f"  Total events: {tl_total}")
    tl_cats = tl_info.get("by_category") if isinstance(tl_info.get("by_category"), Mapping) else {}
    tl_cat_items = [
        f"{_HOST_CATEGORY_LABELS.get(k, k.replace('_', ' '))}: {v}"
        for k, v in sorted(tl_cats.items(), key=lambda kv: (-kv[1], kv[0]))
        if v > 0
    ]
    for line in _wrap_kv_lines("  By category: ", tl_cat_items):
        emit(line, indent="    ")
    earliest_dt = _parse_iso_timestamp(tl_info.get("earliest_timestamp"))
    latest_dt = _parse_iso_timestamp(tl_info.get("latest_timestamp"))
    if earliest_dt is not None and latest_dt is not None:
        if earliest_dt == latest_dt:
            emit(f"  Time range: {_format_dt(earliest_dt)} UTC")
        else:
            emit(f"  Time range: {_format_dt(earliest_dt)} UTC to {_format_dt(latest_dt)} UTC")
    tl_samples = list(tl_info.get("samples", ()))[:5]
    if tl_samples:
        emit("  First events:")
        for idx, ev in enumerate(tl_samples, start=1):
            ev_dt = _parse_iso_timestamp(ev.get("timestamp"))
            ts = f"{_format_dt(ev_dt)} UTC" if ev_dt else "No time recorded"
            cat = _HOST_CATEGORY_LABELS.get(str(ev.get("category") or ""), str(ev.get("category") or "event"))
            raw_desc = ev.get("description") or ev.get("event_type") or "event"
            desc = (
                _format_network_description(raw_desc)
                if cat == "network"
                else _sanitize_plain_text(raw_desc, evidence_roots=evidence_roots)
            )
            _emit_wrapped(f"{ts}  [{cat}] {desc}", indent="     ", first_indent=f"  {idx}) ")
        if tl_total > len(tl_samples):
            emit(f"  (showing first {len(tl_samples)} of {tl_total} - see the full report)")

    # 7. Correlation Links
    print()
    print("7. Correlation Links")
    print("-" * 20)
    corr_info = overview.get("correlations") if isinstance(overview.get("correlations"), Mapping) else {}
    corr_total = int(corr_info.get("total", details.get("total_correlations", 0) or 0))
    corr_trunc = bool(corr_info.get("truncated", details.get("correlations_truncated", False)))
    corr_skipped = int(corr_info.get("skipped", details.get("correlations_skipped", 0) or 0))
    if corr_total == 0:
        emit("No links were found between timeline events.")
    elif corr_trunc:
        emit(f"Found {corr_total:,} links (the list was capped, so some were not shown).")
    else:
        emit(f"Found {corr_total} links connecting related timeline events.")
    emit(f"  Total links: {corr_total}")
    corr_by_type = corr_info.get("by_type") if isinstance(corr_info.get("by_type"), Mapping) else {}
    corr_items = [
        f"{_format_plain_relationship_type(k)}: {v}"
        for k, v in sorted(corr_by_type.items(), key=lambda kv: (-kv[1], kv[0]))
        if v > 0
    ]
    for line in _wrap_kv_lines("  By link type: ", corr_items):
        emit(line, indent="    ")
    if corr_trunc:
        emit(f"  Cap notice: links capped at {corr_total:,}; {corr_skipped:,} candidates skipped.")
    corr_samples = list(corr_info.get("samples", ()))[:5]
    if corr_samples:
        emit("  Examples by link type:")
        for cs in corr_samples:
            lbl = _format_plain_relationship_type(cs.get("relationship_type"))
            desc = _format_correlation_description(
                cs.get("description") or "linked events",
                evidence_roots=evidence_roots,
            )
            _emit_wrapped(f"[{lbl}] {desc}", indent="    ", first_indent="  - ")
        if corr_total > len(corr_samples):
            emit(f"  (showing first {len(corr_samples)} of {corr_total} - see the full report)")

    # 8. Evidence Hashes and Chain of Custody
    print()
    print("8. Evidence Hashes and Chain of Custody")
    print("-" * 39)
    digests = list(manifest.evidence_digests) if (manifest and manifest.evidence_digests) else []
    ledger = result.custody_ledger
    c_events = list(ledger.events) if ledger is not None else []
    emit(
        f"Recorded {len(digests)} standalone evidence {'hash' if len(digests) == 1 else 'hashes'} "
        f"and {len(c_events)} custody {'entry' if len(c_events) == 1 else 'entries'}."
    )
    if overview.get("evidence_root"):
        _emit_wrapped(f"Evidence root: {overview['evidence_root']}", indent="    ", first_indent="  ")
    if not digests:
        emit("  No standalone binary evidence files were hashed separately.")
    else:
        emit(f"  Discrete evidence SHA-256 digests: {len(digests)}")
        shown_digests = digests[:5]
        for name, digest in shown_digests:
            _emit_wrapped(f"{name}: {digest}", indent="    ", first_indent="  - ")
        if len(digests) > len(shown_digests):
            emit(f"  (showing first {len(shown_digests)} of {len(digests)} - see the full report)")

    man_info = overview.get("manifest") if isinstance(overview.get("manifest"), Mapping) else None
    if man_info is None:
        emit("  Manifest check: not supplied")
    else:
        ver_cnt = int(man_info.get("verified_count", 0))
        mis_cnt = int(man_info.get("mismatch_count", 0))
        miss_cnt = int(man_info.get("missing_count", 0))
        tot_cnt = int(man_info.get("total_entries", 0))
        emit(f"  Manifest check: {ver_cnt} verified, {mis_cnt} mismatch, {miss_cnt} missing (of {tot_cnt})")

    if ledger is not None:
        chain_res = ledger.validate_chain()
        c_status = "verified" if chain_res.is_valid else "invalid"
        emit(f"  Custody ledger: {c_status} ({len(c_events)} events)")
        custody_audit = overview.get("custody_audit") if isinstance(overview.get("custody_audit"), Mapping) else None
        if custody_audit is not None:
            a_status = str(custody_audit.get("audit_status") or "UNKNOWN")
            valid_word = "YES" if custody_audit.get("is_valid") else "NO"
            items_cnt = int(custody_audit.get("items_tracked", 0) or 0)
            emit(f"  Custody Audit: {a_status} (Overall Valid: {valid_word}, {items_cnt} items tracked)")
        shown_c_events = c_events[:5]
        for cev in shown_c_events:
            raw_act = getattr(cev.action_type, "value", cev.action_type)
            act = str(raw_act).lower().replace("_", " ").capitalize()
            notes = _sanitize_plain_text(cev.notes or "", evidence_roots=evidence_roots)
            _emit_wrapped(f"{act}: {notes}" if notes else act, indent="    ", first_indent="  - ")
        if len(c_events) > len(shown_c_events):
            emit(f"  (showing first {len(shown_c_events)} of {len(c_events)} - see the full report)")
    else:
        emit("  Custody ledger: none recorded")

    # 9. Investigator Notes
    print()
    print("9. Investigator Notes")
    print("-" * 21)
    saved_notes = _read_case_notes_readonly(raw_case_id, result.output_files, requested_output_dir=requested_output_dir)
    note_word = "note" if len(saved_notes) == 1 else "notes"
    if not saved_notes:
        emit("No investigator notes saved for this case (0 notes).")
    else:
        emit(f"Found {len(saved_notes)} saved investigator {note_word} for this case.")
        shown_notes = saved_notes[:5]
        for sn in shown_notes:
            _emit_wrapped(
                f"[{sn.author}] ({sn.target}) {_sanitize_plain_text(sn.text, evidence_roots=evidence_roots)}",
                indent="    ",
                first_indent="  - ",
            )
        if len(saved_notes) > len(shown_notes):
            emit(f"  (showing first {len(shown_notes)} of {len(saved_notes)} - see the full report)")

    # 10. Stage Execution Summary
    print()
    print("10. Stage Execution Summary:")
    print("-" * 28)
    stages = list(manifest.stages) if manifest else []
    done_cnt = sum(1 for st in stages if str(st.status).lower() == "completed")
    emit(f"Finished {done_cnt} of {len(stages)} pipeline stages.")
    for idx, st in enumerate(stages, start=1):
        st_label = _STAGE_PLAIN_NAMES.get(st.stage_id, st.stage_id.replace("_", " ").capitalize())
        status_str = str(st.status).lower()
        rec_str = f"{st.records_produced} records" if st.records_produced > 0 else "-"
        emit(f"  {idx:02d}. {st_label:<18} {status_str:<9} ({st.duration_seconds:.4f}s, {rec_str})")
        for err in st.errors:
            _emit_wrapped(f"Error: {_sanitize_plain_text(err, evidence_roots=evidence_roots)}", indent="      ", first_indent="      ")
        for warn in st.warnings:
            _emit_wrapped(f"Warning: {_sanitize_plain_text(warn, evidence_roots=evidence_roots)}", indent="      ", first_indent="      ")

    # 11. Generated Reports
    print()
    print("11. Generated Reports")
    print("-" * 21)
    emit("Saved the full reports and run files to disk.")

    html_path: Optional[str] = None
    json_path: Optional[str] = None
    ledger_path: Optional[str] = None
    manifest_path: Optional[str] = None
    for p in result.output_files:
        p_obj = Path(p)
        disp = _format_display_output_path(p_obj)
        if p_obj.suffix.lower() == ".html":
            html_path = disp
        elif p_obj.name.startswith("report_") and p_obj.suffix.lower() == ".json":
            json_path = disp
        elif p_obj.name.startswith("ledger_") and p_obj.suffix.lower() == ".json":
            ledger_path = disp
        elif p_obj.name == "pipeline_manifest.json":
            manifest_path = disp

    _emit_wrapped(f"HTML report : {html_path or 'Not generated'}", indent="                ", first_indent="  ")
    _emit_wrapped(f"JSON report : {json_path or 'Not generated'}", indent="                ", first_indent="  ")
    _emit_wrapped(f"Custody file: {ledger_path or 'Not generated'}", indent="                ", first_indent="  ")
    _emit_wrapped(f"Manifest    : {manifest_path or 'Not generated'}", indent="                ", first_indent="  ")
    print()
    emit("Findings are observations to review, not conclusions about compromise.")
    print(border)
    print()


def execute_pipeline_cli(argv: Optional[Sequence[str]] = None) -> int:
    """Execute the pipeline CLI with the given command line arguments."""
    parser = build_pipeline_parser()
    args = parser.parse_args(argv)

    # 1. Resolve configuration
    try:
        if args.config is not None:
            if not args.config.exists():
                print(f"Error: Configuration file not found: '{args.config}'", file=sys.stderr)
                return EXIT_CONFIG_ERROR

            base_config = load_case_config_from_file(args.config)

            # Apply explicit CLI overrides if provided
            evidence_pcaps = (
                tuple(args.evidence_pcap)
                if args.evidence_pcap is not None
                else base_config.evidence_pcap_files
            )
            evidence_mems = (
                tuple(args.evidence_mem)
                if args.evidence_mem is not None
                else base_config.evidence_mem_files
            )
            report_fmts = (
                tuple(args.format)
                if args.format is not None
                else base_config.report_formats
            )
            domains = (
                tuple(args.domains)
                if args.domains is not None
                else base_config.enabled_domains
            )

            config = CaseConfig(
                case_id=args.case_id if args.case_id is not None else base_config.case_id,
                case_name=args.case_name if args.case_name is not None else base_config.case_name,
                investigator=args.investigator if args.investigator is not None else base_config.investigator,
                actor_role=args.actor_role if args.actor_role != "Forensic Analyst" else base_config.actor_role,
                actor_org=args.actor_org if args.actor_org is not None else base_config.actor_org,
                evidence_host_dir=args.evidence_host_dir if args.evidence_host_dir is not None else base_config.evidence_host_dir,
                evidence_pcap_files=evidence_pcaps,
                evidence_mem_files=evidence_mems,
                manifest_path=args.manifest if args.manifest is not None else base_config.manifest_path,
                custody_ledger_path=args.custody_ledger if args.custody_ledger is not None else base_config.custody_ledger_path,
                output_dir=args.output_dir if args.output_dir is not None else base_config.output_dir,
                report_formats=report_fmts,
                enabled_domains=domains,
                log_year=args.log_year if args.log_year is not None else base_config.log_year,
                allow_symlinks=args.allow_symlinks or base_config.allow_symlinks,
                overwrite=args.overwrite or base_config.overwrite,
                fail_fast=args.fail_fast or base_config.fail_fast,
            )
        else:
            # Build directly from CLI arguments
            pcaps = tuple(args.evidence_pcap) if args.evidence_pcap else ()
            mems = tuple(args.evidence_mem) if args.evidence_mem else ()
            fmts = tuple(args.format) if args.format else ("json", "html")
            domains = tuple(args.domains) if args.domains else ALL_DOMAINS
            out_d = args.output_dir if args.output_dir is not None else Path("reports")

            config = CaseConfig(
                case_id=args.case_id,
                case_name=args.case_name,
                investigator=args.investigator,
                actor_role=args.actor_role,
                actor_org=args.actor_org,
                evidence_host_dir=args.evidence_host_dir,
                evidence_pcap_files=pcaps,
                evidence_mem_files=mems,
                manifest_path=args.manifest,
                custody_ledger_path=args.custody_ledger,
                output_dir=out_d,
                report_formats=fmts,
                enabled_domains=domains,
                log_year=args.log_year,
                allow_symlinks=args.allow_symlinks,
                overwrite=args.overwrite,
                fail_fast=args.fail_fast,
            )

        # Validate configuration semantics
        val_errors = validate_case_config(config)
        if val_errors:
            print("Configuration Validation Errors:", file=sys.stderr)
            for err in val_errors:
                print(f"  • {err}", file=sys.stderr)
            return EXIT_CONFIG_ERROR

    except Exception as exc:
        print(f"Configuration Error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR

    # 2. Execute pipeline
    if args.verbose:
        print(f"Starting ForensiX Investigation Pipeline (case_id: {config.case_id or 'none'})...")

    result = run_pipeline(config)

    # 3. Render summary
    print_pipeline_summary(result)
    if args.show_findings:
        print_pipeline_findings(result)

    return result.exit_code


def pipeline_main(argv: Optional[Sequence[str]] = None) -> int:
    """Main CLI entrypoint for forensix run."""
    return execute_pipeline_cli(argv)


if __name__ == "__main__":
    sys.exit(pipeline_main())
