"""
Command-Line Interface for ForensiX (V1 Evidence Foundation).

Provides entry-point orchestration for analyzing a single evidence file,
generating a standardized JSON report, and outputting a concise terminal summary.
"""

import argparse
from datetime import datetime
import json
import os
from pathlib import Path
import sys
from typing import List, Optional, Sequence, Tuple

from forensix import __version__
from forensix.analyzer import analyze_evidence
from forensix.reporter import DEFAULT_REPORTS_DIR, generate_json_report
from forensix.triage_models import (
    ALL_TRIAGE_STAGES,
    TriageConfig,
    TriageResult,
    TriageStage,
    TriageStageStatus,
)
from forensix.timeline_cli import (
    build_timeline_parser,
    execute_timeline_cli,
    timeline_main,
)
from forensix.triage_orchestrator import TriageOrchestrator


def build_parser() -> argparse.ArgumentParser:
    """Build and configure the command-line argument parser for V1 single-file analysis."""
    parser = argparse.ArgumentParser(
        prog="python3 -m forensix",
        usage="forensix <evidence-folder-or-case.json> [options]",
        description="ForensiX - Automated Digital Forensics & Incident Triage Platform (V1)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Runs a full multi-domain analysis and prints a plain-language summary when given\n"
            "an evidence folder or case.json file:\n"
            "  forensix <evidence-folder-or-case.json>\n\n"
            "Or analyzes a single regular evidence file in binary read-only mode.\n\n"
            "For controlled investigation pipeline and case runner, use: python3 -m forensix case --help\n"
            "For controlled multi-domain investigation pipeline (V9), use: python3 -m forensix run --help\n"
            "For automated multi-stage incident triage, use: python3 -m forensix triage --help\n"
            "For timeline reconstruction and querying, use: python3 -m forensix timeline --help\n"
            "For integrated correlation & detection investigation, use: python3 -m forensix investigate --help\n"
            "For network PCAP forensics and triage, use: python3 -m forensix pcap --help\n"
            "For Schema 8.0 advanced triage, manifest verification, and custody tracking, use: python3 -m forensix advanced --help\n"
            "For Schema 8.0 manifest generation and integrity verification, use: python3 -m forensix manifest --help\n"
            "For Schema 8.0 custody ledger initialization, transfer, and auditing, use: python3 -m forensix custody --help"
            "\n\nOther commands, and when to use them:\n\n"
            "  forensix note       Add or read notes about the case. Adding a note saves\n"
            "                      something new, so it runs on its own.\n"
            "  forensix manifest   Create or check a list of evidence hashes. Creating one\n"
            "                      saves a new record, so it runs on its own.\n"
            "  forensix custody    Show or change the chain-of-custody record. Changes are\n"
            "                      a separate step.\n"
            "  forensix timeline   Search the timeline by user, event type, or file. The\n"
            "                      full view only shows a summary.\n"
            "  forensix pcap       Look at network captures on their own.\n"
            "  forensix memory     Look at memory data on its own.\n"
            "  forensix triage     Look at host files and logs on their own.\n"
            "                      The full view already includes all three.\n"
            "  forensix case       Another way to run the full analysis, with more options.\n"
            "  forensix run        The V9 run with a case file. The default command covers\n"
            "                      the same analysis.\n"
            "  forensix pipeline   Run the V9 pipeline with its own options.\n\n"
            "  forensix --help     Show this help.\n"
            "  forensix --version  Show the version number."
        ),
    )

    parser.add_argument(
        "evidence_file",
        help="Path to the forensic evidence file to analyze.",
    )

    parser.add_argument(
        "-o",
        "--output-dir",
        default=DEFAULT_REPORTS_DIR,
        type=Path,
        help=f"Directory to store generated JSON reports (default: {DEFAULT_REPORTS_DIR}/).",
    )

    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Show the 12-stage execution table.",
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"ForensiX {__version__}",
    )

    return parser


def build_triage_parser() -> argparse.ArgumentParser:
    """Build and configure the command-line argument parser for V2.9 automated triage."""
    parser = argparse.ArgumentParser(
        prog="python3 -m forensix triage",
        description="ForensiX - Automated Digital Forensics & Incident Triage Platform (V2.9 Triage Orchestrator)",
        epilog="Executes deterministic 9-stage pipeline and outputs structured reports to the configured directory.",
    )

    parser.add_argument(
        "evidence_directory",
        help="Path to the evidence directory containing forensic artifacts and logs.",
    )

    parser.add_argument(
        "--case-id",
        default=None,
        help="Incident case tracking identifier (e.g. CASE-2026-001).",
    )

    parser.add_argument(
        "--case-name",
        default=None,
        help="Human-readable title or description for the incident investigation.",
    )

    parser.add_argument(
        "--investigator",
        default=None,
        help="Name or identification of the handling forensic investigator.",
    )

    parser.add_argument(
        "-o",
        "--output-dir",
        default=None,
        type=Path,
        help="Destination directory for generated reports (JSON, CSV, HTML).",
    )

    parser.add_argument(
        "--format",
        action="append",
        dest="formats",
        choices=["json", "csv", "html"],
        help="Report presentation format to generate (can be specified multiple times: --format json --format html).",
    )

    parser.add_argument(
        "--skip-reports",
        action="store_true",
        default=False,
        help="Skip generating physical report files on disk.",
    )

    parser.add_argument(
        "--disable-stage",
        action="append",
        dest="disabled_stages",
        choices=list(ALL_TRIAGE_STAGES),
        help="Disable a specific triage stage from execution (can be specified multiple times).",
    )

    parser.add_argument(
        "--v4",
        action="store_true",
        default=False,
        help="Execute the V4 integrated investigation pipeline (evidence -> timeline -> correlation -> detection -> reporting).",
    )

    parser.add_argument(
        "--matched-only",
        action="store_true",
        default=False,
        help="Filter detection report to only include matched detection rules.",
    )

    parser.add_argument(
        "--log-year",
        type=int,
        default=None,
        dest="log_year",
        help=(
            "Explicit four-digit calendar year context (e.g. 2026) for yearless "
            "BSD/RFC3164 syslog timestamps. ForensiX never infers or guesses the year automatically."
        ),
    )

    parser.add_argument(
        "-v",
        "--version",
        action="version",
        version=f"ForensiX {__version__}",
    )

    return parser


def execute_triage_cli(argv: Optional[Sequence[str]] = None) -> tuple[int, Optional[TriageResult]]:
    """
    Execute V2.9 Automated Triage Orchestration from command-line arguments.

    Validates inputs, constructs TriageConfig, executes TriageOrchestrator,
    and displays a concise, deterministic terminal summary with stage statuses and report paths.

    Exit-code semantics:
        0: Successful triage pipeline execution (stages_failed == 0).
        1: Pipeline execution failure (stages_failed > 0) or CLI input validation error.
        2: CLI syntax error / unrecognized argument / missing required positional argument (argparse default).

    Returns:
        tuple[int, Optional[TriageResult]]: (exit_code, result)
            exit_code: 0 on successful pipeline completion, 1 on error or pipeline failure.
            result: TriageResult instance if execution proceeded, or None on input validation failure.
    """
    parser = build_triage_parser()
    args = parser.parse_args(argv)

    if getattr(args, "v4", False) or getattr(args, "matched_only", False):
        from forensix.triage_cli import execute_investigation_cli
        v4_code, v4_report = execute_investigation_cli(argv)
        return v4_code, None

    evidence_path = Path(args.evidence_directory)

    # 1. Input Validation: evidence path existence and directory check
    if not evidence_path.exists():
        print(f"Error: Evidence directory does not exist: '{args.evidence_directory}'", file=sys.stderr)
        return 1, None

    if not evidence_path.is_dir():
        print(f"Error: Evidence path is not a directory: '{args.evidence_directory}'", file=sys.stderr)
        return 1, None

    # 2. Case ID validation if provided
    if args.case_id is not None and not args.case_id.strip():
        print("Error: Case ID cannot be empty or whitespace.", file=sys.stderr)
        return 1, None

    # 3. Resolve report formats
    if args.formats:
        report_formats = tuple(args.formats)
    else:
        report_formats = ("json", "csv", "html")

    # 4. Resolve enabled stages
    if args.disabled_stages:
        for st in args.disabled_stages:
            if st not in ALL_TRIAGE_STAGES:
                print(f"Error: Invalid stage name to disable: '{st}'. Valid stages: {ALL_TRIAGE_STAGES}", file=sys.stderr)
                return 1, None
        disabled_set = set(args.disabled_stages)
        enabled_stages = tuple(s for s in ALL_TRIAGE_STAGES if s not in disabled_set)
    else:
        enabled_stages = ALL_TRIAGE_STAGES

    # 5. Construct TriageConfig and invoke TriageOrchestrator
    try:
        config = TriageConfig(
            evidence_path=str(evidence_path.resolve()),
            case_id=args.case_id.strip() if args.case_id else None,
            case_name=args.case_name.strip() if args.case_name else None,
            investigator=args.investigator.strip() if args.investigator else None,
            output_dir=str(Path(args.output_dir).resolve()) if args.output_dir else None,
            enabled_stages=enabled_stages,
            report_formats=report_formats,
            skip_reports=args.skip_reports,
            log_timestamp_year=getattr(args, "log_year", None),
        )
        orchestrator = TriageOrchestrator(config)
        result = orchestrator.run()
    except (ValueError, TypeError) as err:
        print(f"Error: Configuration error: {err}", file=sys.stderr)
        return 1, None
    except Exception as err:
        print(f"Internal Error: An unexpected error occurred: {err}", file=sys.stderr)
        return 1, None

    # 6. Display concise, structured terminal summary
    print("=" * 60)
    print(f"ForensiX Automated Incident Triage (v{__version__})")
    print("=" * 60)
    if result.config.case_id:
        print(f"Case ID      : {result.config.case_id}")
    if result.config.case_name:
        print(f"Case Name    : {result.config.case_name}")
    if result.config.investigator:
        print(f"Investigator : {result.config.investigator}")
    print(f"Evidence     : {result.summary.evidence_root}")
    print(f"Triage ID    : {result.triage_id}")
    print("-" * 60)
    print("Pipeline Stages:")

    total_stages = len(result.stage_results)
    for idx, stage in enumerate(result.stage_results, start=1):
        num_str = f"[{idx}/{total_stages}]"
        st_name = stage.stage_id
        status = stage.status
        dur_str = f"{stage.duration_seconds:.4f}s" if stage.duration_seconds is not None else "-"
        rec_str = f"{stage.records_produced} records"

        pad = 28 - len(st_name)
        dots = "." * max(pad, 2)
        print(f"  {num_str} {st_name} {dots} {status} ({rec_str}, {dur_str})")

        if status == TriageStageStatus.FAILED.value:
            err_msg = stage.errors[0].error_message if stage.errors else "Stage execution failed"
            print(f"        Error: {err_msg}")
        elif status == TriageStageStatus.SKIPPED.value:
            reason = stage.warnings[0] if stage.warnings else "Prerequisite not satisfied"
            print(f"        Reason: {reason}")
        elif status == TriageStageStatus.PARTIAL.value:
            warn = stage.warnings[0] if stage.warnings else "Partial output produced"
            print(f"        Warning: {warn}")

    print("-" * 60)
    if result.report_files:
        print("Generated Reports:")
        for fmt, p in result.report_files:
            print(f"  {fmt.upper():<5} : {p}")
        print("-" * 60)
    elif not result.config.skip_reports and result.report:
        print("Report : In-memory report generated (no output directory specified)")
        print("-" * 60)

    status_label = "SUCCESS" if result.summary.is_success else "FAILED"
    print(f"Triage Result : {status_label}")
    print(f"Total Duration: {result.summary.total_duration_seconds:.4f}s")
    print(f"Artifacts     : {result.summary.total_artifacts} total")
    print("=" * 60)

    exit_code = 0 if result.summary.is_success else 1
    return exit_code, result


def triage_main(argv: Optional[Sequence[str]] = None) -> int:
    """
    Main CLI entry point for V2.9 Automated Triage Orchestration.

    Validates inputs, constructs TriageConfig, executes TriageOrchestrator,
    and displays a concise, deterministic summary with stage statuses and report paths.

    Returns:
        int: 0 on successful pipeline completion, non-zero on error or failure.
    """
    exit_code, _ = execute_triage_cli(argv)
    return exit_code



DEFAULT_RESULTS_DIR = Path("forensix-results")


def _has_existing_forensix_output(out_dir: Path) -> bool:
    """Return True if out_dir already contains generated ForensiX pipeline output."""
    if not out_dir.exists() or not out_dir.is_dir():
        return False
    for pattern in ("report_*.json", "report_*.html", "ledger_*.json", "pipeline_manifest.json"):
        if any(out_dir.glob(pattern)):
            return True
    return False


def _next_timestamped_dir(parent_dir: Path) -> Path:
    """Build a fresh YYYYMMDD-HHMMSS subdirectory path that does not yet exist."""
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    candidate = parent_dir / stamp
    suffix = 1
    while candidate.exists():
        candidate = parent_dir / f"{stamp}_{suffix}"
        suffix += 1
    return candidate


def resolve_default_output_dir(requested_output_dir: Optional[Path]) -> Path:
    """
    Resolve output directory for 'forensix <evidence>'.

    - Default (requested_output_dir is None): new timestamped folder under ./forensix-results/.
    - With -o <dir>: uses <dir> directly when empty of ForensiX outputs, otherwise a fresh
      timestamped subfolder inside <dir>.
    """
    if requested_output_dir is None:
        return _next_timestamped_dir(DEFAULT_RESULTS_DIR)
    if _has_existing_forensix_output(requested_output_dir):
        return _next_timestamped_dir(requested_output_dir)
    return requested_output_dir


def build_default_evidence_parser() -> argparse.ArgumentParser:
    """Build CLI option parser for the default 'forensix <evidence>' command."""
    from forensix.case_config import ALL_DOMAINS, SUPPORTED_REPORT_FORMATS

    parser = argparse.ArgumentParser(
        prog="forensix <evidence>",
        description="Run full ForensiX analysis on an evidence folder or case.json file.",
    )
    parser.add_argument("-o", "--output-dir", type=Path, default=None, help="Output directory.")
    parser.add_argument("--case-id", default=None, help="Incident tracking identifier.")
    parser.add_argument("--case-name", default=None, help="Human-readable incident title.")
    parser.add_argument("--investigator", default=None, help="Lead forensic investigator name.")
    parser.add_argument("--actor-role", default="Forensic Analyst", help="Custodian role.")
    parser.add_argument("--actor-org", default=None, help="Laboratory or organization name.")
    parser.add_argument("--evidence-pcap", "--pcap", type=Path, nargs="+", default=None)
    parser.add_argument("--evidence-mem", "--mem", type=Path, nargs="+", default=None)
    parser.add_argument("--manifest", type=Path, default=None)
    parser.add_argument("--custody-ledger", type=Path, default=None)
    parser.add_argument("--format", nargs="+", choices=list(SUPPORTED_REPORT_FORMATS), default=None)
    parser.add_argument("--domains", nargs="+", choices=list(ALL_DOMAINS), default=None)
    parser.add_argument("--log-year", type=int, default=None)
    parser.add_argument("--allow-symlinks", action="store_true")
    parser.add_argument("--overwrite", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--fail-fast", action="store_true")
    parser.add_argument("-v", "--verbose", action="store_true", help="Show the 12-stage execution table.")
    return parser


def _discover_folder_pcaps(directory: Path, *, allow_symlinks: bool = False) -> Tuple[Path, ...]:
    """Discover PCAP capture files inside an evidence folder in deterministic order."""
    from forensix.triage_cli import is_pcap_path

    discovered: List[Path] = []
    for current_dir, dir_names, file_names in os.walk(directory, followlinks=False):
        dir_names.sort()
        file_names.sort()
        current_path = Path(current_dir)
        for fname in file_names:
            file_path = current_path / fname
            if not allow_symlinks and file_path.is_symlink():
                continue
            if file_path.is_file() and is_pcap_path(file_path):
                discovered.append(file_path)
    return tuple(sorted(discovered))


def _is_forensix_memory_json(
    file_path: Path,
    *,
    max_bytes: int = 50 * 1024 * 1024,
) -> bool:
    """Return True if file_path is a readable ForensiX or Volatility 3 JSON memory artifact file."""
    from forensix.memory_cli import is_supported_memory_artifact_file

    return is_supported_memory_artifact_file(file_path, max_bytes=max_bytes)


_DEFAULT_RAW_MEMORY_EXTENSIONS = frozenset({".raw", ".mem", ".dmp", ".vmem", ".lime"})


def _discover_folder_memory_files(directory: Path, *, allow_symlinks: bool = False) -> Tuple[Path, ...]:
    """Discover ForensiX JSON, Volatility 3 JSON, and raw memory image files in deterministic order."""
    discovered: List[Path] = []
    for current_dir, dir_names, file_names in os.walk(directory, followlinks=False):
        dir_names.sort()
        file_names.sort()
        current_path = Path(current_dir)
        for fname in file_names:
            file_path = current_path / fname
            if not allow_symlinks and file_path.is_symlink():
                continue
            if file_path.is_file() and (
                _is_forensix_memory_json(file_path)
                or file_path.suffix.lower() in _DEFAULT_RAW_MEMORY_EXTENSIONS
            ):
                discovered.append(file_path)
    return tuple(sorted(discovered))


def execute_default_evidence_cli(
    evidence_target: Path,
    argv: Optional[Sequence[str]] = None,
) -> int:
    """Execute the default 'forensix <evidence>' flow and print a plain-language summary."""
    from forensix.case_config import (
        ALL_DOMAINS,
        CaseConfig,
        load_case_config_from_file,
        validate_case_config,
    )
    from forensix.pipeline_cli import (
        print_default_summary,
        print_verbose_summary,
    )
    from forensix.pipeline_engine import EXIT_CONFIG_ERROR, run_pipeline

    parser = build_default_evidence_parser()
    args = parser.parse_args(list(argv) if argv is not None else [])

    try:
        from forensix.triage_cli import is_pcap_path

        target = Path(evidence_target)
        case_json_path: Optional[Path] = None
        single_pcap_file: Optional[Path] = None
        single_mem_file: Optional[Path] = None
        if target.is_file() and target.name == "case.json":
            case_json_path = target
            case_root = target.parent
        elif target.is_file() and is_pcap_path(target):
            single_pcap_file = target
            case_root = target.parent
        elif target.is_file() and (
            _is_forensix_memory_json(target)
            or (
                target.suffix.lower() in _DEFAULT_RAW_MEMORY_EXTENSIONS
                and target.stat().st_size > 0
            )
        ):
            single_mem_file = target
            case_root = target.parent
        elif target.is_dir():
            case_root = target
            candidate_cfg = target / "case.json"
            if candidate_cfg.is_file():
                case_json_path = candidate_cfg
        else:
            print(f"Error: Evidence path is not a folder or case.json: '{evidence_target}'", file=sys.stderr)
            return EXIT_CONFIG_ERROR

        out_dir = resolve_default_output_dir(args.output_dir)

        if case_json_path is not None:
            base_config = load_case_config_from_file(case_json_path)
            config = CaseConfig(
                case_id=args.case_id if args.case_id is not None else base_config.case_id,
                case_name=args.case_name if args.case_name is not None else base_config.case_name,
                investigator=args.investigator if args.investigator is not None else base_config.investigator,
                actor_role=args.actor_role if args.actor_role != "Forensic Analyst" else base_config.actor_role,
                actor_org=args.actor_org if args.actor_org is not None else base_config.actor_org,
                evidence_host_dir=base_config.evidence_host_dir,
                evidence_pcap_files=(
                    tuple(args.evidence_pcap)
                    if args.evidence_pcap is not None
                    else base_config.evidence_pcap_files
                ),
                evidence_mem_files=(
                    tuple(args.evidence_mem)
                    if args.evidence_mem is not None
                    else base_config.evidence_mem_files
                ),
                manifest_path=args.manifest if args.manifest is not None else base_config.manifest_path,
                custody_ledger_path=(
                    args.custody_ledger
                    if args.custody_ledger is not None
                    else base_config.custody_ledger_path
                ),
                output_dir=out_dir,
                report_formats=(
                    tuple(args.format)
                    if args.format is not None
                    else base_config.report_formats
                ),
                enabled_domains=(
                    tuple(args.domains)
                    if args.domains is not None
                    else base_config.enabled_domains
                ),
                log_year=args.log_year if args.log_year is not None else base_config.log_year,
                allow_symlinks=args.allow_symlinks or base_config.allow_symlinks,
                overwrite=False,
                fail_fast=args.fail_fast or base_config.fail_fast,
            )
        else:
            if single_pcap_file is not None:
                host_dir_arg: Optional[Path] = None
                discovered_pcaps = (
                    tuple(args.evidence_pcap)
                    if args.evidence_pcap is not None
                    else (single_pcap_file,)
                )
                discovered_mem = tuple(args.evidence_mem) if args.evidence_mem else ()
            elif single_mem_file is not None:
                host_dir_arg = None
                discovered_pcaps = tuple(args.evidence_pcap) if args.evidence_pcap else ()
                discovered_mem = (
                    tuple(args.evidence_mem)
                    if args.evidence_mem is not None
                    else (single_mem_file,)
                )
            else:
                host_dir_arg = target
                network_enabled = args.domains is None or "network" in args.domains
                memory_enabled = args.domains is None or "memory" in args.domains
                discovered_pcaps = (
                    tuple(args.evidence_pcap)
                    if args.evidence_pcap is not None
                    else (
                        _discover_folder_pcaps(target, allow_symlinks=args.allow_symlinks)
                        if network_enabled
                        else ()
                    )
                )
                discovered_mem = (
                    tuple(args.evidence_mem)
                    if args.evidence_mem is not None
                    else (
                        _discover_folder_memory_files(target, allow_symlinks=args.allow_symlinks)
                        if memory_enabled
                        else ()
                    )
                )
            config = CaseConfig(
                case_id=args.case_id,
                case_name=args.case_name,
                investigator=args.investigator,
                actor_role=args.actor_role,
                actor_org=args.actor_org,
                evidence_host_dir=host_dir_arg,
                evidence_pcap_files=discovered_pcaps,
                evidence_mem_files=discovered_mem,
                manifest_path=args.manifest,
                custody_ledger_path=args.custody_ledger,
                output_dir=out_dir,
                report_formats=tuple(args.format) if args.format else ("json", "html"),
                enabled_domains=tuple(args.domains) if args.domains else ALL_DOMAINS,
                log_year=args.log_year,
                allow_symlinks=args.allow_symlinks,
                overwrite=False,
                fail_fast=args.fail_fast,
            )

        validate_case_config(config)
    except Exception as exc:
        print(f"Configuration Error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR

    result = run_pipeline(config)
    evidence_roots: List[Path] = []
    if config.evidence_host_dir is not None:
        evidence_roots.append(config.evidence_host_dir)
    for mem_p in config.evidence_mem_files:
        if mem_p.is_dir():
            evidence_roots.append(mem_p)
    evidence_roots.append(case_root)
    if args.verbose:
        print_verbose_summary(
            result,
            evidence_roots=evidence_roots,
            requested_output_dir=args.output_dir,
        )
    else:
        print_default_summary(result, evidence_roots=evidence_roots)
    return result.exit_code


def main(argv: Optional[Sequence[str]] = None) -> int:
    """
    Main CLI entry point for ForensiX.

    Supports:
    - Full Case Pipeline Shorthand: forensix <evidence_dir> [case options]
    - V1 Single Evidence File Analysis: python3 -m forensix <file> [-o output_dir]
    - V2.9 End-to-End Automated Triage: python3 -m forensix triage <evidence_dir> [options]

    Returns:
        int: 0 on success, non-zero on failure.
    """
    raw_args = list(sys.argv[1:] if argv is None else argv)
    if raw_args and raw_args[0] == "case":
        from forensix.case_cli import case_main
        return case_main(raw_args[1:])
    if raw_args and raw_args[0] in ("run", "pipeline"):
        from forensix.pipeline_cli import pipeline_main
        return pipeline_main(raw_args[1:])
    if raw_args and raw_args[0] in ("pcap", "network"):
        from forensix.triage_cli import pcap_main
        return pcap_main(raw_args[1:])
    if raw_args and raw_args[0] in ("memory", "mem"):
        from forensix.memory_cli import memory_main
        return memory_main(raw_args[1:])
    if raw_args and raw_args[0] in ("investigate", "triage-v4"):
        from forensix.triage_cli import investigation_main
        return investigation_main(raw_args[1:])
    if raw_args and raw_args[0] == "triage":
        if any(flag in raw_args for flag in ("--v4", "--investigate", "--matched-only")):
            from forensix.triage_cli import triage_main as triage_v4_main
            filtered_args = [a for a in raw_args[1:] if a != "--v4"]
            return triage_v4_main(filtered_args)
        return triage_main(raw_args[1:])
    if raw_args and raw_args[0] in ("advanced", "report8"):
        from forensix.advanced_cli import advanced_main
        return advanced_main(raw_args[1:])
    if raw_args and raw_args[0] == "manifest":
        from forensix.manifest_cli import manifest_main
        return manifest_main(raw_args[1:])
    if raw_args and raw_args[0] == "custody":
        from forensix.custody_cli import custody_main
        return custody_main(raw_args[1:])
    if raw_args and raw_args[0] in ("note", "notes"):
        from forensix.notes_cli import run_note_cli
        return run_note_cli(raw_args[1:])
    if raw_args and raw_args[0] == "timeline":
        return timeline_main(raw_args[1:])
    if raw_args and not raw_args[0].startswith("-"):
        from forensix.triage_cli import is_pcap_path

        target_arg = Path(raw_args[0])
        if target_arg.is_dir() or (
            target_arg.is_file()
            and (
                target_arg.name == "case.json"
                or is_pcap_path(target_arg)
                or _is_forensix_memory_json(target_arg)
                or (
                    target_arg.suffix.lower() in _DEFAULT_RAW_MEMORY_EXTENSIONS
                    and target_arg.stat().st_size > 0
                )
            )
        ):
            return execute_default_evidence_cli(target_arg, raw_args[1:])

    parser = build_parser()
    args = parser.parse_args(argv)

    evidence_path = Path(args.evidence_file)

    # Validate target exists and is a regular file before starting analysis
    if not evidence_path.exists():
        print(f"Error: Evidence file does not exist: '{args.evidence_file}'", file=sys.stderr)
        return 1

    if evidence_path.is_dir():
        print(
            f"Error: Expected a regular evidence file, but target is a directory: '{args.evidence_file}'",
            file=sys.stderr,
        )
        return 1

    if not evidence_path.is_file():
        print(
            f"Error: Target path is not a regular file: '{args.evidence_file}'",
            file=sys.stderr,
        )
        return 1

    try:
        # 1. Orchestrate analysis (Registration -> Metadata -> Hashing -> Unified Result)
        analysis_result = analyze_evidence(evidence_path)

        # 2. Generate JSON forensic report
        report_path = generate_json_report(analysis_result, output_dir=args.output_dir)

        # 3. Display concise terminal summary
        print("=" * 50)
        print("ForensiX Analysis Complete")
        print("=" * 50)
        print(f"Evidence ID : {analysis_result.evidence.evidence_id}")
        print(f"File        : {analysis_result.file.filename}")
        print(f"Size        : {analysis_result.file.size} bytes")
        type_label = analysis_result.file.type
        if not type_label and analysis_result.file.extension.lower() in {".log", ".syslog", ".auth"}:
            type_label = "text/plain"
        print(f"Type        : {type_label or 'unknown'}")
        print(f"MD5         : {analysis_result.hashes.md5}")
        print(f"SHA-256     : {analysis_result.hashes.sha256}")
        if analysis_result.hashes.sha512:
            print(f"SHA-512     : {analysis_result.hashes.sha512}")
        print(f"Report      : {report_path}")
        print("=" * 50)
        return 0

    except (FileNotFoundError, IsADirectoryError, ValueError) as err:
        print(f"Error: {err}", file=sys.stderr)
        return 1
    except PermissionError as err:
        print(
            f"Error: Permission denied accessing evidence or writing report: {err}",
            file=sys.stderr,
        )
        return 1
    except OSError as err:
        print(f"Error: Filesystem I/O failure: {err}", file=sys.stderr)
        return 1
    except Exception as err:
        print(f"Internal Error: An unexpected error occurred: {err}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
