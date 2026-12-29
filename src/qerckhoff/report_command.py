"""The ``report`` command: a quantum readiness report for a file or folder."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from qerckhoff.commands import EXIT_CLEAN, EXIT_ERROR, EXIT_FINDINGS, ScanResult
from qerckhoff.inventory_command import run_inventory
from qerckhoff.readiness import build_readiness
from qerckhoff.reporters.readiness_report import (
    format_readiness_json,
    format_readiness_markdown,
    format_readiness_text,
)

RENDERERS = {
    "text": format_readiness_text,
    "markdown": format_readiness_markdown,
    "json": format_readiness_json,
}
REPORT_FORMATS = tuple(RENDERERS)


def run_report(
    target,
    output_format="text",
    config_path=None,
    use_config=True,
    fail_under=None,
) -> ScanResult:
    """Build the readiness report. Exit 1 if ``fail_under`` is not reached."""
    result = run_inventory(
        target,
        output_format="json",
        config_path=config_path,
        use_config=use_config,
    )
    try:
        inventory = json.loads(result.report)
    except ValueError:
        return result
    if not isinstance(inventory, dict):
        return result

    readiness = build_readiness(inventory)
    report = RENDERERS[output_format](readiness)
    exit_code = result.exit_code
    percent = readiness["summary"]["ready_percent"]
    if (
        exit_code == EXIT_CLEAN
        and fail_under is not None
        and percent is not None
        and percent < fail_under
    ):
        exit_code = EXIT_FINDINGS
    return ScanResult(
        report=report,
        errors=result.errors,
        exit_code=exit_code,
        notes=result.notes,
    )


def _percent(value: str) -> int:
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{value!r} is not a whole number") from None
    if not 0 <= number <= 100:
        raise argparse.ArgumentTypeError("must be between 0 and 100")
    return number


def add_report_parser(subparsers) -> None:
    """Register the ``report`` subcommand."""
    parser = subparsers.add_parser(
        "report", help="print a quantum readiness report"
    )
    parser.add_argument("path", help="file or folder to read")
    parser.add_argument("--format", choices=REPORT_FORMATS, default="text")
    parser.add_argument("-o", "--output", default=None, help="write to this file")
    parser.add_argument(
        "--fail-under",
        type=_percent,
        default=None,
        metavar="PERCENT",
        help="exit 1 if fewer than PERCENT of the uses are rated ok",
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--config", default=None, help="use this config file")
    group.add_argument("--no-config", action="store_true", help="ignore config")
    parser.set_defaults(report_command=True)


def run_report_cli(args: argparse.Namespace) -> int:
    """Run the report for parsed arguments and return the exit code."""
    config = Path(args.config) if args.config else None
    result = run_report(
        Path(args.path),
        output_format=args.format,
        config_path=config,
        use_config=not args.no_config,
        fail_under=args.fail_under,
    )
    for line in (*result.notes, *result.errors):
        print(line, file=sys.stderr)
    if result.exit_code == EXIT_ERROR and not result.report.strip():
        return result.exit_code
    if args.output:
        try:
            Path(args.output).write_text(result.report, encoding="utf-8")
        except OSError as exc:
            print(f"error: cannot write {args.output}: {exc}", file=sys.stderr)
            return EXIT_ERROR
        print(f"Report written to {args.output}")
    else:
        sys.stdout.write(result.report)
    return result.exit_code
