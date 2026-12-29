"""Command-line entry point."""

import argparse
import sys
from pathlib import Path

from qerckhoff import __version__
from qerckhoff.commands import EXIT_ERROR, FORMATS, ScanResult, run_scan
from qerckhoff.core.severity import Severity
from qerckhoff.explain import run_explain
from qerckhoff.inventory_command import INVENTORY_FORMATS, run_inventory
from qerckhoff.report_command import add_report_parser, run_report_cli
from qerckhoff.tls_command import add_tls_parser, run_tls_cli


def _add_output_options(parser: argparse.ArgumentParser, formats) -> None:
    parser.add_argument(
        "--format",
        dest="output_format",
        type=str.lower,
        choices=formats,
        default="text",
        help="report format (default: text)",
    )
    parser.add_argument(
        "-o",
        "--output",
        metavar="FILE",
        help="write the report to FILE instead of printing it",
    )


def _add_settings_options(parser: argparse.ArgumentParser) -> None:
    settings = parser.add_mutually_exclusive_group()
    settings.add_argument(
        "--config",
        metavar="FILE",
        help="read settings from FILE instead of <folder>/.qerckhoff.toml",
    )
    settings.add_argument(
        "--no-config",
        action="store_true",
        help="ignore any .qerckhoff.toml",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="qerckhoff",
        description="Educational static analyzer for cryptographic misuse.",
    )
    parser.add_argument(
        "--version", action="version", version=f"qerckhoff {__version__}"
    )
    commands = parser.add_subparsers(dest="command")

    scan = commands.add_parser("scan", help="scan a script or a folder")
    scan.add_argument("path", help="a script, or a folder to search")
    scan.add_argument(
        "--fail-on",
        type=str.lower,
        choices=[level.name.lower() for level in Severity],
        default="info",
        help="exit with 1 when a finding has at least this severity",
    )
    _add_output_options(scan, FORMATS)
    _add_settings_options(scan)

    add_tls_parser(commands)
    add_report_parser(commands)
    inventory = commands.add_parser(
        "inventory", help="list the cryptography a script or folder uses"
    )
    inventory.add_argument("path", help="a script, or a folder to search")
    _add_output_options(inventory, INVENTORY_FORMATS)
    _add_settings_options(inventory)

    explain = commands.add_parser(
        "explain", help="explain a rule in plain language"
    )
    explain.add_argument(
        "rule_id",
        nargs="?",
        metavar="RULE_ID",
        help="for example QK001; leave it out to list all rules",
    )
    return parser


def _write_report(report: str, destination: str) -> str | None:
    """Write the report to a file; return an error message on failure."""
    target = Path(destination)
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(report + "\n", encoding="utf-8", newline="\n")
    except OSError as exc:
        return f"error: cannot write {destination}: {exc}"
    return None


def _emit(result: ScanResult, output: str | None) -> int:
    """Print notes, errors and the report; return the exit code."""
    for note in result.notes:
        print(note, file=sys.stderr)
    for error in result.errors:
        print(error, file=sys.stderr)
    exit_code = result.exit_code
    if result.report:
        if output:
            problem = _write_report(result.report, output)
            if problem is None:
                print(f"Report written to {output}")
            else:
                print(problem, file=sys.stderr)
                exit_code = EXIT_ERROR
        else:
            print(result.report)
    return exit_code


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if getattr(args, "report_command", False):
        return run_report_cli(args)
    if getattr(args, "tls_command", False):
        return run_tls_cli(args)
    if args.command is None:
        parser.print_help()
        return 0
    if args.command == "explain":
        explained = run_explain(args.rule_id)
        for error in explained.errors:
            print(error, file=sys.stderr)
        if explained.report:
            print(explained.report)
        return explained.exit_code
    if args.command == "inventory":
        result = run_inventory(
            args.path, args.output_format, args.config, not args.no_config
        )
    else:
        result = run_scan(
            args.path,
            Severity.from_name(args.fail_on),
            args.output_format,
            args.config,
            not args.no_config,
        )
    return _emit(result, args.output)
