"""Command-line entry point for Qerckhoff."""

import argparse
import sys
from typing import Optional, Sequence

from qerckhoff import __version__
from qerckhoff.commands import run_scan
from qerckhoff.core.severity import Severity


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="qerckhoff",
        description=(
            "Qerckhoff: an educational cryptography scanner and learning lab. "
            "Not an audited security tool."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"qerckhoff {__version__}",
    )
    subparsers = parser.add_subparsers(dest="command", metavar="<command>")
    scan = subparsers.add_parser(
        "scan", help="scan shell scripts for cryptographic misuse"
    )
    scan.add_argument("path", help="a script, or a folder of scripts")
    scan.add_argument(
        "--fail-on",
        default="info",
        type=str.lower,
        choices=[severity.label for severity in Severity],
        metavar="LEVEL",
        help=(
            "exit with 1 only if a finding is at least this severe "
            "(info, low, medium, high, critical; default: info, "
            "so any finding fails)"
        ),
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        result = run_scan(args.path, Severity.from_name(args.fail_on))
        if result.report:
            print(result.report)
        for message in result.errors:
            print(message, file=sys.stderr)
        return result.exit_code
    parser.print_help()
    return 0