"""Command-line entry point for Qerckhoff."""

import argparse
import sys
from typing import Optional, Sequence

from qerckhoff import __version__
from qerckhoff.commands import EXIT_ERROR, run_scan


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
        "scan", help="scan a shell script for cryptographic misuse"
    )
    scan.add_argument("path", help="the script to scan")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        report, code = run_scan(args.path)
        print(report, file=sys.stderr if code == EXIT_ERROR else sys.stdout)
        return code
    parser.print_help()
    return 0