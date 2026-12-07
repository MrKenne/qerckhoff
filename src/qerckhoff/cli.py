"""Command-line entry point for Qerckhoff."""

import argparse
from typing import Optional, Sequence

from qerckhoff import __version__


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
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    parser.parse_args(argv)
    parser.print_help()
    return 0