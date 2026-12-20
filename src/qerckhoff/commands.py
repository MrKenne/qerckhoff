"""The logic behind each CLI command, kept separate from argument parsing."""

from pathlib import Path

from qerckhoff.reporters.text import format_text
from qerckhoff.scanner import scan_file

EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2


def run_scan(target: str) -> tuple[str, int]:
    """Scan one file. Returns (text to print, exit code)."""
    path = Path(target)
    if not path.is_file():
        return f"error: {target} is not a file", EXIT_ERROR
    findings = scan_file(path)
    exit_code = EXIT_FINDINGS if findings else EXIT_CLEAN
    return format_text(findings), exit_code