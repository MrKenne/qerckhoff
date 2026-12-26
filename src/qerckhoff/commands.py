"""The `scan` command: collect files, run the rules, build the report."""

from dataclasses import dataclass
from pathlib import Path

from qerckhoff.core.finding import Finding
from qerckhoff.core.severity import Severity
from qerckhoff.discovery import find_scripts
from qerckhoff.reporters.json_report import format_json
from qerckhoff.reporters.sarif import format_sarif
from qerckhoff.reporters.text import format_text
from qerckhoff.scanner import scan_file

EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2

FORMATS = ("text", "json", "sarif")


@dataclass(frozen=True)
class ScanResult:
    report: str
    errors: tuple[str, ...]
    exit_code: int


def run_scan(
    target: str,
    fail_on: Severity = Severity.INFO,
    output_format: str = "text",
) -> ScanResult:
    """Scan a file or a folder and return the report plus the exit code."""
    root = Path(target)
    if not root.exists():
        return ScanResult("", (f"error: {target} does not exist",), EXIT_ERROR)

    files = [root] if root.is_file() else find_scripts(root)
    if not files and output_format == "text":
        return ScanResult("No shell scripts found.", (), EXIT_CLEAN)

    findings: list[Finding] = []
    errors: list[str] = []
    for file in files:
        try:
            findings.extend(scan_file(file))
        except OSError as exc:
            errors.append(f"error: cannot read {file}: {exc}")

    if output_format == "json":
        report = format_json(findings, len(files) - len(errors))
    elif output_format == "sarif":
        report = format_sarif(findings)
    else:
        report = format_text(findings)

    if errors:
        exit_code = EXIT_ERROR
    elif any(finding.severity >= fail_on for finding in findings):
        exit_code = EXIT_FINDINGS
    else:
        exit_code = EXIT_CLEAN
    return ScanResult(report, tuple(errors), exit_code)
