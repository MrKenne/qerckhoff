"""The logic behind each CLI command, kept separate from argument parsing."""

from dataclasses import dataclass
from pathlib import Path

from qerckhoff.core.severity import Severity
from qerckhoff.discovery import find_scripts
from qerckhoff.reporters.text import format_text
from qerckhoff.scanner import scan_file

EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2


@dataclass(frozen=True)
class ScanResult:
    """What a scan produced: text for stdout, messages for stderr, exit code."""

    report: str
    errors: tuple[str, ...]
    exit_code: int


def _failure(message: str) -> ScanResult:
    return ScanResult("", (message,), EXIT_ERROR)


def run_scan(target: str, fail_on: Severity = Severity.INFO) -> ScanResult:
    """Scan a file, or every shell script in a folder.

    The exit code is 2 if anything went wrong, otherwise 1 if a finding is
    at least as severe as `fail_on`, otherwise 0.
    """
    path = Path(target)
    if not path.exists():
        return _failure(f"error: {target} does not exist")
    if path.is_file():
        files = [path]
        is_folder = False
    elif path.is_dir():
        files = find_scripts(path)
        is_folder = True
    else:
        return _failure(f"error: {target} is not a file or a folder")

    if is_folder and not files:
        return ScanResult("No shell scripts found.", (), EXIT_CLEAN)

    findings = []
    errors: list[str] = []
    for file in files:
        try:
            findings.extend(scan_file(file))
        except OSError as exc:
            reason = exc.strerror or str(exc)
            errors.append(f"error: cannot read {file.as_posix()}: {reason}")

    if errors:
        exit_code = EXIT_ERROR
    elif any(finding.severity >= fail_on for finding in findings):
        exit_code = EXIT_FINDINGS
    else:
        exit_code = EXIT_CLEAN

    report = format_text(findings) if findings or not errors else ""
    return ScanResult(report, tuple(errors), exit_code)