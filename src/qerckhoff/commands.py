"""The `scan` command: collect files, run the rules, build the report."""

from dataclasses import dataclass
from pathlib import Path

from qerckhoff.config import Config, ConfigError, find_config, load_config
from qerckhoff.core.finding import Finding
from qerckhoff.core.severity import Severity
from qerckhoff.discovery import find_scripts, relative_path
from qerckhoff.parse_check import parse_warning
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
    notes: tuple[str, ...] = ()


def load_settings(
    root: Path, config_path: str | None, use_config: bool
) -> tuple[Config, Path | None]:
    """Pick the settings file: --config wins, then <folder>/.qerckhoff.toml."""
    if not use_config:
        return Config(), None
    found = Path(config_path) if config_path else find_config(root)
    if found is None:
        return Config(), None
    return load_config(found), found


def run_scan(
    target: str,
    fail_on: Severity = Severity.INFO,
    output_format: str = "text",
    config_path: str | None = None,
    use_config: bool = True,
) -> ScanResult:
    """Scan a file or a folder and return the report plus the exit code."""
    root = Path(target)
    if not root.exists():
        return ScanResult("", (f"error: {target} does not exist",), EXIT_ERROR)
    try:
        config, used = load_settings(root, config_path, use_config)
    except ConfigError as exc:
        return ScanResult("", (f"error: {exc}",), EXIT_ERROR)
    notes = (f"note: using {used.as_posix()}",) if used else ()

    base = root if root.is_dir() else root.parent
    files = [root] if root.is_file() else find_scripts(root, config.exclude)
    if not files and output_format == "text":
        return ScanResult("No shell scripts found.", (), EXIT_CLEAN, notes)

    findings: list[Finding] = []
    errors: list[str] = []
    parse_notes: list[str] = []
    for file in files:
        try:
            found = scan_file(file)
        except OSError as exc:
            errors.append(f"error: cannot read {file}: {exc}")
            continue
        problem = parse_warning(file)
        if problem:
            parse_notes.append(problem)
        ignored = config.ignored_rules(relative_path(file, base))
        findings.extend(item for item in found if item.rule_id not in ignored)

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
    return ScanResult(report, tuple(errors), exit_code, (*notes, *parse_notes))
