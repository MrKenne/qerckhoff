"""JSON reporter: a stable, machine-readable view of the findings."""

import json
from collections.abc import Iterable

from qerckhoff import __version__
from qerckhoff.core.finding import Finding
from qerckhoff.core.severity import Severity

SCHEMA_VERSION = 1


def _severity(finding: Finding) -> str:
    return finding.severity.name.lower()


def finding_to_dict(finding: Finding) -> dict[str, object]:
    return {
        "rule_id": finding.rule_id,
        "severity": _severity(finding),
        "message": finding.message,
        "path": finding.path,
        "line": finding.line,
        "snippet": finding.snippet,
    }


def build_report(
    findings: Iterable[Finding], files_scanned: int = 0
) -> dict[str, object]:
    """The report as plain Python data (dicts, lists, strings, numbers)."""
    ordered = sorted(findings, key=lambda f: (f.path, f.line, f.rule_id))
    by_severity = {level.name.lower(): 0 for level in sorted(Severity, reverse=True)}
    for finding in ordered:
        by_severity[_severity(finding)] += 1
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": "qerckhoff", "version": __version__},
        "summary": {
            "files_scanned": files_scanned,
            "findings": len(ordered),
            "by_severity": by_severity,
        },
        "findings": [finding_to_dict(finding) for finding in ordered],
    }


def format_json(findings: Iterable[Finding], files_scanned: int = 0) -> str:
    """The report as JSON text, without a trailing newline."""
    return json.dumps(build_report(findings, files_scanned), indent=2)
