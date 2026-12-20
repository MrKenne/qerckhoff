"""Plain-text output, one finding per line."""

from collections.abc import Iterable

from qerckhoff.core.finding import Finding


def format_finding(finding: Finding) -> str:
    """One line: path:line: RULE [severity] message."""
    return (
        f"{finding.location}: {finding.rule_id} "
        f"[{finding.severity.label}] {finding.message}"
    )


def format_text(findings: Iterable[Finding]) -> str:
    """The whole report: sorted lines plus a one-line summary."""
    ordered = sorted(findings, key=lambda f: (f.path, f.line, f.rule_id))
    if not ordered:
        return "No findings."
    lines = [format_finding(finding) for finding in ordered]
    noun = "finding" if len(ordered) == 1 else "findings"
    return "\n".join(lines) + f"\n\n{len(ordered)} {noun}"