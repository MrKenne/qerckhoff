"""Run every registered rule over a script and collect the findings."""

from pathlib import Path

from qerckhoff import rules  # noqa: F401  (importing registers the rules)
from qerckhoff.core.finding import Finding
from qerckhoff.core.registry import registry
from qerckhoff.frontends.shell import parse_shell


def scan_text(path: str, text: str) -> list[Finding]:
    """Scan script text. `path` is only used to label the findings."""
    commands = parse_shell(text)
    findings: list[Finding] = []
    for rule in registry.all():
        findings.extend(rule.check(path, commands))
    return sorted(findings, key=lambda f: (f.line, f.rule_id))


def scan_file(path: Path) -> list[Finding]:
    """Read and scan one file. Bad bytes are replaced, not fatal."""
    text = path.read_text(encoding="utf-8", errors="replace")
    return scan_text(path.as_posix(), text)