"""Run every registered rule over one file."""

from pathlib import Path

from qerckhoff import rules  # noqa: F401  (importing registers the rules)
from qerckhoff.core.finding import Finding
from qerckhoff.core.registry import registry
from qerckhoff.frontends.python import parse_python
from qerckhoff.frontends.shell import parse_shell


def _rules():
    for rule in registry.all():
        yield rule() if isinstance(rule, type) else rule


def scan_text(path: str, text: str) -> list[Finding]:
    """Scan source text. A `.py` path is read as Python, anything else as shell.

    Every rule also gets the raw text through check_source().
    """
    findings: list[Finding] = []
    if Path(path).suffix.lower() == ".py":
        calls = parse_python(text)
        for rule in _rules():
            findings.extend(rule.check_python(path, calls))
    else:
        commands = parse_shell(text)
        for rule in _rules():
            findings.extend(rule.check(path, commands))
    for rule in _rules():
        findings.extend(rule.check_source(path, text))
    return sorted(findings, key=lambda finding: (finding.line, finding.rule_id))


def scan_file(path: str | Path) -> list[Finding]:
    file = Path(path)
    text = file.read_text(encoding="utf-8", errors="replace")
    return scan_text(file.as_posix(), text)
