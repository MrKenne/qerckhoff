"""Run every registered rule over one file."""

from pathlib import Path

from qerckhoff import rules  # noqa: F401  (importing registers the rules)
from qerckhoff.core.finding import Finding
from qerckhoff.core.registry import registry
from qerckhoff.frontends.c import C_SUFFIXES, parse_c
from qerckhoff.frontends.python import parse_python
from qerckhoff.frontends.shell import parse_shell
from qerckhoff.rules.c_checks import check_c
from qerckhoff.suppress import apply_suppressions


def _rules():
    for rule in registry.all():
        yield rule() if isinstance(rule, type) else rule


def scan_text(path: str, text: str) -> list[Finding]:
    """Scan source text.

    A `.py` path is read as Python, `.c` and `.h` as C, anything else as shell.
    Every rule also gets the raw text through check_source(). Findings that an
    inline `qerckhoff: ignore` comment covers are dropped at the end.
    """
    findings: list[Finding] = []
    suffix = Path(path).suffix.lower()
    if suffix == ".py":
        calls = parse_python(text)
        for rule in _rules():
            findings.extend(rule.check_python(path, calls))
    elif suffix in C_SUFFIXES:
        c_calls = parse_c(text)
        for rule in _rules():
            findings.extend(check_c(rule, path, c_calls))
    else:
        commands = parse_shell(text)
        for rule in _rules():
            findings.extend(rule.check(path, commands))
    for rule in _rules():
        findings.extend(rule.check_source(path, text))
    ordered = sorted(findings, key=lambda finding: (finding.line, finding.rule_id))
    return apply_suppressions(ordered, text)


def scan_file(path: str | Path) -> list[Finding]:
    file = Path(path)
    text = file.read_text(encoding="utf-8-sig", errors="replace")
    return scan_text(file.as_posix(), text)
