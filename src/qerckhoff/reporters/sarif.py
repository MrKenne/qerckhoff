"""SARIF reporter: the format GitHub code scanning reads (SARIF 2.1.0)."""

import json
from collections.abc import Iterable
from pathlib import Path
from urllib.parse import quote

from qerckhoff import __version__
from qerckhoff.core.finding import Finding
from qerckhoff.core.registry import registry
from qerckhoff.core.rule import Rule
from qerckhoff.core.severity import Severity
from qerckhoff.rule_docs import RULE_DOCS

SARIF_VERSION = "2.1.0"
SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"

LEVELS = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}

# GitHub sorts alerts by this 0-10 score (as a string): 9.0 and up is shown
# as critical, 7.0-8.9 high, 4.0-6.9 medium, below 4.0 low.
SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.0",
    Severity.LOW: "3.0",
    Severity.INFO: "1.0",
}


def _registered_rules() -> list[type[Rule]]:
    from qerckhoff import rules  # noqa: F401  (importing registers the rules)

    classes = [r if isinstance(r, type) else type(r) for r in registry.all()]
    return sorted(classes, key=lambda cls: cls.rule_id)


def _rule_entry(rule: type[Rule]) -> dict[str, object]:
    doc = RULE_DOCS.get(rule.rule_id)
    entry: dict[str, object] = {
        "id": rule.rule_id,
        "name": rule.__name__,
        "shortDescription": {"text": rule.title},
        "fullDescription": {"text": doc.what if doc else rule.title},
        "defaultConfiguration": {"level": LEVELS[rule.severity]},
        "properties": {
            "security-severity": SECURITY_SEVERITY[rule.severity],
            "tags": ["security", "cryptography"],
        },
    }
    if doc:
        entry["help"] = {
            "text": f"{doc.note}\nMore: qerckhoff explain {rule.rule_id}"
        }
    return entry


def _artifact(path: str, base: Path) -> dict[str, str]:
    """Where the file is: relative to the base folder when possible."""
    target = Path(path).resolve()
    try:
        relative = target.relative_to(base)
    except ValueError:
        return {"uri": target.as_uri()}
    return {"uri": quote(relative.as_posix()), "uriBaseId": "%SRCROOT%"}


def _result(
    finding: Finding, index_of: dict[str, int], base: Path
) -> dict[str, object]:
    region: dict[str, object] = {"startLine": finding.line}
    if finding.snippet:
        region["snippet"] = {"text": finding.snippet}
    result: dict[str, object] = {
        "ruleId": finding.rule_id,
        "level": LEVELS[finding.severity],
        "message": {"text": finding.message},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": _artifact(finding.path, base),
                    "region": region,
                }
            }
        ],
    }
    if finding.rule_id in index_of:
        result["ruleIndex"] = index_of[finding.rule_id]
    return result


def build_sarif(
    findings: Iterable[Finding], root: Path | None = None
) -> dict[str, object]:
    """The report as plain Python data. Paths are made relative to `root`
    (the current folder by default)."""
    base = (root if root is not None else Path.cwd()).resolve()
    rule_classes = _registered_rules()
    index_of = {rule.rule_id: n for n, rule in enumerate(rule_classes)}
    ordered = sorted(findings, key=lambda f: (f.path, f.line, f.rule_id))
    return {
        "$schema": SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "qerckhoff",
                        "version": __version__,
                        "rules": [_rule_entry(rule) for rule in rule_classes],
                    }
                },
                "results": [_result(f, index_of, base) for f in ordered],
            }
        ],
    }


def format_sarif(
    findings: Iterable[Finding], root: Path | None = None
) -> str:
    """The report as SARIF text, without a trailing newline."""
    return json.dumps(build_sarif(findings, root), indent=2)
