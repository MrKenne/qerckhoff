"""Inline suppressions: a comment like `# qerckhoff: ignore QK001`."""

import re

from qerckhoff.core.finding import Finding

_MARKER = re.compile(
    r"qerckhoff:\s*ignore\b"
    r"(?P<ids>(?:[ \t]+QK\d{3}(?:[ \t]*,[ \t]*QK\d{3})*)?)",
    re.IGNORECASE,
)
_RULE_ID = re.compile(r"QK\d{3}", re.IGNORECASE)
_COMMENT_STARTS = ("#", "//", "/*")


def _parse(line: str) -> frozenset[str] | None:
    """None: no marker. Empty set: every rule. Otherwise the listed ids."""
    match = _MARKER.search(line)
    if match is None:
        return None
    ids = frozenset(item.upper() for item in _RULE_ID.findall(match.group("ids")))
    # "ignore QK1" is a typo: do not silently hide every rule.
    if not ids and re.match(r"[ \t]+qk", line[match.end():], re.IGNORECASE):
        return None
    return ids


def _covers(ids: frozenset[str] | None, rule_id: str) -> bool:
    return ids is not None and (not ids or rule_id in ids)


def _is_suppressed(finding: Finding, lines: list[str]) -> bool:
    index = finding.line - 1
    if 0 <= index < len(lines) and _covers(_parse(lines[index]), finding.rule_id):
        return True
    above = index - 1
    if 0 <= above < len(lines):
        previous = lines[above]
        if previous.lstrip().startswith(_COMMENT_STARTS):
            return _covers(_parse(previous), finding.rule_id)
    return False


def apply_suppressions(findings: list[Finding], text: str) -> list[Finding]:
    """Drop the findings that an inline `qerckhoff: ignore` comment covers.

    The comment works on the same line, or on a comment-only line right above.
    """
    if "qerckhoff" not in text.lower():
        return findings
    lines = text.split("\n")
    return [item for item in findings if not _is_suppressed(item, lines)]
