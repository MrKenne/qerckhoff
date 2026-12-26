"""The `explain` command: print what a rule means, in plain language."""

import textwrap

from qerckhoff import rules  # noqa: F401  (importing registers the rules)
from qerckhoff.commands import EXIT_CLEAN, EXIT_ERROR, ScanResult
from qerckhoff.core.registry import registry
from qerckhoff.rule_docs import RULE_DOCS, RuleDoc


def _wrap(text: str) -> str:
    return textwrap.fill(
        " ".join(text.split()),
        width=78,
        initial_indent="  ",
        subsequent_indent="  ",
    )


def _code(text: str) -> str:
    return "\n".join("    " + line for line in text.splitlines())


def format_explanation(doc: RuleDoc, status: str) -> str:
    lines = [f"{doc.rule_id}  {doc.title}  [{status}]", ""]
    lines += ["What it is", _wrap(doc.what), ""]
    lines += ["Why it matters", _wrap(doc.why), ""]
    lines += ["Vulnerable", _code(doc.bad), ""]
    lines += ["Safer", _code(doc.fix), "", _wrap(doc.note), ""]
    lines += [
        "Try it",
        f"  qerckhoff scan corpus/vulnerable/{doc.corpus_file}",
        f"  qerckhoff scan corpus/fixed/{doc.corpus_file}",
    ]
    if doc.lab:
        lines.append(f"  bash {doc.lab}")
    return "\n".join(lines)


def format_rule_list(status_by_id: dict[str, str]) -> str:
    lines = ["Rules (run 'qerckhoff explain QK001' for the details):", ""]
    for doc in RULE_DOCS.values():
        status = status_by_id.get(doc.rule_id, "planned")
        lines.append(f"  {doc.rule_id}  {status:<9}  {doc.title}")
    return "\n".join(lines)


def _status_by_id() -> dict[str, str]:
    """Implemented rules map to their severity; the others are 'planned'."""
    return {rule.rule_id: rule.severity.name.lower() for rule in registry.all()}


def run_explain(rule_id: str | None = None) -> ScanResult:
    statuses = _status_by_id()
    if rule_id is None or not rule_id.strip():
        return ScanResult(format_rule_list(statuses), (), EXIT_CLEAN)
    wanted = rule_id.strip().upper()
    doc = RULE_DOCS.get(wanted)
    if doc is None:
        known = ", ".join(RULE_DOCS)
        message = f"error: unknown rule {rule_id}; known rules: {known}"
        return ScanResult("", (message,), EXIT_ERROR)
    status = statuses.get(wanted, "planned")
    return ScanResult(format_explanation(doc, status), (), EXIT_CLEAN)
