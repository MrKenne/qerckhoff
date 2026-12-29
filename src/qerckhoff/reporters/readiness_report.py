"""Text, Markdown and JSON renderers for the quantum readiness report."""

from __future__ import annotations

import json

from qerckhoff.readiness import (
    MAX_LOCATIONS,
    STATUS_LABELS,
    STATUS_SEQUENCE,
    VERDICT_TITLES,
)


def _plural(number: int, word: str) -> str:
    return f"{number} {word}" + ("" if number == 1 else "s")


def _places(action: dict, mark: str = "") -> list:
    places = action["locations"]
    shown = [f"{mark}{p['path']}:{p['line']}{mark}" for p in places[:MAX_LOCATIONS]]
    extra = len(places) - len(shown)
    if extra > 0:
        shown.append(f"+{extra} more")
    return shown


def _headline(action: dict) -> str:
    label = STATUS_LABELS[action["status"]].lower()
    uses = _plural(action["uses"], "use")
    head = f"{action['step']}. [{action['urgency']}] {action['algorithm']}"
    return f"{head} - {label}, {uses}"


def format_readiness_text(readiness: dict) -> str:
    summary = readiness["summary"]
    uses = summary["uses"]
    kinds = summary["algorithms"]
    lines = [
        "Quantum Readiness Report",
        "========================",
        "",
        f"Verdict: {VERDICT_TITLES[readiness['verdict']]}",
        f"Files scanned: {summary['files_scanned']}",
        f"Cryptographic uses: {uses} in {kinds} algorithm(s)",
    ]
    percent = summary["ready_percent"]
    if percent is not None:
        caveat = "a count of uses, not a risk score"
        lines.append(f"Uses rated ok: {percent}% ({caveat})")
    if uses == 0:
        lines.append("No cryptography found.")
    lines += ["", "Uses by status:"]
    for status in STATUS_SEQUENCE:
        label = STATUS_LABELS[status]
        lines.append(f"  {label:<20}{summary['by_status'][status]:>4}")
    if readiness["actions"]:
        lines += ["", "Action plan:"]
        for action in readiness["actions"]:
            lines.append(_headline(action))
            lines.append(f"   {action['advice']}")
            places = _places(action)
            if places:
                lines.append("   " + ", ".join(places))
    lines += ["", "Notes:"]
    lines += [f"- {note}" for note in readiness["notes"]]
    return "\n".join(lines) + "\n"


def format_readiness_markdown(readiness: dict) -> str:
    summary = readiness["summary"]
    uses = summary["uses"]
    kinds = summary["algorithms"]
    lines = [
        "# Quantum Readiness Report",
        "",
        f"**Verdict: {VERDICT_TITLES[readiness['verdict']]}**",
        "",
        f"- Files scanned: {summary['files_scanned']}",
        f"- Cryptographic uses: {uses} in {kinds} algorithm(s)",
    ]
    percent = summary["ready_percent"]
    if percent is not None:
        caveat = "a count of uses, not a risk score"
        lines.append(f"- Uses rated ok: {percent}% ({caveat})")
    lines += ["", "## Uses by status", "", "| Status | Uses |", "| --- | ---: |"]
    for status in STATUS_SEQUENCE:
        lines.append(f"| {STATUS_LABELS[status]} | {summary['by_status'][status]} |")
    if readiness["actions"]:
        lines += ["", "## Action plan", ""]
        for action in readiness["actions"]:
            label = STATUS_LABELS[action["status"]].lower()
            count = _plural(action["uses"], "use")
            head = f"{action['step']}. **{action['algorithm']}** ({action['urgency']})"
            lines.append(f"{head}: {label}, {count}. {action['advice']}")
            places = ", ".join(_places(action, mark="`"))
            if places:
                lines.append(f"   - Where: {places}")
    lines += ["", "## Notes", ""]
    lines += [f"- {note}" for note in readiness["notes"]]
    return "\n".join(lines) + "\n"


def format_readiness_json(readiness: dict) -> str:
    return json.dumps(readiness, indent=2) + "\n"
