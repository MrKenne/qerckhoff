"""Reporters for the inventory: text for people, JSON for tools."""

import json
import textwrap

from qerckhoff import __version__
from qerckhoff.catalog import QUANTUM, STATUS_NOTES, STATUS_ORDER, STATUS_TITLES
from qerckhoff.inventory import Inventory, Use

SCHEMA_VERSION = 1
_SHOWN = 3


def _total(inventory: Inventory) -> int:
    return sum(len(entry.uses) for entry in inventory.entries)


def _where(uses: tuple[Use, ...]) -> str:
    places = [f"{use.path}:{use.line}" for use in uses[:_SHOWN]]
    hidden = len(uses) - _SHOWN
    if hidden > 0:
        places.append(f"+{hidden} more")
    return ", ".join(places)


def format_inventory_text(inventory: Inventory) -> str:
    if not inventory.entries:
        return f"No cryptography found in {inventory.files_scanned} file(s)."
    algorithms = len(inventory.entries)
    lines = [
        f"Cryptographic inventory: {_total(inventory)} use(s) of "
        f"{algorithms} algorithm(s) in {inventory.files_scanned} file(s)",
        "",
    ]
    for status in STATUS_ORDER:
        group = [e for e in inventory.entries if e.algorithm.status == status]
        if not group:
            continue
        lines.append(STATUS_TITLES[status])
        lines.append(
            textwrap.fill(
                STATUS_NOTES[status],
                width=78,
                initial_indent="  ",
                subsequent_indent="  ",
            )
        )
        for entry in group:
            algorithm = entry.algorithm
            count = len(entry.uses)
            lines.append(
                f"  {algorithm.name:<9} {algorithm.kind:<11} {count:>3}  "
                f"{_where(entry.uses)}"
            )
        lines.append("")
    lines.append("Broken algorithms are also reported by 'qerckhoff scan'.")
    return "\n".join(lines)


def build_inventory_report(inventory: Inventory) -> dict[str, object]:
    by_status = dict.fromkeys(STATUS_ORDER, 0)
    for entry in inventory.entries:
        by_status[entry.algorithm.status] += len(entry.uses)
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": "qerckhoff", "version": __version__},
        "summary": {
            "files_scanned": inventory.files_scanned,
            "uses": _total(inventory),
            "algorithms": len(inventory.entries),
            "by_status": by_status,
        },
        "algorithms": [
            {
                "algorithm": entry.algorithm.name,
                "kind": entry.algorithm.kind,
                "status": entry.algorithm.status,
                "rule_id": "QK010" if entry.algorithm.status == QUANTUM else None,
                "count": len(entry.uses),
                "locations": [
                    {"path": use.path, "line": use.line} for use in entry.uses
                ],
            }
            for entry in inventory.entries
        ],
    }


def format_inventory_json(inventory: Inventory) -> str:
    return json.dumps(build_inventory_report(inventory), indent=2)
