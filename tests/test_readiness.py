"""Tests for the quantum readiness assessment and its renderers."""

import json

import pytest

from qerckhoff.catalog import BROKEN, CHECK, OK, QUANTUM, REDUCED
from qerckhoff.readiness import build_readiness
from qerckhoff.reporters.readiness_report import (
    format_readiness_json,
    format_readiness_markdown,
    format_readiness_text,
)


def entry(name, status, count=1, locations=None):
    if locations is None:
        locations = [{"path": "a.sh", "line": 4}]
    return {
        "algorithm": name,
        "kind": "x",
        "status": status,
        "rule_id": None,
        "count": count,
        "locations": locations,
    }


def inventory(*entries, files=2):
    return {
        "schema_version": 1,
        "tool": {"name": "qerckhoff", "version": "9.9.9"},
        "summary": {"files_scanned": files},
        "algorithms": list(entries),
    }


def readiness(*entries):
    return build_readiness(inventory(*entries))


def sample():
    places = [{"path": "a.sh", "line": n} for n in (4, 9, 12, 15, 20)]
    return readiness(
        entry("MD5", BROKEN, 5, places),
        entry("AES-256", OK, 5),
        entry("RSA", QUANTUM, 1),
    )


def test_empty_inventory():
    result = readiness()
    assert result["verdict"] == "no-cryptography"
    assert result["summary"]["uses"] == 0
    assert result["summary"]["ready_percent"] is None
    assert result["actions"] == []


def test_only_ok_is_ready():
    result = readiness(entry("AES-256", OK, 2), entry("SHA-256", OK))
    assert result["verdict"] == "ready"
    assert result["summary"]["ready_percent"] == 100
    assert result["actions"] == []


@pytest.mark.parametrize(
    ("name", "status", "verdict"),
    [
        ("RSA", QUANTUM, "not-ready"),
        ("MD5", BROKEN, "not-ready"),
        ("AES-128", REDUCED, "needs-review"),
        ("AES", CHECK, "needs-review"),
    ],
)
def test_verdict_follows_the_status(name, status, verdict):
    result = readiness(entry("AES-256", OK), entry(name, status))
    assert result["verdict"] == verdict


def test_worst_status_wins():
    result = readiness(entry("AES-128", REDUCED), entry("RSA", QUANTUM))
    assert result["verdict"] == "not-ready"


def test_ready_percent_counts_uses():
    result = readiness(entry("AES-256", OK, 3), entry("RSA", QUANTUM, 1))
    assert result["summary"]["ready_percent"] == 75
    assert result["summary"]["uses"] == 4
    assert result["summary"]["algorithms"] == 2


def test_by_status_has_every_status():
    result = readiness(entry("RSA", QUANTUM, 2))
    assert result["summary"]["by_status"] == {
        BROKEN: 0,
        QUANTUM: 2,
        REDUCED: 0,
        CHECK: 0,
        OK: 0,
    }


def test_files_scanned_and_tool_are_kept():
    result = build_readiness(inventory(files=7))
    assert result["summary"]["files_scanned"] == 7
    assert result["tool"]["version"] == "9.9.9"


def test_count_falls_back_to_the_locations():
    item = entry(
        "RSA",
        QUANTUM,
        locations=[{"path": "a.sh", "line": 1}, {"path": "a.sh", "line": 2}],
    )
    del item["count"]
    assert readiness(item)["summary"]["uses"] == 2


def test_actions_are_ordered_by_urgency_then_name():
    result = readiness(
        entry("AES", CHECK),
        entry("RSA", QUANTUM),
        entry("MD5", BROKEN),
        entry("AES-128", REDUCED),
        entry("DSA", QUANTUM),
        entry("AES-256", OK),
    )
    actions = result["actions"]
    assert [a["algorithm"] for a in actions] == ["MD5", "DSA", "RSA", "AES-128", "AES"]
    assert [a["step"] for a in actions] == [1, 2, 3, 4, 5]
    assert [a["urgency"] for a in actions] == [
        "urgent",
        "plan",
        "plan",
        "improve",
        "review",
    ]


def test_ok_algorithms_have_no_action():
    assert readiness(entry("AES-256", OK))["actions"] == []


def test_action_keeps_the_locations_and_use_count():
    action = readiness(entry("RSA", QUANTUM, 3))["actions"][0]
    assert action["uses"] == 3
    assert action["locations"] == [{"path": "a.sh", "line": 4}]


@pytest.mark.parametrize(
    ("name", "status", "word"),
    [
        ("RSA", QUANTUM, "ML-KEM"),
        ("RSA", QUANTUM, "ML-DSA"),
        ("Ed25519", QUANTUM, "ML-DSA"),
        ("X25519", QUANTUM, "ML-KEM"),
        ("MD5", BROKEN, "SHA-256"),
        ("DES", BROKEN, "AES-256"),
        ("AES-128", REDUCED, "AES-256"),
    ],
)
def test_advice_names_a_replacement(name, status, word):
    action = readiness(entry(name, status))["actions"][0]
    assert word in action["advice"]


def test_unknown_algorithm_gets_a_default_advice():
    action = readiness(entry("MadeUp", QUANTUM))["actions"][0]
    assert "post-quantum" in action["advice"]


def notes(*entries):
    return " ".join(readiness(*entries)["notes"])


def test_scope_note_is_always_there():
    assert "key sizes" in notes()


def test_quantum_note_only_for_quantum_vulnerable():
    assert "decrypted later" in notes(entry("RSA", QUANTUM))
    assert "decrypted later" not in notes(entry("AES-256", OK))


def test_grover_note_only_for_reduced_margin():
    assert "Grover" in notes(entry("AES-128", REDUCED))
    assert "Grover" not in notes(entry("RSA", QUANTUM))


def test_broken_note_only_for_broken():
    assert "unsafe today" in notes(entry("MD5", BROKEN))
    assert "unsafe today" not in notes(entry("RSA", QUANTUM))


def test_text_report_content():
    text = format_readiness_text(sample())
    assert text.startswith("Quantum Readiness Report")
    assert "Verdict: Not ready" in text
    assert "Already broken" in text
    assert "Action plan" in text
    assert "[urgent] MD5" in text
    assert "a.sh:4" in text
    assert "+2 more" in text
    assert "45%" in text
    assert text.endswith("\n")


def test_text_report_without_cryptography():
    text = format_readiness_text(readiness())
    assert "No cryptography found." in text
    assert "Action plan" not in text


def test_text_report_for_a_ready_project():
    text = format_readiness_text(readiness(entry("AES-256", OK)))
    assert "Verdict: Ready" in text
    assert "Action plan" not in text


def test_markdown_report_content():
    text = format_readiness_markdown(sample())
    assert text.startswith("# Quantum Readiness Report")
    assert "**Verdict: Not ready**" in text
    assert "| Status | Uses |" in text
    assert "**MD5**" in text
    assert "`a.sh:4`" in text
    assert "+2 more" in text
    assert "## Notes" in text


def test_json_report_round_trips():
    data = sample()
    assert json.loads(format_readiness_json(data)) == data


def test_all_renderers_are_plain_ascii():
    data = sample()
    assert format_readiness_text(data).isascii()
    assert format_readiness_markdown(data).isascii()
    assert format_readiness_json(data).isascii()
