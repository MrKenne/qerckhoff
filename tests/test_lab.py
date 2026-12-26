"""The lab demos must be well formed and must trigger their own rule."""

from pathlib import Path

import pytest

from qerckhoff.scanner import scan_file

LAB = Path(__file__).resolve().parents[1] / "lab"
SCRIPTS = sorted(LAB.glob("*.sh"))
README = (LAB / "README.md").read_text(encoding="utf-8")


def test_lab_has_at_least_three_demos():
    assert len(SCRIPTS) >= 3


@pytest.mark.parametrize("path", SCRIPTS, ids=lambda p: p.name)
def test_script_header_and_line_endings(path):
    data = path.read_bytes()
    lines = data.decode("utf-8").splitlines()
    assert b"\r" not in data
    assert lines[0] == "#!/usr/bin/env bash"
    assert "EDUCATIONAL DEMO" in lines[1]
    assert "set -eu" in lines


@pytest.mark.parametrize("path", SCRIPTS, ids=lambda p: p.name)
def test_script_is_listed_in_the_readme(path):
    assert path.name in README


@pytest.mark.parametrize("path", SCRIPTS, ids=lambda p: p.name)
def test_demo_triggers_its_own_rule(path):
    rule_id = path.name.split("_")[0].upper()
    assert rule_id in {f.rule_id for f in scan_file(path)}
