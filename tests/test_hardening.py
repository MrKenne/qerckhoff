"""Tests for Day 28 hardening: openssl called through a shell variable."""

import json
import subprocess
import sys

import pytest

from qerckhoff.frontends.shell import parse_shell

VARIABLE_FORMS = [
    "$OPENSSL enc -aes-128-ecb -in a",
    '"$OPENSSL" enc -aes-128-ecb -in a',
    "${OPENSSL} enc -aes-128-ecb -in a",
    "$openssl enc -aes-128-ecb -in a",
    "$OPENSSL_BIN enc -aes-128-ecb -in a",
    "${OPENSSL:-openssl} enc -aes-128-ecb -in a",
    "sudo $OPENSSL enc -aes-128-ecb -in a",
    "FOO=1 $OPENSSL enc -aes-128-ecb -in a",
]

NOT_OPENSSL = [
    "$TOOL enc -aes-128-ecb -in a",
    "echo $OPENSSL enc -aes-128-ecb",
    "$HOME/bin/tool enc -in a",
]


def scan(folder):
    cmd = [sys.executable, "-m", "qerckhoff", "scan", str(folder)]
    cmd += ["--no-config", "--format", "json", "--fail-on", "low"]
    return subprocess.run(
        cmd,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )


@pytest.mark.parametrize("line", VARIABLE_FORMS)
def test_variable_program_is_openssl(line):
    commands = parse_shell(line + "\n")
    assert len(commands) == 1
    assert commands[0].is_openssl
    assert commands[0].subcommand == "enc"


@pytest.mark.parametrize("line", NOT_OPENSSL)
def test_other_programs_are_not_openssl(line):
    commands = parse_shell(line + "\n")
    assert len(commands) == 1
    assert not commands[0].is_openssl


def test_real_path_is_still_recognised():
    commands = parse_shell("/usr/bin/openssl enc -in a\n")
    assert commands[0].is_openssl


def test_scan_finds_ecb_through_a_variable(tmp_path):
    (tmp_path / "var.sh").write_text(
        "$OPENSSL enc -aes-128-ecb -in a -out b\n", encoding="utf-8"
    )
    result = scan(tmp_path)
    assert "QK001" in result.stdout
    assert result.returncode == 1


def test_scan_finds_md5_through_a_variable(tmp_path):
    (tmp_path / "var.sh").write_text(
        "$OPENSSL dgst -md5 notes.txt\n", encoding="utf-8"
    )
    result = scan(tmp_path)
    assert "QK006" in result.stdout
    assert result.returncode == 1


def test_harmless_variable_use_stays_clean(tmp_path):
    (tmp_path / "ok.sh").write_text(
        "$OPENSSL enc -base64 -in a -out b\n$OPENSSL dgst -sha256 notes.txt\n",
        encoding="utf-8",
    )
    result = scan(tmp_path)
    assert json.loads(result.stdout)["findings"] == []
    assert result.returncode == 0


def test_unrelated_variable_is_ignored(tmp_path):
    (tmp_path / "other.sh").write_text(
        "$TOOL enc -aes-128-ecb -in a -out b\n", encoding="utf-8"
    )
    result = scan(tmp_path)
    assert json.loads(result.stdout)["findings"] == []
    assert result.returncode == 0
