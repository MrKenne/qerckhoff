"""Regression tests for problems found by dogfooding real projects."""

import subprocess
import sys

import pytest

from qerckhoff.frontends.shell import parse_shell

BOM = b"\xef\xbb\xbf"

WRAPPED = [
    "sudo openssl enc -aes-128-cbc -pbkdf2 -in a -out b",
    "sudo -u root openssl enc -aes-128-cbc -in a -out b",
    "sudo -E -n openssl enc -in a",
    "sudo -- openssl enc -in a",
    "doas openssl enc -in a",
    "env openssl enc -in a",
    "env -i FOO=bar openssl enc -in a",
    "FOO=bar sudo openssl enc -in a",
    "sudo env FOO=bar openssl enc -in a",
    "nohup openssl enc -in a &",
    "time openssl enc -in a",
    "nice -n 10 openssl enc -in a",
    "exec openssl enc -in a",
    "/usr/bin/sudo /usr/bin/openssl enc -in a",
]


def scan(folder, *extra):
    cmd = [sys.executable, "-m", "qerckhoff", "scan", str(folder)]
    cmd += ["--no-config", "--format", "json", *extra]
    return subprocess.run(
        cmd,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )


@pytest.mark.parametrize("line", WRAPPED)
def test_wrapper_is_skipped(line):
    commands = parse_shell(line + "\n")
    assert len(commands) == 1
    assert commands[0].program == "openssl"
    assert commands[0].subcommand == "enc"


def test_wrapper_keeps_line_number_and_source():
    commands = parse_shell("echo hi\nsudo openssl enc -in a\n")
    assert commands[1].line == 2
    assert commands[1].source == "sudo openssl enc -in a"


@pytest.mark.parametrize("line", ["sudo", "sudo -u root", "env", "time"])
def test_wrapper_alone_gives_no_command(line):
    assert parse_shell(line + "\n") == []


def test_wrapper_word_as_an_argument_is_kept():
    commands = parse_shell("echo sudo openssl\n")
    assert commands[0].program == "echo"


def test_plain_openssl_command_is_unchanged():
    commands = parse_shell("openssl enc -aes-128-ecb -in a\n")
    assert commands[0].words[0] == "openssl"
    assert commands[0].words[1] == "enc"


def test_scan_finds_ecb_behind_sudo(tmp_path):
    (tmp_path / "sudo.sh").write_bytes(
        b"sudo openssl enc -aes-128-ecb -in a -out b\n"
    )
    result = scan(tmp_path, "--fail-on", "low")
    assert "QK001" in result.stdout
    assert result.returncode == 1


def test_scan_reads_python_file_with_bom(tmp_path):
    source = b"import hashlib\nhashlib.md5(b'x')\n"
    (tmp_path / "bom.py").write_bytes(BOM + source)
    result = scan(tmp_path, "--fail-on", "low")
    assert "QK006" in result.stdout
    assert result.returncode == 1


def test_scan_reads_shell_file_with_bom(tmp_path):
    source = b"openssl enc -aes-128-ecb -in a -out b\n"
    (tmp_path / "bom.sh").write_bytes(BOM + source)
    result = scan(tmp_path, "--fail-on", "low")
    assert "QK001" in result.stdout


def test_digest_size_query_is_not_a_finding(tmp_path):
    source = (
        b"import os\n"
        b"from hashlib import sha1\n"
        b"salt = os.urandom(sha1().digest_size)\n"
        b"assert len(salt) == sha1().digest_size\n"
    )
    (tmp_path / "size.py").write_bytes(source)
    result = scan(tmp_path, "--fail-on", "low")
    assert "QK006" not in result.stdout
    assert result.returncode == 0


def test_real_sha1_call_is_still_a_finding(tmp_path):
    source = b"from hashlib import sha1\nsha1(b'data').hexdigest()\n"
    (tmp_path / "real.py").write_bytes(source)
    result = scan(tmp_path, "--fail-on", "low")
    assert "QK006" in result.stdout
    assert result.returncode == 1


def test_size_query_does_not_hide_a_real_call_on_another_line(tmp_path):
    source = (
        b"from hashlib import sha1\n"
        b"size = sha1().digest_size\n"
        b"digest = sha1(b'data').digest()\n"
    )
    (tmp_path / "mixed.py").write_bytes(source)
    result = scan(tmp_path, "--fail-on", "low")
    assert "QK006" in result.stdout
    assert result.returncode == 1
