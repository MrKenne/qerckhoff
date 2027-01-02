"""A file that cannot be parsed must be reported, not skipped quietly."""
import subprocess
import sys

from qerckhoff.commands import EXIT_CLEAN, EXIT_FINDINGS, run_scan
from qerckhoff.parse_check import parse_warning, python_problem

BROKEN = "def broken(:\n    pass\n"
ECB_SCRIPT = "#!/usr/bin/env bash\nopenssl enc -aes-128-ecb -in a -out b\n"


def test_valid_python_has_no_problem():
    assert python_problem("import hashlib\nhashlib.md5(b'x')\n") is None


def test_syntax_error_names_the_line():
    problem = python_problem("x = 1\ndef broken(:\n")
    assert problem is not None
    assert "line 2" in problem


def test_python_two_print_is_reported():
    assert python_problem('print "hello"\n') is not None


def test_invalid_escape_is_not_an_error():
    assert python_problem('pattern = "\\d+"\n') is None


def test_null_byte_is_reported():
    assert python_problem("x = 1\0\n") is not None


def test_parse_warning_names_the_file(tmp_path):
    file = tmp_path / "broken.py"
    file.write_text(BROKEN, encoding="utf-8")
    message = parse_warning(file)
    assert message is not None
    assert message.startswith("warning:")
    assert "broken.py" in message


def test_bom_python_is_fine(tmp_path):
    file = tmp_path / "bom.py"
    file.write_bytes(b"\xef\xbb\xbfimport hashlib\n")
    assert parse_warning(file) is None


def test_only_python_files_are_checked(tmp_path):
    file = tmp_path / "script.sh"
    file.write_text(BROKEN, encoding="utf-8")
    assert parse_warning(file) is None


def test_missing_file_is_not_a_warning(tmp_path):
    assert parse_warning(tmp_path / "nope.py") is None


def test_scan_warns_but_keeps_exit_code_zero(tmp_path):
    (tmp_path / "broken.py").write_text(BROKEN, encoding="utf-8")
    result = run_scan(str(tmp_path), use_config=False)
    assert result.exit_code == EXIT_CLEAN
    assert result.errors == ()
    assert any("broken.py" in note for note in result.notes)


def test_findings_still_reported_next_to_a_broken_file(tmp_path):
    (tmp_path / "broken.py").write_text(BROKEN, encoding="utf-8")
    (tmp_path / "bad.sh").write_text(ECB_SCRIPT, encoding="utf-8")
    result = run_scan(str(tmp_path), use_config=False)
    assert result.exit_code == EXIT_FINDINGS
    assert "QK001" in result.report
    assert any("broken.py" in note for note in result.notes)


def test_single_file_scan_warns(tmp_path):
    file = tmp_path / "broken.py"
    file.write_text(BROKEN, encoding="utf-8")
    result = run_scan(str(file), use_config=False)
    assert any("broken.py" in note for note in result.notes)


def test_clean_python_adds_no_notes(tmp_path):
    (tmp_path / "ok.py").write_text("print('hi')\n", encoding="utf-8")
    result = run_scan(str(tmp_path), use_config=False)
    assert result.notes == ()


def test_cli_prints_the_warning_on_stderr(tmp_path):
    file = tmp_path / "broken.py"
    file.write_text(BROKEN, encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, "-m", "qerckhoff", "scan", str(file), "--no-config"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    assert "not scanned" in proc.stderr
    assert "No findings." in proc.stdout
