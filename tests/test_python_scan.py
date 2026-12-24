"""Python files go through the scanner, discovery and `run_scan`."""

from qerckhoff.commands import run_scan
from qerckhoff.discovery import find_scripts
from qerckhoff.scanner import scan_file, scan_text

BAD = "import hashlib\nhashlib.md5(b'x')\n"


def test_shell_rules_do_not_run_on_python_files():
    text = "cmd = 'openssl enc -aes-128-ecb -in a'\n"
    assert scan_text("a.py", text) == []


def test_python_rules_do_not_run_on_shell_files():
    assert scan_text("a.sh", "hashlib.md5 x\n") == []


def test_python_suffix_is_case_insensitive():
    assert [f.rule_id for f in scan_text("APP.PY", BAD)] == ["QK006"]


def test_scan_file_reads_python(tmp_path):
    script = tmp_path / "app.py"
    script.write_text(BAD, encoding="utf-8")
    (finding,) = scan_file(script)
    assert finding.rule_id == "QK006"
    assert finding.line == 2
    assert finding.path.endswith("app.py")


def test_discovery_includes_python_files(tmp_path):
    (tmp_path / "a.sh").write_text("x\n", encoding="utf-8")
    (tmp_path / "b.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "c.txt").write_text("x\n", encoding="utf-8")
    assert [p.name for p in find_scripts(tmp_path)] == ["a.sh", "b.py"]


def test_discovery_skips_virtualenv_folders(tmp_path):
    venv = tmp_path / ".venv" / "lib"
    venv.mkdir(parents=True)
    (venv / "x.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    assert [p.name for p in find_scripts(tmp_path)] == ["app.py"]


def test_folder_scan_reports_python_findings(tmp_path):
    (tmp_path / "app.py").write_text(BAD, encoding="utf-8")
    result = run_scan(str(tmp_path))
    assert result.exit_code == 1
    assert "app.py:2: QK006" in result.report


def test_single_python_file_scan(tmp_path):
    script = tmp_path / "app.py"
    script.write_text(BAD, encoding="utf-8")
    result = run_scan(str(script))
    assert result.exit_code == 1
    assert "QK006" in result.report


def test_clean_python_file_exits_0(tmp_path):
    script = tmp_path / "ok.py"
    script.write_text("import hashlib\nhashlib.sha256(b'x')\n", encoding="utf-8")
    assert run_scan(str(script)).exit_code == 0


def test_python_syntax_error_is_not_a_crash(tmp_path):
    script = tmp_path / "broken.py"
    script.write_text("def broken(:\n", encoding="utf-8")
    result = run_scan(str(script))
    assert result.exit_code == 0
    assert result.errors == ()
