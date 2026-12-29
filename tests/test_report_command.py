"""Tests for the report command."""

import json
import subprocess
import sys

from qerckhoff.catalog import BROKEN, QUANTUM
from qerckhoff.report_command import REPORT_FORMATS, run_report

DEMO = "openssl genrsa -out k.pem 2048\nmd5sum file\n"


def write(folder, text):
    (folder / "demo.sh").write_text(text, encoding="utf-8")


def run_cli(*args, cwd):
    return subprocess.run(
        [sys.executable, "-m", "qerckhoff", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )


def test_formats():
    assert REPORT_FORMATS == ("text", "markdown", "json")


def test_text_report_on_a_folder(tmp_path):
    write(tmp_path, DEMO)
    result = run_report(tmp_path)
    assert result.exit_code == 0
    assert "Verdict: Not ready" in result.report
    assert "RSA" in result.report
    assert "MD5" in result.report


def test_json_report_on_a_folder(tmp_path):
    write(tmp_path, DEMO)
    data = json.loads(run_report(tmp_path, output_format="json").report)
    assert data["verdict"] == "not-ready"
    assert data["summary"]["by_status"][QUANTUM] == 1
    assert data["summary"]["by_status"][BROKEN] == 1
    assert [a["algorithm"] for a in data["actions"]] == ["MD5", "RSA"]


def test_markdown_report_on_a_folder(tmp_path):
    write(tmp_path, DEMO)
    result = run_report(tmp_path, output_format="markdown")
    assert result.report.startswith("# Quantum Readiness Report")


def test_missing_path_is_an_error(tmp_path):
    assert run_report(tmp_path / "nope").exit_code == 2


def test_folder_without_cryptography(tmp_path):
    write(tmp_path, "echo hello\n")
    result = run_report(tmp_path)
    assert result.exit_code == 0
    assert "No cryptography found" in result.report


def test_fail_under_fails_when_the_percentage_is_lower(tmp_path):
    write(tmp_path, "md5sum file\n")
    assert run_report(tmp_path, fail_under=50).exit_code == 1
    assert run_report(tmp_path, fail_under=0).exit_code == 0
    assert run_report(tmp_path).exit_code == 0


def test_fail_under_is_ignored_without_cryptography(tmp_path):
    write(tmp_path, "echo hello\n")
    assert run_report(tmp_path, fail_under=100).exit_code == 0


def test_cli_report_prints_text(tmp_path):
    write(tmp_path, DEMO)
    done = run_cli("report", ".", cwd=tmp_path)
    assert done.returncode == 0
    assert "Quantum Readiness Report" in done.stdout


def test_cli_report_prints_markdown(tmp_path):
    write(tmp_path, DEMO)
    done = run_cli("report", ".", "--format", "markdown", cwd=tmp_path)
    assert done.returncode == 0
    assert done.stdout.startswith("# Quantum Readiness Report")


def test_cli_report_prints_json(tmp_path):
    write(tmp_path, DEMO)
    done = run_cli("report", ".", "--format", "json", cwd=tmp_path)
    assert done.returncode == 0
    assert json.loads(done.stdout)["verdict"] == "not-ready"


def test_cli_report_writes_a_file(tmp_path):
    write(tmp_path, DEMO)
    out = tmp_path / "r.md"
    done = run_cli("report", ".", "--format", "markdown", "-o", str(out), cwd=tmp_path)
    assert done.returncode == 0
    assert "Report written to" in done.stdout
    assert out.read_text(encoding="utf-8").startswith("# Quantum Readiness Report")


def test_cli_fail_under_sets_the_exit_code(tmp_path):
    write(tmp_path, "md5sum file\n")
    done = run_cli("report", ".", "--fail-under", "50", cwd=tmp_path)
    assert done.returncode == 1
    assert "Quantum Readiness Report" in done.stdout


def test_cli_fail_under_rejects_values_out_of_range(tmp_path):
    write(tmp_path, DEMO)
    assert run_cli("report", ".", "--fail-under", "150", cwd=tmp_path).returncode == 2


def test_cli_missing_path_exits_2(tmp_path):
    assert run_cli("report", "no_such_folder", cwd=tmp_path).returncode == 2


def test_top_level_help_lists_report(tmp_path):
    done = run_cli("--help", cwd=tmp_path)
    assert done.returncode == 0
    assert "report" in done.stdout
