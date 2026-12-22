import pytest

from qerckhoff import commands
from qerckhoff.commands import run_scan
from qerckhoff.core.severity import Severity

ECB = "openssl enc -aes-128-ecb -pbkdf2 -in a -out b\n"
CBC = "openssl enc -aes-256-cbc -pbkdf2 -in a -out b\n"


def write(folder, name, text):
    path = folder / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def test_clean_file_gives_exit_0(tmp_path):
    script = write(tmp_path, "ok.sh", CBC)
    result = run_scan(str(script))
    assert result.exit_code == 0
    assert result.report == "No findings."
    assert result.errors == ()


def test_finding_gives_exit_1(tmp_path):
    script = write(tmp_path, "bad.sh", ECB)
    result = run_scan(str(script))
    assert result.exit_code == 1
    assert ":1: QK001 [high]" in result.report


def test_missing_path_gives_exit_2(tmp_path):
    result = run_scan(str(tmp_path / "nope.sh"))
    assert result.exit_code == 2
    assert result.report == ""
    assert len(result.errors) == 1
    assert result.errors[0].startswith("error:")
    assert "does not exist" in result.errors[0]


def test_folder_scan_reports_only_scripts_with_problems(tmp_path):
    write(tmp_path, "a_bad.sh", ECB)
    write(tmp_path, "b_ok.sh", CBC)
    write(tmp_path, "notes.txt", ECB)
    result = run_scan(str(tmp_path))
    assert result.exit_code == 1
    assert "a_bad.sh:1: QK001" in result.report
    assert "b_ok.sh" not in result.report
    assert "notes.txt" not in result.report
    assert result.report.endswith("1 finding")


def test_folder_without_scripts_is_clean(tmp_path):
    result = run_scan(str(tmp_path))
    assert result.exit_code == 0
    assert result.report == "No shell scripts found."


def test_folder_scan_skips_virtual_environments(tmp_path):
    write(tmp_path, ".venv/bin/x.sh", ECB)
    result = run_scan(str(tmp_path))
    assert result.exit_code == 0
    assert result.report == "No shell scripts found."


def test_explicit_file_is_scanned_whatever_its_extension(tmp_path):
    script = write(tmp_path, "deploy.txt", ECB)
    assert run_scan(str(script)).exit_code == 1


@pytest.mark.parametrize(
    ("level", "expected_exit"),
    [
        (Severity.INFO, 1),
        (Severity.LOW, 1),
        (Severity.HIGH, 1),
        (Severity.CRITICAL, 0),
    ],
)
def test_fail_on_sets_the_exit_threshold(tmp_path, level, expected_exit):
    script = write(tmp_path, "bad.sh", ECB)  # QK001 is HIGH
    assert run_scan(str(script), level).exit_code == expected_exit


def test_findings_below_the_threshold_are_still_reported(tmp_path):
    script = write(tmp_path, "bad.sh", ECB)
    result = run_scan(str(script), Severity.CRITICAL)
    assert result.exit_code == 0
    assert "QK001" in result.report


def test_unreadable_file_is_an_error_but_others_are_still_scanned(
    tmp_path, monkeypatch
):
    write(tmp_path, "a_bad.sh", ECB)
    write(tmp_path, "b_locked.sh", CBC)
    real_scan_file = commands.scan_file

    def flaky(path):
        if path.name == "b_locked.sh":
            raise PermissionError("denied")
        return real_scan_file(path)

    monkeypatch.setattr(commands, "scan_file", flaky)
    result = run_scan(str(tmp_path))
    assert result.exit_code == 2
    assert len(result.errors) == 1
    assert "b_locked.sh" in result.errors[0]
    assert "QK001" in result.report