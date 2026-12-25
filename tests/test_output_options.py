"""`--format json`, `-o FILE` and the output formats of run_scan."""

import json
from pathlib import Path

import pytest

from qerckhoff import commands
from qerckhoff.cli import main
from qerckhoff.commands import run_scan
from qerckhoff.core.severity import Severity

CORPUS = Path(__file__).resolve().parents[1] / "corpus"
ECB = "openssl enc -aes-128-ecb -pbkdf2 -in a -out b\n"
CLEAN = "openssl enc -aes-256-cbc -pbkdf2 -in a -out b\n"


def write(folder, name, text):
    path = folder / name
    path.write_text(text, encoding="utf-8")
    return path


# --- run_scan -------------------------------------------------------------


def test_json_report_for_a_folder(tmp_path):
    write(tmp_path, "bad.sh", ECB)
    write(tmp_path, "ok.sh", CLEAN)
    result = run_scan(str(tmp_path), output_format="json")
    data = json.loads(result.report)
    assert result.exit_code == 1
    assert data["summary"]["files_scanned"] == 2
    assert [f["rule_id"] for f in data["findings"]] == ["QK001"]
    assert data["findings"][0]["path"].endswith("bad.sh")


def test_json_report_for_a_clean_file(tmp_path):
    script = write(tmp_path, "ok.sh", CLEAN)
    result = run_scan(str(script), output_format="json")
    data = json.loads(result.report)
    assert result.exit_code == 0
    assert data["findings"] == []
    assert data["summary"]["files_scanned"] == 1


def test_json_for_an_empty_folder_is_still_valid_json(tmp_path):
    result = run_scan(str(tmp_path), output_format="json")
    data = json.loads(result.report)
    assert result.exit_code == 0
    assert data["summary"]["files_scanned"] == 0


def test_text_for_an_empty_folder_is_unchanged(tmp_path):
    assert "No shell scripts found." in run_scan(str(tmp_path)).report


def test_json_for_a_missing_path_has_no_report(tmp_path):
    result = run_scan(str(tmp_path / "nope"), output_format="json")
    assert result.report == ""
    assert result.exit_code == 2
    assert "does not exist" in result.errors[0]


def test_json_still_lists_findings_below_the_threshold(tmp_path):
    script = write(tmp_path, "bad.sh", ECB)
    result = run_scan(str(script), Severity.CRITICAL, "json")
    assert result.exit_code == 0
    assert len(json.loads(result.report)["findings"]) == 1


def test_unreadable_file_is_not_counted_as_scanned(tmp_path, monkeypatch):
    write(tmp_path, "a.sh", ECB)
    write(tmp_path, "b.sh", CLEAN)
    real = commands.scan_file

    def flaky(path):
        if Path(path).name == "b.sh":
            raise OSError("denied")
        return real(path)

    monkeypatch.setattr(commands, "scan_file", flaky)
    result = run_scan(str(tmp_path), output_format="json")
    data = json.loads(result.report)
    assert result.exit_code == 2
    assert len(result.errors) == 1
    assert "b.sh" in result.errors[0]
    assert data["summary"]["files_scanned"] == 1
    assert data["summary"]["findings"] == 1


# --- command line ---------------------------------------------------------


def test_format_json_prints_json(tmp_path, capsys):
    script = write(tmp_path, "bad.sh", ECB)
    code = main(["scan", str(script), "--format", "json"])
    data = json.loads(capsys.readouterr().out)
    assert code == 1
    assert data["summary"]["findings"] == 1


def test_format_name_is_case_insensitive(tmp_path, capsys):
    script = write(tmp_path, "bad.sh", ECB)
    main(["scan", str(script), "--format", "JSON"])
    assert json.loads(capsys.readouterr().out)["summary"]["findings"] == 1


def test_unknown_format_is_rejected(tmp_path):
    with pytest.raises(SystemExit) as info:
        main(["scan", str(tmp_path), "--format", "xml"])
    assert info.value.code == 2


def test_output_writes_a_json_file(tmp_path, capsys):
    script = write(tmp_path, "bad.sh", ECB)
    out = tmp_path / "report.json"
    code = main(["scan", str(script), "--format", "json", "-o", str(out)])
    stdout = capsys.readouterr().out
    assert code == 1
    assert json.loads(out.read_text(encoding="utf-8"))["summary"]["findings"] == 1
    assert "Report written to" in stdout
    assert "{" not in stdout


def test_output_also_works_for_the_text_format(tmp_path):
    script = write(tmp_path, "bad.sh", ECB)
    out = tmp_path / "report.txt"
    main(["scan", str(script), "-o", str(out)])
    assert "QK001" in out.read_text(encoding="utf-8")


def test_output_creates_missing_folders(tmp_path):
    script = write(tmp_path, "bad.sh", ECB)
    out = tmp_path / "deep" / "er" / "report.json"
    main(["scan", str(script), "--format", "json", "-o", str(out)])
    assert out.is_file()


@pytest.mark.parametrize(("text", "expected"), [(ECB, 1), (CLEAN, 0)])
def test_output_does_not_change_the_exit_code(tmp_path, text, expected):
    script = write(tmp_path, "s.sh", text)
    out = tmp_path / "report.json"
    code = main(["scan", str(script), "--format", "json", "-o", str(out)])
    assert code == expected
    assert out.is_file()


def test_report_file_uses_unix_line_endings(tmp_path):
    script = write(tmp_path, "bad.sh", ECB)
    out = tmp_path / "report.json"
    main(["scan", str(script), "--format", "json", "-o", str(out)])
    data = out.read_bytes()
    assert b"\r\n" not in data
    assert data.endswith(b"}\n")


def test_output_to_a_directory_is_an_error(tmp_path, capsys):
    script = write(tmp_path, "bad.sh", ECB)
    code = main(["scan", str(script), "-o", str(tmp_path)])
    assert code == 2
    assert "cannot write" in capsys.readouterr().err


def test_missing_path_writes_no_file(tmp_path, capsys):
    out = tmp_path / "report.json"
    code = main(["scan", str(tmp_path / "nope"), "--format", "json", "-o", str(out)])
    assert code == 2
    assert not out.exists()
    assert "does not exist" in capsys.readouterr().err


def test_json_of_the_vulnerable_corpus(capsys):
    code = main(["scan", str(CORPUS / "vulnerable"), "--format", "json"])
    data = json.loads(capsys.readouterr().out)
    ids = {f["rule_id"] for f in data["findings"]}
    wanted = {"QK001", "QK002", "QK003", "QK004", "QK005", "QK006", "QK009"}
    assert code == 1
    assert wanted <= ids
    assert data["summary"]["findings"] == len(data["findings"])
    assert data["summary"]["files_scanned"] == 9


def test_json_of_the_fixed_corpus_is_clean(capsys):
    code = main(["scan", str(CORPUS / "fixed"), "--format", "json"])
    data = json.loads(capsys.readouterr().out)
    assert code == 0
    assert data["findings"] == []
    assert data["summary"]["files_scanned"] == 9


def test_scan_help_mentions_the_new_options(capsys):
    with pytest.raises(SystemExit) as info:
        main(["scan", "--help"])
    out = capsys.readouterr().out
    assert info.value.code == 0
    assert "--format" in out
    assert "--output" in out
