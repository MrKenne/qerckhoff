"""`--format sarif` through run_scan and the command line."""

import json
from pathlib import Path

import pytest

from qerckhoff.cli import main
from qerckhoff.commands import FORMATS, run_scan
from qerckhoff.core.severity import Severity

CORPUS = Path(__file__).resolve().parents[1] / "corpus"
ECB = "openssl enc -aes-128-ecb -pbkdf2 -in a -out b\n"
CLEAN = "openssl enc -aes-256-cbc -pbkdf2 -in a -out b\n"


def write(folder, name, text):
    path = folder / name
    path.write_text(text, encoding="utf-8")
    return path


def test_sarif_is_a_known_format():
    assert FORMATS == ("text", "json", "sarif")


def test_sarif_prints_valid_sarif(tmp_path, capsys):
    script = write(tmp_path, "bad.sh", ECB)
    code = main(["scan", str(script), "--format", "sarif"])
    sarif = json.loads(capsys.readouterr().out)
    [result] = sarif["runs"][0]["results"]
    assert code == 1
    assert sarif["version"] == "2.1.0"
    assert result["ruleId"] == "QK001"
    assert result["level"] == "error"


def test_format_name_is_case_insensitive(tmp_path, capsys):
    script = write(tmp_path, "bad.sh", ECB)
    main(["scan", str(script), "--format", "SARIF"])
    assert json.loads(capsys.readouterr().out)["version"] == "2.1.0"


def test_a_clean_file_gives_an_empty_result_list(tmp_path, capsys):
    script = write(tmp_path, "ok.sh", CLEAN)
    code = main(["scan", str(script), "--format", "sarif"])
    sarif = json.loads(capsys.readouterr().out)
    assert code == 0
    assert sarif["runs"][0]["results"] == []
    assert len(sarif["runs"][0]["tool"]["driver"]["rules"]) >= 9


def test_fail_on_still_sets_the_exit_code(tmp_path):
    script = write(tmp_path, "bad.sh", ECB)
    result = run_scan(str(script), Severity.CRITICAL, "sarif")
    assert result.exit_code == 0
    assert len(json.loads(result.report)["runs"][0]["results"]) == 1


def test_an_empty_folder_is_still_valid_sarif(tmp_path):
    result = run_scan(str(tmp_path), output_format="sarif")
    assert result.exit_code == 0
    assert json.loads(result.report)["runs"][0]["results"] == []


def test_a_missing_path_has_no_report(tmp_path, capsys):
    code = main(["scan", str(tmp_path / "nope"), "--format", "sarif"])
    captured = capsys.readouterr()
    assert code == 2
    assert captured.out == ""
    assert "does not exist" in captured.err


def test_output_writes_a_sarif_file(tmp_path, capsys):
    script = write(tmp_path, "bad.sh", ECB)
    out = tmp_path / "out" / "report.sarif"
    code = main(["scan", str(script), "--format", "sarif", "-o", str(out)])
    stdout = capsys.readouterr().out
    data = out.read_bytes()
    assert code == 1
    assert "Report written to" in stdout
    assert "{" not in stdout
    assert b"\r\n" not in data
    assert data.endswith(b"}\n")
    assert json.loads(data.decode("utf-8"))["version"] == "2.1.0"


def test_vulnerable_corpus_gives_relative_paths_and_every_rule(
    monkeypatch, capsys
):
    monkeypatch.chdir(CORPUS.parent)
    code = main(["scan", "corpus/vulnerable", "--format", "sarif"])
    run = json.loads(capsys.readouterr().out)["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    assert code == 1
    assert {r["ruleId"] for r in run["results"]} == {
        f"QK{n:03d}" for n in range(1, 10)
    }
    for result in run["results"]:
        uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        assert uri.startswith("corpus/vulnerable/")
        assert rules[result["ruleIndex"]]["id"] == result["ruleId"]


def test_an_absolute_scan_path_gives_the_same_relative_uris(monkeypatch, capsys):
    monkeypatch.chdir(CORPUS.parent)
    main(["scan", str(CORPUS / "vulnerable"), "--format", "sarif"])
    run = json.loads(capsys.readouterr().out)["runs"][0]
    for result in run["results"]:
        uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        assert uri.startswith("corpus/vulnerable/")


def test_the_fixed_corpus_is_clean_in_sarif(capsys):
    code = main(["scan", str(CORPUS / "fixed"), "--format", "sarif"])
    run = json.loads(capsys.readouterr().out)["runs"][0]
    assert code == 0
    assert run["results"] == []


def test_scan_help_lists_sarif(capsys):
    with pytest.raises(SystemExit) as info:
        main(["scan", "--help"])
    assert info.value.code == 0
    assert "sarif" in capsys.readouterr().out
