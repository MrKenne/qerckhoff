import re
from pathlib import Path

import pytest

from qerckhoff import __version__
from qerckhoff.cli import main

CORPUS = Path(__file__).resolve().parent.parent / "corpus"
ECB = "openssl enc -aes-128-ecb -in a -out b\n"
CBC = "openssl enc -aes-256-cbc -pbkdf2 -in a -out b\n"


def write_script(folder, text, name="script.sh"):
    script = folder / name
    script.write_text(text, encoding="utf-8")
    return str(script)


def test_version_flag_prints_version(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert f"qerckhoff {__version__}" in capsys.readouterr().out


def test_no_arguments_shows_help(capsys):
    assert main([]) == 0
    assert "usage" in capsys.readouterr().out.lower()


def test_scan_clean_file_exits_0(tmp_path, capsys):
    assert main(["scan", write_script(tmp_path, CBC)]) == 0
    assert "No findings." in capsys.readouterr().out


def test_scan_finding_exits_1(tmp_path, capsys):
    assert main(["scan", write_script(tmp_path, ECB)]) == 1
    assert "QK001 [high]" in capsys.readouterr().out


def test_scan_missing_file_exits_2_and_reports_on_stderr(tmp_path, capsys):
    assert main(["scan", str(tmp_path / "nope.sh")]) == 2
    captured = capsys.readouterr()
    assert captured.err.startswith("error:")
    assert captured.out == ""


def test_scan_without_a_path_is_a_usage_error(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["scan"])
    assert exc.value.code == 2
    assert "usage" in capsys.readouterr().err.lower()


def test_scan_real_corpus_pair(capsys):
    vulnerable = CORPUS / "vulnerable" / "qk001_ecb.sh"
    fixed = CORPUS / "fixed" / "qk001_ecb.sh"
    assert main(["scan", str(vulnerable)]) == 1
    assert "qk001_ecb.sh:7: QK001" in capsys.readouterr().out
    assert main(["scan", str(fixed)]) == 0


def test_scan_folder_flags_vulnerable_corpus_and_clears_fixed(capsys):
    corpus = Path(__file__).resolve().parents[1] / "corpus"

    code = main(["scan", str(corpus / "vulnerable")])
    out = capsys.readouterr().out
    assert code == 1
    assert sorted(set(re.findall(r"QK\d{3}", out))) == [
        "QK001", "QK002", "QK003", "QK004", "QK005",
        "QK006", "QK007", "QK008", "QK009",
    ]  # fmt: skip
    assert "QK003 [critical]" in out
    assert "QK004 [medium]" in out
    assert "QK005 [medium]" in out
    assert "QK006 [medium]" in out
    assert "QK009 [high]" in out
    assert "QK007 [medium]" in out
    assert "QK008 [high]" in out
    assert int(re.findall(r"(\d+) findings", out)[-1]) >= 7

    code = main(["scan", str(corpus / "fixed")])
    out = capsys.readouterr().out
    assert code == 0
    assert "No findings." in out


def test_fail_on_critical_still_prints_but_exits_0(tmp_path, capsys):
    script = write_script(tmp_path, ECB)
    assert main(["scan", script, "--fail-on", "critical"]) == 0
    assert "QK001" in capsys.readouterr().out


def test_fail_on_high_exits_1_for_a_high_finding(tmp_path):
    script = write_script(tmp_path, ECB)
    assert main(["scan", script, "--fail-on", "high"]) == 1


def test_fail_on_is_case_insensitive(tmp_path):
    script = write_script(tmp_path, ECB)
    assert main(["scan", script, "--fail-on", "HIGH"]) == 1


def test_fail_on_rejects_unknown_levels(tmp_path, capsys):
    script = write_script(tmp_path, ECB)
    with pytest.raises(SystemExit) as exc:
        main(["scan", script, "--fail-on", "banana"])
    assert exc.value.code == 2
    assert "invalid choice" in capsys.readouterr().err