from pathlib import Path

import pytest

from qerckhoff import __version__
from qerckhoff.cli import main

CORPUS = Path(__file__).resolve().parent.parent / "corpus"


def test_version_flag_prints_version(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert f"qerckhoff {__version__}" in capsys.readouterr().out


def test_no_arguments_shows_help(capsys):
    assert main([]) == 0
    assert "usage" in capsys.readouterr().out.lower()


def test_scan_clean_file_exits_0(tmp_path, capsys):
    script = tmp_path / "ok.sh"
    script.write_text("openssl enc -aes-256-cbc -in a -out b\n", encoding="utf-8")
    assert main(["scan", str(script)]) == 0
    assert "No findings." in capsys.readouterr().out


def test_scan_finding_exits_1(tmp_path, capsys):
    script = tmp_path / "bad.sh"
    script.write_text("openssl enc -aes-128-ecb -in a -out b\n", encoding="utf-8")
    assert main(["scan", str(script)]) == 1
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