"""C files in folder scans and through the command line."""

import json
import re
from pathlib import Path

from qerckhoff.cli import main
from qerckhoff.commands import run_scan
from qerckhoff.discovery import find_scripts

CORPUS = Path(__file__).resolve().parents[1] / "corpus" / "c"
ECB_C = "int f(void) { return EVP_aes_128_ecb() != 0; }\n"


def test_folder_discovery_includes_c_and_headers(tmp_path):
    for name in ("a.c", "b.h", "c.sh", "d.py", "e.txt", "f.cpp"):
        (tmp_path / name).write_text("x\n", encoding="utf-8")
    found = {Path(p).name for p in find_scripts(tmp_path)}
    assert found == {"a.c", "b.h", "c.sh", "d.py"}


def test_run_scan_reports_a_c_finding(tmp_path):
    (tmp_path / "bad.c").write_text(ECB_C, encoding="utf-8")
    result = run_scan(str(tmp_path))
    assert result.exit_code == 1
    assert "QK001" in result.report
    assert "bad.c" in result.report


def test_scanning_a_single_c_file(tmp_path, capsys):
    script = tmp_path / "bad.c"
    script.write_text(ECB_C, encoding="utf-8")
    assert main(["scan", str(script)]) == 1
    assert "QK001" in capsys.readouterr().out


def test_vulnerable_c_corpus_folder(capsys):
    code = main(["scan", str(CORPUS / "vulnerable")])
    out = capsys.readouterr().out
    assert code == 1
    assert sorted(set(re.findall(r"QK\d{3}", out))) == [
        "QK001",
        "QK006",
        "QK007",
        "QK008",
        "QK009",
    ]
    assert "5 findings" in out


def test_fixed_c_corpus_folder_is_clean(capsys):
    code = main(["scan", str(CORPUS / "fixed")])
    assert code == 0
    assert "No findings." in capsys.readouterr().out


def test_json_counts_the_c_files(capsys):
    main(["scan", str(CORPUS / "vulnerable"), "--format", "json"])
    data = json.loads(capsys.readouterr().out)
    assert data["summary"]["files_scanned"] == 5
    assert data["summary"]["findings"] == 5
