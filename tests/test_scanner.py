from pathlib import Path

from qerckhoff.scanner import scan_file, scan_text

CORPUS = Path(__file__).resolve().parent.parent / "corpus"
VULNERABLE = CORPUS / "vulnerable" / "qk001_ecb.sh"
FIXED = CORPUS / "fixed" / "qk001_ecb.sh"


def test_scan_text_flags_the_vulnerable_sample():
    findings = scan_text("x.sh", VULNERABLE.read_text(encoding="utf-8"))
    assert [finding.rule_id for finding in findings] == ["QK001"]
    assert findings[0].path == "x.sh"


def test_scan_text_leaves_the_fixed_twin_alone():
    assert scan_text("x.sh", FIXED.read_text(encoding="utf-8")) == []


def test_scan_file_uses_forward_slashes():
    findings = scan_file(VULNERABLE)
    assert len(findings) == 1
    assert "\\" not in findings[0].path
    assert findings[0].path.endswith("corpus/vulnerable/qk001_ecb.sh")


def test_scan_file_survives_bad_bytes(tmp_path):
    script = tmp_path / "odd.sh"
    script.write_bytes(b"\xff\nopenssl enc -aes-128-ecb -pbkdf2 -in a -out b\n")
    findings = scan_file(script)
    assert [finding.line for finding in findings] == [2]


def test_each_finding_has_its_own_line():
    text = (
        "openssl enc -aes-128-ecb -pbkdf2 -in a\n"
        "echo hi\n"
        "openssl enc -aes-256-ecb -pbkdf2 -in a\n"
    )
    assert [finding.line for finding in scan_text("t.sh", text)] == [1, 3]
