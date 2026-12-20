from qerckhoff.commands import run_scan


def test_clean_file_gives_exit_0(tmp_path):
    script = tmp_path / "ok.sh"
    script.write_text("openssl enc -aes-256-cbc -in a -out b\n", encoding="utf-8")
    report, code = run_scan(str(script))
    assert code == 0
    assert report == "No findings."


def test_finding_gives_exit_1(tmp_path):
    script = tmp_path / "bad.sh"
    script.write_text("openssl enc -aes-128-ecb -in a -out b\n", encoding="utf-8")
    report, code = run_scan(str(script))
    assert code == 1
    assert ":1: QK001 [high]" in report


def test_missing_file_gives_exit_2(tmp_path):
    report, code = run_scan(str(tmp_path / "nope.sh"))
    assert code == 2
    assert report.startswith("error:")


def test_directory_gives_exit_2_for_now(tmp_path):
    report, code = run_scan(str(tmp_path))
    assert code == 2