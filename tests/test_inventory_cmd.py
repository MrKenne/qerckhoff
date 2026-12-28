"""The inventory command, its reports and its CLI."""

import json

import pytest

from qerckhoff.cli import main
from qerckhoff.commands import run_scan
from qerckhoff.inventory_command import run_inventory


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "project"
    (root / "lab").mkdir(parents=True)
    (root / "app.sh").write_text(
        "openssl genrsa -out k.pem 2048\n"
        "openssl enc -aes-256-cbc -pbkdf2 -in a -out b\n",
        encoding="utf-8",
    )
    (root / "lab" / "demo.sh").write_text("md5sum f\n", encoding="utf-8")
    (root / "server.c").write_text(
        "void f(void) {\n    EC_KEY *k = EC_KEY_new_by_curve_name(1);\n}\n",
        encoding="utf-8",
    )
    return root


def algorithms(result):
    return {a["algorithm"]: a for a in json.loads(result.report)["algorithms"]}


def test_json_report_lists_every_algorithm(project):
    result = run_inventory(str(project), "json")
    assert result.exit_code == 0
    assert set(algorithms(result)) == {"RSA", "EC", "MD5", "AES-256"}
    summary = json.loads(result.report)["summary"]
    assert summary["files_scanned"] == 3
    assert summary["uses"] == 4
    assert summary["algorithms"] == 4


def test_json_statuses_and_rule_id(project):
    found = algorithms(run_inventory(str(project), "json"))
    assert found["RSA"]["status"] == "quantum-vulnerable"
    assert found["RSA"]["rule_id"] == "QK010"
    assert found["MD5"]["status"] == "already-broken"
    assert found["MD5"]["rule_id"] is None
    assert found["AES-256"]["status"] == "ok"


def test_json_locations_have_path_and_line(project):
    found = algorithms(run_inventory(str(project), "json"))
    [place] = found["RSA"]["locations"]
    assert place["path"].endswith("app.sh")
    assert place["line"] == 1
    assert found["RSA"]["count"] == 1


def test_json_by_status_counts_uses(project):
    summary = json.loads(run_inventory(str(project), "json").report)["summary"]
    assert summary["by_status"]["quantum-vulnerable"] == 2
    assert summary["by_status"]["already-broken"] == 1
    assert summary["by_status"]["ok"] == 1
    assert summary["by_status"]["reduced-margin"] == 0


def test_text_report_groups_by_status(project):
    report = run_inventory(str(project)).report
    quantum = report.index("Quantum-vulnerable (QK010)")
    broken = report.index("Already broken")
    fine = report.index("No known problem")
    assert quantum < broken < fine
    assert "RSA" in report
    assert "app.sh:1" in report


def test_text_report_shortens_long_location_lists(tmp_path):
    folder = tmp_path / "many"
    folder.mkdir()
    (folder / "many.sh").write_text("openssl genrsa 2048\n" * 5, encoding="utf-8")
    assert "+2 more" in run_inventory(str(folder)).report


def test_exclude_from_the_config_applies(project):
    (project / ".qerckhoff.toml").write_text(
        '[scan]\nexclude = ["lab"]\n', encoding="utf-8"
    )
    result = run_inventory(str(project), "json")
    assert "MD5" not in algorithms(result)
    assert result.notes
    assert result.notes[0].startswith("note: using")


def test_use_config_false_ignores_the_file(project):
    (project / ".qerckhoff.toml").write_text(
        '[scan]\nexclude = ["lab"]\n', encoding="utf-8"
    )
    result = run_inventory(str(project), "json", use_config=False)
    assert "MD5" in algorithms(result)


def test_invalid_config_is_exit_2(project):
    (project / ".qerckhoff.toml").write_text("[scan]\nnope = 1\n", encoding="utf-8")
    result = run_inventory(str(project))
    assert result.exit_code == 2
    assert result.report == ""
    assert "unknown setting" in result.errors[0]


def test_a_single_file_can_be_inventoried(project):
    result = run_inventory(str(project / "app.sh"), "json")
    assert set(algorithms(result)) == {"RSA", "AES-256"}


def test_missing_path_is_exit_2():
    result = run_inventory("this-folder-does-not-exist")
    assert result.exit_code == 2
    assert "does not exist" in result.errors[0]


def test_empty_folder(tmp_path):
    folder = tmp_path / "empty"
    folder.mkdir()
    text = run_inventory(str(folder))
    assert text.report == "No scripts found."
    assert text.exit_code == 0
    as_json = run_inventory(str(folder), "json")
    assert json.loads(as_json.report)["algorithms"] == []


def test_files_without_cryptography(tmp_path):
    (tmp_path / "plain.sh").write_text("echo hello\n", encoding="utf-8")
    report = run_inventory(str(tmp_path)).report
    assert report == "No cryptography found in 1 file(s)."


def test_scan_does_not_report_qk010(project):
    assert "QK010" not in run_scan(str(project)).report


def test_cli_prints_the_inventory(project, capsys):
    assert main(["inventory", str(project)]) == 0
    assert "RSA" in capsys.readouterr().out


def test_cli_writes_a_file(project, tmp_path, capsys):
    target = tmp_path / "out" / "inventory.json"
    code = main(["inventory", str(project), "--format", "json", "-o", str(target)])
    assert code == 0
    assert json.loads(target.read_text(encoding="utf-8"))["summary"]["uses"] == 4
    assert "Report written to" in capsys.readouterr().out


def test_cli_rejects_sarif_for_inventory(project):
    with pytest.raises(SystemExit) as caught:
        main(["inventory", str(project), "--format", "sarif"])
    assert caught.value.code == 2


def test_cli_config_note_and_no_config(project, capsys):
    (project / ".qerckhoff.toml").write_text(
        '[scan]\nexclude = ["lab"]\n', encoding="utf-8"
    )
    main(["inventory", str(project)])
    captured = capsys.readouterr()
    assert "MD5" not in captured.out
    assert "note: using" in captured.err
    main(["inventory", str(project), "--no-config"])
    captured = capsys.readouterr()
    assert "MD5" in captured.out
    assert "note:" not in captured.err


def test_cli_missing_path_is_exit_2(capsys):
    assert main(["inventory", "this-folder-does-not-exist"]) == 2
    assert "does not exist" in capsys.readouterr().err
