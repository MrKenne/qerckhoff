"""Config, suppressions and the scan command working together."""

import json

import pytest

from qerckhoff.cli import main
from qerckhoff.commands import run_scan

ECB = "openssl enc -aes-256-ecb -pbkdf2 -in a.txt -out a.enc\n"


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "project"
    (root / "lab").mkdir(parents=True)
    (root / "app.sh").write_text(ECB, encoding="utf-8")
    (root / "lab" / "demo.sh").write_text(ECB, encoding="utf-8")
    return root


def write_config(folder, text):
    (folder / ".qerckhoff.toml").write_text(text, encoding="utf-8")


def files_scanned(result):
    data = json.loads(result.report)
    for section in [data] + [v for v in data.values() if isinstance(v, dict)]:
        if "files_scanned" in section:
            return section["files_scanned"]
    raise AssertionError("files_scanned not found in the JSON report")


def test_without_config_everything_is_scanned(project):
    result = run_scan(str(project), output_format="json")
    assert files_scanned(result) == 2
    assert result.notes == ()


def test_exclude_skips_the_folder_and_adds_a_note(project):
    write_config(project, '[scan]\nexclude = ["lab"]\n')
    result = run_scan(str(project), output_format="json")
    assert files_scanned(result) == 1
    assert result.notes
    assert result.notes[0].startswith("note: using")


def test_exclude_changes_the_text_report(project):
    write_config(project, '[scan]\nexclude = ["lab"]\n')
    result = run_scan(str(project))
    assert "app.sh" in result.report
    assert "demo.sh" not in result.report
    assert result.exit_code == 1


def test_use_config_false_ignores_the_file(project):
    write_config(project, '[scan]\nexclude = ["lab"]\n')
    result = run_scan(str(project), output_format="json", use_config=False)
    assert files_scanned(result) == 2
    assert result.notes == ()


def test_explicit_config_path_is_used(project):
    custom = project.parent / "custom.toml"
    custom.write_text('[scan]\nexclude = ["lab"]\n', encoding="utf-8")
    result = run_scan(str(project), output_format="json", config_path=str(custom))
    assert files_scanned(result) == 1


def test_missing_explicit_config_is_an_error(project):
    missing = project / "nope.toml"
    result = run_scan(str(project), config_path=str(missing))
    assert result.exit_code == 2
    assert result.report == ""
    assert "cannot read" in result.errors[0]


def test_disable_removes_a_rule_everywhere(project):
    write_config(project, '[scan]\ndisable = ["QK001"]\n')
    result = run_scan(str(project))
    assert "QK001" not in result.report


def test_per_file_ignores_apply_to_matching_files_only(project):
    write_config(project, '[scan.per-file-ignores]\n"lab/*" = ["QK001"]\n')
    result = run_scan(str(project))
    assert "app.sh" in result.report
    assert "demo.sh" not in result.report


def test_invalid_config_is_exit_2_with_a_message(project):
    write_config(project, "[scan]\nexclud = []\n")
    result = run_scan(str(project))
    assert result.exit_code == 2
    assert result.report == ""
    assert result.errors[0].startswith("error:")
    assert "unknown setting" in result.errors[0]


def test_scanning_a_single_file_does_not_read_the_config(project):
    write_config(project, '[scan]\ndisable = ["QK001"]\n')
    result = run_scan(str(project / "app.sh"))
    assert "QK001" in result.report
    assert result.notes == ()


def test_inline_marker_hides_a_finding_in_a_scan(project):
    marked = "openssl enc -aes-256-ecb -pbkdf2 -in a.txt -out a.enc"
    (project / "app.sh").write_text(
        marked + "  # qerckhoff: ignore QK001\n", encoding="utf-8"
    )
    result = run_scan(str(project / "app.sh"))
    assert "QK001" not in result.report


def test_cli_prints_the_config_note_on_stderr(project, capsys):
    write_config(project, '[scan]\nexclude = ["lab"]\n')
    code = main(["scan", str(project)])
    captured = capsys.readouterr()
    assert code == 1
    assert "note: using" in captured.err
    assert "demo.sh" not in captured.out


def test_cli_no_config_flag(project, capsys):
    write_config(project, '[scan]\nexclude = ["lab"]\n')
    code = main(["scan", str(project), "--no-config"])
    captured = capsys.readouterr()
    assert code == 1
    assert "demo.sh" in captured.out
    assert "note:" not in captured.err


def test_cli_config_flag(project, capsys):
    custom = project.parent / "custom.toml"
    custom.write_text('[scan]\nexclude = ["lab"]\n', encoding="utf-8")
    main(["scan", str(project), "--config", str(custom)])
    assert "demo.sh" not in capsys.readouterr().out


def test_cli_rejects_config_together_with_no_config(project):
    with pytest.raises(SystemExit) as caught:
        main(["scan", str(project), "--config", "x.toml", "--no-config"])
    assert caught.value.code == 2
