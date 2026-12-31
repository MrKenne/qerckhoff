"""Tests for the GitHub Action: the metadata file and the commands it runs."""

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
ACTION = ROOT / "action.yml"
SELF_TEST = ROOT / ".github" / "workflows" / "action-test.yml"

INPUTS = [
    "path",
    "fail-on",
    "config",
    "no-config",
    "python-version",
    "sarif-file",
    "upload-sarif",
]


def read(path):
    return path.read_text(encoding="utf-8")


def run_qk(*args, cwd):
    return subprocess.run(
        [sys.executable, "-m", "qerckhoff", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
    )


def test_action_file_exists_and_is_not_empty():
    assert ACTION.is_file()
    assert ACTION.stat().st_size > 0


def test_action_is_a_composite_action():
    assert "using: composite" in read(ACTION)


def test_action_has_a_name_and_description():
    text = read(ACTION)
    assert re.search(r"(?m)^name: ", text)
    assert re.search(r"(?m)^description: ", text)


@pytest.mark.parametrize("name", INPUTS)
def test_action_declares_input(name):
    assert re.search(rf"(?m)^  {re.escape(name)}:", read(ACTION))


def test_action_exposes_exit_code_output():
    text = read(ACTION)
    assert re.search(r"(?m)^outputs:", text)
    assert re.search(r"(?m)^  exit-code:", text)


def test_every_run_step_sets_a_shell():
    text = read(ACTION)
    runs = re.findall(r"(?m)^\s+run:", text)
    shells = re.findall(r"(?m)^\s+shell: bash", text)
    assert len(runs) >= 3
    assert len(runs) == len(shells)


def test_inputs_are_never_pasted_into_shell_commands():
    pattern = re.compile(r"^\s*[A-Za-z_][\w-]*: \$\{\{ inputs\.[\w-]+ \}\}\s*$")
    for line in read(ACTION).splitlines():
        if "${{ inputs." in line:
            assert pattern.match(line), f"unsafe use of an input: {line!r}"


def test_action_runs_the_module_not_a_script_name():
    assert "python -m qerckhoff" in read(ACTION)


def test_action_uploads_sarif_with_codeql_action():
    assert "github/codeql-action/upload-sarif@v3" in read(ACTION)


def test_self_test_workflow_uses_the_local_action():
    assert SELF_TEST.is_file()
    assert "uses: ./" in read(SELF_TEST)


def test_vulnerable_corpus_exits_1(tmp_path):
    target = str(ROOT / "corpus" / "vulnerable")
    result = run_qk("scan", target, "--no-config", "--fail-on", "high", cwd=tmp_path)
    assert result.returncode == 1


def test_sarif_run_writes_a_valid_file(tmp_path):
    target = str(ROOT / "corpus" / "vulnerable")
    out = tmp_path / "out.sarif"
    result = run_qk(
        "scan", target, "--no-config", "--fail-on", "high",
        "--format", "sarif", "-o", str(out),
        cwd=tmp_path,
    )
    assert result.returncode == 1
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["version"] == "2.1.0"
    assert data["runs"][0]["results"]


def test_clean_folder_exits_0(tmp_path):
    (tmp_path / "ok.sh").write_text("echo hello\n", encoding="utf-8")
    result = run_qk("scan", str(tmp_path), "--no-config", cwd=tmp_path)
    assert result.returncode == 0


def test_missing_path_exits_2(tmp_path):
    result = run_qk("scan", str(tmp_path / "nope"), "--no-config", cwd=tmp_path)
    assert result.returncode == 2
