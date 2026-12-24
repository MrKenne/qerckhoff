from qerckhoff.discovery import find_scripts


def touch(root, relative):
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("echo hi\n", encoding="utf-8")
    return path


def names(root, paths):
    return [path.relative_to(root).as_posix() for path in paths]


def test_finds_scripts_in_subfolders_in_stable_order(tmp_path):
    touch(tmp_path, "sub/deeper/c.sh")
    touch(tmp_path, "sub/b.bash")
    touch(tmp_path, "a.sh")
    assert names(tmp_path, find_scripts(tmp_path)) == [
        "a.sh",
        "sub/b.bash",
        "sub/deeper/c.sh",
    ]


def test_other_file_types_are_ignored(tmp_path):
    touch(tmp_path, "notes.txt")
    touch(tmp_path, "tool.txt")
    touch(tmp_path, "run.sh")
    assert names(tmp_path, find_scripts(tmp_path)) == ["run.sh"]


def test_extension_check_ignores_case(tmp_path):
    touch(tmp_path, "UPPER.SH")
    assert names(tmp_path, find_scripts(tmp_path)) == ["UPPER.SH"]


def test_skipped_folders_are_not_searched(tmp_path):
    for folder in [
        ".git/hooks",
        ".venv/bin",
        "venv/bin",
        "node_modules/pkg",
        "src/__pycache__",
    ]:
        touch(tmp_path, f"{folder}/hidden.sh")
    touch(tmp_path, "keep.sh")
    assert names(tmp_path, find_scripts(tmp_path)) == ["keep.sh"]


def test_only_exact_folder_names_are_skipped(tmp_path):
    touch(tmp_path, "gitlike/ok.sh")
    assert names(tmp_path, find_scripts(tmp_path)) == ["gitlike/ok.sh"]


def test_empty_folder_has_no_scripts(tmp_path):
    assert find_scripts(tmp_path) == []