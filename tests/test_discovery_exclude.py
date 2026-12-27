"""Exclude patterns in file discovery."""

import pytest

from qerckhoff.discovery import find_scripts, is_excluded, relative_path


@pytest.mark.parametrize(
    ("relative", "patterns", "expected"),
    [
        ("lab/x.sh", ["lab"], True),
        ("src/lab/x.sh", ["lab"], True),
        ("labs/x.sh", ["lab"], False),
        ("corpus/c/x.c", ["corpus/c"], True),
        ("corpus/python/x.py", ["corpus/c"], False),
        ("a/b.h", ["*.h"], True),
        ("lab/x.sh", ["./lab/"], True),
        ("lab/x.sh", ["lab\\"], True),
        ("lab/x.sh", [], False),
        ("lab/x.sh", [""], False),
        ("src/a.py", ["src/*.py"], True),
        ("src/pkg/a.py", ["src/pkg"], True),
    ],
)
def test_is_excluded(relative, patterns, expected):
    assert is_excluded(relative, patterns) is expected


def make(root, *names):
    for name in names:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("echo hi\n", encoding="utf-8")


def names(root, exclude=()):
    return [relative_path(f, root) for f in find_scripts(root, exclude)]


def test_relative_path_uses_forward_slashes(tmp_path):
    assert relative_path(tmp_path / "a" / "b.sh", tmp_path) == "a/b.sh"


def test_no_patterns_keeps_every_script(tmp_path):
    make(tmp_path, "app/a.sh", "lab/b.sh")
    assert names(tmp_path) == ["app/a.sh", "lab/b.sh"]


def test_folder_pattern_prunes_the_folder(tmp_path):
    make(tmp_path, "app/a.sh", "lab/b.sh", "deep/lab/c.sh")
    assert names(tmp_path, ["lab"]) == ["app/a.sh"]


def test_file_pattern_skips_only_matching_files(tmp_path):
    make(tmp_path, "a.c", "a.h", "b.sh")
    assert names(tmp_path, ["*.h"]) == ["a.c", "b.sh"]


def test_patterns_are_relative_to_the_scanned_folder(tmp_path):
    make(tmp_path, "lab/b.sh")
    assert names(tmp_path / "lab", ["lab"]) == ["b.sh"]
