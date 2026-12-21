"""Find the shell scripts inside a folder."""

import os
from pathlib import Path

SCRIPT_SUFFIXES = frozenset({".sh", ".bash"})
SKIPPED_FOLDERS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        ".mypy_cache",
        ".tox",
    }
)


def find_scripts(root: Path) -> list[Path]:
    """Every shell script under `root`, in a stable (sorted) order.

    Folders named in SKIPPED_FOLDERS are not entered. Symbolic links to
    folders are not followed.
    """
    found: list[Path] = []
    for folder, subfolders, filenames in os.walk(root):
        subfolders[:] = sorted(
            name for name in subfolders if name not in SKIPPED_FOLDERS
        )
        for name in sorted(filenames):
            if Path(name).suffix.lower() in SCRIPT_SUFFIXES:
                found.append(Path(folder) / name)
    return found