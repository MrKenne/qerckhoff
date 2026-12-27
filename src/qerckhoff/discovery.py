"""Find the files that a folder scan should look at."""

import os
from pathlib import Path

SCRIPT_SUFFIXES = {".sh", ".bash", ".py", ".c", ".h"}
SKIP_DIRS = {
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


def find_scripts(root: str | Path) -> list[Path]:
    """Every script below `root`, sorted, skipping tool and cache folders."""
    found: list[Path] = []
    for folder, dirs, files in os.walk(root):
        dirs[:] = [name for name in dirs if name not in SKIP_DIRS]
        for name in files:
            if Path(name).suffix.lower() in SCRIPT_SUFFIXES:
                found.append(Path(folder) / name)
    return sorted(found)
