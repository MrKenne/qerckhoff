"""Find the files that a folder scan should look at."""

import os
from collections.abc import Iterable
from fnmatch import fnmatchcase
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


def relative_path(path: str | Path, base: str | Path) -> str:
    """`path` relative to `base`, always written with forward slashes."""
    return Path(path).relative_to(base).as_posix()


def _clean(pattern: str) -> str:
    cleaned = pattern.strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned.strip("/")


def is_excluded(relative: str, patterns: Iterable[str]) -> bool:
    """Does any pattern match this path (relative to the scanned folder)?

    A pattern with a slash is matched against the path and every folder
    above the file. A pattern without a slash is matched against each
    single file or folder name, at any depth.
    """
    parts = relative.split("/")
    for pattern in patterns:
        cleaned = _clean(pattern)
        if not cleaned:
            continue
        if "/" in cleaned:
            prefixes = ["/".join(parts[:i]) for i in range(1, len(parts) + 1)]
            if any(fnmatchcase(prefix, cleaned) for prefix in prefixes):
                return True
        elif any(fnmatchcase(part, cleaned) for part in parts):
            return True
    return False


def find_scripts(root: str | Path, exclude: Iterable[str] = ()) -> list[Path]:
    """Every script below `root`, sorted, skipping tool and cache folders.

    `exclude` holds patterns that are matched against paths relative to
    `root`, so the name of `root` itself never matters.
    """
    base = Path(root)
    patterns = tuple(exclude)
    found: list[Path] = []
    for folder, dirs, files in os.walk(base):
        here = Path(folder)
        dirs[:] = [
            name
            for name in dirs
            if name not in SKIP_DIRS
            and not is_excluded(relative_path(here / name, base), patterns)
        ]
        for name in files:
            if Path(name).suffix.lower() not in SCRIPT_SUFFIXES:
                continue
            if is_excluded(relative_path(here / name, base), patterns):
                continue
            found.append(here / name)
    return sorted(found)
