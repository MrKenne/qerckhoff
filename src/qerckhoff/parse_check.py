"""Tell the user when a file could not be parsed, instead of skipping it quietly."""
import ast
import warnings
from pathlib import Path


def python_problem(text: str) -> str | None:
    """Why `text` is not valid Python, or None when it parses."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            ast.parse(text)
    except SyntaxError as exc:
        where = f"line {exc.lineno}" if exc.lineno else "unknown line"
        return f"{exc.msg} ({where})"
    except (ValueError, RecursionError) as exc:
        return f"{type(exc).__name__}: {exc}"
    return None


def parse_warning(path: str | Path) -> str | None:
    """A one-line warning when a `.py` file cannot be parsed, else None."""
    file = Path(path)
    if file.suffix.lower() != ".py":
        return None
    try:
        text = file.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return None
    problem = python_problem(text)
    if problem is None:
        return None
    return f"warning: {file.as_posix()}: not scanned, invalid Python: {problem}"
