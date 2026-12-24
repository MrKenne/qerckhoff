"""Python front-end: turn source code into a flat list of function calls.

Rules for Python look at calls such as `hashlib.md5(data)`. The front-end
uses the standard `ast` module, resolves import aliases (so that
`from hashlib import md5 as m` then `m()` is reported as `hashlib.md5`)
and records the constant arguments of every call.
"""

import ast
from dataclasses import dataclass


class _NotConstant:
    def __repr__(self) -> str:
        return "NOT_CONSTANT"


NOT_CONSTANT = _NotConstant()  # marks an argument that is not a literal value


@dataclass(frozen=True)
class PyCall:
    line: int
    source: str
    name: str  # dotted and import-resolved, e.g. "hashlib.md5"
    args: tuple[object, ...] = ()
    keywords: tuple[tuple[str, object], ...] = ()

    def str_arg(self, index: int) -> str | None:
        """Positional argument `index` if it is a string literal."""
        if index >= len(self.args):
            return None
        value = self.args[index]
        return value if isinstance(value, str) else None

    def str_keyword(self, name: str) -> str | None:
        """Keyword argument `name` if it is a string literal."""
        for key, value in self.keywords:
            if key == name:
                return value if isinstance(value, str) else None
        return None


def _dotted(node: ast.expr) -> str | None:
    """`a.b.c` -> "a.b.c"; anything else (calls, subscripts) -> None."""
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def _constant(node: ast.expr) -> object:
    if isinstance(node, ast.Constant):
        return node.value
    return NOT_CONSTANT


def _collect_aliases(tree: ast.AST) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                if item.asname:
                    aliases[item.asname] = item.name
        elif isinstance(node, ast.ImportFrom):
            if node.level or not node.module:
                continue  # relative import: we cannot know the real module
            for item in node.names:
                if item.name == "*":
                    continue
                local = item.asname or item.name
                aliases[local] = f"{node.module}.{item.name}"
    return aliases


def _qualify(dotted: str, aliases: dict[str, str]) -> str:
    first, _, rest = dotted.partition(".")
    target = aliases.get(first)
    if target is None:
        return dotted
    return f"{target}.{rest}" if rest else target


def parse_python(text: str) -> list[PyCall]:
    """Return every named call in `text`, sorted by line.

    Source that does not parse gives an empty list.
    """
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return []
    aliases = _collect_aliases(tree)
    lines = text.splitlines()
    calls: list[PyCall] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        dotted = _dotted(node.func)
        if dotted is None:
            continue
        source = lines[node.lineno - 1].strip() if node.lineno <= len(lines) else ""
        calls.append(
            PyCall(
                line=node.lineno,
                source=source,
                name=_qualify(dotted, aliases),
                args=tuple(_constant(arg) for arg in node.args),
                keywords=tuple(
                    (kw.arg, _constant(kw.value))
                    for kw in node.keywords
                    if kw.arg is not None
                ),
            )
        )
    calls.sort(key=lambda call: call.line)
    return calls
