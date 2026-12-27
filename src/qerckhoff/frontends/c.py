"""A lightweight C front-end: finds function calls and ignores comments.

It is not a C parser. It blanks comments and the inside of string literals,
then looks for `name(` and splits the arguments at top-level commas.
"""

import re
from bisect import bisect_right
from dataclasses import dataclass

C_SUFFIXES = (".c", ".h")

_KEYWORDS = frozenset(
    {
        "if",
        "else",
        "while",
        "for",
        "do",
        "switch",
        "case",
        "return",
        "sizeof",
        "defined",
        "typeof",
        "alignof",
        "_Alignof",
    }
)
_CALL = re.compile(r"([A-Za-z_]\w*)[ \t]*\(")
_STRING = re.compile(r'^(?:\([^()]*\)\s*)?"([^"\\]*)"$')


@dataclass(frozen=True)
class CCall:
    line: int
    source: str
    name: str
    args: tuple[str, ...] = ()

    def str_arg(self, index: int) -> str | None:
        """Argument `index` if it is a plain string literal (a cast is fine)."""
        if index >= len(self.args):
            return None
        match = _STRING.match(self.args[index])
        return match.group(1) if match else None


def _mask(text: str) -> tuple[str, str]:
    """Return (text without comments, text without comments and string insides).

    Both have the same length as `text`, so offsets line up.
    """
    plain = list(text)
    code = list(text)
    size = len(text)
    index = 0
    while index < size:
        two = text[index : index + 2]
        char = text[index]
        if two == "//":
            end = text.find("\n", index)
            end = size if end == -1 else end
            _blank(text, plain, code, index, end, both=True)
            index = end
        elif two == "/*":
            end = text.find("*/", index + 2)
            end = size if end == -1 else end + 2
            _blank(text, plain, code, index, end, both=True)
            index = end
        elif char in "\"'":
            end = index + 1
            while end < size and text[end] != char and text[end] != "\n":
                end += 2 if text[end] == "\\" else 1
            end = min(end, size)
            _blank(text, plain, code, index + 1, end, both=False)
            index = end + 1
        else:
            index += 1
    return "".join(plain), "".join(code)


def _blank(
    text: str, plain: list[str], code: list[str], start: int, end: int, both: bool
) -> None:
    for position in range(start, end):
        if text[position] == "\n":
            continue
        code[position] = " "
        if both:
            plain[position] = " "


def _args(plain: str, code: str, open_index: int) -> tuple[str, ...]:
    depth = 0
    start = open_index + 1
    parts: list[str] = []
    for index in range(start, len(code)):
        char = code[index]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            if depth == 0:
                parts.append(plain[start:index])
                break
            depth -= 1
        elif char == "," and depth == 0:
            parts.append(plain[start:index])
            start = index + 1
    else:
        return ()  # the call is never closed
    cleaned = tuple(" ".join(part.split()) for part in parts)
    return () if cleaned == ("",) else cleaned


def parse_c(text: str) -> list[CCall]:
    """Every function call in the text, in order of appearance."""
    plain, code = _mask(text)
    starts = [0] + [m.end() for m in re.finditer("\n", text)]
    lines = text.split("\n")
    calls: list[CCall] = []
    for match in _CALL.finditer(code):
        name = match.group(1)
        if name in _KEYWORDS:
            continue
        before = match.start() - 1
        while before >= 0 and code[before] in " \t":
            before -= 1
        if before >= 0 and (
            code[before] == "." or code[max(0, before - 1) : before + 1] == "->"
        ):
            continue  # a member such as ctx->md5(...)
        line = bisect_right(starts, match.start())
        calls.append(
            CCall(
                line=line,
                source=lines[line - 1].strip(),
                name=name,
                args=_args(plain, code, match.end() - 1),
            )
        )
    return calls
