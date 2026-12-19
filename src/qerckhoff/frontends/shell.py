"""Turn shell script text into a list of commands with line numbers.

This is a lightweight reader, not a full shell. Known limits:
- commands inside quotes ("$(openssl ...)") or backticks are not found;
- the body of a here-document is read as if it were commands;
- a lone quoted operator such as ";" is mistaken for the operator;
- a quoted string that spans several lines makes that line be skipped;
- in "2>&1" the digit 2 stays behind as a word.
"""

import re
import shlex
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import PurePosixPath

_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_LEADING_KEYWORDS = frozenset(
    {"if", "then", "elif", "else", "do", "while", "until", "!", "{"}
)
_CLOSING_KEYWORDS = frozenset({"fi", "done", "esac", "}"})
_OPERATOR_CHARS = frozenset("();&|<>")
_REDIRECT_CHARS = frozenset("<>")


@dataclass(frozen=True)
class ShellCommand:
    """One command found in a script."""

    line: int
    source: str
    words: tuple[str, ...]

    @property
    def program(self) -> str:
        """The program name without its folder, e.g. 'openssl'."""
        return PurePosixPath(self.words[0]).name

    @property
    def is_openssl(self) -> bool:
        return self.program == "openssl"

    @property
    def subcommand(self) -> str | None:
        """For 'openssl enc ...' this is 'enc'. None for other programs."""
        if not self.is_openssl or len(self.words) < 2:
            return None
        second = self.words[1]
        return None if second.startswith("-") else second

    def has_option(self, name: str) -> bool:
        """True if the exact word (for example '-pbkdf2') is present."""
        return name in self.words[1:]

    def option_value(self, name: str) -> str | None:
        """The word after an option ('-in' -> 'notes.txt'), or None."""
        args = self.words[1:]
        for index, word in enumerate(args[:-1]):
            if word == name:
                return args[index + 1]
        return None


def _continues(line: str) -> bool:
    """True if the line ends with an odd number of backslashes."""
    trailing = len(line) - len(line.rstrip("\\"))
    return trailing % 2 == 1


def _logical_lines(text: str) -> Iterator[tuple[int, str]]:
    """Yield (first line number, text) with continued lines joined."""
    lines = [line.rstrip("\r") for line in text.split("\n")]
    index = 0
    while index < len(lines):
        start = index + 1
        current = lines[index]
        while (
            _continues(current)
            and not current.lstrip().startswith("#")
            and index + 1 < len(lines)
        ):
            index += 1
            current = current[:-1] + " " + lines[index].lstrip()
        yield start, current
        index += 1


def _tokenise(text: str) -> list[str]:
    """Split into words and operators. Raises ValueError on a bad quote."""
    lexer = shlex.shlex(text, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    return list(lexer)


def _is_operator(token: str) -> bool:
    return bool(token) and all(char in _OPERATOR_CHARS for char in token)


def _split_commands(tokens: list[str]) -> list[list[str]]:
    """Cut the word list at ; && || | & ( ) and drop redirections."""
    commands: list[list[str]] = []
    current: list[str] = []
    skip_target = False
    for token in tokens:
        operator = _is_operator(token)
        if skip_target:
            skip_target = False
            if not operator:
                continue  # the file name after > or <
        if not operator:
            current.append(token)
            continue
        if any(char in _REDIRECT_CHARS for char in token):
            skip_target = True
        elif current:
            commands.append(current)
            current = []
    if current:
        commands.append(current)
    return commands


def _strip_prefixes(words: list[str]) -> list[str]:
    """Remove leading 'if', 'do', ... and leading VAR=value words."""
    index = 0
    while index < len(words) and (
        words[index] in _LEADING_KEYWORDS or _ASSIGNMENT.match(words[index])
    ):
        index += 1
    return words[index:]


def parse_shell(text: str) -> list[ShellCommand]:
    """Read a script and return its commands in order."""
    commands: list[ShellCommand] = []
    for line_number, logical in _logical_lines(text):
        try:
            tokens = _tokenise(logical)
        except ValueError:
            continue
        for words in _split_commands(tokens):
            cleaned = _strip_prefixes(words)
            if cleaned and cleaned[0] not in _CLOSING_KEYWORDS:
                commands.append(
                    ShellCommand(line_number, logical.strip(), tuple(cleaned))
                )
    return commands