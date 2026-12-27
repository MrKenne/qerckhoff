"""QK008: random numbers from a generator that is not made for secrets."""

import re
from collections.abc import Iterator, Sequence
from pathlib import Path

from qerckhoff.core.finding import Finding
from qerckhoff.core.registry import registry
from qerckhoff.core.rule import Rule
from qerckhoff.core.severity import Severity
from qerckhoff.frontends.c import C_SUFFIXES, parse_c
from qerckhoff.frontends.python import parse_python
from qerckhoff.frontends.shell import ShellCommand

# A line is only reported when it also names something secret. Without that,
# every dice roll in a game would be flagged. The letter checks keep "iv"
# from matching inside "private" and "key" inside "monkey".
_SECRET_WORD = re.compile(
    r"(?<![A-Za-z])(?:key|iv|salt|nonce|token|secret|password)s?(?![A-Za-z])",
    re.IGNORECASE,
)
_SHELL_RANDOM = re.compile(r"\bRANDOM\b")

_FUNCTIONS = (
    "random",
    "randint",
    "randrange",
    "choice",
    "choices",
    "sample",
    "shuffle",
    "uniform",
    "getrandbits",
    "randbytes",
)
_PYTHON_CALLS = {f"random.{name}" for name in _FUNCTIONS}
_C_CALLS = frozenset(
    {"rand", "random", "rand_r", "drand48", "lrand48", "mrand48"}
)

_SHELL_MESSAGE = (
    "$RANDOM is a simple generator and its output can be predicted; "
    "use 'openssl rand' for keys, IVs and salts."
)


def _python_message(name: str) -> str:
    return (
        f"{name}() is predictable and not made for secrets; "
        "use the secrets module or os.urandom()."
    )


def _c_message(name: str) -> str:
    return (
        f"{name}() is predictable and not made for secrets; "
        "use RAND_bytes() or getrandom()."
    )


@registry.register
class InsecureRng(Rule):
    rule_id = "QK008"
    title = "Insecure random numbers"
    severity = Severity.HIGH

    def check(
        self, path: str, commands: Sequence[ShellCommand]
    ) -> Iterator[Finding]:
        # The shell parser splits $((RANDOM % 256)) apart, so this rule
        # reads the raw text in check_source() instead.
        return iter(())

    def check_source(self, path: str, text: str) -> Iterator[Finding]:
        lines = text.split("\n")
        suffix = Path(path).suffix.lower()
        if suffix == ".py":
            yield from self._python(path, text, lines)
        elif suffix in C_SUFFIXES:
            yield from self._c(path, text, lines)
        else:
            yield from self._shell(path, lines)

    def _shell(self, path: str, lines: list[str]) -> Iterator[Finding]:
        for number, line in enumerate(lines, start=1):
            if line.lstrip().startswith("#"):
                continue
            if _SHELL_RANDOM.search(line) and _SECRET_WORD.search(line):
                yield self.finding(_SHELL_MESSAGE, path, number, line.strip())

    def _python(
        self, path: str, text: str, lines: list[str]
    ) -> Iterator[Finding]:
        reported: set[int] = set()
        for call in parse_python(text):
            if call.name not in _PYTHON_CALLS or call.line in reported:
                continue
            if call.line > len(lines):
                continue
            line = lines[call.line - 1]
            if not _SECRET_WORD.search(line):
                continue
            reported.add(call.line)
            yield self.finding(
                _python_message(call.name), path, call.line, line.strip()
            )

    def _c(self, path: str, text: str, lines: list[str]) -> Iterator[Finding]:
        reported: set[int] = set()
        for call in parse_c(text):
            if call.name not in _C_CALLS or call.line in reported:
                continue
            line = lines[call.line - 1]
            if not _SECRET_WORD.search(line):
                continue
            reported.add(call.line)
            yield self.finding(_c_message(call.name), path, call.line, line.strip())
