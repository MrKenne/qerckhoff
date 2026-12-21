"""QK003: key or password written into the script."""

from collections.abc import Iterator, Sequence

from qerckhoff.core.finding import Finding
from qerckhoff.core.registry import registry
from qerckhoff.core.rule import Rule
from qerckhoff.core.severity import Severity
from qerckhoff.frontends.shell import ShellCommand
from qerckhoff.rules.common import is_literal

_PASSWORD_OPTIONS = frozenset({"-pass", "-passin", "-passout"})
_MAC_PREFIXES = ("key:", "hexkey:")


def _hardcoded_secret(command: ShellCommand) -> str | None:
    """Name the first secret written into an openssl command, if any."""
    args = command.words[1:]
    for option, value in zip(args, args[1:], strict=False):
        if option == "-K" and is_literal(value):
            return "encryption key"
        if option == "-k" and is_literal(value):
            return "password"
        if (
            option in _PASSWORD_OPTIONS
            and value.startswith("pass:")
            and is_literal(value.removeprefix("pass:"))
        ):
            return "password"
        if (
            option == "-macopt"
            and value.startswith(_MAC_PREFIXES)
            and is_literal(value.partition(":")[2])
        ):
            return "MAC key"
    return None


@registry.register
class HardcodedKey(Rule):
    rule_id = "QK003"
    title = "Hardcoded key or password"
    severity = Severity.CRITICAL

    def check(
        self, path: str, commands: Sequence[ShellCommand]
    ) -> Iterator[Finding]:
        for command in commands:
            if not command.is_openssl:
                continue
            secret = _hardcoded_secret(command)
            if secret is not None:
                message = (
                    f"hardcoded {secret}: anyone who can read this script, "
                    "or its Git history, can read the secret; take it from "
                    "the environment or a secrets manager instead"
                )
                yield self.finding(message, path, command.line, command.source)