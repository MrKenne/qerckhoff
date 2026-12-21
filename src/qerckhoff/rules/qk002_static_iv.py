"""QK002: static initialisation vector (IV)."""

from collections.abc import Iterator, Sequence

from qerckhoff.core.finding import Finding
from qerckhoff.core.registry import registry
from qerckhoff.core.rule import Rule
from qerckhoff.core.severity import Severity
from qerckhoff.frontends.shell import ShellCommand
from qerckhoff.rules.common import is_literal


@registry.register
class StaticIv(Rule):
    rule_id = "QK002"
    title = "Static initialisation vector"
    severity = Severity.HIGH

    def check(
        self, path: str, commands: Sequence[ShellCommand]
    ) -> Iterator[Finding]:
        for command in commands:
            if not command.is_openssl:
                continue
            iv = command.option_value("-iv")
            if iv is not None and is_literal(iv):
                message = (
                    "the IV is written into the script, so every run reuses "
                    "it and equal plaintext gives equal ciphertext; make a "
                    "fresh one each time with 'openssl rand -hex 16'"
                )
                yield self.finding(message, path, command.line, command.source)