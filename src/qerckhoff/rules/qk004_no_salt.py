"""QK004: password-based encryption with the salt switched off."""

from collections.abc import Iterator, Sequence

from qerckhoff.core.finding import Finding
from qerckhoff.core.registry import registry
from qerckhoff.core.rule import Rule
from qerckhoff.core.severity import Severity
from qerckhoff.frontends.shell import ShellCommand


@registry.register
class NoSalt(Rule):
    rule_id = "QK004"
    title = "Password-based encryption without a salt"
    severity = Severity.MEDIUM

    def check(
        self, path: str, commands: Sequence[ShellCommand]
    ) -> Iterator[Finding]:
        for command in commands:
            if command.is_openssl and command.has_option("-nosalt"):
                message = (
                    "'-nosalt' removes the salt, so the same password always "
                    "gives the same key and IV; drop it (the default is a "
                    "random salt)."
                )
                yield self.finding(message, path, command.line, command.source)
