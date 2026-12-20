"""QK001: ECB mode."""

from collections.abc import Iterator, Sequence

from qerckhoff.core.finding import Finding
from qerckhoff.core.registry import registry
from qerckhoff.core.rule import Rule
from qerckhoff.core.severity import Severity
from qerckhoff.frontends.shell import ShellCommand


def _is_ecb_name(name: str) -> bool:
    return name.lower().endswith("-ecb")


def _ecb_ciphers(command: ShellCommand) -> Iterator[str]:
    """Yield each cipher name in an openssl command that uses ECB."""
    subcommand = command.subcommand
    if subcommand is None:
        return
    if _is_ecb_name(subcommand):
        yield subcommand  # old shorthand: openssl aes-128-ecb ...
    if subcommand != "enc":
        return
    previous = ""
    for word in command.words[2:]:
        if word.startswith("-") and _is_ecb_name(word):
            yield word.lstrip("-")
        elif previous == "-cipher" and _is_ecb_name(word):
            yield word
        previous = word


@registry.register
class EcbMode(Rule):
    rule_id = "QK001"
    title = "ECB mode"
    severity = Severity.HIGH

    def check(
        self, path: str, commands: Sequence[ShellCommand]
    ) -> Iterator[Finding]:
        for command in commands:
            if not command.is_openssl:
                continue
            for cipher in _ecb_ciphers(command):
                message = (
                    f"{cipher} uses ECB mode, which encrypts equal blocks "
                    "to equal ciphertext and so leaks patterns in the data"
                )
                yield self.finding(message, path, command.line, command.source)
                break  # one finding per command is enough