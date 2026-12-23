"""QK006: broken hash functions (MD4, MD5, SHA-1)."""

from collections.abc import Iterator, Sequence

from qerckhoff.core.finding import Finding
from qerckhoff.core.registry import registry
from qerckhoff.core.rule import Rule
from qerckhoff.core.severity import Severity
from qerckhoff.frontends.shell import ShellCommand

_WEAK_HASHES = {"md4": "MD4", "md5": "MD5", "sha1": "SHA-1"}
_WEAK_PROGRAMS = {"md5sum": "MD5", "sha1sum": "SHA-1"}


def _canonical(name: str) -> str:
    """'-SHA-1' -> 'sha1', '-md5' -> 'md5'."""
    return name.lower().lstrip("-").replace("-", "")


def _weak_hash(command: ShellCommand) -> str | None:
    program = (command.program or "").rsplit("/", 1)[-1].lower()
    if program in _WEAK_PROGRAMS:
        return _WEAK_PROGRAMS[program]
    if not command.is_openssl:
        return None
    names = [command.subcommand or ""]  # `openssl md5 file`
    names += [word for word in command.words if word.startswith("-")]
    for option in ("-md", "-digest"):  # `enc -md sha1`, `dgst -digest sha1`
        value = command.option_value(option)
        if value is not None:
            names.append(value)
    for name in names:
        label = _WEAK_HASHES.get(_canonical(name))
        if label is not None:
            return label
    return None


@registry.register
class WeakHash(Rule):
    rule_id = "QK006"
    title = "Broken hash function (MD5, SHA-1)"
    severity = Severity.MEDIUM

    def check(
        self, path: str, commands: Sequence[ShellCommand]
    ) -> Iterator[Finding]:
        for command in commands:
            label = _weak_hash(command)
            if label is not None:
                message = (
                    f"{label} is broken for collision resistance; "
                    "use SHA-256 or stronger."
                )
                yield self.finding(message, path, command.line, command.source)
