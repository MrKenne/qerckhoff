"""QK007: encryption modes that hide data but do not detect changes."""

import re
from collections.abc import Iterator, Sequence

from qerckhoff.core.finding import Finding
from qerckhoff.core.registry import registry
from qerckhoff.core.rule import Rule
from qerckhoff.core.severity import Severity
from qerckhoff.frontends.python import PyCall
from qerckhoff.frontends.shell import ShellCommand

# Shell: "-aes-256-ctr", or the direct form "openssl aes-256-ctr". Plain CBC
# is not reported: `openssl enc` has no authenticated mode to switch to, so
# flagging every CBC line would only add noise.
_SHELL_MODE = re.compile(
    r"^(?:[a-z0-9]+-)+(ctr|cfb1|cfb8|cfb|ofb)$",
    re.IGNORECASE,
)

_CIPHERS = "cryptography.hazmat.primitives.ciphers."
_MODE_NAMES = ("CBC", "CTR", "CFB", "CFB8", "OFB")
_PYTHON_MODES = {_CIPHERS + "modes." + name: name for name in _MODE_NAMES}

# Anything in the same file that gives integrity clears the finding.
_INTEGRITY_PREFIX = _CIPHERS + "aead."
_INTEGRITY_CALLS = {
    _CIPHERS + "modes.GCM",
    "cryptography.hazmat.primitives.hmac.HMAC",
    "hmac.new",
    "hmac.digest",
    "hmac.HMAC",
    "Crypto.Hash.HMAC.new",
    "Cryptodome.Hash.HMAC.new",
}


def _message(mode: str) -> str:
    return (
        f"{mode} mode hides the data but does not detect changes; add a MAC "
        "or use an authenticated mode such as AES-GCM."
    )


def _shell_mode(command: ShellCommand) -> str | None:
    if not command.is_openssl or command.subcommand is None:
        return None
    words = [command.subcommand]
    if command.subcommand == "enc":
        words += [word for word in command.words[2:] if word.startswith("-")]
    for word in words:
        match = _SHELL_MODE.match(word.lstrip("-"))
        if match:
            return match.group(1).upper()
    return None


def _computes_mac(commands: Sequence[ShellCommand]) -> bool:
    for command in commands:
        if not command.is_openssl:
            continue
        if command.subcommand == "mac":
            return True
        if command.subcommand == "dgst" and (
            command.has_option("-hmac") or command.has_option("-mac")
        ):
            return True
    return False


def _gives_integrity(call: PyCall) -> bool:
    return call.name.startswith(_INTEGRITY_PREFIX) or call.name in _INTEGRITY_CALLS


@registry.register
class UnauthenticatedMode(Rule):
    rule_id = "QK007"
    title = "Encryption without authentication"
    severity = Severity.MEDIUM

    def check(
        self, path: str, commands: Sequence[ShellCommand]
    ) -> Iterator[Finding]:
        if _computes_mac(commands):
            return
        for command in commands:
            mode = _shell_mode(command)
            if mode is not None:
                yield self.finding(
                    _message(mode), path, command.line, command.source
                )

    def check_python(
        self, path: str, calls: Sequence[PyCall]
    ) -> Iterator[Finding]:
        if any(_gives_integrity(call) for call in calls):
            return
        for call in calls:
            mode = _PYTHON_MODES.get(call.name)
            if mode is not None:
                yield self.finding(_message(mode), path, call.line, call.source)
