"""QK009: legacy ciphers (DES, 3DES, RC4, RC2)."""

import re
from collections.abc import Iterator, Sequence

from qerckhoff.core.finding import Finding
from qerckhoff.core.registry import registry
from qerckhoff.core.rule import Rule
from qerckhoff.core.severity import Severity
from qerckhoff.frontends.python import PyCall
from qerckhoff.frontends.shell import ShellCommand

# des, des3, desx, des-cbc, des-ede3-cbc, 3des, rc2, rc2-cbc, rc4, rc4-40 ...
# ("descert" does not match: a letter follows "des").
_LEGACY = re.compile(r"^(3?des($|-|3|x|_)|rc2($|-)|rc4($|-))")

_ADVICE = {
    "DES": "DES has a 56-bit key that can be brute-forced; use AES-256.",
    "3DES": "3DES has 64-bit blocks (Sweet32) and is deprecated; use AES-256.",
    "RC4": "RC4 has a biased keystream; use AES-256 or ChaCha20.",
    "RC2": "RC2 is a weak legacy cipher; use AES-256.",
}

# PyCryptodome: Crypto.Cipher.DES.new(...), also under the Cryptodome name.
_PYTHON_CALLS = {
    f"{package}.Cipher.{module}.new": label
    for package in ("Crypto", "Cryptodome")
    for module, label in (
        ("DES", "DES"),
        ("DES3", "3DES"),
        ("ARC4", "RC4"),
        ("ARC2", "RC2"),
    )
}
_ALGORITHMS = "cryptography.hazmat.primitives.ciphers.algorithms."
_PYTHON_CALLS[_ALGORITHMS + "TripleDES"] = "3DES"
_PYTHON_CALLS[_ALGORITHMS + "ARC4"] = "RC4"


def _label(name: str) -> str:
    lowered = name.lower()
    if lowered.startswith("rc4"):
        return "RC4"
    if lowered.startswith("rc2"):
        return "RC2"
    if lowered.startswith("des3") or any(
        part in lowered for part in ("ede", "cbc3", "3des")
    ):
        return "3DES"
    return "DES"


def _candidate_names(command: ShellCommand) -> list[str]:
    names = [command.subcommand or ""]  # `openssl des-ede3-cbc -in ...`
    names += [word.lstrip("-") for word in command.words if word.startswith("-")]
    for option in ("-cipher", "-ciphers"):  # `enc -cipher X`, `s_client -cipher X:Y`
        value = command.option_value(option)
        if value is not None:
            names += value.split(":")
    return names


def _legacy_cipher(command: ShellCommand) -> str | None:
    if not command.is_openssl:
        return None
    for name in _candidate_names(command):
        if _LEGACY.match(name.lower()):
            return _label(name)
    return None


@registry.register
class LegacyCipher(Rule):
    rule_id = "QK009"
    title = "Legacy cipher (DES, 3DES, RC4)"
    severity = Severity.HIGH

    def check(
        self, path: str, commands: Sequence[ShellCommand]
    ) -> Iterator[Finding]:
        for command in commands:
            label = _legacy_cipher(command)
            if label is not None:
                yield self.finding(
                    _ADVICE[label], path, command.line, command.source
                )

    def check_python(
        self, path: str, calls: Sequence[PyCall]
    ) -> Iterator[Finding]:
        for call in calls:
            label = _PYTHON_CALLS.get(call.name)
            if label is not None:
                yield self.finding(_ADVICE[label], path, call.line, call.source)
