"""QK006: broken hash functions (MD4, MD5, SHA-1)."""

import re
from collections.abc import Iterator, Sequence

from qerckhoff.core.finding import Finding
from qerckhoff.core.registry import registry
from qerckhoff.core.rule import Rule
from qerckhoff.core.severity import Severity
from qerckhoff.frontends.python import PyCall
from qerckhoff.frontends.shell import ShellCommand

_WEAK_HASHES = {"md4": "MD4", "md5": "MD5", "sha1": "SHA-1"}
_WEAK_PROGRAMS = {"md5sum": "MD5", "sha1sum": "SHA-1"}

_HAZMAT = "cryptography.hazmat.primitives.hashes."
_PYTHON_CALLS = {
    "hashlib.md5": "MD5",
    "hashlib.sha1": "SHA-1",
    "Crypto.Hash.MD5.new": "MD5",
    "Crypto.Hash.SHA1.new": "SHA-1",
    "Cryptodome.Hash.MD5.new": "MD5",
    "Cryptodome.Hash.SHA1.new": "SHA-1",
    _HAZMAT + "MD5": "MD5",
    _HAZMAT + "SHA1": "SHA-1",
}

# Calls whose first argument names the algorithm: hashlib.new("md5").
_PYTHON_BY_NAME = {"hashlib.new", "hashlib.pbkdf2_hmac"}

# `sha1().digest_size` hashes nothing: it only asks how long a digest is.
# Found by scanning paramiko. If the same line also makes a real weak call,
# that call is skipped as well (a known limit).
_SIZE_QUERY = re.compile(
    r"\b(?:md4|md5|sha1)\(\s*\)\s*\.(?:digest_size|block_size|name)\b"
)


def _canonical(name: str) -> str:
    """'-SHA-1' -> 'sha1', '-md5' -> 'md5'."""
    return name.lower().lstrip("-").replace("-", "")


def _message(label: str) -> str:
    return (
        f"{label} is broken for collision resistance; use SHA-256 or stronger."
    )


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


def _python_weak_hash(call: PyCall) -> str | None:
    label = _PYTHON_CALLS.get(call.name)
    if label is not None:
        return label
    if call.name in _PYTHON_BY_NAME:
        name = call.str_arg(0)
        if name is not None:
            return _WEAK_HASHES.get(_canonical(name))
    return None


def _only_asks_size(call: PyCall) -> bool:
    return bool(_SIZE_QUERY.search(call.source))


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
                yield self.finding(
                    _message(label), path, command.line, command.source
                )

    def check_python(
        self, path: str, calls: Sequence[PyCall]
    ) -> Iterator[Finding]:
        for call in calls:
            label = _python_weak_hash(call)
            if label is not None and not _only_asks_size(call):
                yield self.finding(_message(label), path, call.line, call.source)
