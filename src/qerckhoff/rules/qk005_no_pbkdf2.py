"""QK005: `openssl enc` deriving its key without PBKDF2."""

from collections.abc import Iterator, Sequence

from qerckhoff.core.finding import Finding
from qerckhoff.core.registry import registry
from qerckhoff.core.rule import Rule
from qerckhoff.core.severity import Severity
from qerckhoff.frontends.shell import ShellCommand

_CIPHER_PREFIXES = (
    "aes", "aria", "bf", "blowfish", "camellia", "cast", "chacha",
    "des", "idea", "rc2", "rc4", "rc5", "seed", "sm4",
)  # fmt: skip


def _is_cipher_name(name: str) -> bool:
    return name.lower().lstrip("-").startswith(_CIPHER_PREFIXES)


def _selects_cipher(command: ShellCommand) -> bool:
    """True for `openssl enc -aes-...` and for `openssl aes-... ` shorthand."""
    if command.subcommand != "enc":
        return _is_cipher_name(command.subcommand or "")
    if command.has_option("-cipher"):
        return True
    return any(
        word.startswith("-") and _is_cipher_name(word) for word in command.words
    )


def _uses_weak_kdf(command: ShellCommand) -> bool:
    if not _selects_cipher(command):
        return False  # e.g. `enc -base64`, `genrsa -aes256`, `dgst`
    if command.has_option("-K"):
        return False  # raw key: no password, so no KDF
    # `-iter` switches PBKDF2 on in OpenSSL, so it counts as safe too.
    return not (command.has_option("-pbkdf2") or command.has_option("-iter"))


@registry.register
class NoPbkdf2(Rule):
    rule_id = "QK005"
    title = "Password-based key derivation without PBKDF2"
    severity = Severity.MEDIUM

    def check(
        self, path: str, commands: Sequence[ShellCommand]
    ) -> Iterator[Finding]:
        for command in commands:
            if command.is_openssl and _uses_weak_kdf(command):
                message = (
                    "the password is turned into a key with a single hash "
                    "round; add '-pbkdf2' (and '-iter N') to make password "
                    "guessing expensive."
                )
                yield self.finding(message, path, command.line, command.source)
