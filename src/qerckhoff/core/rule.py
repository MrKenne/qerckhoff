"""The Rule base class that every Qerckhoff check inherits from."""

from abc import ABC, abstractmethod
from collections.abc import Iterable, Sequence

from qerckhoff.core.finding import Finding
from qerckhoff.core.severity import Severity
from qerckhoff.frontends.python import PyCall
from qerckhoff.frontends.shell import ShellCommand


class Rule(ABC):
    """Base class for one check, such as 'ECB mode is used'.

    A subclass sets rule_id, title and severity, and implements check().
    """

    rule_id: str
    title: str
    severity: Severity

    @abstractmethod
    def check(
        self, path: str, commands: Sequence[ShellCommand]
    ) -> Iterable[Finding]:
        """Look at one script's commands and yield a Finding per problem."""

    def check_python(
        self, path: str, calls: Sequence[PyCall]
    ) -> Iterable[Finding]:
        """Look at the calls in one Python file; the default finds nothing."""
        return ()

    def check_source(self, path: str, text: str) -> Iterable[Finding]:
        """Look at the raw text of a file; the default finds nothing.

        For checks that need what the parsers throw away, such as the
        shell variable RANDOM inside an arithmetic expression.
        """
        return ()

    def finding(
        self, message: str, path: str, line: int, snippet: str = ""
    ) -> Finding:
        """Build a Finding that already carries this rule's id and severity."""
        return Finding(
            rule_id=self.rule_id,
            severity=self.severity,
            message=message,
            path=path,
            line=line,
            snippet=snippet,
        )
