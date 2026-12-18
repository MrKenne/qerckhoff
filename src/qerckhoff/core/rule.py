"""The Rule base class that every Qerckhoff check inherits from."""

from abc import ABC, abstractmethod
from collections.abc import Iterable

from qerckhoff.core.finding import Finding
from qerckhoff.core.severity import Severity


class Rule(ABC):
    """Base class for one check, such as 'ECB mode is used'.

    A subclass sets rule_id, title and severity, and implements check().
    """

    rule_id: str
    title: str
    severity: Severity

    @abstractmethod
    def check(self, path: str, text: str) -> Iterable[Finding]:
        """Look at one file's text and yield a Finding for each problem."""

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