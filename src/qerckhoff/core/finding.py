"""A Finding records one problem found at one place in one file."""

from dataclasses import dataclass

from qerckhoff.core.severity import Severity


@dataclass(frozen=True)
class Finding:
    """One cryptographic misuse found in a scanned file.

    Findings are frozen (read-only) so a reporter can never change
    what a rule decided.
    """

    rule_id: str
    severity: Severity
    message: str
    path: str
    line: int
    snippet: str = ""

    def __post_init__(self) -> None:
        if self.line < 1:
            raise ValueError(f"line must be 1 or more, got {self.line}")

    @property
    def location(self) -> str:
        """Where the problem is, written as 'path:line'."""
        return f"{self.path}:{self.line}"

    def to_dict(self) -> dict[str, object]:
        """Plain-data form, ready for the JSON reporter later."""
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.label,
            "message": self.message,
            "path": self.path,
            "line": self.line,
            "snippet": self.snippet,
        }