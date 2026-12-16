"""Severity levels for findings."""

from enum import IntEnum


class Severity(IntEnum):
    """How serious a finding is. Higher numbers are more serious."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        """Lowercase name, for example 'high'."""
        return self.name.lower()

    @classmethod
    def from_name(cls, name: str) -> "Severity":
        """Convert text such as 'High' into a Severity."""
        try:
            return cls[name.strip().upper()]
        except KeyError:
            valid = ", ".join(member.label for member in cls)
            raise ValueError(
                f"unknown severity {name!r}; choose one of: {valid}"
            ) from None