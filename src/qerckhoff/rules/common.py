"""Small helpers shared by several rules."""


def is_literal(value: str) -> bool:
    """True if a word is fixed text, with no $variable or `command` in it."""
    return bool(value) and "$" not in value and "`" not in value