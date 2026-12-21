import pytest

from qerckhoff.rules.common import is_literal


@pytest.mark.parametrize("value", ["0000", "00ff", "a-b"])
def test_plain_text_is_literal(value):
    assert is_literal(value)


@pytest.mark.parametrize(
    "value",
    ["", "$IV", "${IV}", "$(openssl rand -hex 16)", "`openssl rand -hex 16`", "x$y"],
)
def test_variables_and_substitutions_are_not_literal(value):
    assert not is_literal(value)