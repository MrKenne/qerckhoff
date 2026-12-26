"""Tests for QK008: insecure random numbers."""

import pytest

from qerckhoff.core.severity import Severity
from qerckhoff.scanner import scan_text


def found(text: str, path: str = "demo.sh"):
    return [f for f in scan_text(path, text) if f.rule_id == "QK008"]


SHELL_FLAGGED = [
    "KEY=$RANDOM\n",
    "KEY_HEX=$(printf '%02x' $((RANDOM % 256)))\n",
    'export SALT="${RANDOM}${RANDOM}"\n',
    "iv=$RANDOM$RANDOM\n",
    "TOKEN=$(echo $RANDOM | md5sum)\n",
]

SHELL_QUIET = [
    "echo $RANDOM\n",
    "# KEY=$RANDOM\n",
    "KEY=$(openssl rand -hex 32)\n",
    "KEY=$SRANDOM\n",
    "KEY=$RANDOM_SEED\n",
    "PRIVATE=$RANDOM\n",
    "MONKEY=$RANDOM\n",
]

PYTHON_FLAGGED = [
    "import random\nkey = bytes(random.randrange(256) for _ in range(32))\n",
    "import random\nsalt = random.getrandbits(128)\n",
    "from random import choice\ntoken = ''.join(choice(chars) for _ in range(16))\n",
    "import random as r\nnonce = r.randint(0, 2**64)\n",
    "import random\niv = random.randbytes(16)\n",
    "import random\nsecret = random.random()\n",
]

PYTHON_QUIET = [
    "import random\ndice = random.randint(1, 6)\n",
    "import secrets\nkey = secrets.token_bytes(32)\n",
    "import random\nkey = random.SystemRandom().randrange(256)\n",
    "import os\nkey = os.urandom(32)\n",
    "import mylib\nkey = mylib.random.randint(1, 6)\n",
    "def broken(:\n",
]


@pytest.mark.parametrize("text", SHELL_FLAGGED)
def test_flags_random_next_to_a_secret_name_in_shell(text):
    assert len(found(text)) == 1


@pytest.mark.parametrize("text", SHELL_QUIET)
def test_shell_ignores_other_uses(text):
    assert found(text) == []


@pytest.mark.parametrize("text", PYTHON_FLAGGED)
def test_flags_random_next_to_a_secret_name_in_python(text):
    assert len(found(text, "demo.py")) == 1


@pytest.mark.parametrize("text", PYTHON_QUIET)
def test_python_ignores_other_uses(text):
    assert found(text, "demo.py") == []


def test_two_calls_on_one_line_give_one_finding():
    text = "import random\nkey = bytes([random.randint(0, 9), random.randint(0, 9)])\n"
    assert len(found(text, "demo.py")) == 1


def test_severity_and_line_in_shell():
    [finding] = found("echo start\n\nKEY=$RANDOM\n")
    assert finding.severity is Severity.HIGH
    assert finding.line == 3
    assert finding.snippet == "KEY=$RANDOM"


def test_severity_and_line_in_python():
    [finding] = found("import random\n\nkey = random.getrandbits(128)\n", "demo.py")
    assert finding.severity is Severity.HIGH
    assert finding.line == 3


def test_messages_name_the_generator():
    [shell] = found("KEY=$RANDOM\n")
    [python] = found("import random\nkey = random.getrandbits(8)\n", "demo.py")
    assert "RANDOM" in shell.message
    assert "random.getrandbits" in python.message
