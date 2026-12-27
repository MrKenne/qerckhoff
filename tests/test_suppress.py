"""Inline `qerckhoff: ignore` comments."""

import pytest

from qerckhoff.scanner import scan_text

ECB = "openssl enc -aes-256-ecb -pbkdf2 -in a.txt -out a.enc"
C_RAND = "    key[i] = rand() % 256;"
PY_RAND = "key = random.randint(0, 255)"


def ids(path: str, text: str) -> set[str]:
    return {finding.rule_id for finding in scan_text(path, text)}


def test_unmarked_lines_are_still_flagged():
    assert "QK001" in ids("t.sh", ECB + "\n")
    assert "QK008" in ids("t.c", C_RAND + "\n")
    assert "QK008" in ids("t.py", "import random\n" + PY_RAND + "\n")


@pytest.mark.parametrize(
    "comment",
    [
        "# qerckhoff: ignore",
        "# qerckhoff: ignore QK001",
        "# qerckhoff: ignore QK006, QK001",
        "# Qerckhoff: IGNORE qk001",
        "#qerckhoff:ignore QK001",
    ],
)
def test_same_line_marker_hides_the_finding(comment):
    assert "QK001" not in ids("t.sh", f"{ECB}  {comment}\n")


def test_marker_without_ids_hides_every_rule_on_the_line():
    text = f"{ECB}  # qerckhoff: ignore\n"
    assert [f for f in scan_text("t.sh", text) if f.line == 1] == []


@pytest.mark.parametrize(
    "comment",
    [
        "# qerckhoff: ignore QK006",
        "# qerckhoff: ignored",
        "# qerckhoff: ignore QK1",
        "# qerckhoff-target: QK001",
        "# please ignore this",
    ],
)
def test_other_comments_do_not_hide_the_finding(comment):
    assert "QK001" in ids("t.sh", f"{ECB}  {comment}\n")


def test_comment_line_above_covers_the_next_line():
    text = f"# qerckhoff: ignore QK001\n{ECB}\n"
    assert "QK001" not in ids("t.sh", text)


def test_comment_line_above_does_not_reach_two_lines_down():
    text = f"# qerckhoff: ignore QK001\necho hi\n{ECB}\n"
    assert "QK001" in ids("t.sh", text)


def test_marker_after_code_on_the_previous_line_does_not_count():
    text = f"echo hi  # qerckhoff: ignore QK001\n{ECB}\n"
    assert "QK001" in ids("t.sh", text)


def test_c_line_comment_works():
    text = f"{C_RAND}  // qerckhoff: ignore QK008\n"
    assert "QK008" not in ids("t.c", text)


def test_c_comment_line_above_works():
    text = f"// qerckhoff: ignore QK008\n{C_RAND}\n"
    assert "QK008" not in ids("t.c", text)


def test_python_comment_works():
    text = f"import random\n{PY_RAND}  # qerckhoff: ignore QK008\n"
    assert "QK008" not in ids("t.py", text)
