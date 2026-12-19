from pathlib import Path

import pytest

from qerckhoff.frontends.shell import parse_shell

CORPUS = Path(__file__).resolve().parent.parent / "corpus"
SAMPLES = sorted(CORPUS.glob("*/*.sh"))


def test_simple_command_keeps_words_and_line():
    commands = parse_shell("openssl enc -aes-256-ecb -in a -out b\n")
    assert len(commands) == 1
    assert commands[0].line == 1
    assert commands[0].words == (
        "openssl", "enc", "-aes-256-ecb", "-in", "a", "-out", "b",
    )


def test_comments_are_ignored():
    text = "# openssl enc -aes-128-ecb\nopenssl rand -hex 16  # make an IV\n"
    commands = parse_shell(text)
    assert [command.line for command in commands] == [2]
    assert commands[0].words == ("openssl", "rand", "-hex", "16")


def test_backslash_continuation_is_joined():
    text = "openssl enc \\\n  -aes-256-cbc \\\n  -in a -out b\n"
    commands = parse_shell(text)
    assert len(commands) == 1
    assert commands[0].line == 1
    assert commands[0].words == (
        "openssl", "enc", "-aes-256-cbc", "-in", "a", "-out", "b",
    )


def test_line_numbers_survive_continuation():
    text = "echo one \\\n  two\nopenssl rand -hex 8\n"
    assert [command.line for command in parse_shell(text)] == [1, 3]


def test_separators_split_commands():
    text = "openssl rand -hex 8 | tr a-f A-F && echo done; ls\n"
    programs = [command.program for command in parse_shell(text)]
    assert programs == ["openssl", "tr", "echo", "ls"]


def test_redirections_are_not_arguments():
    commands = parse_shell("openssl dgst -sha256 f.tar > f.sha256\n")
    assert commands[0].words == ("openssl", "dgst", "-sha256", "f.tar")


def test_command_substitution_is_found():
    commands = parse_shell("IV_HEX=$(openssl rand -hex 16)\n")
    assert [command.words for command in commands] == [
        ("openssl", "rand", "-hex", "16")
    ]


def test_leading_assignments_are_skipped():
    commands = parse_shell("LC_ALL=C openssl enc -d -in a\n")
    assert commands[0].program == "openssl"


def test_quoted_words_stay_together():
    commands = parse_shell("openssl enc -pass 'pass:my secret' -in a\n")
    assert "pass:my secret" in commands[0].words


def test_quoted_separator_stays_inside_its_word():
    commands = parse_shell('echo "a; b" | wc\n')
    assert [command.program for command in commands] == ["echo", "wc"]
    assert commands[0].words[1] == "a; b"


def test_unbalanced_quote_does_not_crash():
    commands = parse_shell("echo 'oops\nopenssl rand -hex 8\n")
    assert [command.program for command in commands] == ["openssl"]


def test_empty_text_gives_no_commands():
    assert parse_shell("") == []


def test_openssl_helpers():
    text = "/usr/bin/openssl enc -aes-256-cbc -in a -out b\n"
    command = parse_shell(text)[0]
    assert command.program == "openssl"
    assert command.is_openssl
    assert command.subcommand == "enc"
    assert command.has_option("-aes-256-cbc")
    assert command.option_value("-in") == "a"
    assert command.option_value("-out") == "b"
    assert command.option_value("-missing") is None


def test_subcommand_is_none_for_other_programs():
    command = parse_shell("ls -l\n")[0]
    assert not command.is_openssl
    assert command.subcommand is None


def test_control_keywords_are_skipped():
    text = "if openssl rand -hex 8; then echo ok; fi\n"
    programs = [command.program for command in parse_shell(text)]
    assert programs == ["openssl", "echo"]


@pytest.mark.parametrize(
    "path", SAMPLES, ids=lambda path: f"{path.parent.name}/{path.name}"
)
def test_every_corpus_sample_has_an_openssl_command(path):
    commands = parse_shell(path.read_text(encoding="utf-8"))
    assert any(command.is_openssl for command in commands)


def test_comment_words_are_not_commands():
    # The fixed twin's comment mentions ECB; its command must not.
    text = (CORPUS / "fixed" / "qk001_ecb.sh").read_text(encoding="utf-8")
    for command in parse_shell(text):
        assert not any("ecb" in word.lower() for word in command.words)


def test_command_line_number_matches_the_file():
    text = (CORPUS / "vulnerable" / "qk001_ecb.sh").read_text(encoding="utf-8")
    expected = next(
        number
        for number, line in enumerate(text.splitlines(), start=1)
        if line.startswith("openssl enc")
    )
    commands = [command for command in parse_shell(text) if command.is_openssl]
    assert len(commands) == 1
    assert commands[0].line == expected
    assert "-aes-256-ecb" in commands[0].words