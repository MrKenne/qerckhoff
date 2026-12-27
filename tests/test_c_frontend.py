"""Tests for the lightweight C front-end."""

from qerckhoff.frontends.c import parse_c


def names(text: str) -> list[str]:
    return [call.name for call in parse_c(text)]


def test_a_call_has_name_line_source_and_arguments():
    [call] = parse_c('int x = foo(1, "a");\n')
    assert call.name == "foo"
    assert call.line == 1
    assert call.source == 'int x = foo(1, "a");'
    assert call.args == ("1", '"a"')


def test_no_arguments_gives_an_empty_tuple():
    [call] = parse_c("foo();\n")
    assert call.args == ()


def test_keywords_are_not_calls():
    text = "if (x) { while (y) return (z); }\nn = sizeof(int);\n"
    assert names(text) == []


def test_line_comments_are_ignored():
    assert names("// MD5(x);\nfoo();\n") == ["foo"]


def test_block_comments_are_ignored_and_keep_line_numbers():
    [call] = parse_c("/* a\nMD5(b) */\nfoo();\n")
    assert call.name == "foo"
    assert call.line == 3


def test_string_contents_are_not_calls():
    assert names('puts("MD5(x)");\n') == ["puts"]


def test_two_slashes_inside_a_string_are_not_a_comment():
    assert names('puts("http://x"); foo();\n') == ["puts", "foo"]


def test_a_quote_inside_a_char_literal_does_not_open_a_string():
    assert names("c = '\"'; foo(1);\n") == ["foo"]


def test_a_call_over_several_lines_reports_its_first_line():
    [call] = parse_c("\n\nfoo(1,\n    2);\n")
    assert call.line == 3
    assert call.args == ("1", "2")


def test_commas_inside_nested_calls_do_not_split_arguments():
    calls = parse_c("f(g(1, 2), 3);\n")
    assert [c.name for c in calls] == ["f", "g"]
    assert calls[0].args == ("g(1, 2)", "3")
    assert calls[1].args == ("1", "2")


def test_member_calls_are_skipped():
    assert names("ctx->md5(x); a.sha1(y); real(z);\n") == ["real"]


def test_str_arg_reads_plain_literals_and_casts():
    [call] = parse_c('f("abc", x, (char *)"q");\n')
    assert call.str_arg(0) == "abc"
    assert call.str_arg(1) is None
    assert call.str_arg(2) == "q"
    assert call.str_arg(9) is None


def test_source_is_the_stripped_line():
    [call] = parse_c("    foo(1);   \n")
    assert call.source == "foo(1);"


def test_a_call_that_is_never_closed_does_not_crash():
    [call] = parse_c("foo(1, 2")
    assert call.name == "foo"
    assert call.args == ()


def test_empty_text_has_no_calls():
    assert parse_c("") == []
