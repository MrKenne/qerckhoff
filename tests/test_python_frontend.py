"""Tests for the Python front-end."""

from qerckhoff.frontends.python import NOT_CONSTANT, parse_python


def names(text: str) -> list[str]:
    return [call.name for call in parse_python(text)]


def test_plain_call():
    (call,) = parse_python("print('hi')\n")
    assert call.name == "print"
    assert call.line == 1
    assert call.args == ("hi",)
    assert call.keywords == ()


def test_attribute_call_gets_a_dotted_name():
    assert names("import hashlib\nhashlib.md5(b'x')\n") == ["hashlib.md5"]


def test_import_as_is_resolved():
    assert names("import hashlib as h\nh.md5()\n") == ["hashlib.md5"]


def test_from_import_is_resolved():
    assert names("from hashlib import md5\nmd5()\n") == ["hashlib.md5"]


def test_from_import_as_is_resolved():
    assert names("from hashlib import md5 as m\nm()\n") == ["hashlib.md5"]


def test_imported_module_with_attribute_is_resolved():
    text = "from Crypto.Cipher import DES as D\nD.new(k)\n"
    assert names(text) == ["Crypto.Cipher.DES.new"]


def test_plain_dotted_import_keeps_its_name():
    assert names("import os.path\nos.path.join('a')\n") == ["os.path.join"]


def test_relative_imports_are_not_resolved():
    assert names("from . import helper\nhelper()\n") == ["helper"]
    assert names("from .pkg import thing\nthing()\n") == ["thing"]


def test_star_import_is_ignored():
    assert names("from os import *\ngetcwd()\n") == ["getcwd"]


def test_unknown_names_stay_as_written():
    assert names("md5(b'x')\n") == ["md5"]


def test_calls_inside_functions_and_comprehensions_are_found():
    text = "def f():\n    return g(h(1))\n\nvalues = [k(x) for x in y]\n"
    assert sorted(names(text)) == ["g", "h", "k"]


def test_call_on_a_call_result_only_reports_the_inner_call():
    assert names("foo().bar()\n") == ["foo"]


def test_call_on_a_subscript_is_skipped():
    assert names("handlers['a']()\n") == []


def test_arguments_are_constants_or_marked_unknown():
    (call,) = parse_python("f('a', 3, b'k', x, key='v', n=y)\n")
    assert call.args == ("a", 3, b"k", NOT_CONSTANT)
    assert call.keywords == (("key", "v"), ("n", NOT_CONSTANT))


def test_star_arguments_are_not_constants():
    (call,) = parse_python("f(*a, **b)\n")
    assert call.args == (NOT_CONSTANT,)
    assert call.keywords == ()


def test_str_arg_and_str_keyword():
    (call,) = parse_python("f('md5', 5, mode='cbc', n=1)\n")
    assert call.str_arg(0) == "md5"
    assert call.str_arg(1) is None
    assert call.str_arg(9) is None
    assert call.str_keyword("mode") == "cbc"
    assert call.str_keyword("n") is None
    assert call.str_keyword("missing") is None


def test_multiline_call_uses_its_first_line():
    text = (
        "import hashlib\n\n\ndef f(d):\n"
        "    return hashlib.md5(\n        d\n    ).hexdigest()\n"
    )
    (call,) = parse_python(text)
    assert call.line == 5
    assert call.source == "return hashlib.md5("


def test_calls_are_sorted_by_line():
    assert names("def f():\n    g()\nh()\n") == ["g", "h"]
    assert [c.line for c in parse_python("b()\na()\n")] == [1, 2]


def test_broken_source_gives_no_calls():
    assert parse_python("def broken(:\n") == []
    assert parse_python("x = 1\x00\n") == []
    assert parse_python("") == []
