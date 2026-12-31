"""Robustness tests: odd real-world files must never crash the scanner.

The first group only checks that the scanner survives. The second group
holds real-world probes marked xfail: a failing probe is a finding to fix
later, not a broken build.
"""

import subprocess
import sys

import pytest

LONG = 300_000
COMMANDS = ["scan", "inventory", "report"]

SURVIVE = {
    "invalid_utf8.sh": b"\xff\xfe\nopenssl enc -aes-128-ecb -in a -out b\n",
    "latin1.py": "# caf\u00e9\nimport hashlib\nhashlib.md5(b'x')\n".encode("latin-1"),
    "unicode.py": (
        'import hashlib\nhashlib.md5("\u043a\u043b\u044e\u0447".encode())\n'
    ).encode("utf-8"),
    "nul_bytes.c": b"int main(void){\x00\x00return 0;}\n",
    "nul_bytes.py": b"x = 1\x00\n",
    "binary.py": bytes(range(256)) * 50,
    "binary.c": bytes(range(256)) * 50,
    "binary.sh": bytes(range(256)) * 50,
    "empty.sh": b"",
    "empty.py": b"",
    "empty.c": b"",
    "syntax_error.py": b"def broken(:\n    pass\n",
    "bad_indent.py": b"if True:\nx = 1\n",
    "unterminated.sh": b'echo "never closed\nopenssl enc -aes-128-ecb\n',
    "unterminated_heredoc.sh": b"cat <<EOF\nopenssl enc\n",
    "unterminated_comment.c": b"int x; /* never closed\nEVP_aes_128_ecb();\n",
    "unterminated_string.c": b'char *s = "abc;\nint y;\n',
    "long_line.sh": b"echo " + b"a" * LONG + b"\n",
    "long_line.py": b"x = '" + b"a" * LONG + b"'\n",
    "long_line.c": b"int x = " + b"1+" * 100_000 + b"1;\n",
    "nested.py": b"x = " + b"(" * 300 + b"1" + b")" * 300 + b"\n",
    "nested.sh": b"echo " + b"$(" * 300 + b"echo" + b")" * 300 + b"\n",
    "nested.c": b"int x = " + b"(" * 2000 + b"1" + b")" * 2000 + b";\n",
}

# (id, filename, content, rule id, should the rule appear?)
PROBES = [
    ("bom_python", "bom.py",
     b"\xef\xbb\xbfimport hashlib\nhashlib.md5(b'x')\n", "QK006", True),
    ("crlf_shell", "crlf.sh",
     b"openssl enc -aes-128-ecb -in a -out b\r\n", "QK001", True),
    ("line_continuation", "cont.sh",
     b"openssl enc \\\n  -aes-128-ecb \\\n  -in a -out b\n", "QK001", True),
    ("pipeline", "pipe.sh",
     b"echo hi | openssl enc -aes-128-ecb -K 00\n", "QK001", True),
    ("sudo_prefix", "sudo.sh",
     b"sudo openssl enc -aes-128-ecb -in a -out b\n", "QK001", True),
    ("from_import_md5", "imp.py",
     b"from hashlib import md5\nmd5(b'x')\n", "QK006", True),
    ("c_comment_not_flagged", "c_comment.c",
     b"// EVP_aes_128_ecb()\n/* EVP_aes_256_ecb() */\nint x;\n", "QK001", False),
    ("shell_comment_not_flagged", "comment.sh",
     b"# openssl enc -aes-128-ecb\necho ok\n", "QK001", False),
    ("echo_string_not_flagged", "echo.sh",
     b'echo "never use openssl enc -aes-128-ecb"\n', "QK001", False),
    ("python_docstring_not_flagged", "doc.py",
     b'"""Do not call hashlib.md5(x) here."""\n', "QK006", False),
    ("python_comment_not_flagged", "comment.py",
     b"# hashlib.md5(b'x')\n", "QK006", False),
]


def run_command(command, folder, *extra):
    cmd = [sys.executable, "-m", "qerckhoff", command, str(folder)]
    cmd += ["--no-config", *extra]
    return subprocess.run(
        cmd,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )


@pytest.mark.parametrize("command", COMMANDS)
@pytest.mark.parametrize("filename", sorted(SURVIVE))
def test_scanner_survives_odd_file(tmp_path, filename, command):
    (tmp_path / filename).write_bytes(SURVIVE[filename])
    result = run_command(command, tmp_path)
    assert "Traceback" not in result.stderr
    assert result.returncode in (0, 1, 2)


@pytest.mark.parametrize("command", COMMANDS)
def test_folder_named_like_a_script(tmp_path, command):
    (tmp_path / "pkg.py").mkdir()
    (tmp_path / "pkg.py" / "ok.sh").write_text("echo hi\n", encoding="ascii")
    result = run_command(command, tmp_path)
    assert "Traceback" not in result.stderr
    assert result.returncode in (0, 1, 2)


@pytest.mark.xfail(reason="real-world probe: a failure is a finding", strict=False)
@pytest.mark.parametrize(
    "filename,data,rule,present",
    [pytest.param(f, d, r, p, id=i) for i, f, d, r, p in PROBES],
)
def test_real_world_probe(tmp_path, filename, data, rule, present):
    (tmp_path / filename).write_bytes(data)
    result = run_command("scan", tmp_path, "--format", "json")
    assert "Traceback" not in result.stderr
    assert (rule in result.stdout) == present
