"""Tests for the tls command and the probe (no internet needed)."""

import argparse
import contextlib
import json
import socket
import subprocess
import sys
import threading
import time

import pytest

from qerckhoff.core.severity import Severity
from qerckhoff.tls_command import parse_target, run_tls, run_tls_cli
from qerckhoff.tls_probe import TlsError, TlsInfo, probe, probe_protocols

NOW = 1_700_000_000.0
DAY = 86400.0
GOOD = {"TLS 1.0": "no", "TLS 1.1": "no", "TLS 1.2": "yes", "TLS 1.3": "yes"}


def good(**over):
    data = {
        "host": "example.test",
        "port": 443,
        "protocol": "TLSv1.3",
        "cipher": "TLS_AES_256_GCM_SHA384",
        "bits": 256,
        "subject": "example.test",
        "not_after": NOW + 200 * DAY,
        "protocols": dict(GOOD),
    }
    data.update(over)
    return TlsInfo(**data)


def fake(result):
    def _probe(host, port, timeout):
        return result

    return _probe


def fresh():
    """A good server whose certificate expires 200 days from now."""
    return good(not_after=time.time() + 200 * DAY)


def closed_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@contextlib.contextmanager
def plain_server():
    """A TCP server that accepts one connection and closes it (not TLS)."""
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)

    def serve():
        try:
            connection, _ = server.accept()
            connection.close()
        except OSError:
            pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield server.getsockname()[1]
    finally:
        server.close()
        thread.join(timeout=2)


def run_cli(*args):
    return subprocess.run(
        [sys.executable, "-m", "qerckhoff", *args],
        capture_output=True,
        text=True,
        check=False,
    )


def cli_args(**over):
    data = {
        "host": "example.test",
        "port": 443,
        "timeout": 5.0,
        "format": "text",
        "output": None,
        "fail_on": "info",
    }
    data.update(over)
    return argparse.Namespace(**data)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("example.com", ("example.com", 443)),
        ("Example.COM", ("example.com", 443)),
        ("example.com:8443", ("example.com", 8443)),
        ("https://example.com/path?x=1", ("example.com", 443)),
        ("https://example.com?x=1", ("example.com", 443)),
        ("https://example.com:8443/", ("example.com", 8443)),
        ("user@example.com:25", ("example.com", 25)),
        ("[::1]:8443", ("::1", 8443)),
        ("[::1]", ("::1", 443)),
        ("::1", ("::1", 443)),
    ],
)
def test_parse_target(value, expected):
    assert parse_target(value) == expected


def test_parse_target_uses_the_default_port():
    assert parse_target("example.com", default_port=9443) == ("example.com", 9443)
    assert parse_target("example.com:25", default_port=9443) == ("example.com", 25)


@pytest.mark.parametrize(
    "value",
    ["", "   ", ":443", "example.com:", "example.com:abc", "example.com:0",
     "example.com:70000", "https://"],
)
def test_parse_target_rejects_bad_input(value):
    with pytest.raises(ValueError):
        parse_target(value)


def test_clean_server_exits_0():
    result = run_tls("example.test", probe_fn=fake(good()), now=NOW)
    assert result.exit_code == 0
    assert "No findings." in result.report


def test_findings_exit_1_by_default():
    bad = good(verified=False, verify_error="self-signed certificate")
    result = run_tls("example.test", probe_fn=fake(bad), now=NOW)
    assert result.exit_code == 1
    assert "TLS001" in result.report


def test_fail_on_sets_the_threshold():
    low_only = good(protocols={**GOOD, "TLS 1.3": "no"})
    high = run_tls("x.test", fail_on=Severity.HIGH, probe_fn=fake(low_only), now=NOW)
    low = run_tls("x.test", fail_on=Severity.LOW, probe_fn=fake(low_only), now=NOW)
    assert high.exit_code == 0
    assert low.exit_code == 1


def test_json_format():
    result = run_tls(
        "example.test", output_format="json", probe_fn=fake(good()), now=NOW
    )
    data = json.loads(result.report)
    assert data["target"]["host"] == "example.test"
    assert data["summary"]["findings"] == 0


def test_probe_error_exits_2():
    def broken(host, port, timeout):
        raise TlsError("cannot connect to example.test:443: refused")

    result = run_tls("example.test", probe_fn=broken)
    assert result.exit_code == 2
    assert result.report == ""
    assert result.errors[0].startswith("error: cannot connect")


def test_bad_target_exits_2():
    result = run_tls("example.com:99999", probe_fn=fake(good()))
    assert result.exit_code == 2
    assert result.errors[0].startswith("error:")


def test_port_comes_from_the_target_or_the_option():
    seen = []

    def spy(host, port, timeout):
        seen.append((host, port, timeout))
        return good()

    run_tls("example.test:8443", port=443, timeout=2.5, probe_fn=spy, now=NOW)
    run_tls("example.test", port=9443, probe_fn=spy, now=NOW)
    assert seen == [("example.test", 8443, 2.5), ("example.test", 9443, 5.0)]


def test_cli_function_prints_the_report(monkeypatch, capsys):
    monkeypatch.setattr("qerckhoff.tls_command.probe", fake(fresh()))
    code = run_tls_cli(cli_args())
    out = capsys.readouterr().out
    assert code == 0
    assert out.startswith("TLS report for example.test:443")


def test_cli_function_writes_a_file(monkeypatch, capsys, tmp_path):
    monkeypatch.setattr("qerckhoff.tls_command.probe", fake(fresh()))
    target = tmp_path / "tls.json"
    code = run_tls_cli(cli_args(output=str(target), format="json"))
    assert code == 0
    assert json.loads(target.read_text(encoding="utf-8"))["target"]["port"] == 443
    assert "Report written to" in capsys.readouterr().out


def test_cli_function_reports_errors_on_stderr(monkeypatch, capsys):
    def broken(host, port, timeout):
        raise TlsError("cannot connect to example.test:443: refused")

    monkeypatch.setattr("qerckhoff.tls_command.probe", broken)
    assert run_tls_cli(cli_args()) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "cannot connect" in captured.err


def test_probe_to_a_closed_port_raises():
    port = closed_port()
    with pytest.raises(TlsError) as caught:
        probe("127.0.0.1", port, timeout=2.0)
    assert "127.0.0.1" in str(caught.value)


def test_probe_to_a_non_tls_server_raises():
    with plain_server() as port:
        with pytest.raises(TlsError):
            probe("127.0.0.1", port, timeout=3.0)


def test_protocol_probe_never_says_yes_for_a_closed_port():
    result = probe_protocols("127.0.0.1", closed_port(), timeout=1.0)
    assert list(result) == ["TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"]
    assert set(result.values()) <= {"no", "untested"}


def test_command_line_help_lists_tls():
    done = run_cli("--help")
    assert done.returncode == 0
    assert "tls" in done.stdout


def test_command_line_tls_help():
    done = run_cli("tls", "--help")
    assert done.returncode == 0
    assert "--timeout" in done.stdout


def test_command_line_refused_connection_exits_2():
    done = run_cli("tls", f"127.0.0.1:{closed_port()}", "--timeout", "2")
    assert done.returncode == 2
    assert "error:" in done.stderr


def test_command_line_bad_target_exits_2():
    assert run_cli("tls", "example.com:99999").returncode == 2
