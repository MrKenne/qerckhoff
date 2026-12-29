"""The ``tls`` command: check the TLS setup of a server."""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

from qerckhoff.commands import EXIT_CLEAN, EXIT_ERROR, EXIT_FINDINGS, ScanResult
from qerckhoff.core.severity import Severity
from qerckhoff.reporters.tls_report import format_tls_json, format_tls_text
from qerckhoff.tls_assess import assess
from qerckhoff.tls_probe import TlsError, probe

TLS_FORMATS = ("text", "json")
SEVERITY_NAMES = tuple(item.name.lower() for item in Severity)
DEFAULT_PORT = 443


def parse_target(value: str, default_port: int = DEFAULT_PORT) -> tuple[str, int]:
    """Split ``host``, ``host:port`` or a URL into (host, port).

    Raises ValueError if the text is not a usable target.
    """
    text = value.strip()
    if "://" in text:
        text = text.split("://", 1)[1]
    for separator in "/?#":
        text = text.split(separator, 1)[0]
    text = text.rsplit("@", 1)[-1]
    port = str(default_port)
    if text.startswith("["):
        host, _, rest = text[1:].partition("]")
        if rest.startswith(":"):
            port = rest[1:]
    elif text.count(":") == 1:
        host, port = text.split(":")
    else:
        host = text
    host = host.lower()
    if not host:
        raise ValueError(f"no host name in {value!r}")
    try:
        number = int(port)
    except ValueError:
        raise ValueError(f"{port!r} is not a port number") from None
    if not 1 <= number <= 65535:
        raise ValueError(f"port {number} is out of range")
    return host, number


def _render(output_format: str, info, findings, now: float) -> str:
    if output_format == "json":
        return format_tls_json(info, findings)
    return format_tls_text(info, findings, now)


def _failure(message: str) -> ScanResult:
    return ScanResult(report="", errors=(f"error: {message}",), exit_code=EXIT_ERROR)


def run_tls(
    target,
    port=DEFAULT_PORT,
    timeout=5.0,
    output_format="text",
    fail_on=Severity.INFO,
    probe_fn=None,
    now=None,
) -> ScanResult:
    """Probe ``target`` and build the report. Exit 1 if findings reach fail_on."""
    try:
        host, number = parse_target(target, default_port=port)
    except ValueError as exc:
        return _failure(str(exc))
    fetch = probe_fn if probe_fn is not None else probe
    try:
        info = fetch(host, number, timeout)
    except TlsError as exc:
        return _failure(str(exc))
    moment = time.time() if now is None else now
    findings = assess(info, moment)
    report = _render(output_format, info, findings, moment)
    failing = any(item.severity >= fail_on for item in findings)
    return ScanResult(
        report=report,
        errors=(),
        exit_code=EXIT_FINDINGS if failing else EXIT_CLEAN,
    )


def _port(value: str) -> int:
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{value!r} is not a number") from None
    if not 1 <= number <= 65535:
        raise argparse.ArgumentTypeError("must be between 1 and 65535")
    return number


def _seconds(value: str) -> float:
    try:
        number = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{value!r} is not a number") from None
    if number <= 0:
        raise argparse.ArgumentTypeError("must be greater than 0")
    return number


def add_tls_parser(subparsers) -> None:
    """Register the ``tls`` subcommand."""
    parser = subparsers.add_parser("tls", help="check the TLS setup of a server")
    parser.add_argument("host", help="host name, host:port or https:// URL")
    parser.add_argument(
        "--port", type=_port, default=DEFAULT_PORT, help="default port (443)"
    )
    parser.add_argument(
        "--timeout",
        type=_seconds,
        default=5.0,
        metavar="SECONDS",
        help="connection timeout (default 5)",
    )
    parser.add_argument("--format", choices=TLS_FORMATS, default="text")
    parser.add_argument("-o", "--output", default=None, help="write to this file")
    parser.add_argument(
        "--fail-on",
        choices=SEVERITY_NAMES,
        default="info",
        help="exit 1 if a finding has at least this severity (default info)",
    )
    parser.set_defaults(tls_command=True)


def run_tls_cli(args: argparse.Namespace) -> int:
    """Run the tls command for parsed arguments and return the exit code."""
    result = run_tls(
        args.host,
        port=args.port,
        timeout=args.timeout,
        output_format=args.format,
        fail_on=Severity[args.fail_on.upper()],
    )
    for line in (*result.notes, *result.errors):
        print(line, file=sys.stderr)
    if result.exit_code == EXIT_ERROR and not result.report.strip():
        return result.exit_code
    if args.output:
        try:
            Path(args.output).write_text(result.report, encoding="utf-8")
        except OSError as exc:
            print(f"error: cannot write {args.output}: {exc}", file=sys.stderr)
            return EXIT_ERROR
        print(f"Report written to {args.output}")
    else:
        sys.stdout.write(result.report)
    return result.exit_code
