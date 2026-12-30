"""Text and JSON renderers for the TLS report."""

from __future__ import annotations

import json

from qerckhoff import __version__
from qerckhoff.core.severity import Severity
from qerckhoff.tls_assess import days_left, format_date
from qerckhoff.tls_groups import GROUP_KINDS
from qerckhoff.tls_probe import TlsInfo

SCHEMA_VERSION = 1
MAX_NAMES = 5
PROTOCOL_TEXT = {"yes": "accepted", "no": "not accepted", "untested": "not tested"}
STATE_TEXT = {"yes": "supported", "no": "not supported", "unknown": "unknown"}
KIND_TEXT = {
    "hybrid": "post-quantum hybrid",
    "draft": "post-quantum, draft name",
    "classical": "classical",
}


def _ascii(text) -> str:
    return str(text).encode("ascii", "replace").decode("ascii")


def _counts(findings) -> dict:
    counts = {item.name.lower(): 0 for item in reversed(list(Severity))}
    for finding in findings:
        counts[finding.severity.name.lower()] += 1
    return counts


def format_tls_text(info: TlsInfo, findings, now: float) -> str:
    cipher = info.cipher or "unknown"
    if info.bits:
        cipher += f" ({info.bits} bits)"
    trust = "trusted" if info.verified else "NOT trusted"
    lines = [
        f"TLS report for {_ascii(info.host)}:{info.port}",
        "",
        f"Protocol: {info.protocol or 'unknown'}",
        f"Cipher: {cipher}",
        f"Certificate: {trust}",
    ]
    if info.subject:
        lines.append(f"  Subject: {_ascii(info.subject)}")
    if info.issuer:
        lines.append(f"  Issuer: {_ascii(info.issuer)}")
    if info.not_after is not None:
        left = days_left(info.not_after, now)
        lines.append(f"  Expires: {format_date(info.not_after)} ({left} day(s) left)")
    if info.names:
        shown = list(info.names[:MAX_NAMES])
        text = ", ".join(shown)
        extra = len(info.names) - len(shown)
        if extra > 0:
            text += f" (+{extra} more)"
        lines.append(f"  Names: {_ascii(text)}")
    if not info.verified:
        lines.append("  (no certificate details for an untrusted certificate)")
    if info.protocols:
        lines += ["", "Protocol support:"]
        for label, state in info.protocols.items():
            lines.append(f"  {label}: {PROTOCOL_TEXT.get(state, state)}")
    if info.groups:
        lines += ["", "Key exchange groups:"]
        for name, state in info.groups.items():
            kind = KIND_TEXT.get(GROUP_KINDS.get(name, ""), "other")
            lines.append(f"  {name} ({kind}): {STATE_TEXT.get(state, state)}")
    lines += ["", "Findings:"]
    if not findings:
        lines.append("  No findings.")
    for finding in findings:
        level = finding.severity.name.lower()
        lines.append(f"  [{level}] {finding.check_id} {_ascii(finding.message)}")
    return "\n".join(lines) + "\n"


def build_tls_report(info: TlsInfo, findings) -> dict:
    expires = None
    if info.not_after is not None:
        expires = format_date(info.not_after)
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": "qerckhoff", "version": __version__},
        "target": {"host": info.host, "port": info.port},
        "connection": {
            "verified": info.verified,
            "verify_error": info.verify_error,
            "protocol": info.protocol,
            "cipher": info.cipher,
            "cipher_bits": info.bits,
        },
        "certificate": {
            "subject": info.subject,
            "issuer": info.issuer,
            "not_after": expires,
            "names": list(info.names),
        },
        "protocols": dict(info.protocols),
        "key_exchange_groups": dict(info.groups),
        "summary": {
            "findings": len(findings),
            "by_severity": _counts(findings),
        },
        "findings": [
            {
                "check_id": item.check_id,
                "severity": item.severity.name.lower(),
                "message": item.message,
            }
            for item in findings
        ],
    }


def format_tls_json(info: TlsInfo, findings) -> str:
    return json.dumps(build_tls_report(info, findings), indent=2) + "\n"
