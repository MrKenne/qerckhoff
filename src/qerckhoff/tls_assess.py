"""Checks on what a TLS server negotiated. Pure functions, no network."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from qerckhoff.core.severity import Severity
from qerckhoff.tls_probe import LEGACY, TlsInfo

EXPIRY_WARNING_DAYS = 30
WEAK_CIPHER_WORDS = (
    "RC4",
    "RC2",
    "DES",
    "NULL",
    "EXPORT",
    "MD5",
    "ANON",
    "ADH-",
    "AECDH-",
)
MIN_CIPHER_BITS = 128


@dataclass(frozen=True)
class TlsFinding:
    check_id: str
    severity: Severity
    message: str


def format_date(timestamp: float) -> str:
    """Return a UTC date such as ``2027-01-31``."""
    return datetime.fromtimestamp(timestamp, timezone.utc).strftime("%Y-%m-%d")


def days_left(not_after: float, now: float) -> int:
    """Whole days from ``now`` until ``not_after`` (negative if past)."""
    return int((not_after - now) // 86400)


def _weak_cipher(info: TlsInfo) -> bool:
    name = (info.cipher or "").upper()
    if any(word in name for word in WEAK_CIPHER_WORDS):
        return True
    return info.bits is not None and info.bits < MIN_CIPHER_BITS


def assess(info: TlsInfo, now: float) -> list[TlsFinding]:
    """Return the findings for ``info``, most severe first."""
    findings = []
    if not info.verified:
        reason = info.verify_error or "verification failed"
        findings.append(
            TlsFinding("TLS001", Severity.HIGH, f"Certificate is not trusted: {reason}")
        )
    if info.not_after is not None:
        days = days_left(info.not_after, now)
        date = format_date(info.not_after)
        if days < 0:
            findings.append(
                TlsFinding("TLS002", Severity.HIGH, f"Certificate expired on {date}")
            )
        elif days < EXPIRY_WARNING_DAYS:
            message = f"Certificate expires on {date} ({days} day(s) left)"
            findings.append(TlsFinding("TLS002", Severity.MEDIUM, message))
    for label in LEGACY:
        if info.protocols.get(label) == "yes":
            message = f"{label} is accepted; it is deprecated (RFC 8996)"
            findings.append(TlsFinding("TLS003", Severity.HIGH, message))
    if info.protocols.get("TLS 1.3") == "no":
        findings.append(TlsFinding("TLS004", Severity.LOW, "TLS 1.3 is not supported"))
    if _weak_cipher(info):
        message = f"Negotiated cipher {info.cipher} is weak"
        findings.append(TlsFinding("TLS005", Severity.HIGH, message))
    findings.sort(key=lambda item: (-int(item.severity), item.check_id))
    return findings
