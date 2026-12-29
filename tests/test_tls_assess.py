"""Tests for the TLS checks."""

import pytest

from qerckhoff.core.severity import Severity
from qerckhoff.tls_assess import assess, days_left, format_date
from qerckhoff.tls_probe import TlsInfo

NOW = 1_700_000_000.0
DAY = 86400.0
GOOD = {"TLS 1.0": "no", "TLS 1.1": "no", "TLS 1.2": "yes", "TLS 1.3": "yes"}


def info(**over):
    data = {
        "host": "example.test",
        "port": 443,
        "protocol": "TLSv1.3",
        "cipher": "TLS_AES_256_GCM_SHA384",
        "bits": 256,
        "not_after": NOW + 200 * DAY,
        "protocols": dict(GOOD),
    }
    data.update(over)
    return TlsInfo(**data)


def ids(findings):
    return [item.check_id for item in findings]


def test_a_good_setup_has_no_findings():
    assert assess(info(), NOW) == []


def test_untrusted_certificate():
    findings = assess(info(verified=False, verify_error="self-signed"), NOW)
    assert ids(findings) == ["TLS001"]
    assert findings[0].severity == Severity.HIGH
    assert "self-signed" in findings[0].message


def test_untrusted_without_a_reason_still_reports():
    assert ids(assess(info(verified=False), NOW)) == ["TLS001"]


def test_certificate_expiring_soon():
    findings = assess(info(not_after=NOW + 10.5 * DAY), NOW)
    assert ids(findings) == ["TLS002"]
    assert findings[0].severity == Severity.MEDIUM
    assert "10 day(s)" in findings[0].message


def test_expiry_boundary_is_thirty_days():
    assert assess(info(not_after=NOW + 30 * DAY), NOW) == []
    assert ids(assess(info(not_after=NOW + 29.5 * DAY), NOW)) == ["TLS002"]


def test_expired_certificate_is_high():
    findings = assess(info(not_after=NOW - 3 * DAY), NOW)
    assert ids(findings) == ["TLS002"]
    assert findings[0].severity == Severity.HIGH
    assert "expired" in findings[0].message


def test_missing_expiry_gives_no_expiry_finding():
    assert assess(info(not_after=None), NOW) == []


def test_legacy_protocol_is_high():
    findings = assess(info(protocols={**GOOD, "TLS 1.0": "yes"}), NOW)
    assert ids(findings) == ["TLS003"]
    assert findings[0].severity == Severity.HIGH
    assert "TLS 1.0" in findings[0].message


def test_both_legacy_protocols_give_two_findings():
    both = {**GOOD, "TLS 1.0": "yes", "TLS 1.1": "yes"}
    assert ids(assess(info(protocols=both), NOW)) == ["TLS003", "TLS003"]


def test_untested_legacy_protocols_are_not_reported():
    untested = {**GOOD, "TLS 1.0": "untested", "TLS 1.1": "untested"}
    assert assess(info(protocols=untested), NOW) == []


def test_missing_tls13_is_low():
    findings = assess(info(protocols={**GOOD, "TLS 1.3": "no"}), NOW)
    assert ids(findings) == ["TLS004"]
    assert findings[0].severity == Severity.LOW


def test_untested_or_unknown_tls13_is_not_reported():
    assert assess(info(protocols={**GOOD, "TLS 1.3": "untested"}), NOW) == []
    assert assess(info(protocols={}), NOW) == []


@pytest.mark.parametrize(
    "name",
    ["ECDHE-RSA-RC4-SHA", "DES-CBC3-SHA", "NULL-SHA", "EXP-RC4-MD5", "ADH-AES128-SHA"],
)
def test_weak_cipher_names(name):
    findings = assess(info(cipher=name, bits=128), NOW)
    assert ids(findings) == ["TLS005"]
    assert findings[0].severity == Severity.HIGH


def test_short_key_is_weak_whatever_the_name():
    assert ids(assess(info(cipher="SOMETHING-NEW", bits=56), NOW)) == ["TLS005"]


@pytest.mark.parametrize(
    ("name", "bits"),
    [
        ("TLS_AES_128_GCM_SHA256", 128),
        ("ECDHE-RSA-AES256-GCM-SHA384", 256),
        ("TLS_CHACHA20_POLY1305_SHA256", 256),
    ],
)
def test_strong_ciphers_are_not_reported(name, bits):
    assert assess(info(cipher=name, bits=bits), NOW) == []


def test_unknown_cipher_is_not_reported():
    assert assess(info(cipher=None, bits=None), NOW) == []


def test_findings_are_sorted_by_severity_then_id():
    messy = info(
        verified=False,
        verify_error="x",
        not_after=NOW + 5 * DAY,
        protocols={**GOOD, "TLS 1.3": "no"},
    )
    assert ids(assess(messy, NOW)) == ["TLS001", "TLS002", "TLS004"]


def test_days_left_and_format_date():
    assert days_left(NOW + 10.5 * DAY, NOW) == 10
    assert days_left(NOW - 3 * DAY, NOW) == -3
    assert format_date(0) == "1970-01-01"
