"""Tests for the TLS report renderers."""

import json

from qerckhoff import __version__
from qerckhoff.reporters.tls_report import (
    build_tls_report,
    format_tls_json,
    format_tls_text,
)
from qerckhoff.tls_assess import assess, format_date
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
        "subject": "example.test",
        "issuer": "Test CA, Example Org",
        "not_after": NOW + 200 * DAY,
        "names": ("a.test", "b.test", "c.test", "d.test", "e.test", "f.test", "g.test"),
        "protocols": dict(GOOD),
    }
    data.update(over)
    return TlsInfo(**data)


def text_for(item):
    return format_tls_text(item, assess(item, NOW), NOW)


def test_text_report_for_a_good_server():
    text = text_for(info())
    assert text.startswith("TLS report for example.test:443")
    assert "Protocol: TLSv1.3" in text
    assert "Cipher: TLS_AES_256_GCM_SHA384 (256 bits)" in text
    assert "Certificate: trusted" in text
    assert "Subject: example.test" in text
    assert "Issuer: Test CA, Example Org" in text
    assert "(200 day(s) left)" in text
    assert "(+2 more)" in text
    assert "TLS 1.0: not accepted" in text
    assert "TLS 1.3: accepted" in text
    assert "No findings." in text
    assert text.endswith("\n")


def test_text_report_lists_findings():
    bad = info(verified=False, verify_error="self-signed certificate")
    text = text_for(bad)
    assert "Certificate: NOT trusted" in text
    assert "no certificate details" in text
    assert "[high] TLS001" in text
    assert "self-signed certificate" in text
    assert "No findings." not in text


def test_untested_protocols_are_labelled():
    text = text_for(info(protocols={**GOOD, "TLS 1.0": "untested"}))
    assert "TLS 1.0: not tested" in text


def test_text_report_is_plain_ascii():
    assert text_for(info(subject="Caf\u00e9 Example")).isascii()


def test_json_report_structure():
    item = info(verified=False, verify_error="expired")
    data = json.loads(format_tls_json(item, assess(item, NOW)))
    assert data["schema_version"] == 1
    assert data["tool"] == {"name": "qerckhoff", "version": __version__}
    assert data["target"] == {"host": "example.test", "port": 443}
    assert data["connection"]["verified"] is False
    assert data["connection"]["verify_error"] == "expired"
    assert data["connection"]["cipher_bits"] == 256
    assert data["certificate"]["not_after"] == format_date(NOW + 200 * DAY)
    assert data["protocols"]["TLS 1.2"] == "yes"
    assert data["summary"]["findings"] == 1
    assert data["summary"]["by_severity"] == {
        "critical": 0,
        "high": 1,
        "medium": 0,
        "low": 0,
        "info": 0,
    }
    assert data["findings"][0]["check_id"] == "TLS001"
    assert data["findings"][0]["severity"] == "high"


def test_json_without_a_certificate_date():
    data = build_tls_report(info(not_after=None), [])
    assert data["certificate"]["not_after"] is None
    assert data["findings"] == []


def test_json_is_deterministic():
    item = info()
    findings = assess(item, NOW)
    assert format_tls_json(item, findings) == format_tls_json(item, findings)
