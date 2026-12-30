"""Connect to a TLS server and read what it negotiates.

This is the only module that touches the network. It sends no application
data: it completes the handshake, reads the result and closes the socket.
"""

from __future__ import annotations

import socket
import ssl
import warnings
from dataclasses import dataclass, field

from qerckhoff.tls_groups import probe_groups

# (label shown to the user, name of the ssl.TLSVersion member)
PROTOCOLS = (
    ("TLS 1.0", "TLSv1"),
    ("TLS 1.1", "TLSv1_1"),
    ("TLS 1.2", "TLSv1_2"),
    ("TLS 1.3", "TLSv1_3"),
)
LEGACY = ("TLS 1.0", "TLS 1.1")
LEGACY_NAMES = ("TLSv1", "TLSv1_1")


class TlsError(Exception):
    """The server could not be reached or did not complete a TLS handshake."""


@dataclass(frozen=True)
class TlsInfo:
    host: str
    port: int
    verified: bool = True
    verify_error: str | None = None
    protocol: str | None = None
    cipher: str | None = None
    bits: int | None = None
    subject: str = ""
    issuer: str = ""
    not_after: float | None = None
    names: tuple[str, ...] = ()
    protocols: dict[str, str] = field(default_factory=dict)
    groups: dict[str, str] = field(default_factory=dict)


def _context(verify: bool) -> ssl.SSLContext:
    context = ssl.create_default_context()
    if not verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _connect(host: str, port: int, timeout: float, context: ssl.SSLContext) -> dict:
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                return {
                    "protocol": tls.version(),
                    "cipher": tls.cipher(),
                    "cert": tls.getpeercert() or {},
                }
    except ssl.SSLCertVerificationError:
        raise
    except ssl.SSLError as exc:
        raise TlsError(f"TLS handshake with {host}:{port} failed: {exc}") from exc
    except OSError as exc:
        raise TlsError(f"cannot connect to {host}:{port}: {exc}") from exc


def _first(rdns, *keys: str) -> str:
    found = {}
    for group in rdns or ():
        for key, value in group:
            found[key] = value
    return ", ".join(found[key] for key in keys if key in found)


def _certificate(cert: dict):
    """Return (subject, issuer, not_after, names) from ssl's certificate dict."""
    if not cert:
        return "", "", None, ()
    subject = _first(cert.get("subject"), "commonName")
    if not subject:
        subject = _first(cert.get("subject"), "organizationName")
    issuer = _first(cert.get("issuer"), "commonName", "organizationName")
    try:
        not_after = ssl.cert_time_to_seconds(cert["notAfter"])
    except (KeyError, ValueError):
        not_after = None
    names = tuple(
        value for kind, value in cert.get("subjectAltName", ()) if kind == "DNS"
    )
    return subject, issuer, not_after, names


def _accepts(host: str, port: int, timeout: float, attr: str) -> str:
    """Return "yes", "no" or "untested" for one protocol version."""
    version = getattr(ssl.TLSVersion, attr, None)
    if version is None:
        return "untested"
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            context = _context(False)
            context.minimum_version = version
            context.maximum_version = version
            if attr in LEGACY_NAMES:
                context.set_ciphers("ALL:@SECLEVEL=0")
            _connect(host, port, timeout, context)
    except TlsError as exc:
        # The local OpenSSL may refuse to speak the old versions at all.
        if "no protocols available" in str(exc).lower():
            return "untested"
        return "no"
    except (ssl.SSLError, ValueError):
        return "untested"
    return "yes"


def probe_protocols(host: str, port: int = 443, timeout: float = 5.0) -> dict:
    """Try each TLS version on its own. Values: yes, no or untested."""
    return {label: _accepts(host, port, timeout, attr) for label, attr in PROTOCOLS}


def probe(host: str, port: int = 443, timeout: float = 5.0) -> TlsInfo:
    """Connect to ``host:port`` and describe the TLS setup.

    Raises TlsError if the server cannot be reached or is not a TLS server.
    """
    verified = True
    verify_error = None
    try:
        got = _connect(host, port, timeout, _context(True))
    except ssl.SSLCertVerificationError as exc:
        verified = False
        verify_error = exc.verify_message or str(exc)
        # Read the protocol and cipher anyway. ssl gives no certificate
        # details when verification is off, so those stay empty.
        got = _connect(host, port, timeout, _context(False))
    name, _version, bits = got["cipher"] or (None, None, None)
    subject, issuer, not_after, names = _certificate(got["cert"])
    return TlsInfo(
        host=host,
        port=port,
        verified=verified,
        verify_error=verify_error,
        protocol=got["protocol"],
        cipher=name,
        bits=bits,
        subject=subject,
        issuer=issuer,
        not_after=not_after,
        names=names,
        protocols=probe_protocols(host, port, timeout),
        groups=probe_groups(host, port, timeout),
    )
