"""Probe which key exchange groups a TLS 1.3 server accepts.

The probe sends a hand-built ClientHello that offers a single group and no
key share, then reads the first record of the reply. A server that supports
the group answers with a HelloRetryRequest that names it. A server that does
not support it sends an alert. No key exchange is completed and no
application data is sent.
"""

from __future__ import annotations

import ipaddress
import os
import socket
import struct

# (name, TLS group id, kind)
GROUPS = (
    ("X25519MLKEM768", 0x11EC, "hybrid"),
    ("SecP256r1MLKEM768", 0x11EB, "hybrid"),
    ("SecP384r1MLKEM1024", 0x11ED, "hybrid"),
    ("X25519Kyber768Draft00", 0x6399, "draft"),
    ("X25519", 0x001D, "classical"),
)
GROUP_IDS = {name: number for name, number, _ in GROUPS}
GROUP_KINDS = {name: kind for name, _, kind in GROUPS}
PQ_NAMES = tuple(name for name, _, kind in GROUPS if kind != "classical")

# Alert descriptions that mean "I do not accept this offer":
# handshake_failure, illegal_parameter, decode_error, protocol_version,
# insufficient_security.
NO_ALERTS = frozenset({40, 47, 50, 70, 71})

CIPHER_SUITES = b"\x13\x01\x13\x02\x13\x03"
SIGNATURE_ALGORITHMS = (
    0x0403,
    0x0804,
    0x0401,
    0x0503,
    0x0805,
    0x0501,
    0x0806,
    0x0601,
    0x0807,
)


def _extension(kind: int, data: bytes) -> bytes:
    return struct.pack(">HH", kind, len(data)) + data


def _server_name(host: str) -> bytes:
    """Return the server_name extension, or nothing for an IP address."""
    try:
        ipaddress.ip_address(host)
        return b""
    except ValueError:
        pass
    try:
        name = host.encode("idna")
    except UnicodeError:
        return b""
    entry = b"\x00" + struct.pack(">H", len(name)) + name
    return _extension(0, struct.pack(">H", len(entry)) + entry)


def build_client_hello(host: str, group: int) -> bytes:
    """Return one TLS record holding a ClientHello that offers only ``group``."""
    algorithms = b"".join(struct.pack(">H", item) for item in SIGNATURE_ALGORITHMS)
    extensions = (
        _server_name(host)
        + _extension(10, struct.pack(">HH", 2, group))
        + _extension(13, struct.pack(">H", len(algorithms)) + algorithms)
        + _extension(43, b"\x02\x03\x04")
        + _extension(51, b"\x00\x00")
    )
    body = (
        b"\x03\x03"
        + os.urandom(32)
        + b"\x20"
        + os.urandom(32)
        + struct.pack(">H", len(CIPHER_SUITES))
        + CIPHER_SUITES
        + b"\x01\x00"
        + struct.pack(">H", len(extensions))
        + extensions
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack(">H", len(handshake)) + handshake


def _selected_group(body: bytes) -> int | None:
    """Read the key_share group from the body of a ServerHello."""
    pos = 34  # version (2) and random (32)
    if len(body) < pos + 1:
        return None
    pos += 1 + body[pos]  # session id
    pos += 3  # cipher suite (2) and compression method (1)
    if len(body) < pos + 2:
        return None
    end = pos + 2 + struct.unpack(">H", body[pos : pos + 2])[0]
    pos += 2
    limit = min(end, len(body))
    while pos + 4 <= limit:
        kind, size = struct.unpack(">HH", body[pos : pos + 4])
        data = body[pos + 4 : pos + 4 + size]
        if kind == 51 and len(data) >= 2:
            return struct.unpack(">H", data[:2])[0]
        pos += 4 + size
    return None


def parse_reply(data: bytes, group: int) -> str:
    """Return "yes", "no" or "unknown" from the first record of the reply."""
    if len(data) < 5:
        return "unknown"
    payload = data[5:]
    if data[0] == 0x15:
        if len(payload) >= 2 and payload[1] in NO_ALERTS:
            return "no"
        return "unknown"
    if data[0] != 0x16 or len(payload) < 4 or payload[0] != 2:
        return "unknown"
    return "yes" if _selected_group(payload[4:]) == group else "unknown"


def _read_exact(sock: socket.socket, count: int) -> bytes:
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            break
        data += chunk
    return data


def _read_record(sock: socket.socket) -> bytes:
    header = _read_exact(sock, 5)
    if len(header) < 5:
        return header
    size = struct.unpack(">H", header[3:5])[0]
    return header + _read_exact(sock, size)


def probe_group(host: str, port: int, timeout: float, group: int) -> str:
    """Ask one server about one group. Values: yes, no or unknown."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.sendall(build_client_hello(host, group))
            reply = _read_record(sock)
    except (OSError, ValueError):
        return "unknown"
    return parse_reply(reply, group)


def probe_groups(host: str, port: int = 443, timeout: float = 5.0) -> dict:
    """Probe every group in GROUPS, one connection each."""
    return {
        name: probe_group(host, port, timeout, number) for name, number, _ in GROUPS
    }
