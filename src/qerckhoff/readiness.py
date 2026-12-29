"""Quantum readiness assessment built from the inventory JSON.

The input is the dict produced by ``qerckhoff inventory --format json``.
The output is a plain dict with a verdict, counts and an action plan.
Nothing here reads files, so it is easy to test.
"""

from __future__ import annotations

from qerckhoff.catalog import BROKEN, CHECK, OK, QUANTUM, REDUCED

SCHEMA_VERSION = 1
MAX_LOCATIONS = 3

# Most urgent first.
STATUS_SEQUENCE = (BROKEN, QUANTUM, REDUCED, CHECK, OK)

STATUS_LABELS = {
    BROKEN: "Already broken",
    QUANTUM: "Quantum-vulnerable",
    REDUCED: "Reduced margin",
    CHECK: "Check key size",
    OK: "Ok",
}

URGENCY = {BROKEN: "urgent", QUANTUM: "plan", REDUCED: "improve", CHECK: "review"}

VERDICT_READY = "ready"
VERDICT_REVIEW = "needs-review"
VERDICT_NOT_READY = "not-ready"
VERDICT_NONE = "no-cryptography"

VERDICT_TITLES = {
    VERDICT_READY: "Ready",
    VERDICT_REVIEW: "Needs review",
    VERDICT_NOT_READY: "Not ready",
    VERDICT_NONE: "No cryptography found",
}

KEM = "Move to ML-KEM (FIPS 203), ideally as a hybrid with the classical exchange."
SIG = "Move to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)."
BOTH = (
    "Use ML-KEM (FIPS 203) for key exchange or encryption "
    "and ML-DSA (FIPS 204) for signatures."
)
HASH = "Use SHA-256 or SHA-3."
CIPHER = "Use AES-256-GCM or ChaCha20-Poly1305."

ADVICE = {
    "RSA": BOTH,
    "EC": BOTH,
    "DSA": SIG,
    "Ed25519": SIG,
    "Ed448": SIG,
    "DH": KEM,
    "X25519": KEM,
    "X448": KEM,
    "MD4": HASH,
    "MD5": HASH,
    "SHA-1": HASH,
    "DES": CIPHER,
    "3DES": CIPHER,
    "RC2": CIPHER,
    "RC4": CIPHER,
    "AES-128": "Use AES-256.",
    "AES": "State the key size and use 256 bits.",
}

DEFAULT_ADVICE = {
    BROKEN: "Replace it with a modern algorithm.",
    QUANTUM: "Plan a move to a post-quantum or hybrid scheme.",
    REDUCED: "Use AES-256.",
    CHECK: "State the key size and use 256 bits.",
}

NOTE_BROKEN = (
    "Already-broken algorithms are unsafe today, "
    "with or without a quantum computer."
)
NOTE_QUANTUM = (
    "Data protected today by a quantum-vulnerable key exchange can be "
    "recorded now and decrypted later. Fix key exchange and encryption "
    "before signatures."
)
NOTE_REDUCED = (
    "Grover's algorithm roughly halves the effective strength of a "
    "symmetric key: AES-128 keeps about 64 bits against a quantum search, "
    "AES-256 about 128."
)
NOTE_SCOPE = (
    "This report reflects only the algorithms qerckhoff can see in source "
    "files. It does not read key sizes, certificates or running services."
)


def _count(item: dict) -> int:
    return int(item.get("count", len(item.get("locations", []))))


def _advice(name: str, status: str) -> str:
    return ADVICE.get(name, DEFAULT_ADVICE.get(status, ""))


def _verdict(by_status: dict, total: int) -> str:
    if total == 0:
        return VERDICT_NONE
    if by_status[BROKEN] or by_status[QUANTUM]:
        return VERDICT_NOT_READY
    if by_status[REDUCED] or by_status[CHECK]:
        return VERDICT_REVIEW
    return VERDICT_READY


def _actions(algorithms: list) -> list:
    rank = {status: index for index, status in enumerate(STATUS_SEQUENCE)}
    pending = [item for item in algorithms if item.get("status") in URGENCY]
    pending.sort(key=lambda item: (rank[item["status"]], item["algorithm"]))
    actions = []
    for step, item in enumerate(pending, start=1):
        name = item["algorithm"]
        status = item["status"]
        actions.append(
            {
                "step": step,
                "urgency": URGENCY[status],
                "algorithm": name,
                "status": status,
                "uses": _count(item),
                "advice": _advice(name, status),
                "locations": list(item.get("locations", [])),
            }
        )
    return actions


def _notes(by_status: dict) -> list:
    notes = []
    if by_status[BROKEN]:
        notes.append(NOTE_BROKEN)
    if by_status[QUANTUM]:
        notes.append(NOTE_QUANTUM)
    if by_status[REDUCED]:
        notes.append(NOTE_REDUCED)
    notes.append(NOTE_SCOPE)
    return notes


def build_readiness(inventory: dict) -> dict:
    """Turn the inventory JSON (as a dict) into a readiness assessment."""
    algorithms = inventory.get("algorithms", [])
    by_status = {status: 0 for status in STATUS_SEQUENCE}
    for item in algorithms:
        status = item.get("status", "")
        by_status[status] = by_status.get(status, 0) + _count(item)
    total = sum(by_status.values())
    percent = round(100 * by_status[OK] / total) if total else None
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": inventory.get("tool", {}),
        "verdict": _verdict(by_status, total),
        "summary": {
            "files_scanned": inventory.get("summary", {}).get("files_scanned", 0),
            "uses": total,
            "algorithms": len(algorithms),
            "ready_percent": percent,
            "by_status": by_status,
        },
        "actions": _actions(algorithms),
        "notes": _notes(by_status),
    }
