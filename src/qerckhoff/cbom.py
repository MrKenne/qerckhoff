"""CBOM-style export of the cryptography inventory.

The output follows the shape of a CycloneDX 1.6 Cryptography Bill of
Materials (CBOM): one ``cryptographic-asset`` component per algorithm.
It is built from the inventory JSON, so it shows what ``inventory`` shows
and nothing more. It is CBOM-style and has not been schema-validated.
"""

from __future__ import annotations

import json
import re

from qerckhoff.catalog import BROKEN, QUANTUM

BOM_FORMAT = "CycloneDX"
SPEC_VERSION = "1.6"

# CycloneDX "primitive" for every algorithm in the catalog.
# EC stays "unknown": the same family covers signatures and key agreement.
PRIMITIVES = {
    "RSA": "pke",
    "DSA": "signature",
    "DH": "key-agree",
    "EC": "unknown",
    "Ed25519": "signature",
    "Ed448": "signature",
    "X25519": "key-agree",
    "X448": "key-agree",
    "MD4": "hash",
    "MD5": "hash",
    "SHA-1": "hash",
    "SHA-256": "hash",
    "SHA-384": "hash",
    "SHA-512": "hash",
    "SHA-3": "hash",
    "DES": "block-cipher",
    "3DES": "block-cipher",
    "RC2": "block-cipher",
    "AES": "block-cipher",
    "AES-128": "block-cipher",
    "AES-192": "block-cipher",
    "AES-256": "block-cipher",
    "RC4": "stream-cipher",
    "ChaCha20": "stream-cipher",
}

PARAMETER_SETS = {"AES-128": "128", "AES-192": "192", "AES-256": "256"}

# NIST post-quantum security levels for the symmetric ciphers (key search).
QUANTUM_LEVELS = {"AES-128": 1, "AES-192": 3, "AES-256": 5}


def bom_ref(name: str) -> str:
    """Return a stable reference such as ``crypto/algorithm/sha-256``."""
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return f"crypto/algorithm/{slug}"


def _quantum_level(name: str, status: str) -> int | None:
    # Shor's algorithm breaks public-key crypto; broken stays broken.
    if status in (QUANTUM, BROKEN):
        return 0
    return QUANTUM_LEVELS.get(name)


def _component(entry: dict) -> dict:
    name = entry["algorithm"]
    status = entry.get("status", "")
    locations = entry.get("locations", [])

    algorithm = {"primitive": PRIMITIVES.get(name, "unknown")}
    if name in PARAMETER_SETS:
        algorithm["parameterSetIdentifier"] = PARAMETER_SETS[name]
    level = _quantum_level(name, status)
    if level is not None:
        algorithm["nistQuantumSecurityLevel"] = level

    properties = [
        {"name": "qerckhoff:status", "value": status},
        {"name": "qerckhoff:uses", "value": str(entry.get("count", len(locations)))},
    ]
    if entry.get("rule_id"):
        properties.append({"name": "qerckhoff:rule-id", "value": entry["rule_id"]})

    component = {
        "type": "cryptographic-asset",
        "bom-ref": bom_ref(name),
        "name": name,
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": algorithm,
        },
        "properties": properties,
    }
    occurrences = [
        {"location": place["path"], "line": place["line"]} for place in locations
    ]
    if occurrences:
        component["evidence"] = {"occurrences": occurrences}
    return component


def build_cbom(inventory: dict) -> dict:
    """Convert the inventory JSON (as a dict) into a CBOM-style dict."""
    tool = inventory.get("tool", {})
    summary = inventory.get("summary", {})
    return {
        "bomFormat": BOM_FORMAT,
        "specVersion": SPEC_VERSION,
        "version": 1,
        "metadata": {
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": tool.get("name", "qerckhoff"),
                        "version": tool.get("version", "unknown"),
                    }
                ]
            },
            "properties": [
                {
                    "name": "qerckhoff:files-scanned",
                    "value": str(summary.get("files_scanned", 0)),
                }
            ],
        },
        "components": [_component(e) for e in inventory.get("algorithms", [])],
    }


def format_cbom(inventory: dict) -> str:
    """Return the CBOM as indented JSON text ending with a newline."""
    return json.dumps(build_cbom(inventory), indent=2) + "\n"


def convert_report(report: str) -> str | None:
    """Convert an inventory JSON report to CBOM text, or None if not JSON."""
    try:
        data = json.loads(report)
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    return format_cbom(data)
