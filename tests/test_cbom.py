"""Tests for the CBOM-style export."""

import json
import subprocess
import sys

import pytest

from qerckhoff.catalog import BROKEN, CATALOG, OK, QUANTUM, REDUCED
from qerckhoff.cbom import PRIMITIVES, bom_ref, build_cbom, convert_report, format_cbom
from qerckhoff.inventory_command import INVENTORY_FORMATS, run_inventory

DEMO = (
    "openssl genrsa -out k.pem 2048\n"
    "openssl enc -aes-256-cbc -pbkdf2 -in a -out b\n"
    "md5sum file\n"
)


def entry(name, kind, status, count=1, rule_id=None, locations=None):
    if locations is None:
        locations = [{"path": "a.sh", "line": 1}]
    return {
        "algorithm": name,
        "kind": kind,
        "status": status,
        "rule_id": rule_id,
        "count": count,
        "locations": locations,
    }


def inventory(*entries, files=3):
    return {
        "schema_version": 1,
        "tool": {"name": "qerckhoff", "version": "9.9.9"},
        "summary": {"files_scanned": files},
        "algorithms": list(entries),
    }


def component(name, status=OK, kind="cipher", **extra):
    data = inventory(entry(name, kind, status, **extra))
    return build_cbom(data)["components"][0]


def level(comp):
    props = comp["cryptoProperties"]["algorithmProperties"]
    return props.get("nistQuantumSecurityLevel")


def run_cli(*args, cwd):
    return subprocess.run(
        [sys.executable, "-m", "qerckhoff", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )


def test_header_fields():
    cbom = build_cbom(inventory())
    assert cbom["bomFormat"] == "CycloneDX"
    assert cbom["specVersion"] == "1.6"
    assert cbom["version"] == 1
    tool = cbom["metadata"]["tools"]["components"][0]
    assert tool == {"type": "application", "name": "qerckhoff", "version": "9.9.9"}


def test_files_scanned_is_kept_as_a_property():
    cbom = build_cbom(inventory(files=7))
    assert cbom["metadata"]["properties"] == [
        {"name": "qerckhoff:files-scanned", "value": "7"}
    ]


def test_empty_inventory_gives_no_components():
    cbom = build_cbom(inventory())
    assert cbom["components"] == []


def test_one_component_per_algorithm():
    data = inventory(
        entry("RSA", "public-key", QUANTUM),
        entry("MD5", "hash", BROKEN),
    )
    comps = build_cbom(data)["components"]
    assert [c["name"] for c in comps] == ["RSA", "MD5"]
    assert all(c["type"] == "cryptographic-asset" for c in comps)
    assert all(c["cryptoProperties"]["assetType"] == "algorithm" for c in comps)


def test_bom_refs_are_stable_slugs():
    assert bom_ref("RSA") == "crypto/algorithm/rsa"
    assert bom_ref("SHA-256") == "crypto/algorithm/sha-256"
    assert bom_ref("3DES") == "crypto/algorithm/3des"


def test_bom_refs_are_unique():
    data = inventory(
        entry("AES-128", "cipher", REDUCED),
        entry("AES-256", "cipher", OK),
        entry("AES", "cipher", "check-key-size"),
    )
    refs = [c["bom-ref"] for c in build_cbom(data)["components"]]
    assert len(set(refs)) == 3


@pytest.mark.parametrize(
    ("name", "primitive"),
    [
        ("RSA", "pke"),
        ("DSA", "signature"),
        ("DH", "key-agree"),
        ("EC", "unknown"),
        ("Ed25519", "signature"),
        ("X25519", "key-agree"),
        ("MD5", "hash"),
        ("SHA-256", "hash"),
        ("AES-256", "block-cipher"),
        ("RC4", "stream-cipher"),
        ("ChaCha20", "stream-cipher"),
    ],
)
def test_primitive_mapping(name, primitive):
    props = component(name)["cryptoProperties"]["algorithmProperties"]
    assert props["primitive"] == primitive


def test_unknown_algorithm_falls_back_to_unknown():
    props = component("MadeUp")["cryptoProperties"]["algorithmProperties"]
    assert props["primitive"] == "unknown"


def test_every_catalog_algorithm_has_a_primitive():
    items = CATALOG.values() if isinstance(CATALOG, dict) else CATALOG
    names = {item.name for item in items}
    assert names
    assert names <= set(PRIMITIVES)


def test_quantum_vulnerable_and_broken_have_level_zero():
    assert level(component("RSA", QUANTUM, "public-key")) == 0
    assert level(component("MD5", BROKEN, "hash")) == 0


def test_aes_levels():
    assert level(component("AES-128", REDUCED)) == 1
    assert level(component("AES-192", OK)) == 3
    assert level(component("AES-256", OK)) == 5


def test_unrated_algorithms_have_no_level():
    assert level(component("SHA-256", OK, "hash")) is None
    assert level(component("ChaCha20", OK)) is None


def test_parameter_set_only_for_aes_sizes():
    aes = component("AES-256")["cryptoProperties"]["algorithmProperties"]
    rsa = component("RSA", QUANTUM, "public-key")["cryptoProperties"]
    assert aes["parameterSetIdentifier"] == "256"
    assert "parameterSetIdentifier" not in rsa["algorithmProperties"]


def test_evidence_lists_every_location():
    places = [{"path": "a.sh", "line": 3}, {"path": "b.py", "line": 12}]
    comp = component("RSA", QUANTUM, "public-key", count=2, locations=places)
    assert comp["evidence"]["occurrences"] == [
        {"location": "a.sh", "line": 3},
        {"location": "b.py", "line": 12},
    ]


def test_component_without_locations_has_no_evidence():
    comp = component("RSA", QUANTUM, "public-key", locations=[])
    assert "evidence" not in comp


def test_properties_carry_status_and_count():
    comp = component("AES-256", OK, count=4)
    props = {p["name"]: p["value"] for p in comp["properties"]}
    assert props["qerckhoff:status"] == OK
    assert props["qerckhoff:uses"] == "4"
    assert "qerckhoff:rule-id" not in props


def test_rule_id_property_only_when_present():
    comp = component("RSA", QUANTUM, "public-key", rule_id="QK010")
    props = {p["name"]: p["value"] for p in comp["properties"]}
    assert props["qerckhoff:rule-id"] == "QK010"


def test_format_cbom_is_deterministic_json():
    data = inventory(entry("RSA", "public-key", QUANTUM, rule_id="QK010"))
    first = format_cbom(data)
    assert first == format_cbom(data)
    assert first.endswith("\n")
    assert json.loads(first) == build_cbom(data)


def test_convert_report_rejects_non_json():
    assert convert_report("No cryptography found in 0 file(s).") is None
    assert convert_report("[1, 2]") is None


def test_convert_report_accepts_inventory_json():
    data = inventory(entry("MD5", "hash", BROKEN))
    text = convert_report(json.dumps(data))
    assert json.loads(text)["components"][0]["name"] == "MD5"


def test_inventory_formats_include_cbom():
    assert "cbom" in INVENTORY_FORMATS
    assert "text" in INVENTORY_FORMATS
    assert "json" in INVENTORY_FORMATS


def test_run_inventory_cbom_on_a_folder(tmp_path):
    (tmp_path / "demo.sh").write_text(DEMO, encoding="utf-8")
    result = run_inventory(tmp_path, output_format="cbom")
    assert result.exit_code == 0
    data = json.loads(result.report)
    assert data["bomFormat"] == "CycloneDX"
    names = {c["name"] for c in data["components"]}
    assert {"RSA", "MD5"} <= names
    rsa = next(c for c in data["components"] if c["name"] == "RSA")
    assert rsa["evidence"]["occurrences"][0]["line"] == 1


def test_run_inventory_cbom_missing_path_is_an_error(tmp_path):
    result = run_inventory(tmp_path / "nope", output_format="cbom")
    assert result.exit_code == 2


def test_run_inventory_json_is_still_plain_inventory(tmp_path):
    (tmp_path / "demo.sh").write_text(DEMO, encoding="utf-8")
    data = json.loads(run_inventory(tmp_path, output_format="json").report)
    assert "algorithms" in data
    assert "components" not in data


def test_cli_format_cbom_prints_json(tmp_path):
    (tmp_path / "demo.sh").write_text(DEMO, encoding="utf-8")
    done = run_cli("inventory", ".", "--format", "cbom", cwd=tmp_path)
    assert done.returncode == 0
    assert json.loads(done.stdout)["specVersion"] == "1.6"


def test_cli_format_cbom_writes_a_file(tmp_path):
    (tmp_path / "demo.sh").write_text(DEMO, encoding="utf-8")
    out = tmp_path / "out.json"
    done = run_cli("inventory", ".", "--format", "cbom", "-o", str(out), cwd=tmp_path)
    assert done.returncode == 0
    assert json.loads(out.read_text(encoding="utf-8"))["bomFormat"] == "CycloneDX"
