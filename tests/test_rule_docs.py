"""Every rule explanation must be backed by real files and working examples."""

from pathlib import Path

import pytest

from qerckhoff.core.registry import registry
from qerckhoff.rule_docs import RULE_DOCS
from qerckhoff.scanner import scan_text

ROOT = Path(__file__).resolve().parents[1]
DOCS = list(RULE_DOCS.values())
IMPLEMENTED = {rule.rule_id for rule in registry.all()}
CHECKED = [doc for doc in DOCS if doc.rule_id in IMPLEMENTED]


def test_ids_run_from_qk001_to_qk009():
    assert list(RULE_DOCS) == [f"QK{n:03d}" for n in range(1, 10)]


def test_every_registered_rule_has_a_doc():
    assert IMPLEMENTED <= set(RULE_DOCS)


@pytest.mark.parametrize("doc", DOCS, ids=lambda d: d.rule_id)
def test_every_field_is_filled(doc):
    for text in (doc.title, doc.what, doc.why, doc.bad, doc.fix, doc.note):
        assert text.strip()
    assert doc.language in {"sh", "py"}


@pytest.mark.parametrize("doc", DOCS, ids=lambda d: d.rule_id)
def test_corpus_samples_exist(doc):
    assert (ROOT / "corpus" / "vulnerable" / doc.corpus_file).is_file()
    assert (ROOT / "corpus" / "fixed" / doc.corpus_file).is_file()


@pytest.mark.parametrize("doc", DOCS, ids=lambda d: d.rule_id)
def test_lab_file_exists_when_named(doc):
    if doc.lab is not None:
        assert (ROOT / doc.lab).is_file()


@pytest.mark.parametrize("doc", CHECKED, ids=lambda d: d.rule_id)
def test_vulnerable_example_triggers_its_rule(doc):
    findings = scan_text(f"doc.{doc.language}", doc.bad + "\n")
    assert doc.rule_id in {f.rule_id for f in findings}


@pytest.mark.parametrize("doc", CHECKED, ids=lambda d: d.rule_id)
def test_safe_example_does_not_trigger_its_rule(doc):
    findings = scan_text(f"doc.{doc.language}", doc.fix + "\n")
    assert doc.rule_id not in {f.rule_id for f in findings}
