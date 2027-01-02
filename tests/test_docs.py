"""Tests for the MkDocs site: config, pages, links and the devlog index."""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
MKDOCS = ROOT / "mkdocs.yml"
DOCS = ROOT / "docs"

NAV_LINE = re.compile(r"(?m)^\s+- [^:\n]+: (\S+\.md)\s*$")
LINK = re.compile(r"\]\(([^)#:\s]+\.md)(?:#[^)]*)?\)")


def _nav_pages():
    if not MKDOCS.is_file():
        return []
    return NAV_LINE.findall(MKDOCS.read_text(encoding="utf-8"))


PAGES = _nav_pages()
DEVLOG_DAYS = sorted(p.name for p in (DOCS / "devlog").glob("day-*.md"))
RULE_IDS = [f"QK{n:03d}" for n in range(1, 11)]
TLS_IDS = [f"TLS{n:03d}" for n in range(1, 7)]
COMMANDS = ["scan", "explain", "inventory", "report", "tls"]


def read(relative):
    return (DOCS / relative).read_text(encoding="utf-8")


def test_mkdocs_config_exists_with_a_site_name():
    assert MKDOCS.is_file()
    assert "site_name: Qerckhoff" in MKDOCS.read_text(encoding="utf-8")


def test_nav_lists_the_main_pages():
    assert len(PAGES) >= 9
    assert "index.md" in PAGES
    assert "devlog/index.md" in PAGES


@pytest.mark.parametrize("page", PAGES)
def test_nav_page_exists_and_is_not_empty(page):
    path = DOCS / page
    assert path.is_file()
    assert path.stat().st_size > 0


@pytest.mark.parametrize("page", PAGES)
def test_page_has_no_leftover_placeholder(page):
    assert "FENCE" not in read(page)


@pytest.mark.parametrize("page", PAGES)
def test_relative_links_point_to_existing_pages(page):
    folder = (DOCS / page).parent
    for target in LINK.findall(read(page)):
        assert (folder / target).resolve().is_file(), f"{page}: {target}"


@pytest.mark.parametrize("rule_id", RULE_IDS)
def test_rules_page_documents_every_rule(rule_id):
    assert rule_id in read("rules.md")


@pytest.mark.parametrize("check_id", TLS_IDS)
def test_tls_page_documents_every_check(check_id):
    assert check_id in read("tls.md")


@pytest.mark.parametrize("command", COMMANDS)
def test_usage_page_lists_every_command(command):
    assert f"qerckhoff {command}" in read("usage.md")


@pytest.mark.parametrize("day", DEVLOG_DAYS)
def test_devlog_index_lists_every_day(day):
    assert f"]({day})" in read("devlog/index.md")


def test_devlog_has_entries():
    assert len(DEVLOG_DAYS) >= 26


def test_docs_requirements_name_mkdocs_and_the_theme():
    text = (ROOT / "requirements-docs.txt").read_text(encoding="utf-8")
    assert "mkdocs>=" in text
    assert "mkdocs-material" in text


def test_docs_workflow_builds_and_deploys():
    text = (ROOT / ".github" / "workflows" / "docs.yml").read_text(encoding="utf-8")
    assert "mkdocs build" in text
    assert "mkdocs gh-deploy" in text


def test_build_output_is_ignored_by_git():
    lines = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    entries = {line.strip() for line in lines}
    assert entries & {"site", "site/", "/site", "/site/"}
