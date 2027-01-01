from __future__ import annotations

import ast
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_HARNESS = _ROOT / "tests" / "js" / "dashboard_ai_card_harness.js"
_TEMPLATE = _ROOT / "router/api" / "templates" / "admin_dashboard.html"
_PWA = _ROOT / "router/api" / "admin" / "pwa.py"

needs_node = pytest.mark.skipif(
    shutil.which("node") is None, reason="node required to execute the dashboard"
)


@pytest.fixture(scope="module")
def cases() -> dict:
    result = subprocess.run(
        ["node", str(_HARNESS), str(_ROOT)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
        check=False,
    )
    payload = json.loads(result.stdout)
    assert "loadError" not in payload, payload.get("loadError")
    return payload["cases"]


@needs_node
def test_active_card_shows_counts_rules_and_top_services(cases: dict) -> None:
    c = cases["en_active"]
    assert c["mode"] == "Selected only"
    assert c["rules"] == "2 rules"
    assert c["queries"] == "1234"
    assert c["blocked"] == "56"
    assert c["top"] == [["ChatGPT", "900"], ["Gemini", "300"], ["Claude", "34"]]
    assert c["bodyHidden"] is False and c["disabledHidden"] is True
    assert c["status"] == "ok"


@needs_node
def test_no_rule_for_everyone_reads_unrestricted(cases: dict) -> None:
    c = cases["en_one_rule_unrestricted"]
    assert c["mode"] == "Unrestricted"
    assert c["rules"] == "1 rule"


@needs_node
def test_quiet_day_says_so(cases: dict) -> None:
    assert cases["en_no_use"]["top"] == [["No AI service used today"]]


@needs_node
def test_counting_off_shows_only_the_empty_state(cases: dict) -> None:
    c = cases["en_counting_off"]
    assert c["bodyHidden"] is True
    assert c["disabledHidden"] is False


@needs_node
def test_failed_panel_is_pending_not_counting_off(cases: dict) -> None:
    c = cases["en_unavailable"]
    assert c["status"] == "pending"
    assert c["bodyHidden"] is False


@needs_node
def test_polish_card_is_polish_and_leaks_no_key(cases: dict) -> None:
    assert cases["pl_active"]["mode"] == "Tylko wybrane"
    assert cases["pl_active"]["rules"] == "Reguły: 2"
    assert cases["pl_no_use"]["top"] == [["Dziś nikt nie korzystał z AI"]]
    for name, c in cases.items():
        assert "error" not in c, (name, c.get("error"))
        assert c["leaksKey"] is False, name


def test_card_links_to_the_ai_access_page() -> None:
    html = _TEMPLATE.read_text(encoding="utf-8")
    card = re.search(
        r'<article[^>]*data-card-id="ai-access".*?</article>', html, re.DOTALL
    )
    assert card, "AI services card missing from the dashboard"
    body = card.group(0)
    assert 'id="ai-access-title" class="bento-title"' in body
    assert 'href="/admin/ai-access" class="bento-cta"' in body
    assert 'id="ai-disabled"' in body


def test_panel_order_matches_payload_builder() -> None:
    tree = ast.parse(_PWA.read_text(encoding="utf-8"))
    reader_factory = next(
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "_dashboard_panel_reads"
    )
    reads = next(
        node
        for node in ast.walk(reader_factory)
        if isinstance(node, ast.Return) and isinstance(node.value, ast.Dict)
    )
    assert isinstance(reads.value, ast.Dict)
    aliases = {"_panel_health": "panel_health"}
    gathered_names = []
    for key in reads.value.keys:
        assert isinstance(key, ast.Constant) and isinstance(key.value, str)
        gathered_names.append(aliases.get(key.value, key.value))
    builder = next(
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and node.name == "_compose_dashboard_payload"
    )
    unpack = next(
        node
        for node in builder.body
        if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Tuple)
    )
    names = [name.id for name in unpack.targets[0].elts]
    assert names == gathered_names
    assert names[names.index("dns_summary") + 1] == "ai_summary"
    assert names[names.index("ai_summary") + 1] == "traffic_summary"
