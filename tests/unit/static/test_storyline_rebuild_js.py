from __future__ import annotations

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
TEMPLATE = ROOT / "router/api" / "templates" / "admin_dashboard.html"
PATCHES = ROOT / "router/api" / "static" / "js" / "admin-dashboard-patches.js"
DASHBOARD_JS = ROOT / "router/api" / "static" / "js" / "admin-dashboard.js"
CSS = ROOT / "router/api" / "static" / "css" / "admin-pages.css"
PL_PO = ROOT / "router/locale" / "pl" / "LC_MESSAGES" / "messages.po"


@pytest.fixture(scope="module")
def tpl_src() -> str:
    return TEMPLATE.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def js_src() -> str:
    return PATCHES.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def css_src() -> str:
    return CSS.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def po_src() -> str:
    return PL_PO.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def dashboard_js_src() -> str:
    return DASHBOARD_JS.read_text(encoding="utf-8")


def test_template_storyline_is_one_column(tpl_src: str) -> None:
    assert "bento-card bento-1x1 bento-storyline" in tpl_src
    assert 'data-card-id="storyline-strip"' in tpl_src
    assert 'data-size="1x1"' in tpl_src
    assert "bento-card bento-2x1 bento-storyline" not in tpl_src


def test_dashboard_js_migrates_legacy_storyline_size(dashboard_js_src: str) -> None:
    assert "cardId === 'storyline-strip'" in dashboard_js_src
    assert "savedSize === '2x1'" in dashboard_js_src


def test_template_has_three_storyline_slots(tpl_src: str) -> None:
    assert 'class="storyline-body"' in tpl_src
    assert 'id="storyline-ticks"' in tpl_src
    assert 'id="storyline-feed"' in tpl_src
    assert 'id="storyline-counters"' in tpl_src


def test_template_preserves_aria_live_announcer(tpl_src: str) -> None:
    assert 'id="storyline-announcer"' in tpl_src
    assert 'aria-live="polite"' in tpl_src


def test_js_factory_exposes_new_selectors(js_src: str) -> None:
    assert "feedSelector" in js_src
    assert "countersSelector" in js_src
    assert "#storyline-feed" in js_src
    assert "#storyline-counters" in js_src


def test_js_render_dispatches_three_subrenderers(js_src: str) -> None:
    assert "_renderTicks(now)" in js_src
    assert "_renderFeed(now)" in js_src
    assert "_renderCounters(now)" in js_src


def test_js_preserves_subscriber_api(js_src: str) -> None:
    assert "onSseEvent: onSseEvent" in js_src
    assert "getRecentBlocks: getRecentBlocks" in js_src
    assert "getCertWatchlist: getCertWatchlist" in js_src
    assert "subscribe: subscribe" in js_src


def test_js_marks_user_visible_strings_for_extraction(js_src: str) -> None:
    expected = [
        "_('Devices')",
        "_('Firewall')",
        "_('Certs')",
        "_('Zones')",
        "_('Audit')",
        "_('System')",
        "_('Unknown')",
        "_('Device added')",
        "_('Device blocked')",
        "_('Firewall rule added')",
        "_('Certificate revoked')",
        "_('Certificate issued')",
        "_('Certificate expiring')",
        "_('Snapshot updated')",
        "_('Waiting for events…')",
        "_('No recent events')",
    ]
    for token in expected:
        assert token in js_src, f"missing mark-for-translation: {token}"


def test_js_event_payload_is_persisted_on_event(js_src: str) -> None:
    assert "payload: payload || null" in js_src


def test_css_reduces_tick_height(css_src: str) -> None:
    block = _css_block(css_src, ".storyline__tick {")
    assert "height: 16px" in block
    assert "height: 32px" not in block


def test_css_storyline_min_height_collapsed(css_src: str) -> None:
    block = _css_block(css_src, ".bento-storyline .storyline {")
    assert "min-height: 20px" in block
    assert "min-height: 64px" not in block


def test_css_defines_feed_row_grid(css_src: str) -> None:
    block = _css_block(css_src, ".storyline__feed-row {")
    assert "grid-template-columns: 8px 1fr auto" in block


def test_css_defines_counter_row_layout(css_src: str) -> None:
    block = _css_block(css_src, ".bento-storyline .storyline__counters {")
    assert "display: flex" in block
    assert "flex-wrap: wrap" in block


def test_css_preserves_reduced_motion_guard(css_src: str) -> None:
    assert "@media (prefers-reduced-motion: reduce)" in css_src
    rm_block = css_src.split("@media (prefers-reduced-motion: reduce)", 1)[1]
    assert ".storyline__tick" in rm_block
    assert "transform: none" in rm_block


def test_po_has_polish_for_new_storyline_strings(po_src: str) -> None:
    expected_pairs = [
        ('msgid "Latest events"', 'msgstr "Ostatnie zdarzenia"'),
        ('msgid "No recent events"', 'msgstr "Brak ostatnich zdarzeń"'),
        ('msgid "Firewall"', 'msgstr "Zapora"'),
        ('msgid "Certs"', 'msgstr "Certyfikaty"'),
        ('msgid "Audit"', 'msgstr "Audyt"'),
        ('msgid "Device added"', 'msgstr "Dodano urządzenie"'),
        ('msgid "Certificate expiring"', 'msgstr "Certyfikat wygasa"'),
    ]
    for msgid, expected_msgstr in expected_pairs:
        idx = po_src.find(msgid)
        assert idx >= 0, f"missing entry: {msgid}"
        tail = po_src[idx : idx + 400]
        assert (
            expected_msgstr in tail
        ), f"expected `{expected_msgstr}` near `{msgid}`; got window:\n{tail}"


def _css_block(src: str, selector: str) -> str:
    start = src.find(selector)
    assert start >= 0, f"selector not found: {selector}"
    open_brace = src.find("{", start)
    close_brace = src.find("}", open_brace)
    return src[open_brace + 1 : close_brace]
