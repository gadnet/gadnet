from __future__ import annotations

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
CSS = ROOT / "router/api" / "static" / "css" / "admin-pages.css"
DASHBOARD_JS = ROOT / "router/api" / "static" / "js" / "admin-dashboard.js"
TEMPLATE = ROOT / "router/api" / "templates" / "admin_dashboard.html"


@pytest.fixture(scope="module")
def css_src() -> str:
    return CSS.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def js_src() -> str:
    return DASHBOARD_JS.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def tpl_src() -> str:
    return TEMPLATE.read_text(encoding="utf-8")


def test_masonry_neutralizes_grid_placement(css_src: str) -> None:
    marker = ".bento-grid.bento-grid--masonry .bento-card[data-size] {"
    assert marker in css_src
    block = css_src[css_src.index(marker) : css_src.index(marker) + 200]
    assert "grid-column: auto;" in block
    assert "grid-row: auto;" in block


def test_static_placement_rule_is_scoped_out_of_masonry(css_src: str) -> None:
    assert ".bento-grid:not(.bento-grid--masonry) .bento-card[data-size] {" in css_src
    assert ".bento-grid .bento-card[data-size] {" not in css_src


def test_neutralizer_wins_on_source_order(css_src: str) -> None:
    span_rule = css_src.index('.bento-card[data-size="1x1"] { grid-column: span 1;')
    neutralizer = css_src.index(".bento-grid.bento-grid--masonry .bento-card,")
    assert neutralizer > span_rule


def test_masonry_keeps_container_padding_in_the_offset(js_src: str) -> None:
    assert "const left = padLeft + c * (colWidth + gap);" in js_src
    assert "card.style.top = (padTop + top) + 'px';" in js_src
    assert (
        "this.gridElement.style.height = (padTop + contentHeight + padBottom) + 'px';"
        in js_src
    )


def test_size_picker_is_a_single_row(css_src: str) -> None:
    marker = ".bento-size-grid {"
    block = css_src[css_src.index(marker) : css_src.index(marker) + 200]
    assert "grid-template-columns: repeat(3, 32px);" in block
    assert "grid-template-rows: 32px;" in block
    assert "repeat(2, 32px)" not in block


def test_two_row_size_classes_are_gone(css_src: str) -> None:
    for dead in (".bento-1x2 {", ".bento-2x2 {", ".bento-3x2 {"):
        assert dead not in css_src
    for dead in ('[data-size="1x2"]', '[data-size="2x2"]', '[data-size="3x2"]'):
        assert dead not in css_src


def test_template_has_no_two_row_cards(tpl_src: str) -> None:
    for dead in ('data-size="1x2"', 'data-size="2x2"', 'data-size="3x2"'):
        assert dead not in tpl_src


def test_set_card_size_takes_width_only(js_src: str) -> None:
    assert "setCardSize(cardId, cols) {" in js_src
    assert "const size = `${cols}x1`;" in js_src


def test_load_layout_migrates_legacy_row_sizes(js_src: str) -> None:
    assert "/^([1-3])x([1-9][0-9]*)$/" in js_src
    assert "legacySize[1] + 'x1'" in js_src


def test_recent_activity_card_is_one_column(tpl_src: str, js_src: str) -> None:
    assert 'class="bento-card bento-1x1 bento-activity"' in tpl_src
    assert "bento-card bento-2x1 bento-activity" not in tpl_src
    assert "cardId === 'recent-activity'" in js_src
