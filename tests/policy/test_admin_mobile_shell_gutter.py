from __future__ import annotations

import re
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]
_HEADER_CSS = _ROOT / "router/api" / "static" / "css" / "admin-header.css"
_PAGES_CSS = _ROOT / "router/api" / "static" / "css" / "admin-pages.css"
_BASE_HTML = _ROOT / "router/api" / "templates" / "base.html"


def _strip_comments(css: str) -> str:
    return re.sub(r"/\*.*?\*/", "", css, flags=re.DOTALL)


def _mobile_blocks(css: str) -> list[str]:
    out = []
    for m in re.finditer(r"@media \(max-width: 767px\)\s*\{", css):
        depth, i = 1, m.end()
        while depth and i < len(css):
            depth += {"{": 1, "}": -1}.get(css[i], 0)
            i += 1
        out.append(css[m.end() : i - 1])
    return out


def test_content_gutter_is_zero_on_phones() -> None:
    css = _strip_comments(_HEADER_CSS.read_text(encoding="utf-8"))
    base = re.search(r"\.content-wrapper\s*\{[^}]*\}", css)
    assert base and "padding-inline-start: var(--sidebar-gutter" in base.group(0)

    mobile = "\n".join(_mobile_blocks(css))
    rule = re.search(r"\.content-wrapper[^{]*\{([^}]*)\}", mobile)
    assert rule, "no phone rule for .content-wrapper"
    assert "padding-inline-start: 0" in rule.group(
        1
    ), "the sidebar gutter is back on phones - the sidebar is off-canvas there"


def test_breadcrumb_phone_rule_wins_over_its_base_rule() -> None:
    css = _strip_comments(_HEADER_CSS.read_text(encoding="utf-8"))
    base = re.search(r"\.breadcrumb-nav\s*\{[^}]*\}", css)
    assert base and "var(--sidebar-gutter" in base.group(0)

    phone = None
    for m in re.finditer(r"@media \(max-width: 767px\)\s*\{", css):
        block = css[m.end() : m.end() + 2000]
        if ".breadcrumb-nav" in block.split("@media", 1)[0]:
            phone = m
            break
    assert phone, "no phone rule for .breadcrumb-nav"
    assert phone.start() > base.end(), (
        "same specificity: the phone override must come AFTER the base rule "
        "or the 60 px + 20 px offsets win"
    )
    block = css[phone.end() :]
    rule = re.search(r"\.breadcrumb-nav\s*\{([^}]*)\}", block).group(1)
    assert "position: sticky" in rule
    assert re.search(r"padding-inline-start:\s*6\dpx", rule), "room for the hamburger"


def test_scroll_edge_script_ships_in_the_shell() -> None:
    html = _BASE_HTML.read_text(encoding="utf-8")
    assert "/static/js/table-scroll-edges.js" in html
    script = (
        _ROOT / "router/api" / "static" / "js" / "table-scroll-edges.js"
    ).read_text(encoding="utf-8")
    assert "data-scroll-edges" in script
    assert (
        "window.addEventListener('admin:page-ready'" in script
    ), "admin-router dispatches admin:page-ready on window, not document"
    css = _strip_comments(_PAGES_CSS.read_text(encoding="utf-8"))
    for edge in ("right", "left", "both"):
        assert f'.table-responsive[data-scroll-edges="{edge}"]' in css, edge


def test_data_table_is_styled_like_admin_table() -> None:
    css = _strip_comments(_PAGES_CSS.read_text(encoding="utf-8"))
    assert re.search(r"\.admin-table,\s*\.data-table\s*\{", css), (
        ".data-table (sni_mode, dns_filter policy assignments) rendered as a "
        "bare browser table - keep it aliased to .admin-table"
    )
    wrapped_headers = re.search(
        r"@media \(max-width: 768px\)\s*\{(?:(?!\n\}).)*?"
        r"\.admin-table th,\s*\.data-table th\s*\{[^}]*white-space: normal",
        css,
        re.DOTALL,
    )
    assert wrapped_headers, "table headers must wrap on phones"
