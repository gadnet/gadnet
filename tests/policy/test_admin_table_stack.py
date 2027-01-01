from __future__ import annotations

import re
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]
_PAGES_CSS = _ROOT / "router/api" / "static" / "css" / "admin-pages.css"
_BASE_HTML = _ROOT / "router/api" / "templates" / "base.html"
_SCRIPT = _ROOT / "router/api" / "static" / "js" / "table-stack.js"


def _strip_comments(css: str) -> str:
    return re.sub(r"/\*.*?\*/", "", css, flags=re.DOTALL)


def _phone_blocks(css: str) -> str:
    out = []
    for m in re.finditer(r"@media \(max-width: 768px\)\s*\{", css):
        depth, i = 1, m.end()
        while depth and i < len(css):
            depth += {"{": 1, "}": -1}.get(css[i], 0)
            i += 1
        out.append(css[m.end() : i - 1])
    return "\n".join(out)


def test_stack_script_ships_in_the_shell() -> None:
    html = _BASE_HTML.read_text(encoding="utf-8")
    assert "/static/js/table-stack.js" in html
    script = _SCRIPT.read_text(encoding="utf-8")
    assert "data-stacked" in script and "data-label" in script
    assert (
        "window.addEventListener('admin:page-ready'" in script
    ), "admin-router dispatches admin:page-ready on window, not document"
    for own_layout in (".sortable-table", ".catalog-stack", ".cert-table"):
        assert (
            own_layout in script
        ), f"{own_layout} has its own phone layout; never stack it"


def test_stacked_rows_are_labelled_lines_on_phones() -> None:
    css = _strip_comments(_PAGES_CSS.read_text(encoding="utf-8"))
    phone = _phone_blocks(css)
    assert re.search(
        r"table\[data-stacked\]\s*>\s*thead\s*\{[^}]*display:\s*none", phone
    )
    label = re.search(
        r"table\[data-stacked\]\s*>\s*tbody\s*>\s*tr\s*>\s*td::before\s*\{([^}]*)\}",
        phone,
    )
    assert label and "content: attr(data-label)" in label.group(1)
    assert re.search(
        r"tr\[hidden\][^{]*\{[^}]*display:\s*none", phone
    ), "an author display rule on <tr> beats the UA [hidden] rule - keep the override"
    assert re.search(
        r"\.table-responsive\[data-has-stacked\][^{]*\{[^}]*max-height:\s*none", phone
    ), "a stacked table must scroll with the page, not inside a 100vh wrapper"
