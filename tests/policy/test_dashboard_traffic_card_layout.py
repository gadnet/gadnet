from __future__ import annotations

import re
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]
_CSS = (_ROOT / "router/api" / "static" / "css" / "admin-pages.css").read_text(
    encoding="utf-8"
)
_JS = (_ROOT / "router/api" / "static" / "js" / "admin-dashboard.js").read_text(
    encoding="utf-8"
)


def _rule(selector: str) -> str:
    match = re.search(rf"^{re.escape(selector)}\s*\{{([^}}]*)\}}", _CSS, re.MULTILINE)
    assert match, f"no rule for {selector}"
    return match.group(1)


def test_card_column_can_shrink_below_its_content() -> None:
    assert "grid-template-columns: minmax(0, 1fr)" in _rule(".bento-card")


def test_row_name_shrinks_and_count_does_not() -> None:
    name = _rule(".dns-top-name")
    assert "min-width: 0" in name and "text-overflow: ellipsis" in name
    count = _rule(".dns-top-count")
    assert "flex-shrink: 0" in count and "white-space: nowrap" in count


def test_traffic_rows_keep_the_full_name_and_country_code() -> None:
    paint = _JS[_JS.index("const list = document.getElementById('traffic-top-list')") :]
    paint = paint[: paint.index("connection_geography")]
    assert "name.title = label" in paint
    assert "'traffic-cc'" in paint
