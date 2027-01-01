from __future__ import annotations

import re
from pathlib import Path

_CSS_DIR = Path(__file__).resolve().parents[2] / "router/api" / "static" / "css"
_PAGES_CSS = _CSS_DIR / "admin-pages.css"


def _strip_comments(css: str) -> str:
    return re.sub(r"/\*.*?\*/", "", css, flags=re.DOTALL)


def _phone_blocks(css: str) -> str:
    out = []
    for m in re.finditer(r"@media \(max-width: 640px\)\s*\{", css):
        depth, i = 1, m.end()
        while depth and i < len(css):
            depth += {"{": 1, "}": -1}.get(css[i], 0)
            i += 1
        out.append(css[m.end() : i - 1])
    return "\n".join(out)


def _rule(css: str, selector: str) -> str:
    m = re.search(re.escape(selector) + r"\s*\{([^}]*)\}", css)
    assert m, f"no rule for {selector}"
    return m.group(1)


def test_phone_row_wraps_content_sized_tiles() -> None:
    phone = _phone_blocks(_strip_comments(_PAGES_CSS.read_text(encoding="utf-8")))
    row = _rule(phone, ".stats-grid")
    assert "display: flex" in row and "flex-wrap: wrap" in row

    tile = _rule(phone, ".stats-grid > .stat-card")
    assert "flex: 1 1 auto" in tile
    assert "container-type: normal" in tile

    label = _rule(phone, ".stats-grid > .stat-card .stat-label")
    assert "width: min-content" in label and "min-width: 100%" in label


def test_no_page_stylesheet_redefines_the_tile_row() -> None:
    offenders = []
    for path in sorted(_CSS_DIR.glob("*.css")):
        if path == _PAGES_CSS:
            continue
        css = _strip_comments(path.read_text(encoding="utf-8"))
        for m in re.finditer(r"\.stats-grid\s*\{([^}]*)\}", css):
            if re.search(r"\b(display|grid-template-columns)\s*:", m.group(1)):
                offenders.append(path.name)
    assert (
        not offenders
    ), f"{offenders} redefine .stats-grid columns; set --stat-tile-min instead"


def test_dead_stats_container_is_gone() -> None:
    assert ".stats-container" not in _PAGES_CSS.read_text(encoding="utf-8")
