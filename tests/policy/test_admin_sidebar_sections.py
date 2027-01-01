from __future__ import annotations

import re
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]
_HEADER = _ROOT / "router/api" / "templates" / "partials" / "admin_header.html"
_TEMPLATES = _ROOT / "router/api" / "templates"


def _sections() -> dict[str, list[str]]:
    html = _HEADER.read_text(encoding="utf-8")
    nav = html[html.index('<nav class="sidebar-nav">') : html.index("</nav>")]
    out: dict[str, list[str]] = {}
    for block in re.findall(r"<section .*?</section>", nav, re.DOTALL):
        sid = re.search(r'id="sidebar-section-([a-z-]+)"', block).group(1)
        out[sid] = re.findall(r'<a href="(/admin[^"]*)"', block)
    return out


def test_sections_are_themed() -> None:
    assert list(_sections()) == [
        "overview",
        "network",
        "protection",
        "monitoring",
        "people",
        "system",
    ]


def test_no_section_is_a_lone_link_or_a_catch_all() -> None:
    for sid, links in _sections().items():
        assert 2 <= len(links) <= 8, (sid, links)


def test_each_page_is_linked_once() -> None:
    links = [h for hs in _sections().values() for h in hs]
    assert len(links) == len(set(links))


def test_pages_sit_in_their_theme() -> None:
    s = _sections()
    assert "/admin/ai-access" in s["protection"]
    assert "/admin/dns-filter" in s["protection"]
    assert "/admin/anomaly" in s["monitoring"]
    assert "/admin/audit-logs" in s["monitoring"]
    assert "/admin/traffic-destinations" in s["monitoring"]
    assert "/admin/users" in s["people"]
    assert "/admin/push-protection" in s["people"]
    assert "/admin/certificates" in s["system"]


def test_sni_page_highlights_its_own_link() -> None:
    src = (_TEMPLATES / "sni_mode.html").read_text(encoding="utf-8")
    assert "{% set current_page = 'sni-mode' %}" in src
