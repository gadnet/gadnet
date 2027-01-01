from __future__ import annotations

import re
from pathlib import Path

import pytest

HEADER = Path("router/api/templates/partials/admin_header.html")
JS = Path("router/api/static/js/dns-filter-categories.js")
DNS_TPL = Path("router/api/templates/dns_filter.html")


def _read(path: Path) -> str:
    if not path.exists():
        pytest.skip(f"{path} missing")
    return path.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def sidebar() -> str:
    return _read(HEADER)


def _sidebar_targets(src: str) -> set[str]:
    return {
        href
        for href, rest in re.findall(
            r'<a href="(/admin[^"]*)" class="sidebar-link([^>]*)>', src
        )
        if "data-router-skip" not in rest
    }


@pytest.mark.parametrize("route", ["/admin/sni-mode", "/admin/session-policies"])
def test_page_has_a_sidebar_entry(sidebar: str, route: str) -> None:
    assert route in _sidebar_targets(sidebar)


def test_every_spa_route_is_reachable_from_the_sidebar(sidebar: str) -> None:
    router = Path("router/api/static/js/admin-router.js").read_text(encoding="utf-8")
    block = router[router.index("ROUTE_PAGE_MAP = {") : router.index("};")]
    mapped = set(re.findall(r"'(/admin[^']*)'\s*:", block))

    mapped.discard("/admin/")

    unreachable = mapped - _sidebar_targets(sidebar)
    assert not unreachable, f"SPA pages with no sidebar entry: {sorted(unreachable)}"


def test_every_sidebar_page_is_in_the_spa_route_map(sidebar: str) -> None:
    router = Path("router/api/static/js/admin-router.js").read_text(encoding="utf-8")
    block = router[router.index("ROUTE_PAGE_MAP = {") : router.index("};")]
    mapped = set(re.findall(r"'(/admin[^']*)'\s*:", block))

    unmapped = _sidebar_targets(sidebar) - mapped
    assert (
        not unmapped
    ), f"Sidebar pages the SPA router cannot highlight: {sorted(unmapped)}"


def test_sidebar_highlight_matches_the_page_key(sidebar: str) -> None:
    for route, key in re.findall(
        r'<a href="(/admin[^"]*)" class="sidebar-link \{% if current_page == \'([a-z-]+)\'',
        sidebar,
    ):
        expected = route.rsplit("/", 1)[-1] or "dashboard"
        if route == "/admin":
            expected = "dashboard"
        if route == "/admin/active-sessions":
            expected = "sessions"
        assert key == expected, f"{route} highlights on '{key}', expected '{expected}'"


def test_family_safe_calls_the_bundled_preset() -> None:
    src = _read(JS)
    assert "policies/from-kids-preset" in src
    assert "_useKidsPreset" in src


def test_the_weaker_client_side_child_safe_is_gone() -> None:
    src = _read(JS)
    assert "'child-safe': {" not in src
    assert "Child Safe Policy" not in src


def test_missing_recommendations_are_surfaced() -> None:
    src = _read(JS)
    assert "missing_recommendations" in src
    start = src.index("async _useKidsPreset(")
    block = src[start : src.index("_useTemplate(templateName)", start)]
    assert "Toast.warning" in block


def test_the_card_says_what_the_button_does() -> None:
    src = _read(DNS_TPL)
    card = src[src.index('data-template="child-safe"') :][:900]
    assert "Create policy" in card
    assert "Use Template" not in card


def test_other_templates_create_from_backend_templates() -> None:
    src = _read(JS)
    assert "'security': 'template_security_only'" in src
    assert "'productivity': 'template_productivity'" in src
    assert "/policies/from-template" in src
    assert "rules: { malware: 'block'" not in src
    assert "rules: { social: 'block'" not in src
