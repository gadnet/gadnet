from __future__ import annotations

from pathlib import Path

import pytest


@pytest.fixture(scope="module")
def page_source() -> str:
    src = Path("router/api/static/js/push-protection.js")
    if not src.exists():
        pytest.skip("push-protection.js missing")
    return src.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def router_source() -> str:
    src = Path("router/api/static/js/admin-router.js")
    if not src.exists():
        pytest.skip("admin-router.js missing")
    return src.read_text(encoding="utf-8")


def test_registers_via_page_bootstrap(page_source: str) -> None:
    assert "registerPageBootstrap" in page_source
    assert "'push-protection'" in page_source or '"push-protection"' in page_source


def test_no_top_level_domcontentloaded(page_source: str) -> None:
    occurrences = page_source.count(
        'addEventListener("DOMContentLoaded"'
    ) + page_source.count("addEventListener('DOMContentLoaded'")
    assert occurrences <= 1, "unexpected DOMContentLoaded listener(s)"
    if occurrences == 1:
        assert 'readyState === "loading"' in page_source


def test_route_registered_in_router(router_source: str) -> None:
    assert "'/admin/push-protection': 'push-protection'" in router_source


def test_template_defers_the_page_script() -> None:
    src = Path("router/api/templates/push_protection.html")
    if not src.exists():
        pytest.skip("push_protection.html missing")
    assert 'defer src="/static/js/push-protection.js' in src.read_text(encoding="utf-8")
