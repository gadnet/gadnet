from __future__ import annotations

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
DENSITY_JS = ROOT / "router/api" / "static" / "js" / "density-manager.js"
INIT_JS = ROOT / "router/api" / "static" / "js" / "admin-dashboard-init.js"
BASE_HTML = ROOT / "router/api" / "templates" / "base.html"
CSS = ROOT / "router/api" / "static" / "css" / "admin-pages.css"


@pytest.fixture(scope="module")
def density_js() -> str:
    return DENSITY_JS.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def init_js() -> str:
    return INIT_JS.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def base_html() -> str:
    return BASE_HTML.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def css_src() -> str:
    return CSS.read_text(encoding="utf-8")


def test_dashboard_does_not_run_its_own_density_system(init_js: str) -> None:
    assert "applyDensity" not in init_js
    assert "DENSITY_STORAGE_KEY" not in init_js
    assert "window.DensityManager.set(" in init_js


def test_legacy_dashboard_key_is_only_referenced_for_migration(
    init_js: str, density_js: str
) -> None:
    assert "gadnet:dashboard:density" not in init_js
    assert density_js.count("LEGACY_DASHBOARD_KEY") >= 1
    assert "migrateLegacyKey" in density_js


def test_density_attribute_is_always_written(density_js: str) -> None:
    assert "removeAttribute(ATTR)" not in density_js
    assert "document.documentElement.setAttribute(ATTR, value);" in density_js


def test_pre_paint_bootstrap_accepts_every_value(base_html: str) -> None:
    assert "d === 'comfortable' || d === 'compact' || d === 'dense'" in base_html


def test_bento_padding_scale_covers_every_density(css_src: str) -> None:
    assert ':root[data-density="compact"]' in css_src
    assert ':root[data-density="dense"]' in css_src


def test_masonry_reflows_on_density_change(init_js: str) -> None:
    dashboard_js = (
        ROOT / "router/api" / "static" / "js" / "admin-dashboard.js"
    ).read_text(encoding="utf-8")
    assert "densitychange" in dashboard_js
    assert "this._onDensityChange" in dashboard_js
    assert "removeEventListener('densitychange'" in dashboard_js
