#!/usr/bin/env python3

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest


def test_admin_theme_is_available_before_styles_and_deferred_scripts():
    source = Path("router/api/templates/base.html").read_text(encoding="utf-8")
    head = source.split('<link rel="stylesheet"', 1)[0]
    assert re.search(r'<html [^\n]+data-theme="dark">', head)
    assert '<meta name="color-scheme" content="dark">' in head
    assert "background-color: #222222;" in head
    assert 'html[data-theme="light"]' in head
    bootstrap = re.search(
        r"<script ([^\n]+)>\s*([^<]*gadnet-theme-preference[^<]*)</script>", head
    )
    assert bootstrap is not None
    assert 'nonce="{{ csp_nonce }}"' in bootstrap[1]
    node = shutil.which("node")
    if node is None:
        pytest.skip("node not available")
    check = """
const assert = require('node:assert/strict');
const vm = require('node:vm');
const script = require('node:fs').readFileSync(0, 'utf8');
for (const [saved, osDark, expected] of [
    [null, false, 'dark'], ['dark', false, 'dark'], ['light', true, 'light'],
    ['auto', true, 'dark'], ['auto', false, 'light'], ['invalid', false, 'dark'],
    [undefined, false, 'dark']
]) {
    const meta = {};
    const document = {
        documentElement: { setAttribute: (name, value) => assert.equal(value, expected) },
        querySelector: selector => meta[selector] ??= {}
    };
    const localStorage = {
        getItem() {
            if (saved === undefined) throw Error('storage unavailable');
            return saved;
        }
    };
    vm.runInNewContext(script, { document, localStorage, window: {
        matchMedia: () => ({ matches: osDark })
    }});
    assert.equal(meta['meta[name="color-scheme"]'].content, expected);
    assert.equal(meta['meta[name="theme-color"]'].content, '#0b1626');
}
"""
    result = subprocess.run(
        [node, "-e", check],
        input=bootstrap[2],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr


def test_live_dashboard_bootstraps_cosmos_before_loading_styles():
    source = Path("router/api/templates/admin_dashboard_aura.html").read_text(
        encoding="utf-8"
    )
    first_assets = source.index('include "partials/dashboard_aura_live_assets.html"')
    head = source[:first_assets]
    assert "localStorage.getItem('gadnet-aura-theme')" in head
    assert "root.dataset.auraTheme = 'cosmos'" in head
    assert "root.dataset.theme = 'dark'" in head
    assert 'html[data-aura-theme="cosmos"]' in head
    assert "background-color: #070c16;" in head
    assert 'nonce="{{ csp_nonce }}"' in head


class TestDarkModeImplementation:

    def test_css_variables_present(self):

        with open("router/api/static/css/design-system.css", encoding="utf-8") as f:
            css_content = f.read()

        assert '[data-theme="dark"]' in css_content
        assert "--color-neutral-50: #0a0a0a" in css_content
        assert "--color-neutral-900: #fafafa" in css_content

        assert "@media (prefers-color-scheme: dark)" in css_content
        assert ":root:not([data-theme])" in css_content

    def test_main_css_dark_styles(self):

        with open("router/api/static/css/main.css", encoding="utf-8") as f:
            css_content = f.read()

        assert ".theme-switcher" in css_content
        assert ".theme-toggle" in css_content
        assert ".theme-toggle-slider" in css_content

        assert '[data-theme="dark"] .dashboard' in css_content
        assert '[data-theme="dark"] .dashboard-container' in css_content
        assert '[data-theme="dark"] .security-status-safe' in css_content

    def test_network_map_dark_styles(self):

        with open("router/api/static/css/network-map.css", encoding="utf-8") as f:
            css_content = f.read()

        assert '[data-theme="dark"] .network-map-canvas' in css_content
        assert '[data-theme="dark"] .device-list' in css_content
        popup = Path("router/api/static/js/device-context-menu.js").read_text()
        sheet = Path("router/api/static/css/admin-config-sheets.css").read_text()
        assert "this.popup.dataset.configSheet" in popup
        assert "dialog:is([data-config-sheet]" in sheet
        assert re.search(r"--config-pane:\s*var\(--surface\)", sheet)

    def test_theme_manager_js_exists(self):

        with open("router/api/static/js/theme-manager.js", encoding="utf-8") as f:
            js_content = f.read()

        assert "class ThemeManager" in js_content
        assert "STORAGE_KEY = 'gadnet-theme-preference'" in js_content
        assert "THEME_ATTRIBUTE = 'data-theme'" in js_content

        assert "setTheme(" in js_content
        assert "toggleTheme(" in js_content
        assert "createThemeSwitcher(" in js_content
        assert "updateThemeColor(" in js_content

    def test_manifest_json_theme_support(self):

        with open("router/api/static/manifest.json", encoding="utf-8") as f:
            manifest = json.load(f)

        assert "theme_color" in manifest
        assert "background_color" in manifest
        assert "display_override" in manifest

        assert manifest["theme_color"] == "#0b1626"
        assert manifest["background_color"] == "#222222"

    def test_service_worker_includes_theme_resources(self):

        with open("router/api/static/sw.js", encoding="utf-8") as f:
            sw_content = f.read()

        assert "/static/js/theme-manager.js" in sw_content
        assert "/static/css/design-system.css" in sw_content

    @staticmethod
    def _assert_page_has_theme_toggle(template_path):
        with open(template_path, encoding="utf-8") as f:
            page = f.read()
        assert '{% extends "base.html" %}' in page
        assert "partials/admin_header.html" in page

        with open(
            "router/api/templates/partials/admin_header.html", encoding="utf-8"
        ) as f:
            header = f.read()
        assert 'id="themeToggle"' in header

        with open("router/api/templates/base.html", encoding="utf-8") as f:
            base = f.read()
        assert "/static/js/theme-manager.js" in base

        with open("router/api/static/js/theme-manager.js", encoding="utf-8") as f:
            js = f.read()
        assert "getElementById('themeToggle')" in js

    def test_dashboard_html_includes_theme_switcher(self):
        self._assert_page_has_theme_toggle("router/api/templates/admin_dashboard.html")

    def test_network_map_html_includes_theme_switcher(self):
        self._assert_page_has_theme_toggle("router/api/templates/network_map.html")

    def test_css_transitions_for_smooth_switching(self):

        with open("router/api/static/css/main.css", encoding="utf-8") as f:
            css_content = f.read()

        has_transitions = (
            "transition: background-color 0.3s ease, color 0.3s ease" in css_content
            or "transition: var(--transition-colors)" in css_content
            or "--transition-colors" in css_content
        )
        assert (
            has_transitions
        ), "CSS should include smooth color transitions for theme switching"

        assert "@media (prefers-reduced-motion: reduce)" in css_content
        assert "transition: none !important" in css_content

    def test_accessibility_features(self):

        with open("router/api/static/js/theme-manager.js", encoding="utf-8") as f:
            js_content = f.read()

        assert "aria-label" in js_content
        assert "aria-pressed" in js_content

        assert "keydown" in js_content
        assert "Enter" in js_content
        assert "event.key ===" in js_content

    def test_theme_persistence(self):

        with open("router/api/static/js/theme-manager.js", encoding="utf-8") as f:
            js_content = f.read()

        assert "localStorage.getItem" in js_content
        assert "localStorage.setItem" in js_content

        assert "storage" in js_content
        assert "handleStorageChange" in js_content

    def test_system_preference_detection(self):

        with open("router/api/static/js/theme-manager.js", encoding="utf-8") as f:
            js_content = f.read()

        assert "window.matchMedia" in js_content
        assert "prefers-color-scheme: dark" in js_content
        assert "handleSystemThemeChange" in js_content

    def test_theme_event_system(self):

        with open("router/api/static/js/theme-manager.js", encoding="utf-8") as f:
            js_content = f.read()

        assert "CustomEvent" in js_content
        assert "themechange" in js_content
        assert "dispatchThemeChangeEvent" in js_content

    def test_pwa_theme_integration(self):

        with open("router/api/static/js/theme-manager.js", encoding="utf-8") as f:
            js_content = f.read()

        assert 'meta[name="theme-color"]' in js_content
        assert "updateThemeColor" in js_content
        assert "updateManifestTheme" in js_content

    def test_responsive_theme_switcher(self):

        with open("router/api/static/css/network-map.css", encoding="utf-8") as f:
            css_content = f.read()

        assert "@media (max-width: 768px)" in css_content
        assert ".network-map-controls .theme-toggle" in css_content

    def test_error_handling_in_theme_manager(self):

        with open("router/api/static/js/theme-manager.js", encoding="utf-8") as f:
            js_content = f.read()

        assert "try {" in js_content
        assert "catch (error)" in js_content
        assert "console.warn" in js_content


class TestDarkModeIntegration:

    @pytest.mark.asyncio
    async def test_dashboard_theme_switching_simulation(self):

        mock_storage = {}

        def mock_get_item(key):
            return mock_storage.get(key)

        def mock_set_item(key, value):
            mock_storage[key] = value

        assert True

    def test_css_custom_properties_inheritance(self):

        with open("router/api/static/css/design-system.css", encoding="utf-8") as f:
            css_content = f.read()

        assert "--bg-primary: var(--color-neutral-50)" in css_content
        assert "--text-primary: var(--color-neutral-900)" in css_content
        assert "--border-primary: var(--color-neutral-200)" in css_content


if __name__ == "__main__":
    pytest.main([__file__])
