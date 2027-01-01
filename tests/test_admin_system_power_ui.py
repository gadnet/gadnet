from __future__ import annotations

import json
from pathlib import Path

_REPO = Path(__file__).resolve().parents[1]
_TEMPLATE = _REPO / "router/api" / "templates" / "admin_settings.html"
_JS = _REPO / "router/api" / "static" / "js" / "admin-settings-page.js"
_SW = _REPO / "router/api" / "static" / "sw.js"
_EN = _REPO / "router/api" / "static" / "data" / "i18n" / "en" / "messages.json"
_PL = _REPO / "router/api" / "static" / "data" / "i18n" / "pl" / "messages.json"

_REQUIRED_IDS = (
    "settings-system-power",
    "system-power-reboot",
    "system-power-shutdown",
    "system-power-dialog",
    "system-power-dialog-title",
    "system-power-dialog-message",
    "system-power-cancel",
    "system-power-confirm",
    "system-power-overlay",
    "system-power-overlay-title",
    "system-power-overlay-message",
    "system-power-spinner",
    "system-power-countdown",
    "system-power-fallback",
)

_JS_I18N_KEYS = (
    "settings.power.confirmRestartTitle",
    "settings.power.confirmRestartMsg",
    "settings.power.confirmRestartBtn",
    "settings.power.confirmShutdownTitle",
    "settings.power.confirmShutdownMsg",
    "settings.power.confirmShutdownBtn",
    "settings.power.restartingTitle",
    "settings.power.poweredOffTitle",
    "settings.power.poweredOffMsg",
    "settings.power.savedDegradedTitle",
    "settings.power.savedDegradedMsg",
    "settings.rebooting",
    "settings.shuttingDown",
)


def _template() -> str:
    return _TEMPLATE.read_text(encoding="utf-8")


def _js() -> str:
    return _JS.read_text(encoding="utf-8")


class TestStaticCardPresent:
    def test_card_is_server_rendered_static(self):
        html = _template()
        assert 'id="settings-system-power"' in html, (
            "System Power card must be a static element in the template, not "
            "rendered only by JS (so it survives a settings-catalog failure)"
        )
        for el_id in _REQUIRED_IDS:
            assert f'id="{el_id}"' in html, f"template missing #{el_id}"

    def test_card_is_above_the_catalog_host(self):
        html = _template()
        assert html.index('id="settings-system-power"') < html.index(
            'id="settings-sections-host"'
        ), "power card must sit above the settings catalog host (prominent, top)"

    def test_uses_jinja_i18n_and_png_icons_not_emoji(self):
        html = _template()
        assert "{{ _('System Power') }}" in html
        assert "/static/images/icons/24/power.png" in html
        block = html[html.index('id="settings-system-power"') :]
        assert not any(
            ord(ch) > 0x2700 for ch in block[:2000]
        ), "no emoji in the System Power markup — use PNG icons"


class TestJsDecoupled:
    def test_dynamic_renderer_removed(self):
        js = _js()
        assert (
            "renderSystemPowerSection" not in js
        ), "the dynamic power renderer must be gone — the card is static now"

    def test_wired_independently_of_catalog(self):
        js = _js()
        assert "function wireSystemPower" in js
        init_at = js.index("async function init(ctx)")
        wire_call_at = js.index("wireSystemPower();", init_at)
        host_gate_at = js.index("if (!host) return;", init_at)
        assert wire_call_at < host_gate_at, (
            "wireSystemPower() must run before the `if (!host) return` gate so "
            "the controls work even without the catalog host"
        )

    def test_idempotency_is_per_element_not_module_flag(self):
        js = _js()
        assert (
            "dataset.powerWired" in js
        ), "idempotency guard must be a per-element dataset flag (SPA-safe)"

    def test_posts_to_existing_backend_endpoint(self):
        js = _js()
        assert "/admin/api/system/control" in js


class TestPowerMaintenanceWiring:

    def test_frontend_enters_maintenance_on_action(self):
        js = _js()
        assert "function setPowerMaintenance" in js
        assert "'POWER_MAINTENANCE'" in js or '"POWER_MAINTENANCE"' in js
        assert "setPowerMaintenance(true)" in js

    def test_poll_bypasses_cache_and_rejects_sw_served(self):
        js = _js()
        assert "cache: 'no-store'" in js
        assert "X-Served-By" in js
        assert "setPowerMaintenance(false)" in js

    def test_sw_has_power_maintenance_mode(self):
        sw = _SW.read_text(encoding="utf-8")
        assert "_powerMaintenance" in sw
        assert "POWER_MAINTENANCE" in sw
        assert "_powerMaintenance = false" in sw


class TestI18nCoverage:
    def test_js_keys_present_in_both_catalogs(self):
        en = json.loads(_EN.read_text(encoding="utf-8"))
        pl = json.loads(_PL.read_text(encoding="utf-8"))
        for key in _JS_I18N_KEYS:
            assert key in en, f"en/messages.json missing {key}"
            assert key in pl, f"pl/messages.json missing {key}"
            assert (
                pl[key] and pl[key] != en[key]
            ), f"{key} should have a distinct Polish translation"


class TestDegradedPersistWarning:

    def test_overlay_takes_degraded_flag(self):
        js = _js()
        assert "function showPoweredOffOverlay(degraded" in js, (
            "showPoweredOffOverlay must accept a degraded flag so it can branch "
            "to the warning variant"
        )
        assert "settings.power.savedDegradedTitle" in js
        assert "settings.power.savedDegradedMsg" in js

    def test_saving_poll_latches_degraded_state(self):
        js = _js()
        assert "persist_degraded" in js
        assert "sawDegraded" in js
        assert "showPoweredOffOverlay(sawDegraded" in js

    def test_degraded_reveals_reload_fallback(self):
        js = _js()
        deg_at = js.index("settings.power.savedDegradedTitle")
        clean_at = js.index("settings.power.savedTitle")
        assert (
            "fallback.classList.remove('hidden')" in js[deg_at:clean_at]
        ), "degraded shutdown view must reveal #system-power-fallback"
