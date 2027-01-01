from pathlib import Path

import pytest

_REMOVED_KEYS = ("homekit", "google_home", "alexa")
_REMOVED_CATEGORY = "smart_home"
_JS_PATH = (
    Path(__file__).resolve().parent.parent
    / "router"
    / "api"
    / "static"
    / "js"
    / "connection-builder.js"
)


@pytest.fixture(scope="module")
def connection_builder_source() -> str:
    return _JS_PATH.read_text(encoding="utf-8")


@pytest.mark.parametrize("key", _REMOVED_KEYS)
def test_smart_home_preset_absent(connection_builder_source: str, key: str) -> None:
    assert key not in connection_builder_source, (
        f"Smart-home preset '{key}' must not reappear in connection-builder.js — "
        f"mDNS discovery is multicast; this preset emits unicast iptables rules "
        f"that silently no-op (SHD-MED-01)."
    )


def test_smart_home_category_absent(connection_builder_source: str) -> None:
    assert _REMOVED_CATEGORY not in connection_builder_source, (
        "serviceCategories must not declare a 'smart_home' bucket — the three "
        "presets it grouped were removed (SHD-MED-01)."
    )


def test_smart_home_link_present_in_template() -> None:
    template_path = (
        Path(__file__).resolve().parent.parent
        / "router"
        / "api"
        / "templates"
        / "connection_rules.html"
    )
    body = template_path.read_text(encoding="utf-8")
    assert "/admin/smart-home" in body, (
        "connection_rules.html must surface the Smart-Home Discovery deep-link "
        "banner so operators are not stranded after the preset removal "
        "(SHD-MED-01)."
    )
