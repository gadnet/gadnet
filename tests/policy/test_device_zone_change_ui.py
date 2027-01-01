from __future__ import annotations

from pathlib import Path

import pytest

JS = Path("router/api/static/js")


def _read(rel: Path) -> str:
    if not rel.exists():
        pytest.skip(f"{rel} missing")
    return rel.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def devices_src() -> str:
    return _read(JS / "devices.js")


def test_devices_kebab_has_change_zone_action(devices_src: str) -> None:
    assert 'data-action="change-zone"' in devices_src, "kebab must offer Change Zone"


def test_devices_change_zone_dispatched(devices_src: str) -> None:
    assert (
        "action === 'change-zone'" in devices_src
    ), "handleDeviceAction must route change-zone"
    assert "function changeZone(" in devices_src, "changeZone() handler must exist"


def test_devices_change_zone_reuses_canonical_helpers(devices_src: str) -> None:
    block = devices_src[devices_src.find("async function changeZone(") :]
    block = block[: block.find("\n    }") + 5]
    assert "_getZoneOptions()" in block
    assert "DOMBuilder.prompt(" in block
    assert "_authorizeDeviceToZone(mac" in block


@pytest.fixture(scope="module")
def ctxmenu_src() -> str:
    return _read(JS / "device-context-menu.js")


def test_map_zone_section_expanded_by_default(ctxmenu_src: str) -> None:
    assert (
        "_createSection('zone', 'Zone', this._createZoneContent(), false)"
        in ctxmenu_src
    ), "map Zone section must be expanded (discoverable) by default"


def test_map_zone_list_uses_shared_accessor(ctxmenu_src: str) -> None:
    assert (
        "ConfigOptions.getZones()" in ctxmenu_src
    ), "map must use the shared zone accessor"


def test_map_fallback_has_no_phantom_zones(ctxmenu_src: str) -> None:
    content = ctxmenu_src[ctxmenu_src.find("_createZoneContent() {") :]
    content = content[: content.find("_createConnectionsContent() {")]
    for phantom in ("'dmz'", "'quarantine'", "'infrastructure'"):
        assert phantom not in content, f"fallback still lists phantom zone {phantom}"
    for real in ("'admin'", "'trusted'", "'guest'", "'iot'", "'isolation'"):
        assert real in content, f"fallback missing real zone {real}"
