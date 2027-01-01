from __future__ import annotations

import importlib
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from _cov_wireless_helpers import FakeDb, RaisingDb

rd = importlib.import_module("api.network.wireless.router_disassoc")
ident = importlib.import_module("api.network.wireless.setup_ap_identity")
he = importlib.import_module("api.network.wireless.he_capability")
rp = importlib.import_module("api.network.wireless.radio_profile")
sanft = importlib.import_module("api.network.wireless.setup_ap_nft")
setup_ap_mod = importlib.import_module("api.network.wireless.setup_ap")


@pytest.mark.parametrize("raw, expected", [("45", 45), ("0", 1), ("bogus", 30)])
def test_disassoc_ttl_is_clamped_and_defaulted(monkeypatch, raw, expected):
    def fake_value(key, default=None, cast=None):
        if cast is not None:
            return cast(raw)
        return raw

    monkeypatch.setattr(rd, "_get_system_value", fake_value)
    assert rd._ttl_seconds() == expected


async def test_marker_roundtrip_normalises_mac(monkeypatch):
    fake = FakeDb()
    monkeypatch.setattr("api.core.database.db", fake)
    monkeypatch.setattr(rd, "_ttl_seconds", lambda: 7)
    await rd.mark_router_disassociation(" AA:BB:CC:DD:EE:FF ", reason="")
    key = "wifi:router_disassoc:aa:bb:cc:dd:ee:ff"
    assert fake.store[key] == {"reason": "router"}
    assert fake.expires[key] == 7
    assert await rd.is_router_disassociation("aa:bb:cc:dd:ee:ff") is True
    assert await rd.is_router_disassociation("11:22:33:44:55:66") is False


async def test_marker_empty_mac_and_db_errors(monkeypatch):
    monkeypatch.setattr("api.core.database.db", RaisingDb())
    await rd.mark_router_disassociation("")
    await rd.mark_router_disassociation("aa:bb:cc:dd:ee:ff")
    assert await rd.is_router_disassociation("") is False
    assert await rd.is_router_disassociation("aa:bb:cc:dd:ee:ff") is False


@pytest.mark.parametrize(
    "info, expected",
    [
        (None, None),
        (SimpleNamespace(ssid="", status=None), None),
        (SimpleNamespace(ssid="GadNet-Setup-ab", status="stopped"), None),
        (
            SimpleNamespace(ssid="GadNet-Setup-ab", status="running"),
            "GadNet-Setup-ab",
        ),
    ],
)
def test_live_setup_ssid(monkeypatch, info, expected):
    if info is not None and info.status in ("running", "stopped"):
        info.status = (
            setup_ap_mod.APStatus.RUNNING
            if info.status == "running"
            else setup_ap_mod.APStatus.STOPPED
        )
    monkeypatch.setattr(
        "api.network.setup_ap_manager", SimpleNamespace(ap_info=info), raising=False
    )
    assert ident.get_live_setup_ssid() == expected


def test_setup_ssid_label_falls_back_to_config(monkeypatch):
    monkeypatch.setattr(
        "api.network.setup_ap_manager", SimpleNamespace(ap_info=None), raising=False
    )
    monkeypatch.setattr(
        "api.core.config._get_system_value",
        lambda key, default=None: (
            "Label-From-Conf" if key == "SETUP_AP_SSID" else default
        ),
    )
    assert ident.get_setup_ssid_label() == "Label-From-Conf"


def test_ht40_direction_none_when_24ghz_partner_out_of_range():
    assert rp.ht40_direction(11) is None
    assert rp.ht40_direction(1) == "+"


def test_read_phy_name(monkeypatch, tmp_path):
    name_file = tmp_path / "name"
    name_file.write_text("phy0\n", encoding="ascii")
    monkeypatch.setattr(he, "Path", lambda p: name_file)
    assert he._read_phy_name("wlan0") == "phy0"
    monkeypatch.setattr(he, "Path", lambda p: tmp_path / "missing")
    assert he._read_phy_name("wlan0") is None


def test_scan_hostapd_detects_and_caches(monkeypatch, tmp_path):
    monkeypatch.setattr(he, "_hostapd_cache", {})
    binary = tmp_path / "hostapd"
    binary.write_bytes(b"xx he_oper_chwidth yy he_oper_centr_freq_seg0_idx")
    assert he._scan_hostapd(str(binary)) is True
    assert len(he._hostapd_cache) == 1
    assert he._scan_hostapd(str(binary)) is True
    assert he._scan_hostapd(str(tmp_path / "nope")) is False


def test_scan_hostapd_read_error(monkeypatch, tmp_path):
    monkeypatch.setattr(he, "_hostapd_cache", {})
    binary = tmp_path / "hostapd"
    binary.write_bytes(b"x")
    with patch.object(he.Path, "read_bytes", side_effect=OSError("io")):
        assert he._scan_hostapd(str(binary)) is False
    assert he._hostapd_cache == {}


async def test_detect_he_rejects_bad_phy(monkeypatch):
    monkeypatch.setattr(he, "_read_phy_name", lambda iface: "bad phy!")
    cap = await he.detect_he_capability("wlan0")
    assert cap.available is False
    assert "no wireless phy" in cap.reason


async def test_detect_he_iw_exception_and_nonzero(monkeypatch):
    monkeypatch.setattr(he, "_phy_cache", {})
    monkeypatch.setattr(he, "_read_phy_name", lambda iface: "phy7")
    with patch(
        "api.infrastructure.system.subprocess_manager.run_command_with_timeout",
        AsyncMock(side_effect=OSError("no iw")),
    ):
        cap = await he.detect_he_capability("wlan0")
    assert cap.reason == "iw phy info failed"
    with patch(
        "api.infrastructure.system.subprocess_manager.run_command_with_timeout",
        AsyncMock(return_value=(1, b"", b"denied")),
    ):
        cap = await he.detect_he_capability("wlan0")
    assert cap.reason == "iw phy info failed"
    assert he._phy_cache == {}


def test_lan_rules_rejects_bad_protocol():
    with pytest.raises(ValueError, match="invalid protocol"):
        sanft.lan_rules("br-lan", "192.0.2.1", [("80", "icmp")])


def test_part_script_rejects_unknown_part():
    with pytest.raises(ValueError, match="unknown Setup AP part"):
        sanft._part_script("nope", {})


async def test_clear_part_applies_flush_transaction():
    part = sanft.PARTS[0]
    applied = AsyncMock()
    with patch.object(sanft.nft, "apply", applied):
        await sanft.clear_part(part)
    script = applied.await_args.args[0].render()
    for hook in sanft.part_hooks(part):
        assert sanft.sub_chain(hook, part) in script
