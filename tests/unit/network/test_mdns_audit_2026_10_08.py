from __future__ import annotations

import re
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.core import config as cfg
from api.network.smart_home.mdns_reflector import (
    MDNSReflectorConfigManager,
    reflect_filters,
)
from api.network.smart_home.participants import is_mdns_participant
from api.network.zones.models import NetworkZone, ZoneStatus, ZoneType
from api.network.zones.services.firewall_service import (
    flat_multicast_dropped,
)

REPO = Path(__file__).resolve().parents[3]
INITD = REPO / "router" / "system" / "init.d"


def _dev(mac, zone_id, **flags):
    base = {
        "device_mac": mac,
        "zone_id": zone_id,
        "is_active": True,
        "cast_receiver": False,
        "cast_discoverer": False,
        "printer_target": False,
        "printer_consumer": False,
    }
    base.update(flags)
    return SimpleNamespace(**base)


def _manager(bridges=("br-trusted", "br-iot")):
    zones = {b.split("-", 1)[1]: MagicMock(bridge_name=b) for b in bridges}
    return MDNSReflectorConfigManager(device_service=MagicMock(), zones_dict=zones)


@pytest.mark.parametrize("admin", [True, False])
def test_every_rendered_config_turns_dbus_off(admin):
    mgr = _manager()
    devices = [_dev("aa:bb:cc:dd:ee:01", "iot", cast_receiver=True)]
    text = mgr.generate_avahi_daemon_config(devices=devices, admin_configured=admin)
    server = text.split("[server]", 1)[1].split("[", 1)[0]
    assert "enable-dbus=no" in server.splitlines()


def _full_config(monkeypatch, value):
    if value is None:
        monkeypatch.delitem(cfg.SYSTEM_CONFIG, "AVAHI_REFLECT_FILTERS", raising=False)
    else:
        monkeypatch.setitem(cfg.SYSTEM_CONFIG, "AVAHI_REFLECT_FILTERS", value)
    devices = [
        _dev("aa:bb:cc:dd:ee:01", "iot", cast_receiver=True),
        _dev("aa:bb:cc:dd:ee:02", "trusted", cast_discoverer=True),
    ]
    return _manager().generate_avahi_daemon_config(
        devices=devices, admin_configured=True
    )


def test_reflect_filters_rendered_in_reflector_group(monkeypatch):
    text = _full_config(monkeypatch, "_googlecast._tcp, _airplay._tcp")
    reflector = text.split("[reflector]", 1)[1]
    assert "reflect-filters=_googlecast._tcp,_airplay._tcp" in reflector.splitlines()


def test_empty_reflect_filters_reflects_every_type(monkeypatch):
    assert "reflect-filters" not in _full_config(monkeypatch, "")


def test_invalid_filter_entries_are_dropped(monkeypatch):
    monkeypatch.setitem(
        cfg.SYSTEM_CONFIG,
        "AVAHI_REFLECT_FILTERS",
        "_tcp,_ipp._tcp.local,_ipp._tcp,_ipp._tcp,x=y",
    )
    assert reflect_filters() == ["_ipp._tcp"]


def _avahi_start_body() -> str:
    text = (INITD / "avahi-daemon").read_text(encoding="utf-8")
    return re.search(r"^start\(\) \{\n(.*?)^\}", text, re.DOTALL | re.MULTILINE).group(
        1
    )


def test_avahi_start_lets_avahi_write_its_own_pid_file():
    code = "\n".join(
        ln for ln in _avahi_start_body().splitlines() if not ln.lstrip().startswith("#")
    )
    ssd = code[code.index("start-stop-daemon") :].replace("\\\n", " ")
    ssd = ssd.split("\n", 1)[0]
    assert "--make-pidfile" not in ssd and "--background" not in ssd
    assert re.search(r"-- -D\b", ssd), ssd


@pytest.mark.parametrize(
    "dev,expected",
    [
        (_dev("m", "iot", cast_receiver=True), True),
        (_dev("m", "trusted", printer_consumer=True), True),
        (_dev("m", "iot", printer_target=True), True),
        (_dev("m", "trusted"), False),
        (_dev("m", "isolation", cast_receiver=True), False),
        (_dev("m", "iot", cast_receiver=True, is_active=False), False),
    ],
)
def test_participant_predicate(dev, expected):
    assert is_mdns_participant(dev) is expected


@pytest.mark.asyncio
async def test_reapply_with_reflector_off_converges_firewall_on_nothing():
    from api.network.smart_home import capabilities

    device_service = MagicMock()
    device_service.get_zone_devices = AsyncMock(
        return_value=[_dev("aa:bb:cc:dd:ee:01", "iot", cast_receiver=True)]
    )
    firewall = MagicMock()
    firewall.apply_smart_home_firewall_rules = AsyncMock(return_value=(True, "ok"))
    with (
        patch.object(capabilities, "is_admin_configured", AsyncMock(return_value=True)),
        patch("api.core.config._resolve_mdns_reflector_enabled", return_value=False),
        patch.object(
            MDNSReflectorConfigManager,
            "apply_configuration",
            AsyncMock(return_value=(True, "applied")),
        ),
        patch.object(capabilities.audit_logger, "log_event", AsyncMock()),
    ):
        ok, _ = await capabilities.reapply_smart_home_artefacts(
            device_service=device_service,
            firewall_service=firewall,
            zones_dict={"iot": MagicMock(bridge_name="br-iot")},
            reason="test",
        )
    assert ok
    firewall.apply_smart_home_firewall_rules.assert_awaited_once_with(devices=[])


def _zone(zid: str, **kw) -> NetworkZone:
    fields = {
        "zone_id": zid,
        "zone_name": zid.title(),
        "zone_type": (
            ZoneType(zid) if zid in {t.value for t in ZoneType} else ZoneType.GUEST
        ),
        "vlan_id": 10,
        "subnet": "192.168.1.0/24",
        "interface_name": "br-lan",
        "bridge_name": "br-lan",
        "status": ZoneStatus.ACTIVE,
        "created_at": datetime.now(UTC),
        "last_modified": datetime.now(UTC),
    }
    fields.update(kw)
    return NetworkZone(**fields)


def test_flat_multicast_knob(monkeypatch):
    guest, trusted = _zone("guest"), _zone("trusted")
    monkeypatch.delitem(cfg.SYSTEM_CONFIG, "FLAT_MULTICAST_DROP_ZONES", raising=False)
    assert flat_multicast_dropped(guest, True)
    assert not flat_multicast_dropped(trusted, True)
    assert not flat_multicast_dropped(guest, False)
    monkeypatch.setitem(cfg.SYSTEM_CONFIG, "FLAT_MULTICAST_DROP_ZONES", "")
    assert not flat_multicast_dropped(guest, True)


def test_nft_guest_zone_drops_multicast_before_its_internet_accept():
    from api.network.zones.services import firewall_nft as nftz

    guest = _zone(
        "guest", flat_mode_ip_start="192.168.1.100", flat_mode_ip_end="192.168.1.149"
    )
    common = {
        "flat_mode": True,
        "router_ip": "192.168.1.1",
        "router_ll": None,
        "dot_reject": False,
        "doh_reject": False,
        "private_nets": ("192.168.0.0/16",),
        "multicast_net": "224.0.0.0/4",
    }
    rules = nftz.zone_forward_rules(
        guest, {"guest": guest}, drop_multicast=True, **common
    )
    drop = "ip saddr 192.168.1.100-192.168.1.149 ip daddr 224.0.0.0/4 counter drop"
    accept = "ip saddr 192.168.1.100-192.168.1.149 counter accept"
    assert rules.index(drop) < rules.index(accept)
    plain = nftz.zone_forward_rules(
        guest, {"guest": guest}, drop_multicast=False, **common
    )
    assert drop not in plain
