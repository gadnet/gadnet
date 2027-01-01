from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from api.network.smart_home.mdns_reflector import MDNSReflectorConfigManager
from api.network.zones.models import DeviceZoneAssignment


def _zone(zone_id: str, bridge_name: str) -> MagicMock:
    z = MagicMock()
    z.zone_id = zone_id
    z.bridge_name = bridge_name
    return z


def _assignment(
    mac: str,
    zone_id: str,
    *,
    receiver: bool = False,
    discoverer: bool = False,
    active: bool = True,
) -> DeviceZoneAssignment:
    return DeviceZoneAssignment(
        assignment_id=f"a-{mac.replace(':', '')}",
        device_mac=mac,
        device_name=f"dev-{mac}",
        zone_id=zone_id,
        assigned_by="test",
        assigned_at=datetime.now(UTC),
        is_active=active,
        cast_receiver=receiver,
        cast_discoverer=discoverer,
    )


@pytest.fixture
def manager() -> MDNSReflectorConfigManager:
    zones_dict = {
        "trusted": _zone("trusted", "br-trusted"),
        "iot": _zone("iot", "br-iot"),
        "guest": _zone("guest", "br-guest"),
    }
    return MDNSReflectorConfigManager(
        device_service=MagicMock(),
        zones_dict=zones_dict,
    )


def test_empty_device_list_yields_disabled_stub(manager):
    text = manager.generate_avahi_daemon_config(
        devices=[],
        admin_configured=True,
    )
    assert "GADNET mDNS reflector - disabled" in text
    assert "enable-reflector=no" in text
    assert "allow-interfaces=br-guest,br-iot,br-trusted" in text
    assert "disable-publishing=yes" in text


def test_no_rendered_config_emits_a_log_level_key(manager):
    enabled = manager.generate_avahi_daemon_config(
        devices=[_assignment("AA:BB:CC:DD:EE:01", "iot", receiver=True)],
        admin_configured=True,
    )
    stub = manager.generate_avahi_daemon_config(devices=[], admin_configured=True)
    assert "log-level" not in enabled
    assert "log-level" not in stub


def test_every_emitted_key_is_a_real_avahi_key(manager):
    known = {
        "host-name",
        "host-name-from-machine-id",
        "domain-name",
        "browse-domains",
        "use-ipv4",
        "use-ipv6",
        "allow-interfaces",
        "deny-interfaces",
        "check-response-ttl",
        "use-iff-running",
        "enable-dbus",
        "disallow-other-stacks",
        "allow-point-to-point",
        "cache-entries-max",
        "clients-max",
        "objects-per-client-max",
        "entries-per-entry-group-max",
        "ratelimit-interval-usec",
        "ratelimit-burst",
        "disable-publishing",
        "disable-user-service-publishing",
        "add-service-cookie",
        "publish-addresses",
        "publish-hinfo",
        "publish-workstation",
        "publish-domain",
        "publish-dns-servers",
        "publish-resolv-conf-dns-servers",
        "publish-aaaa-on-ipv4",
        "publish-a-on-ipv6",
        "enable-reflector",
        "reflect-ipv",
        "reflect-filters",
    }
    for text in (
        manager.generate_avahi_daemon_config(
            devices=[_assignment("AA:BB:CC:DD:EE:01", "iot", receiver=True)],
            admin_configured=True,
        ),
        manager.generate_avahi_daemon_config(devices=[], admin_configured=True),
        manager.generate_avahi_daemon_config(devices=[], admin_configured=False),
    ):
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#") or line.startswith("["):
                continue
            assert "=" in line, line
            key = line.split("=", 1)[0]
            assert key in known, f"{key!r} is not an avahi-daemon.conf key"


def test_printer_only_bridge_reaches_allow_interfaces(manager):
    text = manager.generate_avahi_daemon_config(
        devices=[],
        admin_configured=True,
        extra_bridges=["br-iot"],
    )
    assert "enable-reflector=yes" in text
    assert "allow-interfaces=br-iot" in text


def test_two_receivers_one_discoverer_yields_sorted_unique_bridges(manager):
    devices = [
        _assignment("AA:BB:CC:DD:EE:01", "iot", receiver=True),
        _assignment("AA:BB:CC:DD:EE:02", "iot", receiver=True),
        _assignment("11:22:33:44:55:66", "trusted", discoverer=True),
    ]
    text = manager.generate_avahi_daemon_config(
        devices=devices,
        admin_configured=True,
    )
    assert "enable-reflector=yes" in text
    assert "allow-interfaces=br-iot,br-trusted" in text
    assert "reflect-ipv=yes" in text


def test_stage_one_disables_regardless_of_devices(manager):
    devices = [
        _assignment("AA:BB:CC:DD:EE:01", "iot", receiver=True),
    ]
    text = manager.generate_avahi_daemon_config(
        devices=devices,
        admin_configured=False,
    )
    assert "enable-reflector=no" in text
    assert "Stage 1" in text
    assert "allow-interfaces=br-guest,br-iot,br-trusted" in text


@pytest.mark.parametrize(
    ("level", "expected"),
    [
        ("debug", "--debug"),
        ("info", "--debug"),
        ("notice", ""),
        ("warn", ""),
        ("err", ""),
        ("WARN", ""),
    ],
)
def test_log_level_becomes_a_daemon_flag(level, expected):
    assert MDNSReflectorConfigManager.avahi_daemon_flags(level) == expected


def _config_with_reflect_ipv(value: bool) -> SimpleNamespace:
    return SimpleNamespace(network=SimpleNamespace(AVAHI_REFLECT_IPV=value))


def test_avahi_reflect_ipv_true_emits_yes(manager):
    devices = [_assignment("AA:BB:CC:DD:EE:01", "iot", receiver=True)]
    with patch(
        "api.network.smart_home.mdns_reflector.get_config",
        return_value=_config_with_reflect_ipv(True),
    ):
        text = manager.generate_avahi_daemon_config(
            devices=devices, admin_configured=True
        )
    assert "reflect-ipv=yes" in text


def test_avahi_reflect_ipv_false_emits_no(manager):
    devices = [_assignment("AA:BB:CC:DD:EE:01", "iot", receiver=True)]
    with patch(
        "api.network.smart_home.mdns_reflector.get_config",
        return_value=_config_with_reflect_ipv(False),
    ):
        text = manager.generate_avahi_daemon_config(
            devices=devices, admin_configured=True
        )
    assert "reflect-ipv=no" in text
    assert "reflect-ipv=yes" not in text


def test_emitter_is_deterministic(manager):
    devices = [
        _assignment("AA:BB:CC:DD:EE:02", "iot", receiver=True),
        _assignment("11:22:33:44:55:66", "trusted", discoverer=True),
    ]
    first = manager.generate_avahi_daemon_config(devices=devices, admin_configured=True)
    second = manager.generate_avahi_daemon_config(
        devices=list(reversed(devices)),
        admin_configured=True,
    )
    assert first == second
