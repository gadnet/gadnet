from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

from api.devices import identity
from api.devices.manager import DeviceManager, _hostname_is_missing
from api.network.zones.services.dhcp_service import DHCPService

OLD_MAC = "42:69:07:00:53:02"
NEW_MAC = "ee:d4:4b:00:53:e7"
SERIAL = "1937523887397730"


@pytest.mark.parametrize("name", ["admin-device", "admin-session", "Admin-Device"])
def test_router_generated_hostnames_are_recognised(name):
    assert identity.is_router_generated_hostname(name) is True
    assert identity.hostname_is_missing(name) is True
    assert _hostname_is_missing(name) is True


@pytest.mark.parametrize("name", ["Mi-10T", "device", "my-devices", "bravo"])
def test_real_hostnames_are_kept(name):
    assert identity.is_router_generated_hostname(name) is False
    assert identity.hostname_is_missing(name) is False


def test_dhcp_hook_replaces_a_router_made_placeholder():
    from api.network.infrastructure.dhcp_events import _stored_hostname_is_placeholder

    assert _stored_hostname_is_placeholder("admin-device") is True
    assert _stored_hostname_is_placeholder("unknown") is True
    assert _stored_hostname_is_placeholder("Mi-10T") is False


def test_pinned_dhcp_host_line_keeps_the_name_in_a_comment():
    line = DHCPService._dhcp_host_line(
        "zone_admin", NEW_MAC, "192.168.1.8", "admin-device", ",43200s"
    )
    directive, _, comment = line.partition("#")
    assert directive.strip() == f"set:zone_admin,{NEW_MAC},192.168.1.8,43200s"
    assert comment.strip() == "admin-device"


def test_tag_only_dhcp_host_line_is_unchanged():
    line = DHCPService._dhcp_host_line("zone_admin", OLD_MAC, "", "admin-device", "")
    assert line == f"set:zone_admin,{OLD_MAC}  # admin-device\n"


def _rows():
    return {
        OLD_MAC: {
            "mac_address": OLD_MAC,
            "ip_address": "192.168.1.8",
            "hostname": "unknown",
            "first_seen": "2026-09-22T08:49:18",
            "tags": ["setup"],
        },
        NEW_MAC: {
            "mac_address": NEW_MAC,
            "ip_address": "192.168.1.10",
            "hostname": "Mi-10T",
            "first_seen": "2026-09-22T08:53:48",
            "tags": ["phone"],
        },
        "ip:192.168.1.99": {"ip_address": "192.168.1.99"},
    }


@pytest.mark.asyncio
async def test_rotated_macs_fold_into_the_newest_mac_row():
    grouped = {
        SERIAL: [(NEW_MAC, "2026-09-22T08:56:21"), (OLD_MAC, "2026-09-22T08:50:12")]
    }
    devices = _rows()
    ip_to_key = {"192.168.1.8": OLD_MAC, "192.168.1.10": NEW_MAC}
    target_ip_to_key = {"192.168.1.8": OLD_MAC}
    with patch(
        "api.core.db_utils.cert_macs.macs_per_cert", AsyncMock(return_value=grouped)
    ):
        removed = await DeviceManager()._fold_rotated_macs(
            devices, ip_to_key, target_ip_to_key
        )

    assert removed == 1
    assert OLD_MAC not in devices
    row = devices[NEW_MAC]
    assert row["previous_macs"] == [OLD_MAC]
    assert row["previous_ips"] == ["192.168.1.8"]
    assert row["first_seen"] == "2026-09-22T08:49:18"
    assert row["tags"] == ["phone", "setup"]
    assert row["hostname"] == "Mi-10T"
    assert ip_to_key["192.168.1.8"] == NEW_MAC
    assert target_ip_to_key["192.168.1.8"] == NEW_MAC
    assert "ip:192.168.1.99" in devices


@pytest.mark.asyncio
async def test_single_mac_certificates_are_left_alone():
    grouped = {SERIAL: [(NEW_MAC, "2026-09-22T08:56:21")]}
    devices = _rows()
    with patch(
        "api.core.db_utils.cert_macs.macs_per_cert", AsyncMock(return_value=grouped)
    ):
        removed = await DeviceManager()._fold_rotated_macs(devices, {}, {})
    assert removed == 0
    assert set(devices) == {OLD_MAC, NEW_MAC, "ip:192.168.1.99"}
    assert "previous_macs" not in devices[NEW_MAC]


@pytest.mark.asyncio
async def test_newest_mac_per_cert_skips_cid_aliases_and_orders_by_created_at():
    from api.core.db_utils.cert_macs import macs_per_cert, newest_mac_per_cert

    store = {
        f"mac_cert_binding:{OLD_MAC}": {
            "certificate_serial": SERIAL,
            "created_at": "2026-09-22T08:50:12",
        },
        f"mac_cert_binding:{NEW_MAC.upper()}": {
            "certificate_serial": SERIAL,
            "created_at": "2026-09-22T08:56:21",
        },
        "mac_cert_binding:cid:01:ee:d4:4b:00:53:e7": {
            "certificate_serial": SERIAL,
            "created_at": "2026-09-22T09:00:00",
        },
    }
    db = AsyncMock()
    db.keys = AsyncMock(return_value=list(store))
    db.get = AsyncMock(side_effect=lambda key, *a, **k: store.get(key))

    assert (await newest_mac_per_cert(db))[SERIAL] == (NEW_MAC, "2026-09-22T08:56:21")
    assert [m for m, _ in (await macs_per_cert(db))[SERIAL]] == [NEW_MAC, OLD_MAC]
