from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from tests.unit.network.test_df21_09_admin_transition_lease import (
    ISO_IP,
    MAC,
    VT_MOD,
    _FakeDb,
    _transition_patches,
)

from api.registration.certificate._helpers import vlan_transition

ADMIN_POOL_IP = "192.168.1.10"
RESERVED_IP = "192.168.1.8"


def _admin_zone_model(start: str | None, end: str | None):
    from datetime import UTC, datetime

    from api.network.zones.models import NetworkZone, ZoneType

    now = datetime.now(UTC)
    return NetworkZone(
        created_at=now,
        last_modified=now,
        zone_id="admin",
        zone_name="Admin",
        zone_type=ZoneType.ADMIN,
        vlan_id=0,
        subnet="192.168.1.0/24",
        interface_name="br-lan",
        bridge_name="br-lan",
        flat_mode_ip_start=start,
        flat_mode_ip_end=end,
    )


def _admin_zone_patch(start: str | None, end: str | None):
    zm = SimpleNamespace(zones={"admin": _admin_zone_model(start, end)})
    return patch("api.network.zones.manager.zone_manager", zm)


def test_admin_ip_range_reads_a_real_network_zone():
    with _admin_zone_patch("192.168.1.2", "192.168.1.10"):
        assert vlan_transition._get_admin_ip_range() == "192.168.1.2-192.168.1.10"
        assert vlan_transition._client_ip_in_admin_range(ADMIN_POOL_IP) is True
        assert vlan_transition._client_ip_in_admin_range(ISO_IP) is False


def test_unknown_admin_range_never_claims_the_ip_is_in_range():
    with _admin_zone_patch(None, None):
        assert vlan_transition._get_admin_ip_range() is None
        assert vlan_transition._client_ip_in_admin_range(ADMIN_POOL_IP) is False


@pytest.mark.asyncio
async def test_transition_keeps_a_lease_already_inside_the_admin_range():
    fake_db = _FakeDb({f"dhcp_lease:{MAC}": {"ip_address": ADMIN_POOL_IP}})
    exec_mock = AsyncMock(return_value=SimpleNamespace(return_code=0, stdout=""))
    nudge_mock = AsyncMock(return_value="arp")
    mac_lookup = AsyncMock(return_value=MAC)
    p = _transition_patches(fake_db, exec_mock, nudge_mock, mac_lookup)

    with p[0], p[1], p[2], p[3], _admin_zone_patch("192.168.1.2", "192.168.1.10"):
        await vlan_transition.execute_vlan_transition_side_effects(
            ADMIN_POOL_IP, RESERVED_IP, "CERT-VERIFY"
        )

    exec_mock.assert_not_awaited()
    nudge_mock.assert_not_awaited()
    assert f"dhcp_lease:{MAC}" in fake_db.store


@pytest.mark.asyncio
async def test_transition_still_releases_an_out_of_range_lease():
    fake_db = _FakeDb({f"dhcp_lease:{MAC}": {"ip_address": ISO_IP}})
    exec_mock = AsyncMock(return_value=SimpleNamespace(return_code=0, stdout=""))
    nudge_mock = AsyncMock(return_value="arp")
    mac_lookup = AsyncMock(return_value=None)
    p = _transition_patches(fake_db, exec_mock, nudge_mock, mac_lookup)

    with p[0], p[1], p[2], p[3], _admin_zone_patch("192.168.1.2", "192.168.1.10"):
        await vlan_transition.execute_vlan_transition_side_effects(
            ISO_IP, RESERVED_IP, "CERT-VERIFY"
        )

    cmds = [c.kwargs["cmd"][0] for c in exec_mock.await_args_list]
    assert cmds == ["killall", "dhcp_release"]
    nudge_mock.assert_awaited_once_with(MAC, ISO_IP)


@pytest.mark.asyncio
async def test_handle_vlan_transition_reports_no_transition_for_an_in_range_ip():
    side_effects = AsyncMock()
    with (
        patch(
            f"{VT_MOD}._lookup_reserved_static_ip",
            AsyncMock(return_value=RESERVED_IP),
        ),
        patch(f"{VT_MOD}.execute_vlan_transition_side_effects", side_effects),
        patch("api.core.config.is_setup_ap_ip", return_value=False),
        _admin_zone_patch("192.168.1.2", "192.168.1.10"),
    ):
        result = await vlan_transition.handle_vlan_transition(
            ADMIN_POOL_IP, "1937523887397730", "admin", "CERT-VERIFY"
        )

    side_effects.assert_not_awaited()
    assert result is not None
    assert result["required"] is False
    assert "dhcp_renewal_required" not in result
