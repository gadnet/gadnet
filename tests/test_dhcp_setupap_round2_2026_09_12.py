from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

from api.network.infrastructure.dhcp_events import DHCPEvent, DHCPEventHandler

MAC = "aa:bb:cc:dd:ee:ff"
IP = "192.168.1.50"
OUR_GW = "192.168.1.1"
FOREIGN_GW = "10.0.0.1"


def _gateways(value: set[str]):
    return patch.object(
        DHCPEventHandler, "_known_gateways", staticmethod(lambda: set(value))
    )


def test_empty_inventory_teardown_is_unverifiable_not_valid():
    with _gateways(set()):
        for action in ("del", "decline"):
            assert (
                DHCPEventHandler._server_id_verdict(OUR_GW, action=action)
                == "unverifiable"
            )
            assert not DHCPEventHandler._server_id_valid(OUR_GW, action=action)


def test_empty_inventory_state_creating_actions_stay_invalid():
    with _gateways(set()):
        assert DHCPEventHandler._server_id_verdict(OUR_GW, action="add") == "invalid"
        assert DHCPEventHandler._server_id_verdict(OUR_GW, action="old") == "invalid"
        assert DHCPEventHandler._server_id_verdict(None, action="add") == "valid"


def test_missing_server_id_on_teardown_is_invalid_even_with_empty_inventory():
    with _gateways(set()):
        assert DHCPEventHandler._server_id_verdict(None, action="del") == "invalid"
    with _gateways({OUR_GW}):
        assert DHCPEventHandler._server_id_verdict(None, action="del") == "invalid"


def test_foreign_server_id_is_invalid_for_teardown():
    with _gateways({OUR_GW}):
        assert (
            DHCPEventHandler._server_id_verdict(FOREIGN_GW, action="del") == "invalid"
        )
        assert (
            DHCPEventHandler._server_id_verdict(FOREIGN_GW, action="decline")
            == "invalid"
        )


def test_matching_server_id_is_valid():
    with _gateways({OUR_GW}):
        for action in ("add", "old", "del", "decline"):
            assert DHCPEventHandler._server_id_verdict(OUR_GW, action=action) == "valid"
            assert DHCPEventHandler._server_id_valid(OUR_GW, action=action)


def _event(action: str, server_id: str | None) -> DHCPEvent:
    return DHCPEvent(action=action, mac_address=MAC, ip_address=IP, server_id=server_id)


def _audit_types(audit_mock: AsyncMock) -> list[str]:
    return [call.args[0] for call in audit_mock.await_args_list]


@pytest.mark.asyncio
async def test_handle_event_empty_inventory_del_accepted_with_audit():
    handler = DHCPEventHandler()
    with (
        _gateways(set()),
        patch.object(
            handler, "_handle_release", new=AsyncMock(return_value="released")
        ) as release,
        patch.object(DHCPEventHandler, "_emit_lease_audit", new=AsyncMock()) as audit,
    ):
        assert await handler.handle_event(_event("del", OUR_GW)) is True

    release.assert_awaited_once_with(MAC, IP, event_stamp=None, defer_followup=False)
    types = _audit_types(audit)
    assert "dhcp_server_id_unverifiable" in types
    assert "dhcp_lease_released" in types
    assert types.index("dhcp_server_id_unverifiable") < types.index(
        "dhcp_lease_released"
    )


@pytest.mark.asyncio
async def test_handle_event_empty_inventory_decline_accepted_with_audit():
    handler = DHCPEventHandler()
    with (
        _gateways(set()),
        patch(
            "api.network.infrastructure.dhcp_decline_reconciler."
            "DHCPDeclineReconciler.invalidate_on_decline",
            new=AsyncMock(),
        ) as invalidate,
        patch.object(DHCPEventHandler, "_emit_lease_audit", new=AsyncMock()) as audit,
    ):
        assert await handler.handle_event(_event("decline", OUR_GW)) is True

    invalidate.assert_awaited_once_with(mac=MAC, declined_ip=IP)
    types = _audit_types(audit)
    assert "dhcp_server_id_unverifiable" in types
    assert "dhcp_lease_declined" in types


@pytest.mark.asyncio
async def test_handle_event_empty_inventory_add_still_refused():
    handler = DHCPEventHandler()
    with (
        _gateways(set()),
        patch.object(handler, "_handle_lease", new=AsyncMock()) as lease,
        patch.object(DHCPEventHandler, "_emit_lease_audit", new=AsyncMock()) as audit,
    ):
        assert await handler.handle_event(_event("add", OUR_GW)) is False

    lease.assert_not_awaited()
    audit.assert_not_awaited()


@pytest.mark.asyncio
async def test_handle_event_foreign_server_id_del_refused():
    handler = DHCPEventHandler()
    with (
        _gateways({OUR_GW}),
        patch.object(handler, "_handle_release", new=AsyncMock()) as release,
        patch.object(DHCPEventHandler, "_emit_lease_audit", new=AsyncMock()) as audit,
    ):
        assert await handler.handle_event(_event("del", FOREIGN_GW)) is False

    release.assert_not_awaited()
    audit.assert_not_awaited()


@pytest.mark.asyncio
async def test_handle_event_matching_server_id_del_accepted_without_unverifiable():
    handler = DHCPEventHandler()
    with (
        _gateways({OUR_GW}),
        patch.object(
            handler, "_handle_release", new=AsyncMock(return_value="expired")
        ) as release,
        patch.object(DHCPEventHandler, "_emit_lease_audit", new=AsyncMock()) as audit,
    ):
        assert await handler.handle_event(_event("del", OUR_GW)) is True

    release.assert_awaited_once_with(MAC, IP, event_stamp=None, defer_followup=False)
    types = _audit_types(audit)
    assert types == ["dhcp_lease_expired"]


_SYSCONF = {
    "bridged": {
        "SETUP_AP_MODE": "bridged",
        "ROUTER_IP": "192.168.1.1",
        "ROUTER_SUBNET": "192.168.1.0/24",
        "BRIDGE_LAN": "br-lan",
        "WAN_IFACE": "eth0",
    },
    "isolated": {
        "SETUP_AP_MODE": "isolated",
        "SETUP_AP_IP": "192.168.100.1",
        "SETUP_AP_SUBNET": "192.168.100.0/24",
        "ROUTER_IP": "192.168.1.1",
        "BRIDGE_LAN": "br-lan",
        "WAN_IFACE": "eth0",
    },
}


def _make_manager(mode: str):
    from api.network.wireless.setup_ap import SetupAPManager

    lookup = _SYSCONF[mode]
    with patch(
        "api.network.wireless.setup_ap._get_system_value",
        side_effect=lambda key, default=None: lookup.get(key, default),
    ):
        m = SetupAPManager()
    m._skip_system_ops = True
    m.setup_interface = "wlan0"
    return m


def test_setup_iface_rules_apply_follows_mode():
    assert _make_manager("bridged")._setup_iface_rules_apply() is False
    assert _make_manager("isolated")._setup_iface_rules_apply() is True
