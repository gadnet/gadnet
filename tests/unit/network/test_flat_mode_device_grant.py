from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from api.network.firewall import (
    FLAT_MODE_ZONE_CHAIN_RESULT,
    FirewallAction,
    FirewallChain,
    FirewallManager,
    FirewallRule,
)

MAC = "00:11:22:33:44:55"


@pytest.fixture
def manager():
    with patch("api.network.firewall.get_config") as get_config:
        net = get_config.return_value.network
        net.IPTABLES_PATH = "/sbin/iptables"
        net.ENABLE_DYNAMIC_FIREWALL = True
        net.TRUSTED_VLAN = 10
        net.GUEST_VLAN = 20
        net.IOT_VLAN = 30
        net.ISOLATED_VLAN = 99
        mgr = FirewallManager()
        with patch.object(mgr, "_is_flat_mode", return_value=False):
            assert "iot" in mgr.zones
        yield mgr


def _fake_db(rows=None):
    rows = dict(rows or {})

    async def _scan(cursor=0, match=None, count=None):
        return 0, list(rows)

    async def _get(key):
        return rows.get(key)

    async def _delete(key):
        rows.pop(key, None)
        return 1

    return SimpleNamespace(
        set=AsyncMock(return_value=True),
        get=_get,
        scan=_scan,
        delete=_delete,
        rows=rows,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("zone", ["guest", "iot", "trusted"])
async def test_flat_mode_accept_installs_nothing(manager, zone):
    fake = _fake_db()
    with patch.object(manager, "_is_flat_mode", return_value=True), patch.object(
        manager, "_apply_rule", new_callable=AsyncMock
    ) as apply, patch("api.network.firewall.db", fake):
        result = await manager.add_device_rule(MAC, zone, FirewallAction.ACCEPT)
    assert result == FLAT_MODE_ZONE_CHAIN_RESULT
    assert FirewallManager.rule_result_ok(result)
    apply.assert_not_called()
    fake.set.assert_not_awaited()


@pytest.mark.asyncio
async def test_flat_mode_drop_is_still_applied(manager):
    fake = _fake_db()
    with patch.object(manager, "_is_flat_mode", return_value=True), patch.object(
        manager, "_apply_rule", new_callable=AsyncMock, return_value=True
    ) as apply, patch("api.network.firewall.db", fake), patch(
        "api.network.firewall.audit_logger.log_security_event", new=AsyncMock()
    ):
        result = await manager.add_device_rule(MAC, "isolation", FirewallAction.DROP)
    assert result.startswith("device_")
    apply.assert_awaited_once()


@pytest.mark.asyncio
async def test_vlan_mode_grant_is_unchanged(manager):
    fake = _fake_db()
    with patch.object(manager, "_is_flat_mode", return_value=False), patch.object(
        manager, "_apply_rule", new_callable=AsyncMock, return_value=True
    ) as apply, patch("api.network.firewall.db", fake), patch(
        "api.network.firewall.audit_logger.log_security_event", new=AsyncMock()
    ):
        result = await manager.add_device_rule(MAC, "iot", FirewallAction.ACCEPT)
    assert result.startswith("device_")
    apply.assert_awaited_once()


@pytest.mark.asyncio
async def test_replay_retires_a_legacy_whole_lan_grant(manager):
    legacy = FirewallRule(
        rule_id="device_001122334455_iot_1",
        chain=FirewallChain.FORWARD,
        action=FirewallAction.ACCEPT,
        source_mac=MAC,
        interface_out="br-lan",
        comment="Device access to iot zone",
        created_at=datetime.now(UTC),
        created_by="device_manager",
    )
    fake = _fake_db({"firewall_rule:device_001122334455_iot_1": legacy.model_dump()})
    with patch.object(manager, "_is_flat_mode", return_value=True), patch.object(
        manager, "_apply_rule", new_callable=AsyncMock, return_value=True
    ) as apply, patch.object(
        manager, "_remove_rule", new_callable=AsyncMock, return_value=True
    ) as remove, patch(
        "api.network.firewall.db", fake
    ), patch(
        "api.network.firewall.audit_logger.log_security_event", new=AsyncMock()
    ):
        replayed = await manager._replay_persisted_rules()
    assert replayed == 0
    apply.assert_not_called()
    remove.assert_awaited_once()
    assert not fake.rows
