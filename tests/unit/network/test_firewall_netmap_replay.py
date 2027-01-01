from datetime import UTC, datetime
from unittest.mock import AsyncMock, patch

import pytest

from api.network.firewall import (
    FirewallAction,
    FirewallChain,
    FirewallManager,
    FirewallRule,
)


def _make_rule_dict(
    rule_id: str,
    dest_ip: str | None = "192.168.1.50",
    action: FirewallAction = FirewallAction.ACCEPT,
) -> dict:
    return FirewallRule(
        rule_id=rule_id,
        chain=FirewallChain.FORWARD,
        action=action,
        source_mac="AA:BB:CC:DD:EE:01",
        dest_ip=dest_ip,
        protocol="tcp",
        dest_port="80",
        comment=f"Netmap test {rule_id}",
        priority=800,
        created_at=datetime.now(UTC),
        created_by="admin",
    ).model_dump()


@pytest.mark.asyncio
async def test_replay_walks_redis_and_calls_apply_rule():
    manager = FirewallManager()

    rule_a = _make_rule_dict("netmap_aaa_tcp_80_from_to")
    rule_b = _make_rule_dict("netmap_bbb_tcp_443_to_from")

    async def fake_scan(cursor=0, match="*", count=100):
        return (0, list(match_to_keys[match]))

    match_to_keys = {
        "firewall_rule:netmap_*": [
            "firewall_rule:netmap_aaa_tcp_80_from_to",
            "firewall_rule:netmap_bbb_tcp_443_to_from",
        ]
    }

    async def fake_get(key):
        return {
            "firewall_rule:netmap_aaa_tcp_80_from_to": rule_a,
            "firewall_rule:netmap_bbb_tcp_443_to_from": rule_b,
        }.get(key)

    with patch("api.network.firewall.db") as mock_db, patch.object(
        manager, "_apply_rule", new=AsyncMock(return_value=True)
    ) as apply_mock, patch(
        "api.network.firewall.audit_logger.log_security_event",
        new=AsyncMock(),
    ):
        mock_db.scan = AsyncMock(side_effect=fake_scan)
        mock_db.get = AsyncMock(side_effect=fake_get)

        replayed = await manager._replay_netmap_rules()

    assert replayed == 2
    assert apply_mock.call_count == 2
    replayed_ids = {call.args[0].rule_id for call in apply_mock.call_args_list}
    assert replayed_ids == {
        "netmap_aaa_tcp_80_from_to",
        "netmap_bbb_tcp_443_to_from",
    }


@pytest.mark.asyncio
async def test_replay_skips_corrupt_entries_without_aborting():
    manager = FirewallManager()
    good_rule = _make_rule_dict("netmap_good_tcp_22_from_to")

    async def fake_scan(cursor=0, match="*", count=100):
        return (
            0,
            [
                "firewall_rule:netmap_corrupt",
                "firewall_rule:netmap_good_tcp_22_from_to",
            ],
        )

    async def fake_get(key):
        if key == "firewall_rule:netmap_corrupt":
            return {"chain": "INVALID"}
        return good_rule

    with patch("api.network.firewall.db") as mock_db, patch.object(
        manager, "_apply_rule", new=AsyncMock(return_value=True)
    ) as apply_mock, patch(
        "api.network.firewall.audit_logger.log_security_event",
        new=AsyncMock(),
    ):
        mock_db.scan = AsyncMock(side_effect=fake_scan)
        mock_db.get = AsyncMock(side_effect=fake_get)

        replayed = await manager._replay_netmap_rules()

    assert replayed == 1
    assert apply_mock.call_count == 1


@pytest.mark.asyncio
async def test_replay_skips_legacy_unscoped_accept_but_keeps_legacy_drop():
    manager = FirewallManager()
    records = {
        "firewall_rule:netmap_old_tcp_80_from_to": _make_rule_dict(
            "netmap_old_tcp_80_from_to", dest_ip=None
        ),
        "firewall_rule:netmap_oldblk_tcp_22_from_to": _make_rule_dict(
            "netmap_oldblk_tcp_22_from_to", dest_ip=None, action=FirewallAction.DROP
        ),
        "firewall_rule:netmap_new_tcp_80_from_to_v4-192-168-1-50": _make_rule_dict(
            "netmap_new_tcp_80_from_to_v4-192-168-1-50"
        ),
    }

    async def fake_scan(cursor=0, match="*", count=100):
        return (0, list(records))

    with patch("api.network.firewall.db") as mock_db, patch.object(
        manager, "_apply_rule", new=AsyncMock(return_value=True)
    ) as apply_mock, patch(
        "api.network.firewall.audit_logger.log_security_event",
        new=AsyncMock(),
    ):
        mock_db.scan = AsyncMock(side_effect=fake_scan)
        mock_db.get = AsyncMock(side_effect=lambda k: records.get(k))

        replayed = await manager._replay_netmap_rules()

    replayed_ids = {call.args[0].rule_id for call in apply_mock.call_args_list}
    assert replayed_ids == {
        "netmap_oldblk_tcp_22_from_to",
        "netmap_new_tcp_80_from_to_v4-192-168-1-50",
    }
    assert replayed == 2


@pytest.mark.asyncio
async def test_replay_emits_audit_event():
    manager = FirewallManager()

    async def fake_scan(cursor=0, match="*", count=100):
        return (0, [])

    with patch("api.network.firewall.db") as mock_db, patch(
        "api.network.firewall.audit_logger.log_security_event",
        new_callable=AsyncMock,
    ) as audit_mock:
        mock_db.scan = AsyncMock(side_effect=fake_scan)
        mock_db.get = AsyncMock(return_value=None)

        await manager._replay_netmap_rules()

    audit_mock.assert_awaited_once()
    kwargs = audit_mock.call_args.kwargs
    assert kwargs["event_type"] == "firewall_netmap_replay"
    assert kwargs["severity"] == "medium"
    assert "scanned" in kwargs["details"]
    assert "replayed" in kwargs["details"]


@pytest.mark.asyncio
async def test_initialize_firewall_invokes_replay():
    manager = FirewallManager()

    with patch.object(
        FirewallManager, "enabled", property(lambda self: True)
    ), patch.object(
        manager, "assert_inter_zone_symmetry", return_value=None
    ), patch.object(
        manager, "_apply_base_rules", new=AsyncMock()
    ), patch.object(
        manager, "_apply_zone_rules", new=AsyncMock()
    ), patch.object(
        manager, "_apply_inter_zone_rules", new=AsyncMock()
    ), patch.object(
        manager, "_replay_netmap_rules", new=AsyncMock(return_value=0)
    ) as replay_mock, patch.object(
        manager, "_count_installed_rules", new=AsyncMock(return_value=0)
    ), patch(
        "api.network.firewall.audit_logger.log_security_event", new=AsyncMock()
    ):
        await manager.initialize_firewall()

    replay_mock.assert_awaited_once()
