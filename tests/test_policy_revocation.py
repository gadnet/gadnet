from __future__ import annotations

from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, MagicMock, PropertyMock, patch

import pytest

from api.network.dns_filter.conditional_manager import (
    CONDITIONAL_ACTIVATION_PREFIX,
    ConditionalBlockManager,
    _activation_ttl,
)
from api.network.dns_filter.models import ConditionalActivation, ConditionalRule
from api.network.firewall_models import FirewallRule
from api.network.firewall_nft import rule_chain, rule_tag
from api.network.netfilter import nft

def _rule(timeout_minutes: int = 15) -> ConditionalRule:
    return ConditionalRule(
        rule_id="rule-1",
        name="fraud kill switch",
        trigger_domains=["mbank.pl"],
        blocked_domains=["anydesk.com"],
        timeout_minutes=timeout_minutes,
    )


def _activation(rule: ConditionalRule) -> ConditionalActivation:
    return ConditionalActivation(
        activation_id="act-1",
        rule_id=rule.rule_id,
        rule_name=rule.name,
        zone_id="default",
        source_ip="192.168.1.50",
        trigger_domain="mbank.pl",
        expires_at=datetime.now(UTC) + timedelta(minutes=rule.timeout_minutes),
    )


def test_activation_ttl_is_lifetime_plus_grace():
    assert _activation_ttl(_rule(15)) == 15 * 60 + 300
    assert _activation_ttl(_rule(1)) == 360


@pytest.mark.asyncio
@pytest.mark.parametrize("confirmed", [True, False])
async def test_extend_timeout_keeps_the_ttl(confirmed):
    rule = _rule(15)
    activation = _activation(rule)
    previous = activation.model_dump(mode="json")
    mgr = ConditionalBlockManager()
    mgr._initialized = True
    fake_db = MagicMock()
    fake_db.mget_primary = AsyncMock(return_value=[previous])
    fake_db.replace_matching_primary = AsyncMock(return_value=confirmed)
    fake_db.set = AsyncMock()

    with (
        patch.object(mgr, "get_rule", AsyncMock(return_value=rule)),
        patch.object(mgr, "_schedule_timeout", MagicMock()) as schedule,
        patch("api.network.dns_filter.conditional_manager.db", fake_db),
    ):
        result = await mgr.extend_timeout("act-1")

    assert (result is not None) is confirmed
    key = f"{CONDITIONAL_ACTIVATION_PREFIX}act-1"
    fake_db.mget_primary.assert_awaited_once_with([key])
    fake_db.replace_matching_primary.assert_awaited_once()
    args = fake_db.replace_matching_primary.await_args
    assert args.args[:2] == (key, previous)
    assert args.kwargs == {"expire": _activation_ttl(rule)}
    assert args.args[2]["activation_id"] == activation.activation_id
    fake_db.set.assert_not_awaited()
    if confirmed:
        schedule.assert_called_once()
        assert schedule.call_args.args[0] == activation.activation_id
        assert 0 < schedule.call_args.args[1] <= rule.timeout_minutes * 60
    else:
        schedule.assert_not_called()


def _fw_rule() -> FirewallRule:
    from api.network.firewall_models import FirewallAction, FirewallChain

    return FirewallRule(
        rule_id="fw-1",
        chain=FirewallChain.FORWARD,
        action=FirewallAction.ACCEPT,
        source_mac="aa:bb:cc:dd:ee:ff",
        created_at=datetime.now(UTC),
        created_by="test",
    )


@contextmanager
def _manager(enabled: bool = True):
    from api.network.firewall import FirewallManager

    with patch.object(
        FirewallManager, "enabled", new_callable=PropertyMock, return_value=enabled
    ):
        yield FirewallManager()


def _live(*tags: str) -> dict:
    chain = rule_chain(_fw_rule())
    return {
        f"chain inet gadnet {chain}": {
            "nftables": [
                {
                    "rule": {
                        "family": "inet",
                        "table": "gadnet",
                        "chain": chain,
                        "handle": 40 + n,
                        "comment": tag,
                        "expr": [{"accept": None}],
                    }
                }
                for n, tag in enumerate(tags)
            ]
        }
    }


@pytest.mark.asyncio
async def test_remove_rule_deletes_its_own_rule_only():
    rule = _fw_rule()
    listing = _live("gadnet:fw:base:v4in_1", rule_tag(rule.rule_id))
    with _manager() as mgr, nft.capture(listing) as rec:
        assert await mgr._remove_rule(rule) is True
    assert rec.text.splitlines() == [
        f"delete rule inet gadnet {rule_chain(_fw_rule())} handle 41"
    ]


@pytest.mark.asyncio
async def test_remove_rule_reports_success_when_rule_is_already_gone():
    with _manager() as mgr, nft.capture(_live()) as rec:
        assert await mgr._remove_rule(_fw_rule()) is True
    assert rec.scripts == []


@pytest.mark.asyncio
async def test_remove_rule_reports_failure_when_the_kernel_cannot_be_read():

    async def refuse(op, args, stdin):
        raise nft.NftError("nft_list refused")

    nft.set_runner(refuse)
    try:
        with _manager() as mgr:
            assert await mgr._remove_rule(_fw_rule()) is False
    finally:
        nft.set_runner(None)


@pytest.mark.asyncio
async def test_remove_rule_by_id_keeps_record_when_nft_refuses():
    rule = _fw_rule()
    fake_db = MagicMock()
    fake_db.get = AsyncMock(return_value=rule.model_dump(mode="json"))
    fake_db.delete = AsyncMock()
    mock_delete = fake_db.delete
    with _manager() as mgr:
        with (
            patch("api.network.firewall.db", fake_db),
            patch.object(mgr, "_remove_rule", AsyncMock(return_value=False)),
        ):
            assert await mgr.remove_rule_by_id("fw-1") is False

    mock_delete.assert_not_awaited()


@pytest.mark.asyncio
async def test_remove_rule_by_id_deletes_record_on_success():
    rule = _fw_rule()
    fake_db = MagicMock()
    fake_db.get = AsyncMock(return_value=rule.model_dump(mode="json"))
    fake_db.delete = AsyncMock()
    mock_delete = fake_db.delete
    with _manager() as mgr:
        with (
            patch("api.network.firewall.db", fake_db),
            patch.object(mgr, "_remove_rule", AsyncMock(return_value=True)),
        ):
            assert await mgr.remove_rule_by_id("fw-1") is True

    assert mock_delete.await_count >= 1


@pytest.mark.asyncio
async def test_disabled_firewall_still_drops_the_record():
    rule = _fw_rule()
    fake_db = MagicMock()
    fake_db.get = AsyncMock(return_value=rule.model_dump(mode="json"))
    fake_db.delete = AsyncMock()
    mock_delete = fake_db.delete
    with _manager(enabled=False) as mgr:
        with (
            patch("api.network.firewall.db", fake_db),
            patch.object(
                mgr, "_remove_rule", AsyncMock(return_value=True)
            ) as mock_remove,
        ):
            assert await mgr.remove_rule_by_id("fw-1") is True

    mock_remove.assert_not_awaited()
    assert mock_delete.await_count >= 1
