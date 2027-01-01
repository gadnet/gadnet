from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest


class _FakeDB:
    def __init__(self):
        self.set = AsyncMock(return_value=True)
        self.delete = AsyncMock(return_value=True)
        self.get = AsyncMock(return_value=None)

    async def scan(self, cursor=0, match="", count=100):
        return (0, [])


@pytest.fixture
def _installed_db():
    from api.core import database

    fake = _FakeDB()
    prev = database._db_instance  # type: ignore[attr-defined]
    database.set_db(fake)
    try:
        yield fake
    finally:
        database.set_db(prev)


def _rule(**overrides):
    from api.network.dns_filter.models import ConditionalRule

    payload = {
        "rule_id": "rule-1",
        "name": "test",
        "trigger_domains": ["mbank.pl"],
        "blocked_domains": ["wp.pl"],
        "timeout_minutes": 15,
        "enabled": True,
    }
    payload.update(overrides)
    return ConditionalRule(**payload)


def _stub_cfg(**overrides):
    values = {
        "DNS_COND_ACTIVATION_TIMEOUT_SEC": 120.0,
        "DNS_COND_LOCK_WAIT_SEC": 30.0,
        "DNS_COND_L3_ENFORCEMENT_ENABLED": False,
        "DNS_COND_FLUSH_UNBOUND_CACHE": False,
        "DNS_COND_FLUSH_CONNTRACK": False,
        "DNS_COND_IPTABLES_CHAIN_PREFIX": "GADNET_COND_BLOCK_",
        "DNS_COND_PORT_CHAIN_PREFIX": "GADNET_RD_BLOCK_",
    }
    values.update(overrides)
    return lambda: SimpleNamespace(**values)


def _patch_cfg(monkeypatch, **overrides):
    from api.network.dns_filter import conditional_manager as cm

    monkeypatch.setattr(cm, "DNSConfig", _stub_cfg(**overrides))


def _manager(rule=None):
    from api.network.dns_filter.conditional_manager import ConditionalBlockManager

    mgr = ConditionalBlockManager()
    mgr._initialized = True
    mgr.get_rule = AsyncMock(return_value=rule)
    mgr._find_active_activation = AsyncMock(return_value=None)
    mgr._resolve_device_id = AsyncMock(return_value=None)
    mgr._audit_activation_failure = AsyncMock()
    mgr._sync_tags_config_locked = AsyncMock(return_value=True)
    return mgr


@pytest.mark.asyncio
async def test_activation_timeout_is_bounded_and_audited(monkeypatch, _installed_db):
    _patch_cfg(monkeypatch, DNS_COND_ACTIVATION_TIMEOUT_SEC=0.2)

    mgr = _manager(_rule())

    async def _never_returns(*_args, **_kwargs):
        await asyncio.sleep(30)
        return True

    mgr._generate_conditional_rpz = AsyncMock(side_effect=_never_returns)

    result = await asyncio.wait_for(
        mgr.activate_rule("rule-1", "admin", "192.168.1.8", "mbank.pl"),
        timeout=5,
    )

    assert result is None
    mgr._audit_activation_failure.assert_awaited_once()
    assert mgr._audit_activation_failure.await_args.kwargs["reason"] == "timeout"


@pytest.mark.asyncio
async def test_lock_wait_is_bounded_and_names_the_holder(monkeypatch, _installed_db):
    _patch_cfg(monkeypatch, DNS_COND_LOCK_WAIT_SEC=0.1)

    mgr = _manager(_rule())
    mgr._generate_conditional_rpz = AsyncMock(return_value=True)

    async with mgr._held("deactivate"):
        result = await asyncio.wait_for(
            mgr.activate_rule("rule-1", "admin", "192.168.1.8", "mbank.pl"),
            timeout=5,
        )

    assert result is None
    mgr._audit_activation_failure.assert_awaited_once()
    kwargs = mgr._audit_activation_failure.await_args.kwargs
    assert kwargs["reason"] == "lock_timeout"
    mgr._generate_conditional_rpz.assert_not_awaited()


@pytest.mark.asyncio
async def test_missing_rule_is_logged_not_silent(caplog, _installed_db):
    mgr = _manager(None)

    with caplog.at_level("WARNING"):
        assert await mgr.activate_rule("gone", "admin", "192.168.1.8", "x.pl") is None

    assert any("no longer exists" in r.message for r in caplog.records)


@pytest.mark.asyncio
async def test_disabled_rule_is_logged_not_silent(caplog, _installed_db):
    mgr = _manager(_rule(enabled=False))

    with caplog.at_level("WARNING"):
        assert (
            await mgr.activate_rule("rule-1", "admin", "192.168.1.8", "mbank.pl")
            is None
        )

    assert any("is disabled" in r.message for r in caplog.records)


def _activation(expires_in_minutes: int):
    from api.network.dns_filter.models import (
        ConditionalActivation,
        ConditionalRuleStatus,
    )

    now = datetime.now(UTC)
    return ConditionalActivation(
        activation_id="act-1",
        rule_id="rule-1",
        rule_name="test",
        zone_id="admin",
        subject="u-anna",
        source_ip="192.168.1.8",
        trigger_domain="mbank.pl",
        activated_at=now - timedelta(minutes=60),
        expires_at=now + timedelta(minutes=expires_in_minutes),
        status=ConditionalRuleStatus.ACTIVE,
    )


@pytest.mark.asyncio
async def test_expired_active_row_does_not_short_circuit(_installed_db):
    from api.network.dns_filter.conditional_manager import ConditionalBlockManager

    mgr = ConditionalBlockManager()
    mgr._initialized = True
    mgr.get_activations = AsyncMock(return_value=[_activation(-10)])

    assert await mgr._find_active_activation("rule-1", "u-anna") is None

    mgr.get_activations = AsyncMock(return_value=[_activation(10)])
    found = await mgr._find_active_activation("rule-1", "u-anna")
    assert found is not None and found.activation_id == "act-1"
