from __future__ import annotations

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


@pytest.mark.asyncio
async def test_create_rule_forwards_ports_and_schedule(_installed_db):
    from api.network.dns_filter.conditional_manager import ConditionalBlockManager
    from api.network.dns_filter.models import ConditionalRuleCreate

    mgr = ConditionalBlockManager()
    mgr._initialized = True

    data = ConditionalRuleCreate(
        name="Fraud Block: mBank",
        trigger_domains=[],
        blocked_domains=[],
        blocked_ports_tcp=["3389", "5900:5906"],
        blocked_ports_udp=["3389"],
        timeout_minutes=15,
    )

    rule = await mgr.create_rule(data)

    assert rule.blocked_ports_tcp == ["3389", "5900:5906"]
    assert rule.blocked_ports_udp == ["3389"]
    dumped = rule.model_dump(mode="json")
    assert dumped["blocked_ports_tcp"] == ["3389", "5900:5906"]
    assert dumped["blocked_ports_udp"] == ["3389"]


@pytest.mark.asyncio
async def test_conditional_rule_create_rejects_single_label_trigger():
    import pydantic

    from api.network.dns_filter.models import ConditionalRuleCreate

    with pytest.raises(pydantic.ValidationError, match="at least 2 labels"):
        ConditionalRuleCreate(
            name="test",
            trigger_domains=["test"],
            blocked_domains=["example.com"],
        )


@pytest.mark.asyncio
async def test_conditional_rule_create_rejects_trigger_blocked_overlap():
    import pydantic

    from api.network.dns_filter.models import ConditionalRuleCreate

    with pytest.raises(pydantic.ValidationError, match="both trigger"):
        ConditionalRuleCreate(
            name="overlap",
            trigger_domains=["youtube.com"],
            blocked_domains=["youtube.com"],
        )


@pytest.mark.asyncio
async def test_create_rule_accepts_valid_fqdn_trigger(_installed_db):
    from api.network.dns_filter.conditional_manager import ConditionalBlockManager
    from api.network.dns_filter.models import ConditionalRuleCreate

    mgr = ConditionalBlockManager()
    mgr._initialized = True

    data = ConditionalRuleCreate(
        name="valid",
        trigger_domains=["youtube.com"],
        blocked_domains=["facebook.com"],
        timeout_minutes=15,
    )

    rule = await mgr.create_rule(data)
    assert rule.trigger_domains == ["youtube.com"]
    assert rule.blocked_domains == ["facebook.com"]
