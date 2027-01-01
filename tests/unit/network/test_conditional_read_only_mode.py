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


@pytest.fixture
def _published(monkeypatch):
    from api.network.dns_filter import enforcement_control

    sent: list[tuple[str, dict]] = []

    async def fake_publish(action, **payload):
        sent.append((action, payload))
        return True

    monkeypatch.setattr(enforcement_control, "publish_command", fake_publish)
    return sent


def _manager(read_only: bool):
    from api.network.dns_filter.conditional_manager import ConditionalBlockManager

    mgr = ConditionalBlockManager()
    mgr._initialized = True
    mgr._read_only = read_only
    return mgr


@pytest.mark.asyncio
async def test_activate_publishes_instead_of_enforcing(_installed_db, _published):
    mgr = _manager(read_only=True)
    mgr.get_rule = AsyncMock()

    result = await mgr.activate_rule("rule-1", "admin", "192.168.1.8", "mbank.pl")

    assert result is None
    assert _published == [
        (
            "activate",
            {
                "rule_id": "rule-1",
                "zone_id": "admin",
                "source_ip": "192.168.1.8",
                "trigger_domain": "mbank.pl",
            },
        )
    ]
    mgr.get_rule.assert_not_awaited()


@pytest.mark.asyncio
async def test_deactivate_waits_for_enforcer_in_read_only_mode(
    _installed_db, monkeypatch
):
    from api.network.dns_filter import enforcement_control

    mgr = _manager(read_only=True)
    request = AsyncMock()
    monkeypatch.setattr(enforcement_control, "request_deactivation", request)

    assert await mgr.deactivate("act-1") is True
    request.assert_awaited_once()
    assert request.await_args.args == ("act-1",)
    assert request.await_args.kwargs["timeout"] > 0


@pytest.mark.asyncio
async def test_enforcement_leaves_are_no_ops_in_read_only(_installed_db):
    mgr = _manager(read_only=True)
    mgr._rpz_generator = AsyncMock()

    assert await mgr._safe_reload_unbound() is False
    assert await mgr._ensure_log_queries_enabled() is False
    await mgr._regenerate_conditional_config()
    await mgr._apply_always_rules()

    mgr._rpz_generator.generate_zone_rpz.assert_not_awaited()


@pytest.mark.asyncio
async def test_resync_is_ignored_in_read_only(_installed_db):
    mgr = _manager(read_only=True)
    mgr._apply_always_rules = AsyncMock()

    await mgr.resync_enforcement()

    mgr._apply_always_rules.assert_not_awaited()


@pytest.mark.asyncio
async def test_initialize_read_only_skips_the_startup_reconcile(_installed_db):
    from api.network.dns_filter.conditional_manager import ConditionalBlockManager

    mgr = ConditionalBlockManager()
    mgr._purge_stale_default_activations = AsyncMock()
    mgr._apply_always_rules = AsyncMock()
    mgr._regenerate_conditional_config = AsyncMock()

    await mgr.initialize(read_only=True)

    assert mgr._read_only is True
    mgr._purge_stale_default_activations.assert_not_awaited()
    mgr._apply_always_rules.assert_not_awaited()
    mgr._regenerate_conditional_config.assert_not_awaited()
