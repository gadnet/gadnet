from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from unittest import mock

import pytest

from api.core import config as cfg
from api.network import firewall as fw_mod
from api.network.firewall import FirewallManager
from api.network.firewall_models import FirewallAction, FirewallChain, FirewallRule
from api.network.netfilter import nft

_MAC = "aa:bb:cc:00:11:22"


def _record() -> dict:
    return FirewallRule(
        rule_id="device_aabbcc001122_guest_1",
        chain=FirewallChain.FORWARD,
        action=FirewallAction.DROP,
        source_mac=_MAC,
        interface_out="br-guest",
        created_at=datetime.now(UTC),
        created_by="test",
    ).model_dump()


@pytest.fixture
def fake_db(monkeypatch):
    store = {"firewall_rule:device_aabbcc001122_guest_1": _record()}
    fake = mock.MagicMock()
    fake.keys = mock.AsyncMock(side_effect=lambda *a, **k: list(store))
    fake.get = mock.AsyncMock(side_effect=lambda k: store.get(k))
    fake.delete = mock.AsyncMock(side_effect=lambda k: store.pop(k, None))
    monkeypatch.setattr(fw_mod, "db", fake)
    from api.infrastructure.logging.audit_logger import audit_logger

    monkeypatch.setattr(audit_logger, "log_security_event", mock.AsyncMock())
    monkeypatch.setattr(
        FirewallManager, "enabled", property(lambda self: True), raising=False
    )
    return store


@pytest.mark.asyncio
async def test_remove_device_rule_does_not_hang_nftables(fake_db, monkeypatch) -> None:
    monkeypatch.setitem(cfg.SYSTEM_CONFIG, "FIREWALL_BACKEND", "nftables")
    fm = FirewallManager()
    with nft.capture():
        ok = await asyncio.wait_for(fm.remove_device_rule(_MAC), timeout=5)
    assert ok is True
    assert fake_db == {}
