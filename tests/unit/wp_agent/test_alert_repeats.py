from __future__ import annotations

from datetime import UTC, datetime
from unittest.mock import AsyncMock

import pytest

from api.wp_agent import ingest, service, store
from api.wp_agent.models import (
    FIMAlertItem,
    HostMeta,
    ReleaseDiffItem,
    ReleaseVerification,
    TelemetryBatch,
    WPAgentRecord,
)

AGENT = "550e8400-e29b-41d4-a716-446655440777"
NOW = datetime.now(UTC).isoformat()


class FakeDB:
    def __init__(self) -> None:
        self.data: dict[str, object] = {}

    async def get(self, key):
        return self.data.get(key)

    async def set(self, key, value, expire=None, **_kw):
        self.data[key] = value
        return True

    async def set_nx(self, key, value, expire=None, **_kw):
        return False if key in self.data else await self.set(key, value)

    async def delete(self, key):
        return self.data.pop(key, None) is not None


@pytest.fixture
async def send(monkeypatch):
    fake = FakeDB()
    monkeypatch.setattr(store, "db", fake)
    monkeypatch.setattr(ingest, "db", fake)
    monkeypatch.setattr(service.audit_logger, "log_security_event", AsyncMock())
    monkeypatch.setattr(ingest, "_push_admin_alert", AsyncMock())
    await store.save_agent(
        WPAgentRecord(
            agent_id=AGENT,
            label="blog",
            status="online",
            created_by="admin",
            created_at=NOW,
        )
    )
    seq = 0

    async def _send(**kwargs) -> int:
        nonlocal seq
        seq += 1
        fim = kwargs.pop("fim", [])
        base = {
            "wp_core_ok": True,
            "wp_core_checked_files": 9,
            "baseline_hash": "a" * 64,
        }
        return await ingest.ingest_telemetry_batch(
            AGENT,
            TelemetryBatch(
                seq=seq,
                boot_id="boot-c-1",
                timestamp=NOW,
                host=HostMeta(hostname="h"),
                release_verification=ReleaseVerification(**(base | kwargs)),
                fim_alerts=fim,
            ),
        )

    return _send


async def _alerts():
    return (await store.list_alerts(AGENT))[1]


@pytest.mark.asyncio
async def test_the_first_baseline_waits_without_an_alert(send) -> None:
    assert [await send(), await send()] == [0, 0]
    record = await store.get_agent(AGENT)
    assert (record.pinned_baseline_hash, record.status) == (None, "online")
    assert [await send(baseline_hash="b" * 64) for _ in range(2)] == [1, 0]
    assert (await store.get_agent(AGENT)).pinned_baseline_hash is None
    record = await service.approve_agent_baseline(AGENT, "b" * 64, "admin")
    assert (record.pinned_baseline_hash, record.open_alert_count) == ("b" * 64, 0)
    assert await send(baseline_hash="b" * 64) == 0


@pytest.mark.asyncio
async def test_new_baseline_is_one_alert_until_approved(send) -> None:
    await send()
    await service.approve_agent_baseline(AGENT, "a" * 64, "admin")
    changed = {
        "baseline_hash": "b" * 64,
        "reason": f"baseline_recreated prev={'a' * 16} changed=2 unverified=1: wp-config.php",
    }
    assert [await send(**changed) for _ in range(4)] == [1, 0, 0, 0]
    alert = (await _alerts())[0]
    assert alert.severity == "high"
    assert "unverified=1: wp-config.php" in alert.diff_summary
    assert (await store.get_agent(AGENT)).status == "degraded"

    record = await service.approve_agent_baseline(AGENT, "b" * 64, "admin")
    assert (record.status, record.open_alert_count) == ("online", 0)
    assert await send(**changed) == 0
    assert await send() == 1
    assert (await store.get_agent(AGENT)).status == "degraded"


@pytest.mark.asyncio
async def test_a_baseline_backed_by_official_sums_still_waits(send) -> None:
    await send()
    await service.approve_agent_baseline(AGENT, "a" * 64, "admin")
    await send(
        baseline_hash="b" * 64,
        reason=f"baseline_recreated prev={'a' * 16} changed=9 unverified=0",
    )
    assert (await _alerts())[0].severity == "medium"
    assert (await store.get_agent(AGENT)).pinned_baseline_hash == "a" * 64


@pytest.mark.asyncio
async def test_release_failure_repeats_only_when_it_changes_or_returns(send) -> None:
    def bad(*paths: str) -> dict:
        return {
            "wp_core_ok": False,
            "reason": "s:modified:" + "x" * 240,
            "diff_items": [ReleaseDiffItem(status="modified", path=p) for p in paths],
        }

    assert await send(**bad("a.php")) == 1
    assert await send(**bad("a.php")) == 0
    assert await send(**bad("a.php", "b.php")) == 1
    assert await send() == 0
    assert (await store.get_agent(AGENT)).status == "online"
    assert await send(**bad("a.php")) == 1


@pytest.mark.asyncio
async def test_open_severe_alert_keeps_the_site_degraded(send) -> None:
    alert = FIMAlertItem(
        event_id="fim_1",
        severity="critical",
        zone="uploads",
        path="wp-content/uploads/" + "d/" * 200 + "x.php",
        reason="executable_in_uploads",
    )
    assert await send(fim=[alert]) == 1
    assert await send(fim=[alert]) == 0
    assert (await store.get_agent(AGENT)).status == "degraded"
    await service.acknowledge_alert(AGENT, "fim_1", "admin")
    await send()
    assert (await store.get_agent(AGENT)).status == "online"
