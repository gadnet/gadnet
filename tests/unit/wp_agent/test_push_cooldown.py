from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock

import pytest

from api.wp_agent import ingest, store
from api.wp_agent.models import AgentAlertRecord

AGENT = "550e8400-e29b-41d4-a716-446655440778"
NOW = "2026-12-28T10:00:00+00:00"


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


def _alert(n: int, severity: str) -> AgentAlertRecord:
    return AgentAlertRecord(
        event_id=f"e{n}",
        agent_id=AGENT,
        category="fim",
        severity=severity,
        summary=f"{severity} {n}",
        observed_at=NOW,
        received_at=NOW,
    )


@pytest.fixture
def push(monkeypatch):
    monkeypatch.setattr(store, "db", FakeDB())
    monkeypatch.setattr(ingest.audit_logger, "log_security_event", AsyncMock())
    sent = AsyncMock()
    monkeypatch.setattr(ingest, "_push_admin_alert", sent)
    monkeypatch.setattr(ingest, "_held", {})
    gate = asyncio.Event()

    async def wait(_seconds: float) -> None:
        await gate.wait()

    monkeypatch.setattr(ingest.asyncio, "sleep", wait)
    return sent, gate


@pytest.mark.asyncio
async def test_worse_goes_out_at_once_and_the_rest_in_one_summary(push) -> None:
    sent, gate = push
    for n, severity in enumerate(["high", "high", "critical", "critical", "high"]):
        await ingest._announce(AGENT, "blog", [_alert(n, severity)])
    bodies = [c.kwargs["body"] for c in sent.await_args_list]
    assert bodies == ["high 0", "critical 2"]
    gate.set()
    await asyncio.gather(*ingest._held_tasks)
    last = sent.await_args.kwargs
    assert (last["body"], last["severity"]) == (
        "3 more alerts — critical 3",
        "critical",
    )
    assert sent.await_count == 3


@pytest.mark.asyncio
async def test_the_text_names_the_worst_alert_of_a_batch(push) -> None:
    sent, _ = push
    await ingest._announce(AGENT, "blog", [_alert(0, "high"), _alert(1, "critical")])
    assert sent.await_args.kwargs["body"] == "2 alerts — critical 1"


@pytest.mark.asyncio
async def test_no_stored_cooldown_never_delays_a_push(push, monkeypatch) -> None:
    sent, _ = push
    monkeypatch.setattr(store.db, "set_nx", AsyncMock(return_value=False))
    await ingest._announce(AGENT, "blog", [_alert(0, "high")])
    assert sent.await_count == 1


@pytest.mark.asyncio
async def test_a_batch_writes_one_audit_row_per_kind(push):
    alerts = [_alert(n, "medium") for n in range(1000)] + [_alert(1000, "critical")]
    for number, alert in enumerate(alerts):
        alert.path = f"/srv/f{number}.php"
    await ingest._announce(AGENT, "shop", alerts)

    ingest.audit_logger.log_security_event.assert_awaited_once()
    row = ingest.audit_logger.log_security_event.await_args.kwargs
    assert row["event_type"] == "wp_agent_fim"
    assert row["severity"] == "critical"
    assert row["details"]["event_id"] == "e1000"
    assert row["details"]["count"] == 1001
    assert row["details"]["severities"] == {"medium": 1000, "critical": 1}
    assert len(row["details"]["paths"]) == 20
