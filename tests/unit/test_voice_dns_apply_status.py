from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.admin.voice import dns_apply_status
from api.admin.voice.intent import quick_read_request
from api.admin.voice.status_reads import read_status
from api.network.dns_filter import apply_observation


@pytest.mark.parametrize(
    "prompt",
    [
        "Czy filtr DNS został zastosowany?",
        "Kiedy zastosowano reguły DNS?",
        "Did the last DNS policy apply succeed?",
        "When was the DNS filter last applied?",
    ],
)
def test_short_dns_apply_questions(prompt):
    command = quick_read_request(prompt, "admin")
    assert command is not None and command.operation == "get_dns_filter_apply"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("state", "polish", "english"),
    [
        ("reloaded", "przeładowano Unbound", "Unbound was reloaded"),
        ("unchanged", "bez przeładowania", "without reloading"),
        ("failed", "zakończyła się błędem", "failed"),
    ],
)
async def test_dns_apply_record_round_trip(monkeypatch, state, polish, english):
    storage = SimpleNamespace(set=AsyncMock(), mget_primary=AsyncMock())
    monkeypatch.setattr(apply_observation, "db", storage)
    monkeypatch.setattr(dns_apply_status, "db", storage)
    await apply_observation.record_policy_apply(state, 72)

    key, entry = storage.set.await_args.args
    assert key == apply_observation.POLICY_APPLY_KEY
    assert storage.set.await_args.kwargs == {"expire": 86400, "durable": False}
    assert set(entry) == {"state", "completed_at", "duration_ms"}
    storage.mget_primary.return_value = [{**entry, "error": "private example"}]
    for language, phrase in [("pl", polish), ("en", english)]:
        result = await read_status("get_dns_filter_apply", language)
        assert result.success and phrase in result.message
        assert result.details["age_seconds"] >= 0
        assert {k: v for k, v in result.details.items() if k != "age_seconds"} == entry
    storage.mget_primary.assert_awaited_with([key])


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("record", "age", "expected"),
    [
        (None, 0, "no_record"),
        ({"duration_ms": True}, 0, "unavailable"),
        ({"duration_ms": -1}, 0, "unavailable"),
        ({"state": "unknown"}, 0, "unavailable"),
        ({"completed_at": "2026-12-03T08:00:00"}, 0, "unavailable"),
        ({}, -60, "unavailable"),
        ({}, 86401, "unavailable"),
    ],
)
async def test_dns_apply_status_rejects_stale_or_invalid_data(
    monkeypatch, record, age, expected
):
    stamp = datetime.now(UTC) - timedelta(seconds=age)
    value = (
        None
        if record is None
        else {"state": "failed", "completed_at": stamp.isoformat(), "duration_ms": 22}
        | record
    )
    storage = SimpleNamespace(mget_primary=AsyncMock(return_value=[value]))
    monkeypatch.setattr(dns_apply_status, "db", storage)

    result = await dns_apply_status.dns_filter_apply_snapshot("pl")

    assert not result.success and result.details == {"state": expected}


@pytest.mark.asyncio
async def test_dns_apply_storage_failure_is_unavailable(monkeypatch):
    storage = SimpleNamespace(
        set=AsyncMock(side_effect=ConnectionError("private data")),
        mget_primary=AsyncMock(side_effect=ConnectionError("private data")),
    )
    monkeypatch.setattr(apply_observation, "db", storage)
    monkeypatch.setattr(dns_apply_status, "db", storage)

    await apply_observation.record_policy_apply("reloaded", 72)
    result = await dns_apply_status.dns_filter_apply_snapshot("en")

    assert not result.success and result.details == {"state": "unavailable"}
    assert "private data" not in result.message
