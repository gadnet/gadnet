from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from api.admin.voice import retention_cleanup
from api.admin.voice.assistant_session import direct_request, informational_reply
from api.admin.voice.status_reads import read_status
from api.infrastructure.persistence.retention_manager import (
    DataCategory,
    retention_stats_key,
)


def saved(category, when, **overrides):
    return {
        "category": category.value,
        "timestamp": when.isoformat(),
        "deleted_count": 1,
        "archived_count": 2,
        "anonymized_count": 0,
        **overrides,
    }


@pytest.mark.parametrize(
    ("question", "language"),
    [
        ("Kiedy ostatnio wykonano czyszczenie danych?", "pl"),
        ("Pokaż statystyki czyszczenia danych", "pl"),
        ("When did data retention cleanup last run?", "en"),
        ("Show retention cleanup status", "en"),
    ],
)
def test_retention_cleanup_questions_select_the_bounded_read(question, language):
    session = uuid4()
    assert informational_reply(question, "admin", session, language) is None
    command = direct_request(question, "admin", session)
    assert command.operation == "get_retention_cleanup"


@pytest.mark.parametrize("language", ["pl", "en"])
async def test_retention_uses_latest_daily_records_without_reusing_a_snapshot(
    monkeypatch, language
):
    now = datetime.now(UTC)
    yesterday = now - timedelta(days=1)
    prior = now - timedelta(days=2)
    category = DataCategory.DEVICE_DATA
    sessions = DataCategory.SESSION_DATA
    record_key = retention_stats_key(category, yesterday.date())
    earlier_key = retention_stats_key(category, prior.date())
    corrupted_key = retention_stats_key(sessions, yesterday.date())
    records = {
        record_key: saved(category, yesterday, internal="not for the reply"),
        earlier_key: saved(category, prior),
        corrupted_key: saved(sessions, yesterday, archived_count=True),
    }
    reader = AsyncMock(side_effect=lambda keys: [records.get(key) for key in keys])
    monkeypatch.setattr(
        retention_cleanup, "get_db", lambda: SimpleNamespace(mget_primary=reader)
    )
    reply = await read_status("get_retention_cleanup", language)
    assert reply.success
    assert reply.details["observation_status"] == "partial"
    assert reply.details["latest_recorded_at"] == yesterday.isoformat()
    assert reply.details["latest_by_category"] == {
        category.value: {
            "recorded_at": yesterday.isoformat(),
            "deleted_count": 1,
            "archived_count": 2,
            "anonymized_count": 0,
        },
    }
    assert reply.details["malformed_records"] == 1
    assert "not for the reply" not in repr(reply)

    records.pop(corrupted_key)
    records[record_key]["deleted_count"] = 20
    updated = await read_status("get_retention_cleanup", language)
    assert updated.details["observation_status"] == "complete"
    assert updated.details["latest_by_category"][category.value]["deleted_count"] == 20
    assert "20" in updated.message
    assert reader.await_count == 2
    assert len(set(reader.await_args.args[0])) == 7 * len(DataCategory)


async def test_retention_distinguishes_empty_redis_and_read_errors(monkeypatch):
    reader = AsyncMock(side_effect=lambda keys: [None] * len(keys))
    monkeypatch.setattr(
        retention_cleanup, "get_db", lambda: SimpleNamespace(mget_primary=reader)
    )
    absent = await read_status("get_retention_cleanup", "en")
    assert absent.success and absent.details["observation_status"] == "complete"
    assert absent.details["latest_recorded_at"] is None
    reader.side_effect = OSError
    unavailable = await read_status("get_retention_cleanup", "en")
    assert not unavailable.success
    assert unavailable.details["observation_status"] == "unavailable"
