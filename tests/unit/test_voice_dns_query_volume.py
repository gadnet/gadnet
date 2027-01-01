from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from api.admin.voice import dns_query_volume
from api.admin.voice.command_intent import quick_plan_request
from api.core import database
from api.network.dns_filter import dns_stats

_PUBLISHED_AT = 1_798_000_000
_START = _PUBLISHED_AT - 3100


@pytest.mark.parametrize(
    "question, hours",
    [
        ("Statystyki DNS", None),
        ("Ile było zapytań DNS w ostatniej godzinie?", 1),
        ("Pokaż statystyki DNS z ostatnich 6 godzin", 6),
        ("Ile zapytań DNS zablokowano w ostatnich 24 godzinach?", 24),
        ("Ile zapytań i blokad DNS w ostatnich 24h?", 24),
        ("How many DNS queries were blocked in the last 24 hours?", 24),
        ("Show DNS stats for the last hour", 1),
        ("How many DNS queries were there in the last 6 hours?", 6),
        ("Show DNS statistics for the last 2 hours", 2),
    ],
)
def test_query_counts_intent_preserves_requested_window(question, hours):
    command = quick_plan_request(question, "admin")
    assert (command.operation, command.traffic_hours) == ("get_dns_query_counts", hours)


def _snapshot(**overrides):
    return {
        "queries": 110,
        "blocked": 19,
        "window_hours": 1,
        "window_start": _START,
        "coverage_start": _START,
        "gaps": [],
        "top_queried": [{"domain": "private.example", "count": 10}],
        **overrides,
    }


@pytest.mark.parametrize(
    "overrides, available, partial",
    [
        ({}, True, False),
        ({"coverage_start": _START + 60}, True, True),
        ({"gaps": [{"start": _START, "end": _START + 90}]}, True, True),
        ({"queries": 0, "blocked": 0}, True, False),
        (
            {
                "queries": 0,
                "blocked": 0,
                "gaps": [{"start": _START, "end": _PUBLISHED_AT}],
            },
            False,
            False,
        ),
        ({"queries": -1}, False, False),
        ({"window_hours": 6}, False, False),
        ({"gaps": [{"start": None, "end": 42}]}, False, False),
    ],
)
async def test_dns_query_volume_validates_coverage_and_never_exposes_domains(
    monkeypatch, overrides, available, partial
):
    source = AsyncMock(
        return_value=(_snapshot(**overrides), _PUBLISHED_AT, "redis_snapshot")
    )
    monkeypatch.setattr(dns_stats.dns_stats_aggregator, "read_volume", source)
    monkeypatch.setattr(
        dns_query_volume, "time", SimpleNamespace(time=lambda: _PUBLISHED_AT + 12)
    )

    answer = await dns_query_volume.dns_query_volume_snapshot("pl", hours=1)

    assert answer.success is available
    source.assert_awaited_once_with(1)
    assert "private.example" not in answer.model_dump_json()
    if available:
        assert answer.details["queries"] == overrides.get("queries", 110)
        assert answer.details["snapshot_age_seconds"] == 12
        assert answer.details["partial"] is partial
        assert ("tylko część" in answer.message) is partial
    else:
        assert not answer.details and "niedostępne" in answer.message


async def test_dns_query_volume_does_not_substitute_an_unsupported_window(monkeypatch):
    source = AsyncMock()
    monkeypatch.setattr(dns_stats.dns_stats_aggregator, "read_volume", source)
    answer = await dns_query_volume.dns_query_volume_snapshot("en", hours=2)
    source.assert_not_awaited()
    assert not answer.success
    assert "1, 6 or 24" in answer.message


@pytest.mark.parametrize("remaining_ms", [275_000, -2, -1, 300_001])
async def test_dns_query_mirror_reads_value_and_age_atomically(
    monkeypatch, remaining_ms
):
    data = _snapshot()
    pipe = MagicMock(execute=AsyncMock(return_value=[b"payload", remaining_ms]))
    client = MagicMock()
    client.pipeline.return_value.__aenter__.return_value = pipe
    decode = AsyncMock(return_value=data)
    store = SimpleNamespace(
        use_redis=True,
        redis_backend=SimpleNamespace(client=client, _decode_batch_value=decode),
    )
    monkeypatch.setattr(database, "get_db", lambda: store)
    monkeypatch.setattr(dns_stats, "time", SimpleNamespace(time=lambda: _PUBLISHED_AT))

    measured = await dns_stats._read_mirrored_volume(1)

    client.pipeline.assert_called_once_with(transaction=True)
    pipe.get.assert_called_once_with("dns:stats:snapshot:1")
    pipe.pttl.assert_called_once_with("dns:stats:snapshot:1")
    if remaining_ms == 275_000:
        assert measured == (data, _PUBLISHED_AT - 25, "redis_snapshot")
        decode.assert_awaited_once_with("dns:stats:snapshot:1", b"payload")
    else:
        assert measured is None
        decode.assert_not_awaited()
