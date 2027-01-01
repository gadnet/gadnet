from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest

from api.core.database import RedisBackend


@pytest.mark.parametrize("kind", ["session_tokens", "session_grants"])
def test_remote_session_indexes_are_native_sets_in_both_sync_directions(kind):
    from api.core.database import EXPECTED_NON_STRING_PREFIXES, SET_TYPE_PREFIXES

    prefix = f"browser:remote:{kind}:"
    assert prefix in SET_TYPE_PREFIXES
    assert prefix in EXPECTED_NON_STRING_PREFIXES


def _make_backend(*, sadd_side_effects, srem_side_effects=None):
    backend = RedisBackend()
    client = MagicMock()
    client.sadd = AsyncMock(side_effect=list(sadd_side_effects))
    client.srem = AsyncMock(side_effect=list(srem_side_effects or [0]))
    client.delete = AsyncMock(return_value=1)
    backend.client = client
    return backend, client


@pytest.mark.asyncio
async def test_sadd_self_heals_on_wrongtype_for_cache_tags(caplog):
    wrongtype = Exception(
        "WRONGTYPE Operation against a key holding the wrong kind of value"
    )
    backend, client = _make_backend(sadd_side_effects=[wrongtype, 1])

    with caplog.at_level("WARNING"):
        result = await backend.sadd("cache_tags:network", "entry-key-1")

    assert result == 1
    client.delete.assert_awaited_once_with("cache_tags:network")
    assert client.sadd.await_count == 2
    assert any(
        "cache_tags:network" in record.getMessage()
        and "self-healing" in record.getMessage()
        for record in caplog.records
    )


@pytest.mark.asyncio
async def test_sadd_self_heals_on_wrongtype_for_zone_devices_index():
    wrongtype = Exception("WRONGTYPE wrong type")
    backend, client = _make_backend(sadd_side_effects=[wrongtype, 3])

    result = await backend.sadd("zone:devices_index:admin", "assignment:aa_admin")

    assert result == 3
    client.delete.assert_awaited_once_with("zone:devices_index:admin")


@pytest.mark.asyncio
async def test_native_notification_index_recovers_from_old_string_value():
    key = "browser:notification_index:paired-device"
    backend, client = _make_backend(sadd_side_effects=[Exception("WRONGTYPE"), 1])
    client.smembers = AsyncMock(
        side_effect=[Exception("WRONGTYPE"), {b"new-device-alert"}]
    )

    assert await backend.smembers(key) == set()
    client.delete.assert_awaited_once_with(key)
    assert await backend.sadd(key, "new-device-alert") == 1
    assert await backend.smembers(key) == {"new-device-alert"}


@pytest.mark.asyncio
async def test_sadd_self_heals_on_wrongtype_for_admin_active_last_5min():
    wrongtype = Exception("WRONGTYPE wrong type")
    backend, client = _make_backend(sadd_side_effects=[wrongtype, 1])

    result = await backend.sadd("admin:active_last_5min", "michal")

    assert result == 1
    client.delete.assert_awaited_once_with("admin:active_last_5min")
    assert client.sadd.await_count == 2


@pytest.mark.asyncio
async def test_sadd_no_self_heal_on_unregistered_prefix(caplog):
    wrongtype = Exception("WRONGTYPE")
    backend, client = _make_backend(sadd_side_effects=[wrongtype])

    with caplog.at_level("ERROR"):
        result = await backend.sadd("mystery:keyspace", "x")

    assert result == 0
    client.delete.assert_not_awaited()
    assert client.sadd.await_count == 1
    assert any("Redis sadd error" in record.getMessage() for record in caplog.records)


@pytest.mark.asyncio
async def test_sadd_no_self_heal_on_non_wrongtype_exception(caplog):
    backend, client = _make_backend(sadd_side_effects=[ConnectionResetError("boom")])

    with caplog.at_level("ERROR"):
        result = await backend.sadd("cache_tags:network", "x")

    assert result == 0
    client.delete.assert_not_awaited()


@pytest.mark.asyncio
async def test_sadd_self_heal_retry_failure_returns_zero(caplog):
    wrongtype = Exception("WRONGTYPE")
    retry_fail = Exception("post-DEL retry failed")
    backend, client = _make_backend(sadd_side_effects=[wrongtype, retry_fail])

    with caplog.at_level("ERROR"):
        result = await backend.sadd("cache_tags:network", "x")

    assert result == 0
    client.delete.assert_awaited_once()
    assert client.sadd.await_count == 2
    assert any(
        "retry after self-heal failed" in record.getMessage()
        for record in caplog.records
    )


@pytest.mark.asyncio
async def test_srem_self_heals_on_wrongtype_by_deleting_stale_key():
    wrongtype = Exception("WRONGTYPE Operation against a key")
    backend, client = _make_backend(
        sadd_side_effects=[],
        srem_side_effects=[wrongtype],
    )

    result = await backend.srem("cache_tags:network", "stale-entry")

    assert result == 0
    client.delete.assert_awaited_once_with("cache_tags:network")
    assert client.srem.await_count == 1
