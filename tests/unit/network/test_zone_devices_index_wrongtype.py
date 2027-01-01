from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest


def _make_fake_db(*, sadd_returns: list[int], type_value: str):
    fake_db = MagicMock()
    sadd_calls: list[tuple] = []
    delete_calls: list[str] = []

    async def fake_sadd(key, *members):
        sadd_calls.append((key, members))
        idx = len(sadd_calls) - 1
        return sadd_returns[idx] if idx < len(sadd_returns) else sadd_returns[-1]

    async def fake_srem(key, *members):
        return 0

    async def fake_delete(key):
        delete_calls.append(key)
        return True

    fake_db.sadd = fake_sadd
    fake_db.srem = fake_srem
    fake_db.delete = fake_delete

    inner_client = MagicMock()
    inner_client.type = AsyncMock(return_value=type_value)
    fake_db.client = inner_client

    return fake_db, sadd_calls, delete_calls


@pytest.mark.asyncio
async def test_index_assignment_self_heals_from_wrongtype(caplog):
    from api.network.zones.services.device_service import DeviceService

    svc = DeviceService(zones_dict={})
    fake_db, sadd_calls, delete_calls = _make_fake_db(
        sadd_returns=[0, 1], type_value="string"
    )

    with patch("api.network.zones.services.device_service.db", fake_db):
        with caplog.at_level("WARNING"):
            await svc._index_assignment("admin", "zone_assignment:aabbcc_admin")

    assert delete_calls == ["zone:devices_index:admin"]
    assert len(sadd_calls) == 2
    assert sadd_calls[0][0] == "zone:devices_index:admin"
    assert sadd_calls[1][0] == "zone:devices_index:admin"
    assert any(
        "string" in record.getMessage() for record in caplog.records
    ), "Self-heal must log the wrong type so the upstream writer is findable"


@pytest.mark.asyncio
async def test_index_assignment_skips_self_heal_when_already_set():
    from api.network.zones.services.device_service import DeviceService

    svc = DeviceService(zones_dict={})
    fake_db, _sadd_calls, delete_calls = _make_fake_db(
        sadd_returns=[0], type_value="set"
    )

    with patch("api.network.zones.services.device_service.db", fake_db):
        await svc._index_assignment("admin", "zone_assignment:aabbcc_admin")

    assert delete_calls == []


@pytest.mark.asyncio
async def test_index_assignment_skips_self_heal_when_key_missing():
    from api.network.zones.services.device_service import DeviceService

    svc = DeviceService(zones_dict={})
    fake_db, _sadd_calls, delete_calls = _make_fake_db(
        sadd_returns=[0], type_value="none"
    )

    with patch("api.network.zones.services.device_service.db", fake_db):
        await svc._index_assignment("admin", "zone_assignment:aabbcc_admin")

    assert delete_calls == []
