from __future__ import annotations

import logging

import pytest

from api.core.database import (
    SET_TYPE_PREFIXES,
    RedisBackend,
    _is_non_string_keyspace,
)


def test_traffic_dest_classified_non_string():
    assert _is_non_string_keyspace("traffic:dest:__all__:2471af3585970b63") is True
    assert _is_non_string_keyspace("traffic:dest:aa:bb:cc:1.2.3.4") is True


def test_traffic_dest_index_classified_non_string():
    assert _is_non_string_keyspace("traffic:dest:index:__all__") is True


def test_plain_string_key_still_string():
    assert _is_non_string_keyspace("cache:admin:dashboard:shared") is False


def test_traffic_dest_not_eligible_for_set_self_heal():
    assert not any(p.startswith("traffic:dest") for p in SET_TYPE_PREFIXES)


@pytest.mark.asyncio
async def test_wrong_key_type_report_traffic_dest_no_warning(caplog):
    backend = RedisBackend()

    class _FakeClient:
        async def type(self, key):  # noqa: A003
            return "hash"

    backend.client = _FakeClient()

    with caplog.at_level(logging.WARNING, logger="api.core.database"):
        await backend._report_wrong_key_type("traffic:dest:__all__:deadbeef")

    assert not any(
        "expected 'string'. Skipping GET" in rec.message for rec in caplog.records
    )
