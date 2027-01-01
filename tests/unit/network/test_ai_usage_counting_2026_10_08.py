from __future__ import annotations

import fnmatch
import json
from unittest.mock import patch

import pytest

class _KV:
    def __init__(self):
        self.kv: dict = {}

    async def get(self, key):
        return self.kv.get(key)

    async def set(self, key, value, expire=None, durable=True):
        self.kv[key] = value
        return True

    async def scan(self, cursor=0, match="*", count=100):
        return 0, [k for k in self.kv if fnmatch.fnmatch(k, match)]


@pytest.fixture
def ai_catalog():
    from api.network.ai_access import catalog as cat

    return cat.parse_catalog(
        json.loads(cat.BUNDLED_CATALOG_PATH.read_text(encoding="utf-8"))
    )


@pytest.mark.asyncio
async def test_old_gateway_rows_read_as_asked_plus_refused(ai_catalog):
    from api.network.ai_access import usage

    db = _KV()
    with patch("api.core.database.db", db), patch.object(
        usage, "usage_enabled", return_value=True
    ):
        day = usage._day(__import__("time").time())
        db.kv[usage.usage_key("gateway", day)] = {"192.168.1.20|chatgpt": [6, 4, 1.0]}
        rows = await usage.read_usage(1)
        assert rows[0]["queries"] == 10 and rows[0]["blocked"] == 4
        rec = usage.AIUsageRecorder("gateway")
        with patch(
            "api.network.ai_access.catalog.load_catalog", return_value=ai_catalog
        ):
            rec.record("192.168.1.20", "chatgpt.com", blocked=True)
        await rec.flush()
        stored = db.kv[usage.usage_key("gateway", day)]["192.168.1.20|chatgpt"]
        assert stored[:2] == [11, 5] and stored[3] == usage._ROW_FORMAT
        rows = await usage.read_usage(1)
    assert (rows[0]["queries"], rows[0]["blocked"]) == (11, 5)


@pytest.mark.asyncio
async def test_failed_flush_keeps_the_counts(ai_catalog):
    from api.network.ai_access import usage

    class _Flaky(_KV):
        fail = True

        async def set(self, key, value, expire=None, durable=True):
            if self.fail:
                raise RuntimeError("redis down")
            return await super().set(key, value, expire, durable)

    db = _Flaky()
    rec = usage.AIUsageRecorder("dns")
    with patch("api.core.database.db", db), patch.object(
        usage, "usage_enabled", return_value=True
    ), patch(
        "api.network.ai_access.catalog.load_catalog", return_value=ai_catalog
    ), patch.object(
        usage._logger, "warning"
    ):
        rec.record("192.168.1.20", "chatgpt.com", blocked=False)
        await rec.flush()
        db.fail = False
        rec.record("192.168.1.20", "chatgpt.com", blocked=False)
        await rec.flush()
        rows = await usage.read_usage(1)
    assert rows[0]["queries"] == 2


def test_service_counts_a_device_once_across_its_addresses():
    from api.network.ai_access import usage

    phone = {"device_uuid": "u-1"}
    rows = [
        {
            "ip": "192.168.1.20",
            "service": "chatgpt",
            "queries": 3,
            "blocked": 0,
            "device": phone,
        },
        {
            "ip": "fd00::20",
            "service": "chatgpt",
            "queries": 2,
            "blocked": 0,
            "device": phone,
        },
    ]
    out = usage.summarise_usage(rows)
    assert out["top_services"][0]["devices"] == 1
