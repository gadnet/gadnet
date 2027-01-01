from __future__ import annotations

import json
import os
import time
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

import pytest


class _KV:
    def __init__(self):
        self.kv: dict = {}

    async def get(self, key):
        return self.kv.get(key)

    async def set(self, key, value, expire=None, durable=True):
        self.kv[key] = value
        return True


@pytest.fixture
def ai_catalog():
    from api.network.ai_access import catalog as cat

    return cat.parse_catalog(
        json.loads(cat.BUNDLED_CATALOG_PATH.read_text(encoding="utf-8"))
    )


@pytest.fixture
def history_dir(tmp_path: Path):
    from api.network.ai_access import usage

    directory = tmp_path / "history" / "ai-usage"
    with patch.object(usage, "_history_dir", return_value=directory):
        yield directory


def _today() -> str:
    from api.network.ai_access import usage

    return usage._day(time.time())


@pytest.mark.asyncio
async def test_confirmed_usage_uses_one_batch_and_propagates_unreadable_history(
    history_dir, monkeypatch
):
    from api.network.ai_access import usage

    today = _today()
    path = history_dir / f"dns-{today}.enc"
    row_key = "192.0.2.8|chatgpt"
    usage._write_history_sync(path, {row_key: [8, 2, 1.0, usage._ROW_FORMAT]})
    batch = AsyncMock(
        return_value=[{row_key: [2, 1, 1.0, usage._ROW_FORMAT]}, None, None, None]
    )
    prune = AsyncMock()
    monkeypatch.setattr(usage, "prune_history", prune)
    monkeypatch.setattr(usage, "retention_days", lambda: 1)
    with patch("api.core.database.db", SimpleNamespace(mget_confirmed_records=batch)):
        rows, daily = await usage.read_usage_with_daily(7, confirmed=True)
        assert daily == [{"day": today, "queries": 8, "blocked": 2}]
        assert rows[0]["sources"] == {"dns": [8, 2]}
        batch.assert_awaited_once_with(
            [usage.usage_key(source, today) for source in usage.SOURCES]
            + [f"{usage.USAGE_KEY_PREFIX}{today}"]
        )
        batch.reset_mock()
        no_rows, totals = await usage.read_usage_with_daily(
            1, confirmed=True, service_id="chatgpt", include_rows=False
        )
        assert no_rows == [] and totals == daily
        batch.assert_awaited_once_with(
            [usage.usage_key(source, today) for source in usage.SOURCES]
            + [f"{usage.USAGE_KEY_PREFIX}{today}"]
        )
        valid_records = batch.return_value
        batch.return_value = ["malformed", None, None, None]
        with pytest.raises(ValueError, match="storage record"):
            await usage.read_usage_with_daily(7, confirmed=True)
        batch.return_value = valid_records
        monkeypatch.setattr(usage, "_read_history_sync", Mock(side_effect=OSError))
        with pytest.raises(OSError):
            await usage.read_usage_with_daily(7, confirmed=True)
    prune.assert_not_awaited()


@pytest.mark.asyncio
async def test_flush_writes_an_encrypted_copy_outside_redis(ai_catalog, history_dir):
    from api.network.ai_access import usage

    db = _KV()
    rec = usage.AIUsageRecorder("dns")
    with patch("api.core.database.db", db), patch.object(
        usage, "usage_enabled", return_value=True
    ), patch("api.network.ai_access.catalog.load_catalog", return_value=ai_catalog):
        rec.record("192.168.1.20", "chatgpt.com", blocked=False)
        await rec.flush()
    path = history_dir / f"dns-{_today()}.enc"
    blob = path.read_bytes()
    assert b"192.168.1.20" not in blob and b"chatgpt" not in blob
    assert usage._read_history_sync(path)["192.168.1.20|chatgpt"][:2] == [1, 0]
    if os.name == "posix":
        assert path.stat().st_mode & 0o777 == 0o660
        assert history_dir.stat().st_mode & 0o007 == 0


@pytest.mark.asyncio
async def test_reader_and_flush_keep_the_fuller_copy_after_a_rollback(
    ai_catalog, history_dir
):
    from api.network.ai_access import usage

    db = _KV()
    day = _today()
    key = usage.usage_key("dns", day)
    with patch("api.core.database.db", db), patch.object(
        usage, "usage_enabled", return_value=True
    ), patch("api.network.ai_access.catalog.load_catalog", return_value=ai_catalog):
        rec = usage.AIUsageRecorder("dns")
        for _ in range(9):
            rec.record("192.168.1.20", "chatgpt.com", blocked=False)
        await rec.flush()
        db.kv[key] = {"192.168.1.20|chatgpt": [2, 0, 1.0, usage._ROW_FORMAT]}
        rows = await usage.read_usage(1)
        assert rows[0]["queries"] == 9
        rec = usage.AIUsageRecorder("dns")
        rec.record("192.168.1.20", "chatgpt.com", blocked=False)
        await rec.flush()
        assert db.kv[key]["192.168.1.20|chatgpt"][0] == 10
        assert (await usage.read_usage(1))[0]["queries"] == 10


@pytest.mark.asyncio
async def test_a_history_day_missing_from_redis_still_reaches_the_chart(
    history_dir,
):
    from api.network.ai_access import usage

    yesterday = (datetime.now().date() - timedelta(days=1)).isoformat()
    usage._write_history_sync(
        history_dir / f"gateway-{yesterday}.enc",
        {"192.168.1.30|claude": [5, 2, 1.0, usage._ROW_FORMAT]},
    )
    with patch("api.core.database.db", _KV()):
        rows, daily = await usage.read_usage_with_daily(7)
    assert [(r["ip"], r["queries"], r["blocked"]) for r in rows] == [
        ("192.168.1.30", 5, 2)
    ]
    assert rows[0]["sources"] == {"gateway": [5, 2]}
    assert {"day": yesterday, "queries": 5, "blocked": 2} in daily


def test_merge_max_takes_each_counter_from_the_fuller_copy():
    from api.network.ai_access import usage

    merged = usage._merge_max(
        "gateway",
        {"a|x": [3, 1, 5.0, 1], "b|y": [1, 0, 1.0, 1], "bad": "x"},
        {"a|x": [2, 2, 9.0, 1], "c|z": [4, 1, 2.0]},
        None,
    )
    assert merged == {
        "a|x": [3, 2, 9.0, 1],
        "b|y": [1, 0, 1.0, 1],
        "c|z": [5, 1, 2.0, 1],
    }


@pytest.mark.asyncio
async def test_unreadable_copy_counts_as_none(history_dir):
    from api.network.ai_access import usage

    history_dir.mkdir(parents=True)
    (history_dir / f"dns-{_today()}.enc").write_bytes(b"torn")
    assert await usage._read_history("dns", _today()) is None


def test_prune_drops_only_this_sources_days_past_the_retention(tmp_path: Path):
    from api.network.ai_access import usage

    for name in (
        "dns-2026-10-01.enc",
        "dns-2026-10-18.enc",
        "gateway-2026-10-01.enc",
        "dns-notes.txt",
    ):
        (tmp_path / name).write_bytes(b"x")
    assert usage._prune_history_sync(tmp_path, "dns", "2026-10-12") == 1
    assert sorted(os.listdir(tmp_path)) == [
        "dns-2026-10-18.enc",
        "dns-notes.txt",
        "gateway-2026-10-01.enc",
    ]


def test_history_dir_is_off_without_the_router_tree(tmp_path: Path):
    from api.network.ai_access import usage

    with patch.object(
        usage, "_setting", return_value=str(tmp_path / "x" / "history" / "ai-usage")
    ):
        assert usage._history_dir() is None
    (tmp_path / "x").mkdir()
    target = tmp_path / "x" / "history" / "ai-usage"
    with patch.object(usage, "_setting", return_value=str(target)):
        assert usage._history_dir() == target
    with patch.object(usage, "_setting", return_value=""):
        assert usage._history_dir() is None


@pytest.mark.asyncio
async def test_failed_history_write_keeps_redis_and_warns_once(ai_catalog, history_dir):
    from api.network.ai_access import usage

    db = _KV()
    rec = usage.AIUsageRecorder("browser")
    with patch("api.core.database.db", db), patch.object(
        usage, "usage_enabled", return_value=True
    ), patch(
        "api.network.ai_access.catalog.load_catalog", return_value=ai_catalog
    ), patch.object(
        usage, "_write_history_sync", side_effect=OSError("read-only")
    ), patch.object(
        usage._logger, "warning"
    ) as warn:
        for _ in range(2):
            rec.record("192.168.1.40", "chatgpt.com", blocked=True)
            await rec.flush()
    assert db.kv[usage.usage_key("browser", _today())]["192.168.1.40|chatgpt"][:2] == [
        2,
        2,
    ]
    assert warn.call_count == 1
    assert not rec._pending


async def test_an_idle_source_still_expires_its_old_days(history_dir):
    from api.network.ai_access import usage

    history_dir.mkdir(parents=True)
    (history_dir / "gateway-2000-01-01.enc").write_bytes(b"x")
    usage._pruned_at.clear()
    recorder = usage.AIUsageRecorder("gateway")
    await recorder.maybe_flush()
    assert not (history_dir / "gateway-2000-01-01.enc").exists()
