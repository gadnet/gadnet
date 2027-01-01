import asyncio
from types import SimpleNamespace

import pytest

from api.core import database
from api.startup import startup_helpers


@pytest.fixture
def probe(monkeypatch, tmp_path):
    config = SimpleNamespace(database=SimpleNamespace(DATA_DIR=str(tmp_path)))
    monkeypatch.setattr(database, "get_config", lambda: config)
    return object.__new__(database.UnifiedDatabase)


async def test_readback_mismatch_is_not_available(probe, monkeypatch, tmp_path):
    monkeypatch.setattr(database.json, "loads", lambda *args, **kwargs: {"wrong": True})
    monkeypatch.setattr(database.json, "load", lambda *args, **kwargs: {"wrong": True})

    health = await probe._check_file_health()

    assert health["available"] is False
    assert health["read_write_test"] is False
    assert health["directory_writable"] is True
    assert health["error"] == "File backend read/write verification failed"
    assert list(tmp_path.iterdir()) == []


async def test_probe_preserves_existing_file(probe, tmp_path):
    existing = tmp_path / "health_check.tmp"
    existing.write_text("existing data", encoding="utf-8")

    health = await probe._check_file_health()

    assert health["available"] is True
    assert health["read_write_test"] is True
    assert existing.exists()
    assert existing.read_text(encoding="utf-8") == "existing data"
    assert list(tmp_path.iterdir()) == [existing]


async def test_concurrent_probes_are_independent(probe, tmp_path):
    results = await asyncio.wait_for(
        asyncio.gather(*(probe._check_file_health() for _ in range(4))), timeout=5
    )

    assert all(result["available"] for result in results)
    assert all(result["read_write_test"] for result in results)
    assert list(tmp_path.iterdir()) == []


async def test_startup_refuses_mismatched_file_fallback(probe, monkeypatch):
    monkeypatch.setattr(database, "db", probe)
    monkeypatch.setattr(startup_helpers, "IS_DEVELOPMENT", True)
    monkeypatch.setattr(database.json, "loads", lambda *args, **kwargs: {"wrong": True})
    monkeypatch.setattr(database.json, "load", lambda *args, **kwargs: {"wrong": True})

    readiness = await startup_helpers.wait_for_critical_services(max_wait_seconds=0)

    assert readiness["success"] is False
    assert readiness["file_backend"]["available"] is False
