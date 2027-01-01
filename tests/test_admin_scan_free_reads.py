from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, patch

import pytest


@pytest.mark.asyncio
class TestUsersListCache:
    async def test_empty_fetch_is_not_cached_and_falls_back_to_empty_list(
        self, monkeypatch
    ):
        from api.admin.routes import users as users_module

        captured: dict = {}

        async def fake_get_or_compute(
            key, compute_fn, ttl=None, tags=None, encrypt=False, **kwargs
        ):
            captured["key"] = key
            captured["ttl"] = ttl
            captured["tags"] = tags
            captured["encrypt"] = encrypt
            result = compute_fn()
            if asyncio.iscoroutine(result):
                result = await result
            captured["compute_result"] = result
            return result

        from api.cache.advanced_cache import advanced_cache

        monkeypatch.setattr(advanced_cache, "get_or_compute", fake_get_or_compute)
        monkeypatch.setattr(
            users_module,
            "_fetch_all_users_batch",
            AsyncMock(return_value=[]),
        )

        result = await users_module._get_all_users_cached()

        assert captured["compute_result"] is None
        assert result == []
        assert captured["encrypt"] is True
        assert "users" in (captured["tags"] or [])
        assert captured["key"] == "cache:admin:users:list_raw"

    async def test_ttl_reads_system_conf_knob(self, monkeypatch):
        import api.core.config as config_module
        from api.admin.routes import users as users_module

        captured: dict = {}

        async def fake_get_or_compute(key, compute_fn, ttl=None, **kwargs):
            captured["ttl"] = ttl
            return [{"username": "admin"}]

        from api.cache.advanced_cache import advanced_cache

        monkeypatch.setattr(advanced_cache, "get_or_compute", fake_get_or_compute)

        original = config_module._get_system_value

        def spy(key, default=None, value_type=str):
            if key == "ADMIN_USERS_LIST_CACHE_TTL_SEC":
                return 123
            return original(key, default, value_type)

        monkeypatch.setattr(config_module, "_get_system_value", spy)

        result = await users_module._get_all_users_cached()

        assert captured["ttl"] == 123
        assert result == [{"username": "admin"}]


@pytest.fixture(autouse=True)
def _init_db_proxy():
    from api.core.database import get_db, set_db

    try:
        set_db(get_db())
    except Exception:
        pass


@pytest.mark.asyncio
class TestAnomalyAlertIndex:
    async def test_resolve_alert_reasserts_index_membership(self):
        import datetime as dt
        import importlib

        ad = importlib.import_module("api.detection.anomaly_detector")

        detector = ad.EnhancedAnomalyDetector()
        alert = ad.AnomalyAlert(
            id="alert-1",
            type=ad.AnomalyType.TRAFFIC_SPIKE,
            severity=ad.AnomalySeverity.LOW,
            confidence=0.9,
            description="test",
            detected_at=dt.datetime.now(dt.UTC),
            source="test",
            metadata={},
        )
        detector.active_alerts[alert.id] = alert

        with (
            patch.object(ad, "db") as mock_db,
            patch("api.core.worker_mode.is_separate_worker_mode", return_value=False),
        ):
            mock_db.set = AsyncMock(return_value=True)
            mock_db.zadd = AsyncMock(return_value=1)

            assert await detector.resolve_alert("alert-1") is True

            zadd_calls = mock_db.zadd.call_args_list
            assert zadd_calls, "resolve must ZADD the alert into the time index"
            assert zadd_calls[0].args[0] == ad.INDEX_ANOMALY_ALERT
            assert zadd_calls[0].args[1] == "anomaly_alert:alert-1"

    async def test_cleanup_prunes_index_by_retention_horizon(self):
        import importlib

        ad = importlib.import_module("api.detection.anomaly_detector")

        detector = ad.EnhancedAnomalyDetector()

        with patch.object(ad, "db") as mock_db:
            mock_db.zremrangebyscore = AsyncMock(return_value=0)

            await detector._cleanup_old_alerts()

            prune_calls = mock_db.zremrangebyscore.call_args_list
            assert prune_calls, "cleanup must prune the anomaly-alert index"
            assert prune_calls[0].args[0] == ad.INDEX_ANOMALY_ALERT


class TestSecurityValidationLogIndex:
    def test_no_keyspace_scan_left_in_security_dashboard(self):
        from pathlib import Path

        src = Path("router/api/admin/dashboards/security.py").read_text(
            encoding="utf-8"
        )
        assert 'db.keys("validation_log:*")' not in src
        assert "INDEX_VALIDATION_LOG" in src
