#!/usr/bin/env python3

from __future__ import annotations

import pytest

from api.admin.routes import traffic_destinations as route
from api.core.exceptions import HTTPValidationError


class _FakeUser:
    username = "admin"


@pytest.fixture(autouse=True)
def _identity_translator(monkeypatch):
    monkeypatch.setattr(route, "_", lambda s, *a, **k: s)


@pytest.fixture(autouse=True)
def _allow_rate_limit(monkeypatch):

    async def _allowed(**kwargs):
        return route.RateLimitStatus.ALLOWED, {"remaining": 999, "reset_at": 0}

    monkeypatch.setattr(route.redis_rate_limiter, "check_rate_limit", _allowed)


@pytest.fixture(autouse=True)
def _per_device_mode(monkeypatch):
    from api.core import config as cfg_mod

    base = cfg_mod.get_config()
    monkeypatch.setattr(
        base.monitoring, "TRAFFIC_ACCT_MODE", "per-device", raising=False
    )


def _set_mode(monkeypatch, mode):
    from api.core import config as cfg_mod

    base = cfg_mod.get_config()
    monkeypatch.setattr(base.monitoring, "TRAFFIC_ACCT_MODE", mode, raising=False)


@pytest.fixture
def captured_audit(monkeypatch):
    events: list[dict] = []

    async def _fake_log(**kwargs):
        events.append(kwargs)

    monkeypatch.setattr(route.audit_logger, "log_security_event", _fake_log)
    return events


@pytest.fixture
def fake_aggregate(monkeypatch):
    calls: list[dict] = []

    async def _fake_get_cached(
        device_id, *, limit, direction, hours=None, classes=None
    ):
        calls.append(
            {
                "device_id": device_id,
                "limit": limit,
                "direction": direction,
                "hours": hours,
                "classes": classes,
            }
        )
        return {
            "device_id": device_id or "all",
            "items": [
                {
                    "domain": "github.com",
                    "ip": "140.82.121.4",
                    "bytes_out": 100,
                    "bytes_in": 900,
                    "conn_count": 2,
                    "first_seen": None,
                    "last_seen": None,
                    "country_code": "US",
                    "country_name": "United States",
                }
            ],
            "count": 1,
            "summary": {
                "total_bytes_out": 100,
                "total_bytes_in": 900,
                "unique_destinations": 1,
                "total_connections": 2,
                "top_talker": None,
            },
            "aggregated_at": "2026-05-29T12:00:00+00:00",
        }

    from api.network.traffic_accounting import aggregator as agg_mod

    monkeypatch.setattr(
        agg_mod.traffic_destinations_aggregator, "get_cached", _fake_get_cached
    )
    return calls


@pytest.mark.asyncio
async def test_all_devices_returns_shape_and_audits(captured_audit, fake_aggregate):
    result = await route.list_traffic_destinations(
        current_user=_FakeUser(), device_mac=None, direction="both", limit=50
    )
    assert result["count"] == 1
    assert result["items"][0]["domain"] == "github.com"
    assert "enabled" in result
    assert fake_aggregate[0]["device_id"] is None
    assert len(captured_audit) == 1
    assert captured_audit[0]["event_type"] == "security.traffic_destinations_viewed"
    assert captured_audit[0]["severity"] == "medium"


@pytest.mark.asyncio
async def test_device_mac_normalized_and_passed(captured_audit, fake_aggregate):
    await route.list_traffic_destinations(
        current_user=_FakeUser(),
        device_mac="AA-BB-CC-DD-EE-FF",
        direction="upload",
        limit=10,
    )
    assert fake_aggregate[0]["device_id"] == "aa:bb:cc:dd:ee:ff"
    assert fake_aggregate[0]["direction"] == "upload"


@pytest.mark.asyncio
async def test_invalid_mac_rejected(captured_audit, fake_aggregate):
    with pytest.raises(HTTPValidationError):
        await route.list_traffic_destinations(
            current_user=_FakeUser(),
            device_mac="not-a-mac",
            direction="both",
            limit=50,
        )
    assert fake_aggregate == []


@pytest.mark.asyncio
async def test_rate_limited_request_raises(captured_audit, fake_aggregate, monkeypatch):
    from api.core.exceptions import HTTPRateLimitError

    async def _limited(**kwargs):
        return route.RateLimitStatus.LIMITED, {"remaining": 0, "reset_at": 0}

    monkeypatch.setattr(route.redis_rate_limiter, "check_rate_limit", _limited)

    with pytest.raises(HTTPRateLimitError):
        await route.list_traffic_destinations(
            current_user=_FakeUser(), device_mac=None, direction="both", limit=50
        )
    assert fake_aggregate == []
    assert captured_audit == []


@pytest.mark.asyncio
async def test_aggregate_mode_forces_all_bucket(
    captured_audit, fake_aggregate, monkeypatch
):
    from api.core.database_keys import DatabaseKeys

    _set_mode(monkeypatch, "aggregate")
    result = await route.list_traffic_destinations(
        current_user=_FakeUser(),
        device_mac="AA-BB-CC-DD-EE-FF",
        direction="both",
        limit=50,
    )
    assert fake_aggregate[0]["device_id"] == DatabaseKeys.TRAFFIC_AGGREGATE_DEVICE_ID
    assert result["mode"] == "aggregate"
    assert result["enabled"] is True


@pytest.mark.asyncio
async def test_aggregate_mode_invalid_mac_not_rejected(
    captured_audit, fake_aggregate, monkeypatch
):
    _set_mode(monkeypatch, "aggregate")
    result = await route.list_traffic_destinations(
        current_user=_FakeUser(),
        device_mac="not-a-mac",
        direction="both",
        limit=50,
    )
    assert result["mode"] == "aggregate"


@pytest.mark.asyncio
async def test_off_mode_reports_disabled(captured_audit, fake_aggregate, monkeypatch):
    _set_mode(monkeypatch, "off")
    result = await route.list_traffic_destinations(
        current_user=_FakeUser(), device_mac=None, direction="both", limit=50
    )
    assert result["mode"] == "off"


def test_router_registered_in_admin_api():
    from api.admin.api import admin_api_router

    pending = [admin_api_router]
    paths = []
    while pending:
        router = pending.pop()
        for mounted in router.routes:
            child = getattr(mounted, "original_router", None)
            if child is not None:
                pending.append(child)
            else:
                paths.append(getattr(mounted, "path", ""))
    assert any("/traffic-destinations" in p for p in paths)


@pytest.mark.asyncio
async def test_limit_clamped_to_top_n(captured_audit, fake_aggregate, monkeypatch):
    from api.core import config as cfg_mod

    base = cfg_mod.get_config()
    monkeypatch.setattr(base.monitoring, "TRAFFIC_ACCT_TOP_N", 5, raising=False)
    await route.list_traffic_destinations(
        current_user=_FakeUser(), device_mac=None, direction="both", limit=500
    )
    assert fake_aggregate[0]["limit"] == 5


@pytest.mark.asyncio
async def test_period_and_types_reach_the_aggregator(captured_audit, fake_aggregate):
    await route.list_traffic_destinations(
        current_user=_FakeUser(),
        device_mac=None,
        direction="both",
        limit=50,
        hours=6,
        types="local, internet,bogus",
    )
    call = fake_aggregate[0]
    assert call["hours"] == 6
    assert call["classes"] == ("internet", "local")
    assert captured_audit[0]["details"]["types"] == ["internet", "local"]


@pytest.mark.asyncio
async def test_no_types_means_every_class(captured_audit, fake_aggregate):
    await route.list_traffic_destinations(
        current_user=_FakeUser(), device_mac=None, direction="both", limit=50
    )
    assert fake_aggregate[0]["classes"] == ("internet", "local", "router")
    assert fake_aggregate[0]["hours"] is None


@pytest.mark.asyncio
async def test_router_source_reads_the_router_bucket_in_both_modes(
    captured_audit, fake_aggregate, monkeypatch
):
    from api.core.database_keys import DatabaseKeys

    for mode in ("per-device", "aggregate"):
        _set_mode(monkeypatch, mode)
        result = await route.list_traffic_destinations(
            current_user=_FakeUser(),
            device_mac=None,
            direction="both",
            limit=50,
            source="router",
        )
        assert fake_aggregate[-1]["device_id"] == DatabaseKeys.TRAFFIC_ROUTER_DEVICE_ID
        assert result["source"] == "router"


@pytest.mark.asyncio
async def test_source_names_whose_traffic_the_figures_cover(
    captured_audit, fake_aggregate
):
    everyone = await route.list_traffic_destinations(
        current_user=_FakeUser(), device_mac=None, direction="both", limit=50
    )
    one = await route.list_traffic_destinations(
        current_user=_FakeUser(),
        device_mac="aa:bb:cc:dd:ee:ff",
        direction="both",
        limit=50,
    )
    assert everyone["source"] == "devices"
    assert one["source"] == "device"


def test_response_model_keeps_the_period_fields():
    payload = {
        "device_id": "all",
        "items": [
            {"ip": "1.1.1.1", "class": "internet", "bytes_out": 1, "bytes_in": 2}
        ],
        "count": 1,
        "summary": {},
        "enabled": True,
        "mode": "per-device",
        "top_talkers": [{"device_id": "aa:bb:cc:dd:ee:ff", "total_bytes": 3}],
        "by_class": {"internet": {"bytes_out": 1, "bytes_in": 2, "connections": 1}},
        "series": [{"start": "2026-09-29T12:00:00+00:00", "bytes_out": 1}],
        "classes": ["internet"],
        "source": "devices",
        "window": {
            "hours": 24,
            "since": "2026-09-28T12:15:00+00:00",
            "until": "2026-09-29T12:07:00+00:00",
            "bucket_seconds": 900,
            "retention_hours": 72,
            "history_since": None,
        },
    }
    dumped = route.TrafficDestinationsResponse.model_validate(payload).model_dump(
        by_alias=True
    )
    assert dumped["items"][0]["class"] == "internet"
    assert dumped["window"]["bucket_seconds"] == 900
    assert dumped["series"][0]["bytes_out"] == 1
    assert dumped["top_talkers"][0]["total_bytes"] == 3
    assert dumped["volume_basis"] == "since_first_seen"


def test_http_query_parsing_and_class_alias(captured_audit, monkeypatch):
    from unittest.mock import MagicMock

    from fastapi import FastAPI
    from fastapi.routing import APIRoute
    from fastapi.testclient import TestClient

    from api.network.traffic_accounting import aggregator as agg_mod

    seen: list[dict] = []

    async def _fake(device_id, *, limit, direction, hours=None, classes=None):
        seen.append({"device_id": device_id, "hours": hours, "classes": classes})
        return {
            "device_id": "all",
            "items": [{"ip": "1.1.1.1", "class": "internet", "bytes_out": 1}],
            "count": 1,
            "summary": {},
            "classes": list(classes or ()),
            "aggregated_at": None,
        }

    monkeypatch.setattr(agg_mod.traffic_destinations_aggregator, "get_cached", _fake)
    user = MagicMock()
    user.username = "admin"
    user.roles = ["admin"]
    app = FastAPI()
    app.include_router(route.traffic_destinations_router)
    for r in route.traffic_destinations_router.routes:
        if isinstance(r, APIRoute):
            for dep in r.dependant.dependencies:
                app.dependency_overrides[dep.call] = lambda: user
    client = TestClient(app)

    ok = client.get("/traffic-destinations?hours=6&types=internet")
    assert ok.status_code == 200, ok.text
    assert ok.json()["items"][0]["class"] == "internet"
    assert seen[-1]["hours"] == 6 and seen[-1]["classes"] == ("internet",)

    plain = client.get("/traffic-destinations")
    assert plain.status_code == 200
    assert seen[-1]["hours"] is None

    assert client.get("/traffic-destinations?hours=0").status_code == 422
    assert client.get("/traffic-destinations?source=someone").status_code == 422
