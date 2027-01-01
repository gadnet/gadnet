from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

MAC = "aa:bb:cc:dd:ee:01"
IP = "192.0.2.10"


def _mget_for(records: dict[str, dict]):
    async def _mget(keys):
        return [records.get(k) for k in keys]

    return _mget


@pytest.mark.asyncio
async def test_ips_blocked_list_resolves_names_in_one_mget():
    from api.admin.dashboards import anomaly as anomaly_routes
    from api.network.firewall import FirewallAction

    now = datetime.now(UTC)
    rules = [
        SimpleNamespace(
            created_by="ips_enforcer",
            action=FirewallAction.DROP,
            source_mac=MAC,
            rule_id="r1",
            created_at=now,
            expires_at=None,
        ),
        SimpleNamespace(
            created_by="ips_enforcer",
            action=FirewallAction.DROP,
            source_mac="aa:bb:cc:dd:ee:02",
            rule_id="r2",
            created_at=now,
            expires_at=None,
        ),
        SimpleNamespace(
            created_by="admin",
            action=FirewallAction.DROP,
            source_mac="aa:bb:cc:dd:ee:03",
            rule_id="r3",
            created_at=now,
            expires_at=None,
        ),
    ]
    mget_calls: list[list[str]] = []
    records = {
        f"device:{MAC}": {"name": "Kitchen tablet"},
        "device_info:aa:bb:cc:dd:ee:02": {"hostname": "unknown", "vendor": "Sonos"},
    }

    async def _mget(keys):
        mget_calls.append(list(keys))
        return [records.get(k) for k in keys]

    with (
        patch(
            "api.network.firewall.firewall_manager.get_active_rules",
            new=AsyncMock(return_value=rules),
        ),
        patch("api.devices.identity.db") as mock_db,
    ):
        mock_db.mget = AsyncMock(side_effect=_mget)
        result = await anomaly_routes.list_ips_blocked_devices(
            current_user=SimpleNamespace(username="admin")
        )

    assert result["count"] == 2
    by_mac = {row["mac"]: row for row in result["blocked"]}
    assert by_mac[MAC]["device_name"] == "Kitchen tablet"
    assert by_mac[MAC]["identity"]["name_source"] == "custom"
    assert by_mac["aa:bb:cc:dd:ee:02"]["device_name"] == "Sonos ee:02"
    assert len(mget_calls) == 1 and len(mget_calls[0]) == 4


@pytest.mark.asyncio
async def test_anomaly_identity_for_ip_uses_custom_name_and_zone():
    from api.detection.anomaly_detector import anomaly_detector

    async def fake_get(key):
        if key == f"dhcp_lease_by_ip:{IP}":
            return {"mac_address": MAC}
        return None

    with patch("api.devices.identity.db") as mock_db:
        mock_db.get = AsyncMock(side_effect=fake_get)
        mock_db.mget = AsyncMock(
            side_effect=_mget_for(
                {
                    f"device_info:{MAC}": {
                        "hostname": "unknown",
                        "device_type": "camera",
                        "zone": "iot",
                        "os": "Linux (embedded)",
                    },
                    f"device:{MAC}": {"name": "Porch camera"},
                }
            )
        )
        identity = await anomaly_detector._identity_for_ip(IP, None)

    assert identity == {
        "mac": MAC,
        "device_type": "camera",
        "hostname": "Porch camera",
        "zone": "iot",
        "os": "Linux (embedded)",
    }


@pytest.mark.asyncio
async def test_anomaly_identity_for_ip_unknown_ip_is_none():
    from api.detection.anomaly_detector import anomaly_detector

    with patch("api.devices.identity.db") as mock_db:
        mock_db.get = AsyncMock(return_value=None)
        assert await anomaly_detector._identity_for_ip(IP, None) is None


@pytest.mark.asyncio
async def test_anomaly_identity_mac_fallback_label_is_not_a_hostname():
    from api.detection.anomaly_detector import anomaly_detector

    async def fake_get(key):
        if key == f"dhcp_lease_by_ip:{IP}":
            return {"mac_address": MAC}
        return None

    with patch("api.devices.identity.db") as mock_db:
        mock_db.get = AsyncMock(side_effect=fake_get)
        mock_db.mget = AsyncMock(return_value=[None, None])
        identity = await anomaly_detector._identity_for_ip(IP, None)
    assert identity == {"mac": MAC}


@pytest.mark.asyncio
async def test_zones_live_device_names_overlay():
    from api.admin.routes import zones as zones_routes

    with patch("api.devices.identity.db") as mock_db:
        mock_db.mget = AsyncMock(
            side_effect=_mget_for({f"device:{MAC}": {"name": "Kitchen tablet"}})
        )
        names = await zones_routes._live_device_names(
            ["AA:BB:CC:DD:EE:01", "not-a-mac", ""]
        )
    assert names == {"AA:BB:CC:DD:EE:01": "Kitchen tablet"}
    assert await zones_routes._live_device_names([]) == {}


class _FakeUser:
    username = "admin"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("talker_id", "expected_name"),
    [(MAC, "Kitchen tablet"), (f"ip:{IP}", "admin-laptop")],
)
async def test_traffic_top_talker_identity(monkeypatch, talker_id, expected_name):
    from api.admin.routes import traffic_destinations as route
    from api.core import config as cfg_mod
    from api.network.traffic_accounting import aggregator as agg_mod

    monkeypatch.setattr(route, "_", lambda s, *a, **k: s)

    async def _allowed(**kwargs):
        return route.RateLimitStatus.ALLOWED, {"remaining": 999, "reset_at": 0}

    monkeypatch.setattr(route.redis_rate_limiter, "check_rate_limit", _allowed)
    monkeypatch.setattr(
        cfg_mod.get_config().monitoring,
        "TRAFFIC_ACCT_MODE",
        "per-device",
        raising=False,
    )
    monkeypatch.setattr(route.audit_logger, "log_security_event", AsyncMock())

    async def _fake_get_cached(device_id, *, limit, direction, **_kw):
        return {
            "device_id": "all",
            "items": [],
            "count": 0,
            "summary": {
                "total_bytes_out": 1,
                "total_bytes_in": 1,
                "unique_destinations": 0,
                "total_connections": 0,
                "top_talker": {"device_id": talker_id, "total_bytes": 2},
            },
            "aggregated_at": None,
        }

    monkeypatch.setattr(
        agg_mod.traffic_destinations_aggregator, "get_cached", _fake_get_cached
    )

    async def fake_get(key):
        if key == f"device_info:ip:{IP}":
            return {"hostname": "admin-laptop", "device_type": "laptop"}
        return None

    with patch("api.devices.identity.db") as mock_db:
        mock_db.get = AsyncMock(side_effect=fake_get)
        mock_db.mget = AsyncMock(
            side_effect=_mget_for({f"device:{MAC}": {"name": "Kitchen tablet"}})
        )
        result = await route.list_traffic_destinations(
            current_user=_FakeUser(), device_mac=None, direction="both", limit=10
        )

    talker = result["summary"]["top_talker"]
    assert talker["identity"]["name"] == expected_name
