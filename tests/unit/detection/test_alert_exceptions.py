from __future__ import annotations

import importlib
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.admin.dashboards import anomaly as routes
from api.core.exceptions import HTTPNotFoundError, HTTPValidationError
from api.detection import (
    AnomalyAlert,
    AnomalySeverity,
    AnomalyType,
    alert_exceptions,
    alert_review,
    enforcement_gate,
)
from api.detection.anomaly_detector import EnhancedAnomalyDetector

detector_mod = importlib.import_module("api.detection.anomaly_detector")
aggregator_mod = importlib.import_module("api.network.traffic_accounting.aggregator")
MAC = "aa:bb:cc:dd:ee:01"
USER = SimpleNamespace(username="admin")


def _alert(alert_id="a1", *, mac=MAC, severity=AnomalySeverity.MEDIUM, **extra):
    metadata = {
        "subject": {"kind": "device", "label": "LAPTOP", "mac": mac},
        "confirmed_traffic_patterns": ["internet_upload"],
        "anomaly_score": -0.07,
        "score_threshold": 0.0,
        "high_severity_cut": -0.2,
        "tier1": {"rule": "zscore_outlier", "metric": "internet_upload_rate_mibps"},
    }
    metadata.update(extra)
    return AnomalyAlert(
        id=alert_id,
        type=AnomalyType.NETWORK_ANOMALY,
        severity=severity,
        confidence=0.0,
        description="ML outlier",
        detected_at=datetime.now(UTC),
        source="tier2_ml",
        metadata=metadata,
    )


@pytest.fixture
def world(monkeypatch):
    from api.admin.routes import _timeline_query
    from api.network.traffic_accounting import history

    state = SimpleNamespace(kv={}, alerts=[], items=[], broken=False)

    async def get(key):
        if state.broken:
            raise ConnectionError("redis down")
        return state.kv.get(key)

    async def put(key, value, **_kw):
        state.kv[key] = value
        return True

    async def summarize(_ids, **_kw):
        total = sum(i["bytes_out"] for i in state.items)
        return {"items": state.items, "summary": {"total_bytes_out": total}}

    monkeypatch.setattr(alert_exceptions, "db", SimpleNamespace(get=get, set=put))
    fake = SimpleNamespace(
        get_active_alerts=AsyncMock(side_effect=lambda *a: list(state.alerts))
    )
    monkeypatch.setattr(detector_mod, "anomaly_detector", fake)
    monkeypatch.setattr(routes, "anomaly_detector", fake)
    monkeypatch.setattr(
        aggregator_mod.traffic_destinations_aggregator, "summarize", summarize
    )
    monkeypatch.setattr(_timeline_query, "sign_ins_between", AsyncMock(return_value=[]))
    monkeypatch.setattr(history, "hourly_internet_upload", AsyncMock(return_value={}))
    state.items = [{"domain": "nas.example.org", "ip": "203.0.113.9", "bytes_out": 900}]
    return state


async def _level(alert):
    await alert_exceptions.assign_level(alert)
    return alert.metadata["level"], alert.metadata.get("level_reason")


async def _add(alert, kind="mute", days=None, destination=None):
    return await alert_exceptions.add_exception(
        alert, kind, days=days, destination=destination, created_by="admin"
    )


async def test_expected_review_is_information_and_the_rest_warns(world):
    assert await _level(_alert()) == ("attention", None)
    world.items = [{"domain": "x.dropboxapi.com", "bytes_out": 900}]
    assert await _level(_alert()) == ("info", "expected")


async def test_mute_covers_this_kind_on_this_device_until_it_ends(world):
    record = await _add(_alert(), days=7)
    assert await _level(_alert()) == ("info", "muted")
    assert (await _level(_alert(mac="aa:bb:cc:dd:ee:02")))[0] == "attention"
    both = _alert(confirmed_traffic_patterns=["internet_upload", "local_fanout"])
    assert (await _level(both))[0] == "attention"

    later = datetime.now(UTC) + timedelta(days=8)
    assert await alert_exceptions.list_exceptions(later) == []
    assert await alert_exceptions.remove_exception(record["id"]) is True
    assert await alert_exceptions.remove_exception(record["id"]) is False
    assert (await _level(_alert()))[0] == "attention"


async def test_trusted_destination_must_take_most_of_the_upload(world):
    await _add(_alert(), "trust", destination="nas.example.org")
    assert await _level(_alert()) == ("info", "trusted")
    world.items = [{"domain": "a.nas.example.org", "bytes_out": 900}]
    assert await _level(_alert()) == ("info", "trusted")
    for other in ("evilnas.example.org", "nas.example.org.evil.test"):
        world.items = [{"domain": other, "bytes_out": 900}]
        assert (await _level(_alert()))[0] == "attention"
    world.items = [
        {"domain": "nas.example.org", "bytes_out": 400},
        {"domain": "b.test", "bytes_out": 300},
        {"domain": "c.test", "bytes_out": 300},
    ]
    assert (await _level(_alert()))[0] == "attention"


@pytest.mark.parametrize(
    "alert",
    [
        _alert(severity=AnomalySeverity.CRITICAL),
        _alert(tier1_confirmation=True),
        _alert(tier1={"rule": "port_scan", "metric": "ports"}),
        _alert(enforcement={"applied": True}),
    ],
)
async def test_attack_is_never_quiet(world, alert):
    await _add(_alert())
    await _add(_alert(), "trust", destination="nas.example.org")
    assert await _level(alert) == ("attention", None)
    with pytest.raises(alert_exceptions.ExceptionRefused, match="urgent"):
        await _add(alert)


async def test_suspicious_review_overrides_mute_and_trust(world):
    await _add(_alert())
    await _add(_alert(), "trust", destination="nas.example.org")
    world.alerts = [_alert("other", tier1={"rule": "port_scan", "metric": "ports"})]
    assert (await _level(_alert()))[0] == "attention"


async def test_unreadable_exceptions_or_review_warn(world, monkeypatch):
    await _add(_alert())
    world.broken = True
    assert (await _level(_alert()))[0] == "attention"
    world.broken = False
    monkeypatch.setattr(alert_review, "review_alert", AsyncMock(side_effect=OSError))
    assert (await _level(_alert()))[0] == "attention"


async def test_same_exception_replaces_and_the_number_is_bounded(world, monkeypatch):
    await _add(_alert(), days=1)
    await _add(_alert())
    [only] = await alert_exceptions.list_exceptions()
    assert only["until"] is None
    monkeypatch.setattr(alert_exceptions, "MAX_EXCEPTIONS", 1)
    with pytest.raises(alert_exceptions.ExceptionRefused, match="too_many"):
        await _add(_alert(mac="aa:bb:cc:dd:ee:02"))


async def test_detector_does_not_count_or_push_information(world, monkeypatch):
    pushed = AsyncMock(return_value=1)
    monkeypatch.setattr(enforcement_gate, "_notify", pushed)
    detector = EnhancedAnomalyDetector()
    monkeypatch.setattr(detector, "_store_alert", AsyncMock())
    gate_calls = []

    async def gate(alert):
        gate_calls.append(alert.metadata["level"])
        decision = enforcement_gate.EnforcementDecision(
            mode=enforcement_gate.EnforcementMode.DRY_RUN, reason="x", target_mac=MAC
        )
        await enforcement_gate._notify_detection(alert, decision)

    monkeypatch.setattr(enforcement_gate, "process", gate)
    monkeypatch.setattr(
        "api.detection.alert_message.device_label", AsyncMock(return_value="LAPTOP")
    )
    record = await _add(_alert())
    await detector._process_alert(_alert("a1"))
    counts = detector._alert_distributions()
    assert (counts["active_alerts"], counts["informational_alerts"]) == (0, 1)
    assert counts["active_severity_distribution"] == {}
    pushed.assert_not_awaited()

    await alert_exceptions.remove_exception(record["id"])
    await detector._process_alert(_alert("a2"))
    counts = detector._alert_distributions()
    assert (counts["active_alerts"], counts["informational_alerts"]) == (1, 0)
    assert gate_calls == ["info", "attention"]
    pushed.assert_awaited_once()


async def test_routes(world):
    world.alerts = [_alert(), _alert("scan", severity=AnomalySeverity.CRITICAL)]
    body = routes.AlertExceptionRequest(kind="trust", destination="nas.example.org")
    made = await routes.create_alert_exception("a1", body, current_user=USER)
    listed = await routes.get_alert_exceptions()
    assert [r["id"] for r in listed["exceptions"]] == [made["id"]]
    routes.AlertExceptionListResponse.model_validate(listed)

    unseen = routes.AlertExceptionRequest(kind="trust", destination="evil.test")
    mute = routes.AlertExceptionRequest(kind="mute", days=7)
    for alert_id, request in (("a1", unseen), ("scan", mute)):
        with pytest.raises(HTTPValidationError):
            await routes.create_alert_exception(alert_id, request, current_user=USER)
    with pytest.raises(HTTPNotFoundError):
        await routes.create_alert_exception("nope", mute, current_user=USER)
    await routes.delete_alert_exception(made["id"], current_user=USER)
    with pytest.raises(HTTPNotFoundError):
        await routes.delete_alert_exception(made["id"], current_user=USER)
