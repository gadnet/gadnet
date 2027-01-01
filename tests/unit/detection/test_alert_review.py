from __future__ import annotations

import asyncio
import importlib
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.admin.dashboards import anomaly as anomaly_routes
from api.core.exceptions import HTTPNotFoundError
from api.detection import AnomalyAlert, AnomalySeverity, AnomalyType, alert_review

detector_mod = importlib.import_module("api.detection.anomaly_detector")
aggregator_mod = importlib.import_module("api.network.traffic_accounting.aggregator")

NOW = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
MAC = "aa:bb:cc:dd:ee:01"


def _upload_alert(alert_id="ml1", **extra) -> AnomalyAlert:
    metadata = {
        "subject": {
            "kind": "device",
            "label": "MICHAL-LAPTOP",
            "mac": MAC,
            "ip": "10.0.0.5",
        },
        "anomaly_score": -0.07,
        "score_threshold": 0.0,
        "high_severity_cut": -0.2,
        "confirmed_traffic_patterns": ["internet_upload"],
        "feature_evidence": [
            {
                "feature": "internet_upload_rate_mibps",
                "observed": 4.46,
                "baseline_mean": 0.004,
                "sigma": 480.0,
            },
            {
                "feature": "local_upload_rate_mibps",
                "observed": 0.0,
                "baseline_mean": 0.0,
                "sigma": 1.4,
            },
            {
                "feature": "local_connections_per_second",
                "observed": 0.0,
                "baseline_mean": 0.23,
                "sigma": 0.6,
            },
        ],
        "occurrences": 9,
        "first_detected_at": (NOW - timedelta(minutes=40)).isoformat(),
        "last_detected_at": (NOW - timedelta(minutes=2)).isoformat(),
        "tier1_confirmation": False,
    }
    metadata.update(extra)
    return AnomalyAlert(
        id=alert_id,
        type=AnomalyType.TRAFFIC_SPIKE,
        severity=AnomalySeverity.MEDIUM,
        confidence=0.0,
        description="ML outlier",
        detected_at=NOW - timedelta(minutes=2),
        source="tier2_ml",
        metadata=metadata,
    )


@pytest.fixture
def open_alerts(monkeypatch):
    alerts: list[AnomalyAlert] = []
    fake = SimpleNamespace(
        get_active_alerts=AsyncMock(side_effect=lambda *a: list(alerts))
    )
    monkeypatch.setattr(detector_mod, "anomaly_detector", fake)
    monkeypatch.setattr(anomaly_routes, "anomaly_detector", fake)
    return alerts


@pytest.fixture(autouse=True)
def activity(monkeypatch):
    from api.admin.routes import _timeline_query
    from api.network.traffic_accounting import history

    state = SimpleNamespace(sign_ins=[], hours={})

    async def sign_ins(mac, since_ns, until_ns, **_kw):
        return list(state.sign_ins)

    async def hourly(mac, *, days, now=None):
        return dict(state.hours)

    monkeypatch.setattr(_timeline_query, "sign_ins_between", sign_ins)
    monkeypatch.setattr(history, "hourly_internet_upload", hourly)
    return state


@pytest.fixture
def uploads(monkeypatch):
    calls = {}
    result = {"items": [], "summary": {"total_bytes_out": 0}}

    async def summarize(device_ids, **kwargs):
        calls["device_ids"] = device_ids
        calls.update(kwargs)
        return result

    monkeypatch.setattr(
        aggregator_mod.traffic_destinations_aggregator, "summarize", summarize
    )
    return SimpleNamespace(result=result, calls=calls)


def _codes(review):
    return [r["code"] for r in review["reasons"]]


async def test_upload_to_known_cloud_service_is_expected(open_alerts, uploads):
    uploads.result["items"] = [
        {
            "domain": "content.dropboxapi.com",
            "ip": "162.125.1.1",
            "bytes_out": 900,
            "country_code": "US",
        },
        {"domain": None, "ip": "1.2.3.4", "bytes_out": 100, "country_code": "XX"},
    ]
    review = await alert_review.review_alert(_upload_alert(), now=NOW)

    assert review["verdict"] == "expected"
    assert review["needed_attention"] is False
    known = next(r for r in review["reasons"] if r["code"] == "known_service")
    assert known == {
        "code": "known_service",
        "service": "Dropbox",
        "kind": "cloud_storage",
        "share": 0.9,
    }
    assert {"single_measure", "signal_weak", "sustained"} <= set(_codes(review))
    assert uploads.calls["device_ids"] == [MAC]
    assert uploads.calls["direction"] == "upload"
    assert uploads.calls["classes"] == ("internet",)
    assert uploads.calls["hours"] == 2
    assert review["facts"]["destinations"]["items"][1]["country_code"] is None


async def test_upload_to_unknown_destination_needs_a_check(open_alerts, uploads):
    uploads.result["items"] = [
        {
            "domain": "files.example-host.net",
            "ip": "5.6.7.8",
            "bytes_out": 1000,
            "country_code": "NL",
        },
    ]
    review = await alert_review.review_alert(_upload_alert(), now=NOW)

    assert review["verdict"] == "check"
    assert review["needed_attention"] is True
    assert review["reasons"][0] == {
        "code": "unknown_destination",
        "name": "files.example-host.net",
        "share": 1.0,
    }


async def test_unfamiliar_country_without_a_known_service_is_suspicious(
    open_alerts, uploads
):
    uploads.result["items"] = [
        {"domain": None, "ip": "5.6.7.8", "bytes_out": 1000, "country_code": "KP"},
    ]
    alert = _upload_alert(
        destination_country={"destination_country_code": "KP", "upload_share": 0.95}
    )
    review = await alert_review.review_alert(alert, now=NOW)

    assert review["verdict"] == "suspicious"
    assert {
        "code": "unfamiliar_country",
        "country_code": "KP",
        "share": 0.95,
    } in review["reasons"]


async def test_other_serious_alert_on_the_same_device_makes_it_suspicious(
    open_alerts, uploads
):
    uploads.result["items"] = [
        {"domain": "content.dropboxapi.com", "ip": "162.125.1.1", "bytes_out": 900},
    ]
    scan = _upload_alert("scan1", tier1={"rule": "port_scan"})
    other_device = _upload_alert("scan2", tier1={"rule": "port_scan"})
    other_device.metadata["subject"] = {"kind": "device", "mac": "aa:bb:cc:dd:ee:99"}
    open_alerts.extend([scan, other_device])

    review = await alert_review.review_alert(_upload_alert(), now=NOW)

    assert review["verdict"] == "suspicious"
    assert review["reasons"][0] == {"code": "other_alerts", "count": 1}


async def test_lookalike_domain_is_not_the_known_service():
    assert alert_review.known_service("evil-dropbox.com") is None
    assert alert_review.known_service("dropbox.com.") == {
        "name": "Dropbox",
        "kind": "cloud_storage",
    }
    assert alert_review.known_service(None) is None


async def test_non_upload_alert_reads_no_traffic(open_alerts, uploads):
    alert = _upload_alert(confirmed_traffic_patterns=["local_fanout"])
    alert.metadata["feature_evidence"] = [
        {
            "feature": "local_connections_per_second",
            "observed": 9.0,
            "baseline_mean": 0.2,
            "sigma": 40.0,
        }
    ]
    review = await alert_review.review_alert(alert, now=NOW)

    assert review["facts"]["destinations"] is None
    assert "device_ids" not in uploads.calls


async def test_review_route_answers_404_for_a_closed_alert(open_alerts, uploads):
    user = SimpleNamespace(username="admin")
    with pytest.raises(HTTPNotFoundError):
        await anomaly_routes.review_anomaly_alert("missing", current_user=user)

    open_alerts.append(_upload_alert())
    out = await anomaly_routes.review_anomaly_alert("ml1", current_user=user)
    assert out["alert_id"] == "ml1"
    assert anomaly_routes.AnomalyReviewResponse(**out).verdict in {"expected", "check"}


async def test_signed_in_device_with_one_change_is_expected(
    open_alerts, uploads, activity
):
    uploads.result["items"] = [
        {"domain": "files.example-host.net", "ip": "5.6.7.8", "bytes_out": 1000},
    ]
    activity.sign_ins = [{"timestamp": "2026-12-20T11:00:00+00:00", "actor": "admin"}]
    review = await alert_review.review_alert(_upload_alert(), now=NOW)

    assert review["verdict"] == "expected"
    assert {
        "code": "signed_in",
        "count": 1,
        "last_at": "2026-12-20T11:00:00+00:00",
        "actor": "admin",
    } in review["reasons"]


async def test_upload_seen_on_earlier_days_is_a_habit(open_alerts, uploads, activity):
    uploads.result["items"] = [
        {"domain": "files.example-host.net", "ip": "5.6.7.8", "bytes_out": 1000},
    ]
    now_hour = int(NOW.timestamp()) // 3600
    activity.hours = {
        now_hour: 1000,
        now_hour - 24: 800,
        now_hour - 48: 600,
        now_hour - 72: 10,
    }
    review = await alert_review.review_alert(_upload_alert(), now=NOW)

    assert review["verdict"] == "expected"
    assert {"code": "seen_before", "days": 2, "of": 3} in review["reasons"]


async def test_first_time_upload_is_named(open_alerts, uploads, activity):
    now_hour = int(NOW.timestamp()) // 3600
    activity.hours = {now_hour: 1000, now_hour - 24: 5}
    review = await alert_review.review_alert(_upload_alert(), now=NOW)
    assert {"code": "first_time", "days": 0, "of": 1} in review["reasons"]


@pytest.mark.parametrize("domain", ["bucket.s3.amazonaws.com", "gfs1.mega.co.nz"])
@pytest.mark.parametrize("signed_in", [False, True])
async def test_serious_exfiltration_to_a_known_service_needs_a_check(
    open_alerts, uploads, activity, domain, signed_in
):
    uploads.result["items"] = [
        {"domain": domain, "ip": "5.6.7.8", "bytes_out": 1000, "country_code": "US"}
    ]
    if signed_in:
        activity.sign_ins = [{"timestamp": NOW.isoformat(), "actor": "anna"}]
    alert = _upload_alert(tier1={"rule": "exfiltration_shape"}, anomaly_score=None)
    assert (await alert_review.review_alert(alert, now=NOW))["verdict"] == "expected"
    alert.severity = AnomalySeverity.HIGH
    assert (await alert_review.review_alert(alert, now=NOW))["verdict"] == "check"


def _long_session_alert(tag, *, port=8883, sessions=1, **extra) -> AnomalyAlert:
    return AnomalyAlert(
        id="long1",
        type=AnomalyType.NETWORK_ANOMALY,
        severity=AnomalySeverity.MEDIUM,
        confidence=0.6,
        description="Long session to a new network",
        detected_at=NOW,
        source="tier1_advisory",
        metadata={
            "subject": {"kind": "device", "label": "LAPTOP", "mac": MAC},
            "tier1": {
                "rule": "new_destination_long_session",
                "metric": "session_minutes",
                "observed": 30.3,
            },
            "event": {
                "dest_tag": tag,
                "dest_port": port,
                "novel_sessions": sessions,
            },
            **extra,
        },
    )


@pytest.fixture
def bambu(monkeypatch):
    from api.detection import persistent_services
    from api.network.traffic_accounting import _crypto

    monkeypatch.setattr(_crypto, "iphash", lambda ip: f"tag-{ip}")
    lookup = AsyncMock(
        side_effect=lambda host, port: (
            {"203.0.113.7"} if host.startswith("us.") else {"203.0.113.9"}
        )
    )
    monkeypatch.setattr(persistent_services, "_addresses", lookup)
    return SimpleNamespace(tag="tag-203.0.113.7", lookup=lookup)


async def test_long_session_to_a_known_service_is_named_and_expected(
    open_alerts, bambu
):
    review = await alert_review.review_alert(_long_session_alert(bambu.tag), now=NOW)
    assert review["verdict"] == "expected"
    assert review["reasons"][0] == {
        "code": "persistent_service",
        "name": "Bambu Lab",
        "kind": "printer_cloud",
        "host": "us.mqtt.bambulab.com",
        "sessions": 1,
    }


@pytest.mark.parametrize(
    ("tag", "port"), [("tag-198.51.100.1", 8883), ("tag-203.0.113.7", 443)]
)
async def test_another_address_or_port_stays_unexplained(open_alerts, bambu, tag, port):
    review = await alert_review.review_alert(
        _long_session_alert(tag, port=port), now=NOW
    )
    assert review["verdict"] == "check"
    assert "persistent_service" not in _codes(review)


async def test_other_long_sessions_in_the_alert_still_need_a_look(open_alerts, bambu):
    alert = _long_session_alert(bambu.tag, sessions=2)
    review = await alert_review.review_alert(alert, now=NOW)
    assert review["verdict"] == "check"
    assert "persistent_service" in _codes(review)


async def test_a_failed_lookup_leaves_the_alert_for_the_admin(open_alerts, bambu):
    bambu.lookup.side_effect = OSError("no resolver")
    review = await alert_review.review_alert(_long_session_alert(bambu.tag), now=NOW)
    assert review["verdict"] == "check"


async def test_the_named_service_is_kept_with_the_alert(
    open_alerts, bambu, monkeypatch
):
    from api.detection import alert_exceptions

    monkeypatch.setattr(alert_exceptions, "list_exceptions", AsyncMock(return_value=[]))
    alert = _long_session_alert(bambu.tag)
    await alert_exceptions.assign_level(alert)
    assert alert.metadata["level"] == "info"
    assert alert.metadata["destination_service"]["name"] == "Bambu Lab"

    bambu.lookup.side_effect = None
    bambu.lookup.return_value = set()
    review = await alert_review.review_alert(alert, now=NOW)
    assert review["verdict"] == "expected"


async def test_a_slow_name_does_not_hold_up_a_match(open_alerts, bambu):
    async def addresses(host, port):
        if not host.startswith("us."):
            await asyncio.sleep(60)
        return {"203.0.113.7"}

    bambu.lookup.side_effect = addresses
    async with asyncio.timeout(2):
        review = await alert_review.review_alert(
            _long_session_alert(bambu.tag), now=NOW
        )
    assert review["verdict"] == "expected"
