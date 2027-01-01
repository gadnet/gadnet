from __future__ import annotations

import hashlib
import hmac
import json
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock

import aiohttp
import pytest
from _cov_security_helpers import FakeDb, FakeSessionFactory

from api.core import database as database_module
from api.infrastructure.security.url_validator import PinnedURL
from api.security import alerting as alerting_module
from api.security.alerting import AlertPlatform, SecurityAlertingSystem

ALL_ENV = [
    "ZT_SECURITY_ALERTING",
    "ZT_SLACK_ENABLED",
    "ZT_SLACK_WEBHOOK",
    "ZT_DISCORD_WEBHOOK",
    "ZT_TEAMS_WEBHOOK",
    "ZT_WEBHOOK_URL",
    "ZT_WEBHOOK_SECRET",
    "ZT_ELASTIC_URL",
    "ZT_EXTERNAL_INTEGRATIONS_CONSENTED",
    "ZT_NOTIFICATIONS_PII_OUT",
]


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for name in ALL_ENV:
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def fake_db(monkeypatch):
    db = FakeDb()
    monkeypatch.setattr(database_module, "_db_instance", db)
    return db


@pytest.fixture
def audit(monkeypatch):
    from api.infrastructure.logging import audit_logger as audit_module

    mock = AsyncMock(return_value=None)
    monkeypatch.setattr(audit_module.audit_logger, "log_security_event", mock)
    return mock


@pytest.fixture
def http(monkeypatch):
    factory = FakeSessionFactory()
    monkeypatch.setattr(
        alerting_module,
        "aiohttp",
        SimpleNamespace(ClientSession=factory, BasicAuth=aiohttp.BasicAuth),
    )
    monkeypatch.setattr(
        alerting_module, "make_pinned_aiohttp_connector", lambda pinned: "connector"
    )
    return factory


@pytest.fixture
def consented(monkeypatch):
    monkeypatch.setenv("ZT_EXTERNAL_INTEGRATIONS_CONSENTED", "true")
    monkeypatch.setattr(
        alerting_module,
        "validate_and_pin",
        lambda url: PinnedURL(url=url, hostname="h", port=443, resolved_ips=("1",)),
    )


def _alert(**overrides):
    data = {
        "alert_id": "alert_1",
        "title": "Brute force",
        "message": "many failures",
        "severity": "high",
        "threat_type": "brute_force",
        "source_ip": "203.0.113.7",
        "user_id": "alice",
        "details": {"k": "v"},
        "timestamp": "2026-10-13T10:00:00+00:00",
    }
    data.update(overrides)
    return data


def test_init_reads_environment(monkeypatch):
    monkeypatch.setenv("ZT_SECURITY_ALERTING", "false")
    monkeypatch.setenv("ZT_SLACK_ENABLED", "TRUE")
    monkeypatch.setenv("ZT_SLACK_WEBHOOK", "https://hooks.example.pl/x")
    system = SecurityAlertingSystem()
    assert system.enabled is False
    assert system.platforms[AlertPlatform.SLACK]["enabled"] is True
    assert system.platforms[AlertPlatform.SLACK]["channel"] == "#security"


def test_non_eea_destinations_emit_audit_without_loop(monkeypatch, audit):
    monkeypatch.setenv("ZT_SLACK_WEBHOOK", "https://hooks.slack.com/services/x")
    monkeypatch.setenv("ZT_WEBHOOK_URL", "https://192.0.2.10/hook")
    monkeypatch.setenv("ZT_ELASTIC_URL", "https://es.example.de")
    SecurityAlertingSystem()
    audit.assert_awaited_once()
    details = audit.await_args.kwargs["details"]
    reasons = {d["platform"]: d["reason"] for d in details["destinations"]}
    assert reasons == {"slack": "non_eea", "webhook": "ip_literal"}
    assert audit.await_args.kwargs["event_type"] == "cross_border_pending_confirmation"


async def test_non_eea_destinations_schedule_task_inside_loop(monkeypatch, audit):
    import asyncio

    monkeypatch.setenv("ZT_DISCORD_WEBHOOK", "https://discord.com/api/webhooks/1")
    SecurityAlertingSystem()
    await asyncio.sleep(0)
    await asyncio.sleep(0)
    assert audit.await_args.kwargs["details"]["destinations"][0]["tld"] == "com"


def test_non_eea_audit_failure_is_swallowed(monkeypatch):
    from api.infrastructure.logging import audit_logger as audit_module

    mock = AsyncMock(side_effect=RuntimeError("sink down"))
    monkeypatch.setattr(audit_module.audit_logger, "log_security_event", mock)
    monkeypatch.setenv("ZT_TEAMS_WEBHOOK", "https://outlook.office.com/webhook")
    system = SecurityAlertingSystem()
    assert mock.await_count == 1
    assert system.platforms[AlertPlatform.TEAMS]["webhook_url"].startswith("https")


def test_consent_and_ssrf_guards(monkeypatch):
    system = SecurityAlertingSystem()
    err, pinned = system._ssrf_guard("https://hooks.example.pl")
    assert err == {"success": False, "error": "External integrations not consented"}
    assert pinned is None

    monkeypatch.setenv("ZT_EXTERNAL_INTEGRATIONS_CONSENTED", "true")
    err, _ = system._ssrf_guard(None)
    assert err["error"] == "Webhook URL not configured"

    monkeypatch.setattr(alerting_module, "validate_and_pin", lambda url: None)
    err, _ = system._ssrf_guard("http://127.0.0.1:6379")
    assert err["error"] == "SSRF guard: URL is not public"

    pinned_url = PinnedURL(url="u", hostname="h", port=443)
    monkeypatch.setattr(alerting_module, "validate_and_pin", lambda url: pinned_url)
    assert system._ssrf_guard("https://ok.example.pl") == (None, pinned_url)


def test_destination_in_eea_and_platform_url():
    system = SecurityAlertingSystem()
    assert system._destination_in_eea(None) is None
    assert system._destination_in_eea("https://10.0.0.1/x") is None
    assert system._destination_in_eea("https://[::1]/x") is None
    assert system._destination_in_eea("https://a.example.pl/x") is True
    assert system._destination_in_eea("https://a.example.com/x") is False
    system.platforms[AlertPlatform.WEBHOOK]["url"] = "https://w.example.pl"
    assert system._platform_url(AlertPlatform.WEBHOOK) == "https://w.example.pl"
    assert system._platform_url(AlertPlatform.PAGERDUTY) is None


async def test_xborder_gate(monkeypatch, audit):
    import api.core.config as config_module

    system = SecurityAlertingSystem()
    system.platforms[AlertPlatform.SLACK]["webhook_url"] = "https://hooks.example.de"
    assert await system._xborder_gate(AlertPlatform.SLACK, _alert()) is None

    system.platforms[AlertPlatform.SLACK]["webhook_url"] = "https://hooks.slack.com"
    monkeypatch.setattr(config_module, "_get_system_value", lambda *a, **k: False)
    refusal = await system._xborder_gate(AlertPlatform.SLACK, _alert())
    assert refusal == {
        "success": False,
        "error": "cross-border destination not confirmed",
        "platform": "slack",
    }
    assert audit.await_args.kwargs["details"]["destination_host_class"] == "non-eea-tld"

    audit.side_effect = RuntimeError("down")
    system.platforms[AlertPlatform.SLACK]["webhook_url"] = None
    refusal = await system._xborder_gate(AlertPlatform.SLACK, _alert())
    assert refusal["platform"] == "slack"

    monkeypatch.setattr(config_module, "_get_system_value", lambda *a, **k: True)
    assert await system._xborder_gate(AlertPlatform.SLACK, _alert()) is None


async def test_send_to_platform_masks_pii_and_routes(monkeypatch):
    system = SecurityAlertingSystem()
    monkeypatch.setattr(system, "_xborder_gate", AsyncMock(return_value=None))
    seen = {}

    async def capture(alert):
        seen["alert"] = alert
        return {"success": True}

    for name in (
        "_send_slack_alert",
        "_send_discord_alert",
        "_send_teams_alert",
        "_send_pagerduty_alert",
        "_send_webhook_alert",
        "_send_elastic_document",
    ):
        monkeypatch.setattr(system, name, capture)

    original = _alert()
    for platform in AlertPlatform:
        result = await system._send_to_platform(platform, original)
        if platform is AlertPlatform.SYSLOG:
            assert result == {"success": False, "error": "Platform not implemented"}
        else:
            assert result == {"success": True}
    assert seen["alert"]["source_ip"] == "203.0.113.0/24"
    assert seen["alert"]["user_id"] != "alice"
    assert original["user_id"] == "alice"


async def test_send_to_platform_gate_refusal_and_errors(monkeypatch):
    system = SecurityAlertingSystem()
    monkeypatch.setattr(
        system, "_xborder_gate", AsyncMock(return_value={"success": False})
    )
    assert await system._send_to_platform(AlertPlatform.SLACK, _alert()) == {
        "success": False
    }
    monkeypatch.setattr(system, "_xborder_gate", AsyncMock(return_value=None))
    monkeypatch.setattr(
        system, "_send_slack_alert", AsyncMock(side_effect=RuntimeError("x"))
    )
    result = await system._send_to_platform(AlertPlatform.SLACK, _alert())
    assert result == {"success": False, "error": "x"}


@pytest.mark.parametrize(
    ("method", "platform", "key", "ok_status", "bad_status"),
    [
        ("_send_slack_alert", AlertPlatform.SLACK, "webhook_url", 200, 500),
        ("_send_discord_alert", AlertPlatform.DISCORD, "webhook_url", 204, 400),
        ("_send_teams_alert", AlertPlatform.TEAMS, "webhook_url", 200, 403),
        ("_send_webhook_alert", AlertPlatform.WEBHOOK, "url", 202, 500),
    ],
)
async def test_webhook_platforms(
    http, consented, method, platform, key, ok_status, bad_status
):
    system = SecurityAlertingSystem()
    system.platforms[platform][key] = "https://hooks.example.pl/x"
    send = getattr(system, method)

    http.status = ok_status
    assert await send(_alert(severity="critical")) == {"success": True}
    assert http.posts[-1]["url"] == "https://hooks.example.pl/x"
    assert http.session_kwargs[-1] == {"connector": "connector"}

    http.status = bad_status
    assert await send(_alert()) == {"success": False, "status": bad_status}

    http.raise_on_post = aiohttp.ClientError("refused")
    result = await send(_alert())
    assert result == {"success": False, "error": "refused"}


async def test_webhook_platforms_stop_at_guard():
    system = SecurityAlertingSystem()
    for method in (
        "_send_slack_alert",
        "_send_discord_alert",
        "_send_teams_alert",
        "_send_webhook_alert",
        "_send_elastic_document",
        "_send_pagerduty_alert",
    ):
        result = await getattr(system, method)(_alert())
        assert result["error"] == "External integrations not consented"


async def test_slack_payload_shape(http, consented):
    system = SecurityAlertingSystem()
    system.platforms[AlertPlatform.SLACK]["webhook_url"] = "https://h.example.pl"
    await system._send_slack_alert(_alert(severity="medium"))
    attachment = http.posts[0]["json"]["attachments"][0]
    assert attachment["color"] == "#ffc107"
    assert attachment["fields"][0]["value"] == "MEDIUM"


async def test_webhook_signature(http, consented):
    system = SecurityAlertingSystem()
    system.platforms[AlertPlatform.WEBHOOK]["url"] = "https://h.example.pl"
    system.platforms[AlertPlatform.WEBHOOK]["secret"] = "s3cret"
    alert = _alert()
    await system._send_webhook_alert(alert)
    post = http.posts[0]
    expected = hmac.new(b"s3cret", post["data"].encode(), hashlib.sha256).hexdigest()
    assert post["headers"]["X-Signature"] == expected
    assert json.loads(post["data"])["alert_id"] == "alert_1"


async def test_pagerduty(http, monkeypatch):
    monkeypatch.setenv("ZT_EXTERNAL_INTEGRATIONS_CONSENTED", "true")
    system = SecurityAlertingSystem()
    system.platforms[AlertPlatform.PAGERDUTY] = {}
    assert await system._send_pagerduty_alert(_alert()) == {
        "success": False,
        "error": "Integration key not configured",
    }

    system.platforms[AlertPlatform.PAGERDUTY] = {"integration_key": "rk"}
    http.status = 202
    http.json_body = {"dedup_key": "d1"}
    result = await system._send_pagerduty_alert(
        _alert(dashboard_url="https://router.example.pl")
    )
    assert result == {"success": True, "dedup_key": "d1"}
    payload = http.posts[0]["json"]
    assert payload["routing_key"] == "rk"
    assert payload["payload"]["severity"] == "error"
    assert payload["links"][0]["href"] == "https://router.example.pl"

    http.status = 400
    http.text = "bad"
    assert await system._send_pagerduty_alert(_alert()) == {
        "success": False,
        "status": 400,
        "error": "bad",
    }
    http.raise_on_post = RuntimeError("dns")
    assert await system._send_pagerduty_alert(_alert()) == {
        "success": False,
        "error": "dns",
    }


async def test_elasticsearch(http, consented, monkeypatch):
    system = SecurityAlertingSystem()
    platform = system.platforms[AlertPlatform.ELASTICSEARCH]
    platform.update({"url": "https://es.example.pl", "username": "u", "password": "p"})
    http.status = 201
    http.json_body = {"_id": "doc1"}
    result = await system._send_elastic_document(_alert())
    assert result == {
        "success": True,
        "index": "gadnet-security",
        "document_id": "doc1",
    }
    post = http.posts[0]
    assert post["url"] == "https://es.example.pl/gadnet-security/_doc"
    assert post["json"]["source"]["ip"] == "203.0.113.0/24"
    assert isinstance(http.session_kwargs[0]["auth"], aiohttp.BasicAuth)

    monkeypatch.setenv("ZT_NOTIFICATIONS_PII_OUT", "true")
    http.status = 500
    http.text = "boom"
    result = await system._send_elastic_document(_alert(source_ip=None))
    assert result == {"success": False, "status": 500, "error": "boom"}
    assert "ip_address" not in http.posts[-1]["json"]["source"]

    http.raise_on_post = RuntimeError("tls")
    assert (await system._send_elastic_document(_alert()))["error"] == "tls"


async def test_send_security_alert_disabled(monkeypatch):
    monkeypatch.setenv("ZT_SECURITY_ALERTING", "false")
    system = SecurityAlertingSystem()
    assert await system.send_security_alert("t", "m", "high") == {"enabled": False}


@pytest.fixture
def notify(monkeypatch):
    mock = SimpleNamespace(send_notification=AsyncMock(return_value=True))
    monkeypatch.setattr(alerting_module, "notification_system", mock)
    return mock


async def test_send_security_alert_critical_creates_incident(fake_db, notify):
    system = SecurityAlertingSystem()
    result = await system.send_security_alert(
        "Intrusion", "msg", " CRITICAL ", source_ip="10.0.0.9", alert_id="intrusion"
    )
    assert result["incident_created"] is True
    alert_key = f"security_alert:{result['alert_id']}"
    stored = fake_db.store[alert_key]
    assert stored["severity"] == "critical"
    assert stored["details"] == {"alert_id": "intrusion"}
    incidents = [k for k in fake_db.store if k.startswith("security_incident:")]
    assert len(incidents) == 1
    assert len(system.active_incidents) == 1
    kwargs = notify.send_notification.await_args.kwargs
    assert kwargs["event_type"] == "alert_dispatched"
    assert kwargs["client_ip"] == "10.0.0.9"

    again = await system.send_security_alert(
        "Intrusion", "msg", "critical", source_ip="10.0.0.9"
    )
    assert again == {"status": "duplicate_suppressed"}


async def test_send_security_alert_dispatches_to_enabled_platform(
    fake_db, notify, monkeypatch
):
    system = SecurityAlertingSystem()
    for cfg in system.platforms.values():
        cfg["enabled"] = False
    system.platforms[AlertPlatform.SLACK]["enabled"] = True
    send = AsyncMock(return_value={"success": True})
    monkeypatch.setattr(system, "_send_to_platform", send)
    result = await system.send_security_alert("Attack", "m", "critical")
    assert result["platforms"] == {"slack": {"success": True}}


async def test_send_security_alert_platform_failure_recorded(
    fake_db, notify, monkeypatch
):
    system = SecurityAlertingSystem()
    for cfg in system.platforms.values():
        cfg.update(enabled=True, min_severity="low")
    send = AsyncMock(side_effect=RuntimeError("down"))
    monkeypatch.setattr(system, "_send_to_platform", send)
    result = await system.send_security_alert("Attack", "m", "high")
    assert result["platforms"]["slack"] == {"success": False, "error": "down"}
    assert send.await_count == len(system.platforms)


async def test_send_security_alert_outer_error(monkeypatch):
    system = SecurityAlertingSystem()
    monkeypatch.setattr(
        system, "_is_duplicate_alert", AsyncMock(side_effect=RuntimeError("x"))
    )
    assert await system.send_security_alert("t", "m", "low") == {"error": "x"}


async def test_storage_and_notification_errors_are_swallowed(monkeypatch):
    db = FakeDb(fail={"set"})
    monkeypatch.setattr(database_module, "_db_instance", db)
    failing = SimpleNamespace(send_notification=AsyncMock(side_effect=OSError("x")))
    monkeypatch.setattr(alerting_module, "notification_system", failing)
    system = SecurityAlertingSystem()
    await system._track_incident(_alert())
    await system._store_alert(_alert())
    await system._send_notification_system_alert(_alert())
    assert db.store == {}
    assert failing.send_notification.await_count == 1


async def test_duplicate_detection_window():
    system = SecurityAlertingSystem()
    assert await system._is_duplicate_alert(_alert()) is False
    assert await system._is_duplicate_alert(_alert()) is True
    for key in system.alert_cache:
        system.alert_cache[key] = time.time() - 120
    assert await system._is_duplicate_alert(_alert()) is False
    assert await system._is_duplicate_alert({"severity": "x"}) is False


def test_should_alert():
    system = SecurityAlertingSystem()
    assert system._should_alert("critical", "high") is True
    assert system._should_alert("medium", "high") is False
    assert system._should_alert("low", "unknown") is False
    assert system._should_alert("unknown", "low") is False
