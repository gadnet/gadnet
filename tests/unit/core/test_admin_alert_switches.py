from __future__ import annotations

import pytest
from tests.unit.core.test_threat_producers_reach_push import _db_with_subscription

from api.admin.routes.settings_schema import (
    SECTION_LABELS,
    SECTION_ORDER,
    fields_for_section,
)
from api.infrastructure.notifications import alert_catalog
from api.infrastructure.notifications.alert_catalog import (
    ALERT_LEVELS,
    ALERTS,
    ALERTS_BY_ID,
    GROUP_LABELS,
    alert_enabled,
    alert_level,
    resolve_alert_id,
)
from api.infrastructure.notifications.dispatch import (
    COOLDOWN_PREFIX,
    HOURLY_COUNTER_PREFIX,
    notify_admins,
    notify_targets,
    notify_threat,
)


@pytest.fixture
def switches(monkeypatch):
    values: dict[str, str] = {}
    monkeypatch.setattr(alert_catalog, "_read_switches", lambda: values)
    return values


def test_alert_ids_are_unique_and_grouped():
    ids = [a.id for a in ALERTS]
    assert len(ids) == len(set(ids))
    assert all(a.group in GROUP_LABELS for a in ALERTS)
    assert all(a.id == a.id.lower() and " " not in a.id for a in ALERTS)


def test_every_switchable_alert_is_a_settings_field():
    keys = {f.key for f in fields_for_section("alerts")}
    switchable = {a.setting_key for a in ALERTS if not a.locked}
    assert keys == switchable
    assert "alerts" in SECTION_ORDER and "alerts" in SECTION_LABELS
    for field in fields_for_section("alerts"):
        assert field.field_type == "enum"
        assert tuple(field.choices) == ALERT_LEVELS
        assert field.hot_reload_channel == f"config:changed:{field.key}"
        assert field.validator("Alert") == "alert"


def test_locked_alert_is_not_switchable(switches):
    switches["ADMIN_ALERT_EMERGENCY_RECOVERY"] = "off"
    assert ALERTS_BY_ID["emergency_recovery"].locked
    assert alert_level("emergency_recovery") == "alert"


def test_defaults_follow_severity(switches):
    assert alert_level("new_device") == "info"
    assert alert_level("ips_isolated") == "alert"
    assert alert_level("admin_rate_limit") == "off"


def test_admin_level_overrides_default(switches):
    switches["ADMIN_ALERT_NEW_DEVICE"] = "alert"
    switches["ADMIN_ALERT_IPS_ISOLATED"] = "info"
    switches["ADMIN_ALERT_ADMIN_RATE_LIMIT"] = "info"
    assert alert_level("new_device") == "alert"
    assert alert_level("ips_isolated") == "info"
    assert alert_level("admin_rate_limit") == "info"


def test_true_false_from_an_older_build_still_read(switches):
    switches["ADMIN_ALERT_NEW_DEVICE"] = "false"
    switches["ADMIN_ALERT_ADMIN_RATE_LIMIT"] = "true"
    assert not alert_enabled("new_device")
    assert alert_level("admin_rate_limit") == "info"


def test_unknown_id_is_delivered_loud(switches):
    assert alert_level("no_such_alert") == "alert"


def test_update_available_honours_the_legacy_switch(switches):
    switches["UPDATE_NOTIFY_PUSH"] = "false"
    assert not alert_enabled("update_available")
    switches["ADMIN_ALERT_UPDATE_AVAILABLE"] = "info"
    assert alert_level("update_available") == "info"


def test_notification_type_names_the_alert_for_older_senders():
    assert resolve_alert_id(None, "guardian_unlock_request") == (
        "guardian_unlock_request"
    )
    assert resolve_alert_id(None, "security") is None
    assert resolve_alert_id("ips_threat", "security") == "ips_threat"


@pytest.mark.asyncio
async def test_switched_off_alert_reaches_no_admin(switches):
    switches["ADMIN_ALERT_NEW_DEVICE"] = "off"
    db = _db_with_subscription()
    sent = await notify_admins(
        db,
        notification_type="security",
        title="t",
        body="b",
        alert_id="new_device",
    )
    assert sent == 0
    assert db.queue == []


@pytest.mark.asyncio
async def test_older_sender_is_filtered_by_its_type(switches):
    switches["ADMIN_ALERT_GUARDIAN_UNLOCK_REQUEST"] = "off"
    db = _db_with_subscription()
    sent = await notify_admins(
        db, notification_type="guardian_unlock_request", title="t", body="b"
    )
    assert sent == 0


@pytest.mark.asyncio
async def test_enabled_alert_carries_its_id(switches):
    db = _db_with_subscription()
    sent = await notify_admins(
        db, notification_type="security", title="t", body="b", alert_id="ips_threat"
    )
    assert sent == 1
    assert db.queue[0]["alert"] == "ips_threat"
    assert db.queue[0]["level"] == "alert"


@pytest.mark.asyncio
async def test_admin_level_replaces_the_senders_level(switches):
    switches["ADMIN_ALERT_IPS_THREAT"] = "info"
    db = _db_with_subscription()
    await notify_admins(
        db,
        notification_type="security",
        title="t",
        body="b",
        alert_id="ips_threat",
        severity="high",
        level="alert",
    )
    assert db.queue[0]["level"] == "info"


def test_web_push_presentation_follows_the_level():
    from api.infrastructure.notifications.push_worker import _presentation

    assert _presentation({"level": "alert"}) == {"requireInteraction": True}
    assert _presentation({"level": "info"}) == {"requireInteraction": False}
    assert _presentation({}) == {}


@pytest.mark.asyncio
async def test_message_for_a_member_is_never_filtered(switches):
    switches["ADMIN_ALERT_BROWSER_PAIRED"] = "off"
    db = _db_with_subscription()
    sent = await notify_targets(
        db,
        predicate=lambda _record: True,
        notification_type="browser_paired",
        title="t",
        body="b",
    )
    assert sent == 1


@pytest.mark.asyncio
async def test_switched_off_threat_uses_no_cooldown_or_allowance(switches):
    switches["ADMIN_ALERT_TLS_FINGERPRINT"] = "off"
    db = _db_with_subscription()
    sent = await notify_threat(
        db,
        event_key="tlsfp:192.0.2.5",
        notification_type="security",
        title="t",
        body="b",
        alert_id="tls_fingerprint",
    )
    assert sent == 0
    assert f"{COOLDOWN_PREFIX}tlsfp:192.0.2.5" not in db.store
    assert not any(k.startswith(HOURLY_COUNTER_PREFIX) for k in db.counters)


@pytest.mark.asyncio
async def test_locked_threat_goes_out_even_when_switched_off(switches):
    switches["ADMIN_ALERT_EMERGENCY_RECOVERY"] = "off"
    db = _db_with_subscription()
    sent = await notify_threat(
        db,
        event_key="emergency_recovery:admin",
        notification_type="emergency_recovery",
        title="t",
        body="b",
        severity="critical",
        alert_id="emergency_recovery",
    )
    assert sent == 1


@pytest.mark.asyncio
async def test_catalogue_alert_is_not_held_back_by_the_global_floor(monkeypatch):
    from unittest.mock import AsyncMock, patch

    from api.infrastructure.notifications import dispatch
    from api.infrastructure.notifications.notification_system import (
        NotificationEvent,
        WebPushNotificationChannel,
    )

    conf = {
        "WEBPUSH_NOTIFICATION_CHANNEL_ENABLED": "true",
        "WEBPUSH_MIN_SEVERITY": "high",
    }

    def event(details):
        return NotificationEvent(
            event_id="e",
            event_type="security_alert",
            severity="low",
            title="t",
            message="m",
            source="rate_limiter",
            details=details,
            timestamp="2026-10-10T00:00:00+00:00",
        )

    sent = AsyncMock(return_value=1)
    monkeypatch.setattr(dispatch, "notify_admins", sent)
    with patch(
        "api.core.config._get_system_value",
        side_effect=lambda key, default=None, *a, **k: conf.get(key, default),
    ):
        channel = WebPushNotificationChannel()
        assert await channel.send_notification(event({"alert_id": "admin_rate_limit"}))
        assert sent.await_args.kwargs["alert_id"] == "admin_rate_limit"
        assert not await channel.send_notification(event({}))
