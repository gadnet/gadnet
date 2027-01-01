from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

from api.infrastructure.notifications.notification_system import (
    NotificationEvent,
    NotificationManager,
    WebPushNotificationChannel,
)


def _event(severity: str = "medium") -> NotificationEvent:
    return NotificationEvent(
        event_id="evt-1",
        event_type="security",
        severity=severity,
        title="Certificate expiring",
        message="admin.gadnet certificate expires in 7 days",
        source="expiration_monitor",
        details={},
        timestamp="2026-09-04T00:03:54+00:00",
    )


def _conf(**overrides):
    defaults = {
        "WEBPUSH_NOTIFICATION_CHANNEL_ENABLED": "true",
        "WEBPUSH_MIN_SEVERITY": "medium",
    }
    defaults.update(overrides)
    return patch(
        "api.core.config._get_system_value",
        side_effect=lambda key, default=None: defaults.get(key, default),
    )


def test_webpush_is_a_registered_channel():
    manager = NotificationManager()

    assert any(
        isinstance(c, WebPushNotificationChannel) for c in manager.channels
    ), "NotificationSystem cannot reach a browser without this channel"


def test_webpush_is_enabled_by_default():
    with _conf():
        assert WebPushNotificationChannel().is_enabled() is True


def test_operator_can_switch_the_channel_off():
    with _conf(WEBPUSH_NOTIFICATION_CHANNEL_ENABLED="false"):
        assert WebPushNotificationChannel().is_enabled() is False


@pytest.mark.parametrize(
    ("severity", "expected"),
    [("low", False), ("medium", True), ("high", True), ("critical", True)],
)
def test_default_severity_floor_is_medium(severity: str, expected: bool):
    with _conf():
        assert WebPushNotificationChannel().supports_severity(severity) is expected


def test_severity_floor_is_operator_tunable():
    with _conf(WEBPUSH_MIN_SEVERITY="high"):
        channel = WebPushNotificationChannel()
        assert channel.supports_severity("medium") is False
        assert channel.supports_severity("high") is True


@pytest.mark.asyncio
async def test_send_enqueues_one_push_to_admin_subscriptions():
    notify = AsyncMock(return_value=2)
    with _conf(), patch(
        "api.infrastructure.notifications.dispatch.notify_admins", new=notify
    ):
        assert await WebPushNotificationChannel().send_notification(_event()) is True

    assert notify.await_count == 1
    kwargs = notify.await_args.kwargs
    assert kwargs["title"] == "Certificate expiring"
    assert kwargs["body"] == "admin.gadnet certificate expires in 7 days"


@pytest.mark.asyncio
async def test_no_subscriptions_reports_not_delivered():
    with _conf(), patch(
        "api.infrastructure.notifications.dispatch.notify_admins",
        new=AsyncMock(return_value=0),
    ):
        assert await WebPushNotificationChannel().send_notification(_event()) is False


@pytest.mark.asyncio
async def test_dispatch_failure_is_contained():
    with _conf(), patch(
        "api.infrastructure.notifications.dispatch.notify_admins",
        new=AsyncMock(side_effect=RuntimeError("redis down")),
    ):
        assert await WebPushNotificationChannel().send_notification(_event()) is False


@pytest.mark.asyncio
async def test_below_the_floor_nothing_is_enqueued():
    notify = AsyncMock(return_value=1)
    with _conf(), patch(
        "api.infrastructure.notifications.dispatch.notify_admins", new=notify
    ):
        result = await WebPushNotificationChannel().send_notification(_event("low"))

    assert result is False
    assert notify.await_count == 0
