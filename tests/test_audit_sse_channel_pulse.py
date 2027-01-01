#!/usr/bin/env python3

import os
import sys
from unittest.mock import AsyncMock, patch

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from api.infrastructure.logging.audit_logger import _broadcast_audit_event


async def _capture_broadcasts(event):
    calls: list[tuple] = []

    async def _fake_broadcast(channel, evt, payload):
        calls.append((channel, evt, payload))

    with patch(
        "api.admin.routes.websocket.broadcast",
        AsyncMock(side_effect=_fake_broadcast),
    ):
        await _broadcast_audit_event(event)
    return calls


@pytest.mark.asyncio
async def test_user_event_relays_normalized_pulse_on_users_channel():
    calls = await _capture_broadcasts(
        {"event_type": "user_disabled", "severity": "medium", "username": "alice"}
    )
    channels = {c for c, _e, _p in calls}
    assert "users" in channels
    users_evt = next(e for c, e, _p in calls if c == "users")
    assert users_evt == "user_changed"


@pytest.mark.asyncio
async def test_session_event_relays_normalized_pulse_on_sessions_channel():
    calls = await _capture_broadcasts(
        {"event_type": "session_terminated", "severity": "low", "username": "bob"}
    )
    sessions_evt = next((e for c, e, _p in calls if c == "sessions"), None)
    assert sessions_evt == "session_changed"


@pytest.mark.asyncio
async def test_domain_channel_keeps_raw_event_type():
    calls = await _capture_broadcasts(
        {"event_type": "firewall_rule_added", "severity": "medium"}
    )
    fw_evt = next(e for c, e, _p in calls if c == "firewall")
    assert fw_evt == "firewall_rule_added"


@pytest.mark.asyncio
async def test_audit_channel_uses_the_one_name_the_client_listens_for():
    calls = await _capture_broadcasts(
        {"event_type": "admin_login_failed", "severity": "HIGH", "username": "eve"}
    )
    audit = [(e, p) for c, e, p in calls if c == "audit"]
    assert audit == [("audit_event", audit[0][1])]
    assert audit[0][1]["event_type"] == "admin_login_failed"
