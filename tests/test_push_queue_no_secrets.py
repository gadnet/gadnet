#!/usr/bin/env python3

import json
from unittest.mock import AsyncMock, patch

import pytest

from api.detection.fraud_analyzer import FraudAnalyzer
from api.detection.models import PushProtectionRule


@pytest.mark.asyncio
async def test_fraud_alert_job_has_no_subscription_secrets():
    analyzer = FraudAnalyzer()
    rule = PushProtectionRule(
        name="phish-alert",
        description="suspicious",
        trigger_domain="evil.example",
    )

    sub_key = "push_subscription:admin:deadbeef"
    sub_record = {
        "user_uuid": "admin",
        "client_ip": "192.168.1.50",
        "endpoint": "https://fcm.googleapis.com/secret-endpoint",
        "keys": {"p256dh": "P256DH_SECRET", "auth": "AUTH_SECRET"},
    }

    rpush_payloads = []

    mock_db = AsyncMock()

    async def mock_scan(cursor, match, count):
        if cursor == 0:
            return (0, [sub_key])
        return (0, [])

    async def mock_get(key):
        return sub_record if key == sub_key else None

    async def mock_mget(keys):
        return [await mock_get(k) for k in keys]

    async def mock_rpush(queue, value):
        rpush_payloads.append((queue, value))
        return 1

    mock_db.scan.side_effect = mock_scan
    mock_db.get.side_effect = mock_get
    mock_db.mget.side_effect = mock_mget
    mock_db.rpush.side_effect = mock_rpush

    with (
        patch("api.detection.fraud_analyzer.db", mock_db),
        patch("api.detection.fraud_analyzer.audit_logger", AsyncMock()),
    ):
        await analyzer._send_webpush("192.168.1.50", rule, source="dns")

    assert rpush_payloads, "no job was enqueued"
    queue, job = rpush_payloads[0]
    assert queue == "push_queue"

    assert job.get("target_keys") == [sub_key]
    assert "targets" not in job

    serialized = json.dumps(job)
    for secret in (
        "P256DH_SECRET",
        "AUTH_SECRET",
        "secret-endpoint",
        "fcm.googleapis.com",
    ):
        assert secret not in serialized, f"secret {secret!r} leaked into push_queue"
