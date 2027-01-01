#!/usr/bin/env python3

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, patch

import pytest

from api.infrastructure.notifications import push_worker as pw

_JOB = {
    "job_id": "job-1",
    "title": "GADNET Alert",
    "body": "something happened",
    "url": "/admin/push-protection",
    "target_keys": ["push_subscription:admin:deadbeef"],
}

_SUBSCRIPTION = {
    "user_uuid": "admin",
    "endpoint": "https://fcm.googleapis.com/fcm/send/abc",
    "keys": {"p256dh": "P256DH", "auth": "AUTH"},
}


class _Keypair:
    public_b64url = "PUBLIC_KEY"
    private_pem = "-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----"


async def _run_one_job(mock_db, finalize):
    blpop_calls = {"n": 0}

    async def blpop(_queue, timeout=None):
        blpop_calls["n"] += 1
        if blpop_calls["n"] == 1:
            return ("push_queue", dict(_JOB))
        raise asyncio.CancelledError

    mock_db.blpop.side_effect = blpop
    mock_db.get.side_effect = lambda key: (
        _SUBSCRIPTION if "push_subscription" in key else None
    )

    with (
        patch.object(pw, "db", mock_db),
        patch.object(pw, "get_or_create_keypair", AsyncMock(return_value=_Keypair())),
        patch.object(pw, "_vapid_signer", lambda _kp: object()),
        patch.object(pw, "_finalize_target", finalize),
        patch.object(pw, "_receipt_ttl", lambda: 3600),
        patch.object(pw, "_push_ttl_seconds", lambda: 86400),
        patch.object(pw, "_retry_policy", lambda: (1, 15, 600)),
    ):
        await pw.push_worker()


@pytest.mark.asyncio
async def test_payload_build_failure_is_recorded_against_the_target():
    finalize = AsyncMock()
    mock_db = AsyncMock()

    def boom(_job_data):
        raise KeyError("en")

    with patch.object(pw, "_notification_actions", boom):
        await _run_one_job(mock_db, finalize)

    assert finalize.await_count == 1, "the target's outcome was never recorded"
    kwargs = finalize.await_args.kwargs
    assert kwargs["outcome"] == "failed"
    assert "en" in kwargs["reason"]


@pytest.mark.asyncio
async def test_payload_build_failure_never_reaches_the_loop_handler(caplog):
    finalize = AsyncMock()
    mock_db = AsyncMock()

    def boom(_job_data):
        raise KeyError("en")

    with caplog.at_level("ERROR", logger=pw.logger.name):
        with patch.object(pw, "_notification_actions", boom):
            await _run_one_job(mock_db, finalize)

    assert not [
        r for r in caplog.records if "unhandled exception" in r.getMessage()
    ], "the payload build still escapes to push_worker's outer handler"
