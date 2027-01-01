from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from unittest.mock import AsyncMock, patch

import pytest
from tests.unit.browser.test_remote_routes import (  # noqa: F401
    Key,
    _call,
    _paired,
    _remote_token,
    db,
    remote_client,
)

from api.browser import call_state
from api.detection.models import CorrelationType, PushProtectionRule


@pytest.fixture
def env(db):  # noqa: F811
    with (
        patch("api.browser.call_state.db", db),
        patch("api.detection.fraud_analyzer.db", db),
        patch(
            "api.browser.remote_routes._session_limited",
            AsyncMock(return_value=False),
        ),
        patch("api.browser.events.notify_browser_policy_dirty") as dirty,
        patch(
            "api.detection.fraud_analyzer.fraud_analyzer.on_call_started",
            AsyncMock(return_value=0),
        ) as started,
    ):
        yield db, dirty, started


def _signed_in(client, username="kid"):
    key = Key()
    session = asyncio.run(_paired(key, username))
    token, nonce = _remote_token(client, key)
    return key, session, token, nonce


def test_relay_routes_need_the_paired_app(remote_client, env):  # noqa: F811
    assert remote_client.post("/browser/remote/call-state", json={}).status_code == 401
    assert remote_client.get("/browser/remote/call-status").status_code == 401
    assert remote_client.post("/browser/remote/call-hit", json={}).status_code == 401


def test_phone_away_from_home_reports_its_call(remote_client, env):  # noqa: F811
    fake, dirty, started = env
    key, session, token, nonce = _signed_in(remote_client)
    response, nonce = _call(
        remote_client,
        key,
        token,
        nonce,
        "POST",
        "/browser/remote/call-state",
        json={"state": "active", "kind": "cellular", "seq": 1},
    )
    assert response.status_code == 200, response.text
    assert response.json()["refresh_seconds"] == call_state.REFRESH_SECONDS
    rec = fake.kv["browser:call:kid"]
    assert rec["state"] == "active"
    assert rec["session_id"] == session["session_id"]
    dirty.assert_called_once_with(["kid"], reason="call_state")
    started.assert_awaited_once_with("kid")

    bad, nonce = _call(
        remote_client,
        key,
        token,
        nonce,
        "POST",
        "/browser/remote/call-state",
        json={"state": "dialling"},
    )
    assert bad.status_code == 422


def test_laptop_away_from_home_reads_the_call_status(remote_client, env):  # noqa: F811
    fake, _dirty, _started = env
    key, _session, token, nonce = _signed_in(remote_client)
    block = {"call_protection": True, "call_active": True, "trigger_domains": ["a.pl"]}
    with patch(
        "api.browser.policy.fraud_protection_block", AsyncMock(return_value=block)
    ) as builder:
        response, nonce = _call(
            remote_client, key, token, nonce, "GET", "/browser/remote/call-status"
        )
    assert response.status_code == 200, response.text
    assert response.json() == block
    builder.assert_awaited_once_with("kid")


def test_relay_routes_are_404_when_switched_off(remote_client, env):  # noqa: F811
    key, _session, token, nonce = _signed_in(remote_client)
    with patch.object(call_state, "enabled", return_value=False):
        response, nonce = _call(
            remote_client, key, token, nonce, "GET", "/browser/remote/call-status"
        )
    assert response.status_code == 404


def test_rate_limited_per_app_session(remote_client, env):  # noqa: F811
    key, _session, token, nonce = _signed_in(remote_client)
    with patch(
        "api.browser.remote_routes._session_limited", AsyncMock(return_value=True)
    ):
        response, nonce = _call(
            remote_client, key, token, nonce, "GET", "/browser/remote/call-status"
        )
    assert response.status_code == 429


def test_call_hit_away_from_home_raises_the_alert(remote_client, env):  # noqa: F811
    fake, _dirty, _started = env
    key, _session, token, nonce = _signed_in(remote_client)
    fake.kv["browser:call:kid"] = {
        "state": "active",
        "kind": "cellular",
        "session_id": "phone",
        "updated_at": datetime.now(UTC).isoformat(),
    }
    rule = PushProtectionRule(
        name="Bank",
        trigger_domain="mbank.pl",
        correlation_type=CorrelationType.PERSON_CALL,
        blocked_domains=["anydesk.com"],
    )
    from api.detection.fraud_analyzer import fraud_analyzer

    with (
        patch.object(fraud_analyzer, "_get_rules", AsyncMock(return_value=[rule])),
        patch.object(fraud_analyzer, "_send_webpush", AsyncMock()) as push,
        patch.object(fraud_analyzer, "_trigger_conditional_block", AsyncMock()) as cut,
    ):
        hit, nonce = _call(
            remote_client,
            key,
            token,
            nonce,
            "POST",
            "/browser/remote/call-hit",
            json={"domain": "online.mbank.pl"},
        )
        assert hit.status_code == 200, hit.text
        assert hit.json() == {"success": True, "alerted": True}
        args, kwargs = push.await_args
        assert args[0] == "" and args[1] is rule
        assert kwargs["source"] == "remote_browser"
        assert set(kwargs["callers"]) == {"kid"}
        cut.assert_not_awaited()

        again, nonce = _call(
            remote_client,
            key,
            token,
            nonce,
            "POST",
            "/browser/remote/call-hit",
            json={"domain": "mbank.pl"},
        )
        assert again.json()["alerted"] is False

        other, nonce = _call(
            remote_client,
            key,
            token,
            nonce,
            "POST",
            "/browser/remote/call-hit",
            json={"domain": "example.com"},
        )
        assert other.json()["alerted"] is False

        bad, nonce = _call(
            remote_client,
            key,
            token,
            nonce,
            "POST",
            "/browser/remote/call-hit",
            json={"domain": ""},
        )
        assert bad.status_code == 422
    assert push.await_count == 1


@pytest.mark.asyncio
async def test_an_app_cannot_alert_about_a_call_never_reported(db):  # noqa: F811
    from api.detection.fraud_analyzer import FraudAnalyzer

    fa = FraudAnalyzer()
    fa._get_rules = AsyncMock(  # type: ignore[method-assign]
        return_value=[
            PushProtectionRule(
                name="Bank",
                trigger_domain="mbank.pl",
                correlation_type=CorrelationType.PERSON_CALL,
            )
        ]
    )
    fa._send_webpush = AsyncMock()  # type: ignore[method-assign]
    with patch("api.browser.call_state.db", db):
        assert await fa.report_remote_hit("kid", "mbank.pl") is False
    fa._send_webpush.assert_not_awaited()


def test_household_listener_mounts_the_same_routes():
    from api.browser.remote_routes import remote_router

    paths = {r.path for r in remote_router.routes}
    assert {
        "/browser/remote/call-state",
        "/browser/remote/call-status",
        "/browser/remote/call-hit",
    } <= paths
