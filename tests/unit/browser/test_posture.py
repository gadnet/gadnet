import hashlib
import json
import time
import uuid
from datetime import date
from unittest.mock import AsyncMock

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import ValidationError
from tests.unit.browser.conftest import FakeDb

from api.browser import listener, remote_connector, remote_routes, routes, store
from api.browser import posture as p

MAC = "aa:00:00:00:00:01"
SESSION = {
    "session_id": "session-one",
    "username": "kid",
    "user_uuid": "u-kid",
    "key_thumbprint": "key-one",
    "device_mac": MAC,
}


def windows(**overrides):
    return p.PostureReport.model_validate(
        {
            "platform": "windows",
            "app_version": "0.2.45",
            "os_version": "10.0.26100",
            "windows_build": 26100,
            "defender_active": True,
            "firewall_enabled": True,
            **overrides,
        }
    )


@pytest.fixture
def world(monkeypatch):
    db = FakeDb(users={"kid": {"username": "kid", "uuid": "u-kid", "is_active": True}})
    monkeypatch.setattr(p, "db", db)
    monkeypatch.setattr(store, "db", db)
    monkeypatch.setattr("api.core.database.db", db)
    monkeypatch.setattr(p, "device_mac_for_ip", AsyncMock(return_value=None))
    monkeypatch.setattr(store, "get_session", AsyncMock(return_value=dict(SESSION)))
    return db


@pytest.mark.asyncio
async def test_no_targets_means_no_enforcement_or_session_lookup(world):
    assert await p.allows("session-one") is True
    store.get_session.assert_not_awaited()


@pytest.mark.asyncio
async def test_user_selection_does_not_select_other_people(world):
    await p.select_target("user", "u-other", True)
    assert await p.allows("session-one")
    await p.select_target("user", "u-kid", True)
    assert not await p.allows("session-one")
    await p.record(SESSION, windows())
    assert await p.allows("session-one")


@pytest.mark.asyncio
async def test_device_and_user_requirements_are_additive(world):
    await p.select_target("device", MAC, True)
    await p.select_target("user", "u-kid", True)
    await p.select_target("user", "u-kid", False)
    assert not await p.allows("session-one")
    await p.select_target("device", MAC, False)
    assert await p.allows("session-one")


@pytest.mark.asyncio
async def test_admin_device_target_accepts_both_mac_cases_and_stores_one_scope(world):
    assert await routes._posture_selection_target("device", MAC.upper()) == MAC
    assert await routes._posture_selection_target("user", "kid") == "u-kid"
    with pytest.raises(Exception):
        await routes._posture_selection_target("device", "not-a-mac")


@pytest.mark.asyncio
async def test_device_association_survives_report_expiry_and_a_move(world):
    await p.select_target("device", MAC, True)
    store.get_session.return_value = {**SESSION, "device_mac": None}
    await world.sadd(p.DEVICE_PREFIX + "session-one", MAC.upper())
    assert not await p.allows("session-one")


@pytest.mark.asyncio
async def test_changing_account_name_cannot_inherit_an_old_uuid_requirement(world):
    await p.select_target("user", "old-uuid", True)
    assert await p.allows("session-one")


@pytest.mark.asyncio
async def test_verified_other_device_is_unaffected_but_unknown_is_not_a_bypass(world):
    await p.select_target("device", "aa:00:00:00:00:02", True)
    assert await p.allows("session-one")
    store.get_session.return_value = {**SESSION, "device_mac": None}
    assert not await p.allows("session-one")


@pytest.mark.asyncio
async def test_report_identity_and_server_clock_control_validity(world, monkeypatch):
    await p.select_target("user", "u-kid", True)
    monkeypatch.setattr(p.time, "time", lambda: 1000.0)
    await p.record(SESSION, windows())
    assert world.ttl[p.PREFIX + "session-one"] == 300
    assert await p.allows("session-one")
    store.get_session.return_value = {**SESSION, "key_thumbprint": "new-key"}
    assert not await p.allows("session-one")
    store.get_session.return_value = dict(SESSION)
    monkeypatch.setattr(p.time, "time", lambda: 1301.0)
    assert not await p.allows("session-one")
    assert (await p.status("session-one"))["status"] == "stale"


@pytest.mark.asyncio
async def test_disabled_account_or_database_failure_never_passes(world, monkeypatch):
    await p.select_target("user", "u-kid", True)
    await p.record(SESSION, windows())
    world.users["kid"]["is_active"] = False
    assert not await p.allows("session-one")
    monkeypatch.setattr(world, "get", AsyncMock(side_effect=OSError("offline")))
    assert not await p.allows("session-one")


def test_unknown_boolean_is_not_a_healthy_boolean():
    assert "defender_active" in p.evaluate(windows(defender_active=None), p.policy())
    with pytest.raises(ValidationError):
        windows(defender_active="true")
    with pytest.raises(ValidationError):
        windows(device_mac=MAC)


def test_android_future_old_missing_patch_and_missing_lock_are_refused():
    policy = p.policy()
    base = {
        "platform": "android",
        "app_version": "0.2.45",
        "os_version": "16",
        "screen_lock": True,
    }
    for patch in (None, "2020-01-01", "2099-01-01"):
        report = p.PostureReport.model_validate({**base, "security_patch": patch})
        assert "security_patch" in p.evaluate(report, policy, today=date(2026, 10, 29))
    report = p.PostureReport.model_validate({**base, "security_patch": "2026-10-01"})
    assert p.evaluate(report, policy, today=date(2026, 10, 29)) == []


@pytest.fixture
def native(world, monkeypatch, request):
    monkeypatch.setattr(routes, "is_admin_configured", AsyncMock(return_value=True))
    monkeypatch.setattr(routes, "_limited", AsyncMock(return_value=False))
    monkeypatch.setattr(
        store, "session_by_thumbprint", AsyncMock(return_value=dict(SESSION))
    )
    stored_nonce_matches = store.nonce_matches

    async def nonce_matches(sid, nonce):
        return nonce == "nonce-one" or await stored_nonce_matches(sid, nonce)

    monkeypatch.setattr(store, "nonce_matches", nonce_matches)
    seen = set()

    async def consume(jti, ttl):
        if jti in seen:
            return False
        seen.add(jti)
        return True

    monkeypatch.setattr(store, "consume_jti", consume)
    surface = getattr(request, "param", None)
    if surface == "household":
        monkeypatch.setattr(
            "api.onboarding.hosting.isolated_device_source",
            AsyncMock(return_value=False),
        )
        app = listener.create_browser_api_app()
    elif surface == "relay":
        app = remote_connector.remote_app()
    else:
        app = FastAPI()
        app.include_router(routes.browser_router)
        app.include_router(remote_routes.remote_router)
    key = ec.generate_private_key(ec.SECP256R1())
    jwk = jwt.algorithms.ECAlgorithm.to_jwk(key.public_key(), as_dict=True)

    def proof(path, body, *, nonce="nonce-one", digest=None, method="POST"):
        claims = {
            "htm": method,
            "htu": "https://testserver" + path,
            "iat": int(time.time()),
            "jti": str(uuid.uuid4()),
            "nonce": nonce,
            "body_sha256": digest or hashlib.sha256(body).hexdigest(),
        }
        return jwt.encode(
            claims, key, algorithm="ES256", headers={"typ": "dpop+jwt", "jwk": jwk}
        )

    return TestClient(app, base_url="https://testserver"), proof


@pytest.mark.asyncio
@pytest.mark.parametrize("native", ["main", "household"], indirect=True)
async def test_signed_body_nonce_replay_and_default_privacy(world, native):
    client, proof = native
    body = json.dumps(windows().model_dump(mode="json")).encode()
    path = "/browser/posture"
    headers = {"Content-Type": "application/json", "DPoP": proof(path, body)}
    response = client.post(path, content=body, headers=headers)
    assert response.status_code == 200
    assert response.json()["status"] == "disabled"
    assert p.PREFIX + "session-one" not in world.kv
    await p.select_target("user", "u-kid", True)
    headers["DPoP"] = proof(path, body)
    assert client.post(path, content=body, headers=headers).status_code == 200
    assert client.post(path, content=body, headers=headers).status_code == 401
    for token in (proof(path, body, nonce="old"), proof(path, body, digest="0" * 64)):
        assert (
            client.post(
                path, content=body, headers={**headers, "DPoP": token}
            ).status_code
            == 401
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("native", ["household"], indirect=True)
async def test_household_posture_settings_require_the_paired_key(world, native):
    client, proof = native
    path = "/browser/posture"
    response = client.get(path)
    assert response.status_code == 401
    assert response.json()["detail"] == "invalid_dpop_proof"

    await p.select_target("user", "u-kid", True)
    response = client.get(path, headers={"DPoP": proof(path, b"", method="GET")})
    assert response.status_code == 200
    assert response.json()["required"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["GET", "POST"])
@pytest.mark.parametrize("native", ["household", "relay"], indirect=True)
async def test_posture_retries_with_the_nonce_from_the_http_challenge(
    world, native, method
):
    client, proof = native
    await p.select_target("user", "u-kid", True)
    path = (
        "/browser/remote/posture"
        if getattr(client.app.state, "remote_browser", False)
        else "/browser/posture"
    )
    body = (
        json.dumps(windows().model_dump(mode="json")).encode()
        if method == "POST"
        else b""
    )

    first = client.request(
        method,
        path,
        content=body,
        headers={
            "Content-Type": "application/json",
            "DPoP": proof(path, body, nonce="expired", method=method),
        },
    )
    assert first.status_code == 401
    assert first.json() == {"detail": "use_dpop_nonce", "error": "use_dpop_nonce"}
    assert first.headers["www-authenticate"] == 'DPoP error="use_dpop_nonce"'
    assert first.headers["cache-control"] == "no-store"
    assert p.PREFIX + "session-one" not in world.kv

    next_proof = proof(path, body, nonce=first.headers["dpop-nonce"], method=method)
    retried = client.request(
        method,
        path,
        content=body,
        headers={"Content-Type": "application/json", "DPoP": next_proof},
    )
    assert retried.status_code == 200
    if method == "POST":
        assert p.PREFIX + "session-one" in world.kv
    else:
        assert retried.json()["required"] is True


@pytest.mark.parametrize("native", ["household"], indirect=True)
def test_isolated_device_cannot_request_posture_settings(native, monkeypatch):
    monkeypatch.setattr(
        "api.onboarding.hosting.isolated_device_source", AsyncMock(return_value=True)
    )
    client, proof = native
    path = "/browser/posture"
    response = client.get(path, headers={"DPoP": proof(path, b"", method="GET")})
    assert response.status_code == 404
    store.session_by_thumbprint.assert_not_awaited()


@pytest.mark.asyncio
async def test_relay_accepts_the_same_signed_report_without_trusting_loopback(
    world, native
):
    client, proof = native
    await p.select_target("user", "u-kid", True)
    body = json.dumps(windows().model_dump(mode="json")).encode()
    path = "/browser/remote/posture"
    assert (
        client.post(
            path,
            content=body,
            headers={"Content-Type": "application/json", "DPoP": proof(path, body)},
        ).status_code
        == 200
    )
    assert await p.allows("session-one")
