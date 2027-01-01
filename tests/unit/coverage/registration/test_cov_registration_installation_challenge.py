import asyncio
from datetime import UTC, datetime, timedelta
from http.cookies import SimpleCookie
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_registration_helpers import json_body, make_request
from test_cov_registration_verify_install import (
    DEVICE,
    TOKEN,
    _body,
    _record,
    _rsa_signature,
    env,  # noqa: F401
)

from api.auth.webauthn.utils import CEREMONY_COOKIE_NAME
from api.core.database import UnifiedDatabase
from api.registration.certificate import verification_routes as vr
from api.registration.certificate.schemas import InstallationChallengeRequest


async def _issued(env):
    env.db.store[f"cert_verification:{TOKEN}"] = _record()
    response = await vr.get_installation_challenge(
        make_request(),
        InstallationChallengeRequest(device_uuid=DEVICE, verification_token=TOKEN),
    )
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    challenge = json_body(response)["challenge"]
    cookie = SimpleCookie()
    cookie.load(response.headers["set-cookie"])
    request = make_request(
        cookies={CEREMONY_COOKIE_NAME: cookie[CEREMONY_COOKIE_NAME].value}
    )
    body = _body(challenge=challenge, signature=_rsa_signature(challenge))
    key = next(
        key for key in env.db.store if key.startswith("cert_installation_challenge:")
    )
    return body, request, key


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "flaw",
    ["token", "device", "cookie", "missing_cookie", "expired", "timestamp", "missing"],
)
async def test_context_mismatch_is_refused(env, flaw):
    body, request, key = await _issued(env)
    if flaw == "token":
        other_token = "u" * 40
        env.db.store[f"cert_verification:{other_token}"] = _record()
        body = body.model_copy(update={"verification_token": other_token})
    elif flaw == "device":
        env.db.store[key]["device_uuid"] = "other-device"
    elif flaw == "cookie":
        request = make_request(cookies={CEREMONY_COOKIE_NAME: "foreign"})
    elif flaw == "missing_cookie":
        request = make_request()
    elif flaw == "expired":
        env.db.store[key]["created_at"] = (
            datetime.now(UTC) - timedelta(days=1)
        ).isoformat()
    elif flaw == "timestamp":
        env.db.store[key]["created_at"] = "invalid"
    else:
        del env.db.store[key]
    response = await vr.verify_certificate_installation(request, body)
    assert response.status_code == 400
    assert json_body(response)["error"] == "invalid_challenge"
    env.binding.bind.assert_not_awaited()
    env.pins.validate_certificate_pin.assert_not_awaited()


@pytest.mark.asyncio
async def test_foreign_cookie_cannot_burn_software_nonce(env):
    body, request, _ = await _issued(env)
    foreign = make_request(cookies={CEREMONY_COOKIE_NAME: "foreign"})
    assert (await vr.verify_certificate_installation(foreign, body)).status_code == 400
    assert (await vr.verify_certificate_installation(request, body)).status_code == 200
    assert (await vr.verify_certificate_installation(request, body)).status_code == 400
    assert env.binding.bind.await_count == 1
    assert env.pins.validate_certificate_pin.await_count == 1


@pytest.mark.asyncio
async def test_two_concurrent_uses_have_one_winner(env, monkeypatch):
    body, request, key = await _issued(env)
    original_get = env.db.get
    waiting = asyncio.Event()
    readers = 0

    async def read(name, *args, **kwargs):
        nonlocal readers
        value = await original_get(name, *args, **kwargs)
        if name == key:
            readers += 1
            if readers == 2:
                waiting.set()
            await asyncio.wait_for(waiting.wait(), timeout=2)
        return value

    monkeypatch.setattr(env.db, "get", read)
    results = await asyncio.wait_for(
        asyncio.gather(
            vr.verify_certificate_installation(request, body),
            vr.verify_certificate_installation(request, body),
        ),
        timeout=3,
    )
    assert sorted(response.status_code for response in results) == [200, 400]
    assert env.binding.bind.await_count == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("stage", ["write", "read", "claim"])
async def test_storage_error_does_not_grant_access(env, monkeypatch, stage):
    if stage == "write":
        env.db.store[f"cert_verification:{TOKEN}"] = _record()
        monkeypatch.setattr(env.db, "set_nx", AsyncMock(return_value=False))
        response = await vr.get_installation_challenge(
            make_request(),
            InstallationChallengeRequest(device_uuid=DEVICE, verification_token=TOKEN),
        )
        assert "set-cookie" not in response.headers
    else:
        body, request, key = await _issued(env)
        if stage == "read":
            env.db.fail_get.add(key)
        else:
            monkeypatch.setattr(
                env.db, "set_nx", AsyncMock(side_effect=OSError("claim unavailable"))
            )
        response = await vr.verify_certificate_installation(request, body)
    assert response.status_code == 503
    env.binding.bind.assert_not_awaited()


@pytest.mark.asyncio
async def test_nonce_claim_never_falls_back_to_nonatomic_files(monkeypatch):
    database = object.__new__(UnifiedDatabase)
    monkeypatch.setattr(database, "_get_operation_lock", lambda: None)
    monkeypatch.setattr(
        database, "_should_attempt_redis", AsyncMock(return_value=False)
    )
    database.file_backend = SimpleNamespace(
        exists=AsyncMock(return_value=False), set=AsyncMock(return_value=True)
    )
    key = "cert_installation_used:digest"
    assert database._is_ephemeral(key, expire=7200)
    assert database._is_ephemeral("cert_installation_challenge:digest", expire=7200)
    assert await database.set_nx(key, "1", expire=7200) is False
    assert (
        await database.set_nx("cert_installation_challenge:digest", {}, expire=7200)
        is False
    )
    database.file_backend.exists.assert_not_awaited()
