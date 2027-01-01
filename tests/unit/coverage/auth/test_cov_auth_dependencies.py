from __future__ import annotations

import ipaddress
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from _cov_auth_helpers import install_db, make_request, make_user
from fastapi import HTTPException

import api.auth.dependencies as deps
from api.core.exceptions import (
    HTTPAuthenticationError,
    HTTPAuthorizationError,
    HTTPRateLimitError,
    HTTPServiceUnavailableError,
)

TOKEN = "x" * 20


@pytest.fixture
def db(monkeypatch):
    fake = install_db(monkeypatch)
    fake.get_user_safe = AsyncMock(side_effect=lambda u: fake.users.get(u))
    fake.get_current_timestamp = MagicMock(return_value="2026-10-13T00:00:00")
    monkeypatch.setattr(deps, "_USER_LOOKUP_MEMO", {})
    return fake


@pytest.fixture
def sm(monkeypatch):
    mgr = MagicMock()
    mgr.validate_jwt_token = AsyncMock(return_value={"sub": "boss"})
    monkeypatch.setattr(deps, "_get_security_manager", lambda: mgr)
    return mgr


def _row(username="boss", **kw):
    return make_user(username, **kw).model_dump()


async def test_user_lookup_memo(db):
    db.users["boss"] = _row()
    first = await deps.get_user_by_username("boss")
    first["roles"] = ["mutated"]
    db.users["boss"] = _row(roles=["user"])
    assert (await deps.get_user_by_username("boss"))["roles"] == ["admin"]
    deps.invalidate_user_lookup_memo("boss")
    assert (await deps.get_user_by_username("boss"))["roles"] == ["user"]
    deps.invalidate_user_lookup_memo()
    assert deps._USER_LOOKUP_MEMO == {}
    assert await deps.get_user_by_username("ghost") is None
    assert "ghost" not in deps._USER_LOOKUP_MEMO


async def test_user_lookup_memo_is_bounded(db, monkeypatch):
    monkeypatch.setattr(deps, "_USER_LOOKUP_MEMO_MAX", 2)
    for name in ("aaa", "bbb", "ccc"):
        db.users[name] = _row(name)
        await deps.get_user_by_username(name)
    assert list(deps._USER_LOOKUP_MEMO) == ["ccc"]


async def test_authenticate_token_paths(db, sm):
    db.users["boss"] = _row()
    assert (await deps._authenticate_token(TOKEN)).username == "boss"

    for payload in (None, {"sub": None}, {"sub": "ghost"}):
        sm.validate_jwt_token = AsyncMock(return_value=payload)
        with pytest.raises(HTTPAuthenticationError):
            await deps._authenticate_token(TOKEN)

    db.users["off"] = _row("off", is_active=False)
    sm.validate_jwt_token = AsyncMock(return_value={"sub": "off"})
    with pytest.raises(HTTPAuthenticationError):
        await deps._authenticate_token(TOKEN)

    for exc in (HTTPException(status_code=418), KeyError("k"), ValueError("v")):
        sm.validate_jwt_token = AsyncMock(side_effect=exc)
        with pytest.raises(HTTPException) as err:
            await deps._authenticate_token(TOKEN)
        if not isinstance(exc, HTTPException):
            assert err.value.status_code == 401
        else:
            assert err.value.status_code == 418
    sm.validate_jwt_token = AsyncMock(side_effect=RuntimeError("redis"))
    with pytest.raises(HTTPAuthenticationError):
        await deps._authenticate_token(TOKEN)


async def test_cookie_and_bearer_dependencies(db, sm):
    db.users["boss"] = _row()
    req = make_request(cookies={"gadnet_access_token": TOKEN})
    assert (await deps.get_current_user_with_cookie_support(req)).username == "boss"
    req = make_request(headers={"Authorization": f"Bearer {TOKEN}"})
    assert (await deps.get_current_user_with_cookie_support(req)).username == "boss"
    with pytest.raises(HTTPAuthenticationError):
        await deps.get_current_user_with_cookie_support(make_request())

    creds = SimpleNamespace(credentials=TOKEN)
    assert (await deps.get_current_user(creds)).username == "boss"
    with pytest.raises(HTTPAuthenticationError):
        await deps.get_current_user(SimpleNamespace(credentials=""))
    for exc, code in (
        (HTTPException(status_code=403), 403),
        (KeyError("x"), 401),
        (ValueError("x"), 401),
        (RuntimeError("x"), 401),
    ):
        with patch.object(deps, "_authenticate_token", AsyncMock(side_effect=exc)):
            with pytest.raises(HTTPException) as err:
                await deps.get_current_user(creds)
        assert err.value.status_code == code


async def test_from_request_mock_admin_gates(db, monkeypatch):
    monkeypatch.setenv("GADNET_TEST_MOCK_ADMIN", "1")
    with patch("api.core.config.ENVIRONMENT", "production"):
        with pytest.raises(RuntimeError):
            await deps.get_current_user_from_request(make_request(ip="127.0.0.1"))
    with patch("api.core.config.ENVIRONMENT", "development"):
        user = await deps.get_current_user_from_request(make_request(ip="127.0.0.1"))
        assert user.uuid == deps._MOCK_ADMIN_UUID and user.is_admin()
        with pytest.raises(HTTPAuthenticationError):
            await deps.get_current_user_from_request(make_request(ip="10.0.0.5"))


async def test_from_request_sources(db, sm, monkeypatch):
    monkeypatch.delenv("GADNET_TEST_MOCK_ADMIN", raising=False)
    db.users["boss"] = _row()
    db.users["off"] = _row("off", is_active=False)

    req = make_request()
    cached = make_user("cached")
    req.state.user_obj = cached
    assert await deps.get_current_user_from_request(req) is cached

    req = make_request()
    req.state.user = {"sub": "boss"}
    user = await deps.get_current_user_from_request(req)
    assert user.username == "boss" and req.state.user_obj is user

    req = make_request()
    req.state.user = {"sub": "off"}
    with pytest.raises(HTTPAuthenticationError):
        await deps.get_current_user_from_request(req)

    req = make_request(headers={"Authorization": f"Bearer {TOKEN}"})
    assert (await deps.get_current_user_from_request(req)).username == "boss"

    req = make_request()
    req.state.cert_username = "boss"
    req.state.webauthn_admin = True
    assert (await deps.get_current_user_from_request(req)).username == "boss"

    req = make_request(cookies={"gadnet_access_token": TOKEN})
    req.state.cert_username = "ghost"
    req.state.webauthn_admin = True
    assert (await deps.get_current_user_from_request(req)).username == "boss"

    with pytest.raises(HTTPAuthenticationError):
        await deps.get_current_user_from_request(make_request())


async def test_require_roles(monkeypatch):
    audit = MagicMock()
    audit.log_authorization_failure = AsyncMock(side_effect=RuntimeError())
    monkeypatch.setattr("api.infrastructure.logging.audit_logger.audit_logger", audit)
    check = deps.require_roles(["admin", "operator"])
    req = make_request(path="/admin/x", method="POST")
    boss = make_user("boss")
    assert await check(req, boss) is boss
    with pytest.raises(HTTPAuthorizationError):
        await check(req, make_user("member", roles=["user"]))
    kwargs = audit.log_authorization_failure.await_args.kwargs
    assert kwargs["resource"] == "POST /admin/x"
    assert kwargs["required_roles"] == ["admin", "operator"]


async def test_require_recent_webauthn(db):
    from api.auth import fresh_proof

    check = deps.require_recent_webauthn(max_age_sec=300)
    boss = make_user("boss")
    req = make_request(headers={"authorization": "Bearer token"})
    claims = {
        "username": "boss",
        "sid": "one",
        "auth_proof_id": "login-A",
        "type": "access",
    }
    key = "webauthn:session-proof:boss:one:login-A:admin"
    with (
        patch.object(fresh_proof, "db", db),
        patch(
            "api.security.manager.security_manager.validate_jwt_token",
            AsyncMock(return_value=claims),
        ),
    ):
        with pytest.raises(HTTPAuthenticationError):
            await check(req, boss)
        db.store["webauthn:recent:boss"] = int(time.time())
        with pytest.raises(HTTPAuthenticationError):
            await check(req, boss)
        db.store[key] = int(time.time()) - 10
        assert await check(req, boss) is boss
        for value in (int(time.time()) - 1000, "garbage"):
            db.store[key] = value
            with pytest.raises(HTTPAuthenticationError):
                await check(req, boss)
        db.get = AsyncMock(side_effect=RuntimeError())
        with pytest.raises(HTTPAuthenticationError):
            await check(req, boss)


async def test_validate_network_access():
    target = (
        "api.infrastructure.validation.validation_utils.ValidationUtils."
        "validate_network_access_async"
    )
    with patch(target, AsyncMock(return_value=True)) as val:
        assert await deps.validate_network_access(make_request()) is None
    val.assert_awaited_once_with("192.168.1.50")
    for side, msg in (
        (AsyncMock(return_value=False), "Network access denied"),
        (AsyncMock(side_effect=ipaddress.AddressValueError("x")), "Invalid client"),
        (AsyncMock(side_effect=RuntimeError()), "Network validation service"),
    ):
        with patch(target, side):
            with pytest.raises(HTTPAuthorizationError) as err:
                await deps.validate_network_access(make_request())
        assert msg in err.value.detail["message"]


async def test_validate_device_access(db):
    boss = make_user("boss")
    with pytest.raises(HTTPAuthorizationError):
        await deps.validate_device_access(make_request(), boss)
    req = make_request(headers={"x-device-fingerprint": "fp1"})
    with pytest.raises(HTTPAuthorizationError):
        await deps.validate_device_access(req, boss)
    db.store["user_device:boss:fp1"] = {"is_active": False}
    with pytest.raises(HTTPAuthorizationError):
        await deps.validate_device_access(req, boss)
    db.store["user_device:boss:fp1"] = {"is_active": True}
    assert await deps.validate_device_access(req, boss) is None
    for exc in (KeyError("k"), RuntimeError("r")):
        db.get = AsyncMock(side_effect=exc)
        with pytest.raises(HTTPAuthorizationError):
            await deps.validate_device_access(req, boss)
    db.get = AsyncMock(side_effect=HTTPException(status_code=409))
    with pytest.raises(HTTPException) as err:
        await deps.validate_device_access(req, boss)
    assert err.value.status_code == 409


async def test_require_api_key(db):
    check = deps.require_api_key("X-Service-Key")
    with pytest.raises(HTTPAuthenticationError):
        await check(make_request())
    req = make_request(headers={"X-Service-Key": "k" * 12})
    with pytest.raises(HTTPAuthenticationError):
        await check(req)
    db.store["api_key:" + "k" * 12] = {"is_active": False}
    with pytest.raises(HTTPAuthenticationError):
        await check(req)
    db.store["api_key:" + "k" * 12] = {"is_active": True}
    data = await check(req)
    assert data["last_used"] == "2026-10-13T00:00:00"
    assert db.store["api_key:" + "k" * 12]["last_used"] == "2026-10-13T00:00:00"


async def test_rate_limit_dependency(db):
    from api.core.config import get_config
    from api.infrastructure.middleware.rate_limiting.types import parse_rate_limit

    max_requests, window = parse_rate_limit(get_config().security.RATE_LIMIT_PER_MINUTE)
    await deps.rate_limit_dependency(make_request())
    assert db.store["rate_limit_ip:192.168.1.50"] == 1
    assert db.expires["rate_limit_ip:192.168.1.50"] == window
    db.store["rate_limit_ip:192.168.1.50"] = max_requests
    with pytest.raises(HTTPRateLimitError):
        await deps.rate_limit_dependency(make_request())
    db.get = AsyncMock(side_effect=RuntimeError())
    with pytest.raises(HTTPServiceUnavailableError):
        await deps.rate_limit_dependency(make_request())


async def test_verify_csrf_token():
    good = "t" * 32
    with pytest.raises(HTTPAuthorizationError):
        await deps.verify_csrf_token(make_request(method="POST"), None)
    with pytest.raises(HTTPAuthorizationError):
        await deps.verify_csrf_token(make_request(method="POST"), good)
    req = make_request(method="POST", cookies={"__Host-csrf_token": "short"})
    with pytest.raises(HTTPAuthorizationError):
        await deps.verify_csrf_token(req, good)
    req = make_request(method="POST", cookies={"__Host-csrf_token": "u" * 32})
    with pytest.raises(HTTPAuthorizationError):
        await deps.verify_csrf_token(req, good)
    req = make_request(method="POST", cookies={"__Host-csrf_token": good})
    assert await deps.verify_csrf_token(req, good) is True

    broken = MagicMock()
    broken.url.path = "/x"
    broken.method = "POST"
    broken.cookies.get = MagicMock(side_effect=RuntimeError())
    with pytest.raises(HTTPServiceUnavailableError):
        await deps.verify_csrf_token(broken, good)

    assert await deps.verify_csrf_token_state_changing(make_request(), None) is True
    with pytest.raises(HTTPAuthorizationError):
        await deps.verify_csrf_token_state_changing(make_request(method="PUT"), None)


async def test_create_permission_checker(db):
    check = deps.create_permission_checker("users", "delete")
    boss = make_user("boss")
    with pytest.raises(HTTPAuthorizationError):
        await check(boss)
    db.store["user_permissions:boss"] = {"users": ["delete"]}
    assert await check(boss) is boss
    db.store["user_permissions:boss"] = {"users": ["all"]}
    assert await check(boss) is boss
    db.store["user_permissions:boss"] = {"users": 5}
    with pytest.raises(HTTPAuthorizationError) as err:
        await check(boss)
    assert "data type" in err.value.detail["message"]
    for exc, text in (
        (KeyError("k"), "structure"),
        (RuntimeError("r"), "unavailable"),
    ):
        db.get = AsyncMock(side_effect=exc)
        with pytest.raises(HTTPAuthorizationError) as err:
            await check(boss)
        assert text in err.value.detail["message"]
    db.get = AsyncMock(side_effect=HTTPException(status_code=409))
    with pytest.raises(HTTPException) as err:
        await check(boss)
    assert err.value.status_code == 409


async def test_require_device_ownership():
    check = deps.require_device_ownership("modify")
    boss = make_user("boss")
    own = MagicMock()
    own.validate_device_access = AsyncMock(return_value=True)
    with patch("api.devices.device_ownership_manager", own):
        assert await check("aa:bb:cc:dd:ee:ff", boss) == "aa:bb:cc:dd:ee:ff"
        own.validate_device_access.assert_awaited_once_with(
            "aa:bb:cc:dd:ee:ff", boss, "modify"
        )
        own.validate_device_access = AsyncMock(
            side_effect=HTTPAuthorizationError("not yours")
        )
        with pytest.raises(HTTPAuthorizationError) as err:
            await check("aa:bb:cc:dd:ee:ff", boss)
        assert "not yours" in err.value.detail["message"]
        own.validate_device_access = AsyncMock(side_effect=RuntimeError())
        with pytest.raises(HTTPAuthorizationError) as err:
            await check("aa:bb:cc:dd:ee:ff", boss)
        assert "unavailable" in err.value.detail["message"]
