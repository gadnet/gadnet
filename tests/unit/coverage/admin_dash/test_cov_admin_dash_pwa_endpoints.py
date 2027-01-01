from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_admin_dash_helpers import (
    FakeDb,
    audit_mock,
    event_types,
    install_fake_cache,
    make_request,
    make_user,
)

import api.infrastructure.setup as infra_setup
from api.admin import pwa
from api.auth.session import SessionStatus, session_manager
from api.core.exceptions import (
    HTTPAuthorizationError,
    HTTPInternalError,
    HTTPNotFoundError,
    HTTPRateLimitError,
    HTTPServiceUnavailableError,
)
from api.infrastructure.middleware.rate_limiting import (
    RateLimitStatus,
    unified_rate_limiter,
)
from api.network import setup_ap_manager


def _limiter(monkeypatch, allowed=True):
    status = RateLimitStatus.ALLOWED if allowed else RateLimitStatus.BLOCKED
    mock = AsyncMock(return_value=(status, {"retry_after_seconds": 12}))
    monkeypatch.setattr(unified_rate_limiter, "check_rate_limit", mock)
    return mock


async def test_discover_devices(monkeypatch):
    cache = install_fake_cache(monkeypatch)
    limiter = _limiter(monkeypatch)
    devices = [SimpleNamespace(model_dump=lambda: {"mac": "aa:bb"})]
    monkeypatch.setattr(
        pwa.device_manager, "discover_devices", AsyncMock(return_value=devices)
    )
    out = await pwa.discover_devices(current_user=make_user(), _csrf=True)
    assert out == {"success": True, "devices": [{"mac": "aa:bb"}], "count": 1}
    assert limiter.await_args.kwargs["identifier"] == "discover_devices:admin1"
    assert cache.set_calls[-1][2]["encrypt"] is True

    cache.store.clear()
    monkeypatch.setattr(
        pwa.device_manager, "discover_devices", AsyncMock(side_effect=OSError("arp"))
    )
    with pytest.raises(HTTPInternalError):
        await pwa.discover_devices(current_user=make_user(), _csrf=True)

    _limiter(monkeypatch, allowed=False)
    with pytest.raises(HTTPRateLimitError):
        await pwa.discover_devices(current_user=make_user(), _csrf=True)


@pytest.fixture
def qr_env(monkeypatch):
    db = FakeDb()
    monkeypatch.setattr(pwa, "db", db)
    qr = SimpleNamespace(
        qr_data="data:image/png;base64,AAA",
        setup_url="https://gadnet.lan/admin/setup/tok123",
        expires_at=datetime(2026, 10, 13, 12, 0, tzinfo=UTC),
    )
    gen = AsyncMock(return_value=qr)
    monkeypatch.setattr(pwa, "setup_manager", SimpleNamespace(generate_setup_qr=gen))
    monkeypatch.setattr(infra_setup, "is_pre_admin_phase", AsyncMock(return_value=True))
    monkeypatch.setattr(
        setup_ap_manager, "is_admin_configured", AsyncMock(return_value=False)
    )
    return SimpleNamespace(db=db, qr=qr, gen=gen)


@pytest.mark.parametrize(
    "handler",
    [pwa.generate_setup_qr_initial, pwa.generate_manual_setup_token_initial],
)
async def test_initial_setup_endpoints_happy_path(qr_env, monkeypatch, handler):
    req = make_request(client_ip="192.168.1.77")
    monkeypatch.setattr(pwa, "get_client_ip", lambda r: "192.168.1.77")
    qr_env.db.store["users:guest"] = {"roles": ["user"]}
    out = await handler(req)
    assert out["success"] is True
    assert out["setup_url"] == qr_env.qr.setup_url
    assert out["expires_at"] == "2026-10-13T12:00:00+00:00"
    if handler is pwa.generate_manual_setup_token_initial:
        assert out["token"] == "tok123"
        assert out["expires_in_seconds"] == 600
    else:
        assert out["qr_code"] == qr_env.qr.qr_data
    device_info, owner = qr_env.gen.await_args.args
    assert owner == "system"
    assert device_info["ip_address"] == "192.168.1.77"
    assert device_info["generated_by"] == "first_time_setup"


@pytest.mark.parametrize(
    "handler",
    [pwa.generate_setup_qr_initial, pwa.generate_manual_setup_token_initial],
)
async def test_initial_setup_endpoints_refusals(qr_env, monkeypatch, handler):
    req = make_request()

    monkeypatch.setattr(
        infra_setup, "is_pre_admin_phase", AsyncMock(return_value=False)
    )
    _limiter(monkeypatch, allowed=False)
    with pytest.raises(HTTPRateLimitError):
        await handler(req)

    _limiter(monkeypatch, allowed=True)
    monkeypatch.setattr(
        setup_ap_manager, "is_admin_configured", AsyncMock(return_value=True)
    )
    with pytest.raises(HTTPAuthorizationError):
        await handler(req)

    monkeypatch.setattr(
        setup_ap_manager, "is_admin_configured", AsyncMock(return_value=False)
    )
    qr_env.db.store["users:root"] = {"roles": ["admin"]}
    with pytest.raises(HTTPAuthorizationError):
        await handler(req)

    monkeypatch.setattr(qr_env.db, "keys", AsyncMock(side_effect=OSError("redis")))
    with pytest.raises(HTTPServiceUnavailableError):
        await handler(req)
    qr_env.gen.assert_not_awaited()

    monkeypatch.setattr(qr_env.db, "keys", AsyncMock(return_value=[]))
    qr_env.gen.side_effect = RuntimeError("qr lib")
    with pytest.raises(HTTPInternalError):
        await handler(req)


async def test_authenticated_setup_tokens(qr_env, monkeypatch):
    out = await pwa.generate_setup_qr(current_user=make_user("boss"))
    assert out["qr_code"] == qr_env.qr.qr_data
    assert qr_env.gen.await_args.args == (
        {"hostname": "setup_device", "ip_address": "pending", "generated_by": "boss"},
        "boss",
    )

    token = await pwa.generate_manual_setup_token(current_user=make_user("boss"))
    assert token["token"] == "tok123"

    qr_env.qr.setup_url = ""
    token = await pwa.generate_manual_setup_token(current_user=make_user("boss"))
    assert len(token["token"]) >= 16

    qr_env.gen.side_effect = RuntimeError("x")
    with pytest.raises(HTTPInternalError):
        await pwa.generate_setup_qr(current_user=make_user())
    with pytest.raises(HTTPInternalError):
        await pwa.generate_manual_setup_token(current_user=make_user())


@pytest.fixture
def webauthn(monkeypatch):
    fake = SimpleNamespace(
        list_user_credentials=AsyncMock(return_value=[]),
        generate_registration_options=AsyncMock(return_value={"challenge": "c"}),
        verify_registration=AsyncMock(
            return_value=SimpleNamespace(credential_id="cred-1")
        ),
        revoke_credential=AsyncMock(return_value=True),
    )
    monkeypatch.setattr(pwa, "webauthn_manager", fake)
    return fake


async def test_register_new_credential(webauthn):
    user = make_user()
    out = await pwa.register_new_credential(
        make_request(), credential_name="Phone", current_user=user, _csrf=True
    )
    assert out == {
        "success": True,
        "options": {"challenge": "c"},
        "credential_name": "Phone",
    }

    max_keys = pwa.get_config().security.WEBAUTHN_MAX_RESIDENT_KEYS
    webauthn.list_user_credentials.return_value = [{}] * max_keys
    full = await pwa.register_new_credential(
        make_request(), current_user=user, _csrf=True
    )
    assert full.status_code == 400
    assert str(max_keys) in json.loads(full.body)["message"]

    webauthn.list_user_credentials.side_effect = OSError
    with pytest.raises(HTTPInternalError):
        await pwa.register_new_credential(make_request(), current_user=user, _csrf=True)


async def test_complete_credential_registration(webauthn):
    user = make_user()
    body = {
        "credential": {"id": "abc", "rawId": "abc", "response": {"x": 1}},
        "credential_name": "Laptop",
    }
    out = await pwa.complete_credential_registration(
        make_request(), body, current_user=user, _csrf=True
    )
    assert out["credential_id"] == "cred-1"
    assert "Laptop" in out["message"]
    args = webauthn.verify_registration.await_args.args
    assert args[0] is user and args[1].id == "abc" and args[2] == "Laptop"

    bad = await pwa.complete_credential_registration(
        make_request(), {"credential": {}}, current_user=user, _csrf=True
    )
    assert bad.status_code == 400
    assert json.loads(bad.body)["success"] is False


async def test_revoke_credential(webauthn):
    user = make_user()
    assert (await pwa.revoke_credential("c1", current_user=user, _csrf=True))[
        "success"
    ] is True
    webauthn.revoke_credential.assert_awaited_with(user, "c1")
    webauthn.revoke_credential.return_value = False
    resp = await pwa.revoke_credential("c2", current_user=user, _csrf=True)
    assert resp.status_code == 404
    webauthn.revoke_credential.side_effect = OSError
    with pytest.raises(HTTPInternalError):
        await pwa.revoke_credential("c3", current_user=user, _csrf=True)


async def test_credential_stats(webauthn):
    recent = (datetime.now(UTC) - timedelta(days=2)).isoformat()
    old = (datetime.now(UTC) - timedelta(days=90)).isoformat()
    webauthn.list_user_credentials.return_value = [
        {"is_active": True, "last_used": recent},
        {"is_active": False, "last_used": old},
        {},
    ]
    stats = (await pwa.get_credential_stats(current_user=make_user()))["stats"]
    max_keys = pwa.get_config().security.WEBAUTHN_MAX_RESIDENT_KEYS
    assert stats == {
        "total_credentials": 3,
        "active_credentials": 2,
        "recently_used": 1,
        "max_allowed": max_keys,
        "can_add_more": max_keys > 3,
    }
    webauthn.list_user_credentials.side_effect = OSError
    with pytest.raises(HTTPInternalError):
        await pwa.get_credential_stats(current_user=make_user())


async def test_session_policies_stats_etag(monkeypatch):
    from starlette.responses import Response

    payload = {"active_sessions": 1}
    monkeypatch.setattr(pwa, "_session_policy_stats", AsyncMock(return_value=payload))
    resp = Response()
    out = await pwa.get_session_policies_stats(make_request(), resp, make_user())
    assert out == payload
    etag = resp.headers["ETag"]
    cond = make_request(headers={"If-None-Match": etag})
    again = await pwa.get_session_policies_stats(cond, Response(), make_user())
    assert again.status_code == 304


def _session(sid, user, ip, last, status=SessionStatus.ACTIVE):
    return SimpleNamespace(
        session_id=sid,
        user_id=user,
        device_name=None,
        ip_address=ip,
        status=status,
        created_at="2026-10-13T08:00:00",
        last_activity=last,
        is_mobile=False,
    )


async def test_active_sessions_list(monkeypatch):
    from api.auth import user_context
    from api.devices import identity

    monkeypatch.setattr(
        session_manager,
        "snapshot_sessions",
        AsyncMock(
            return_value=[
                _session("s1", "adm", "192.168.1.5", "2026-10-13T09:00:00"),
                _session("s2", "adm", "192.168.1.5", "2026-10-13T10:00:00"),
                _session("s3", "ops", "192.168.1.6", "2026-10-13T07:00:00", "weird"),
            ]
        ),
    )
    obj_record = SimpleNamespace(
        session_id="d2",
        username="kid",
        device_name="",
        device_mac="AA:BB:CC:DD:EE:02",
        ip_address="192.168.1.20",
        zone="guest",
        login_time="t",
        last_heartbeat="t",
        windows_username="",
        is_expired=False,
        heartbeat_expired=True,
    )
    records = [
        None,
        {
            "session_id": "d1",
            "username": "mom",
            "device_name": "Agent PC",
            "device_mac": "aa:bb:cc:dd:ee:01",
            "ip_address": "192.168.1.10",
        },
        obj_record,
        {"session_id": "d3", "device_mac": "not-a-mac"},
    ]
    monkeypatch.setattr(
        user_context.user_context_authenticator,
        "get_active_session_records",
        AsyncMock(return_value=records),
    )

    async def _resolve(macs):
        list(macs)
        return {
            "aa:bb:cc:dd:ee:02": SimpleNamespace(
                name="Tablet", to_public_dict=lambda: {"name": "Tablet"}
            )
        }

    monkeypatch.setattr(identity, "resolve_identities", _resolve)

    rows = (await pwa.get_active_sessions_list(current_user=make_user()))[
        "active_sessions"
    ]
    admin = [r for r in rows if r["session_type"] == "admin"]
    assert {(r["session_id"], r["status"]) for r in admin} == {
        ("s2", "active"),
        ("s3", "weird"),
    }
    devices = {r["session_id"]: r for r in rows if r["session_type"] == "device"}
    assert devices["d1"]["status"] == "active"
    assert devices["d1"]["zone"] == "isolation"
    assert devices["d1"]["device_name"] == "Agent PC"
    assert devices["d2"]["status"] == "expired"
    assert devices["d2"]["device_name"] == "Tablet"
    assert devices["d2"]["identity"] == {"name": "Tablet"}
    assert "identity" not in devices["d3"]


async def test_active_sessions_list_degrades(monkeypatch):
    from api.auth import user_context

    monkeypatch.setattr(
        session_manager,
        "snapshot_sessions",
        AsyncMock(return_value=[_session("s1", "adm", "ip", "t")]),
    )
    monkeypatch.setattr(
        user_context.user_context_authenticator,
        "get_active_session_records",
        AsyncMock(side_effect=OSError("redis")),
    )
    rows = (await pwa.get_active_sessions_list(current_user=make_user()))[
        "active_sessions"
    ]
    assert [r["session_id"] for r in rows] == ["s1"]

    monkeypatch.setattr(
        session_manager, "snapshot_sessions", AsyncMock(side_effect=OSError("down"))
    )
    assert await pwa.get_active_sessions_list(current_user=make_user()) == {
        "active_sessions": []
    }


async def test_terminate_active_session(monkeypatch):
    audit = audit_mock(monkeypatch)
    inval = AsyncMock(return_value=True)
    monkeypatch.setattr(session_manager, "invalidate_session_immediately", inval)
    monkeypatch.setattr(
        session_manager,
        "get_session",
        AsyncMock(return_value=SimpleNamespace(user_id="anna")),
    )
    out = await pwa.terminate_active_session(
        "sid-1", make_request(), current_user=make_user(), _csrf=True
    )
    assert out["success"] is True
    inval.assert_awaited_with("sid-1", reason="admin_terminated")
    assert event_types(audit) == ["session_terminated"]
    assert audit.await_args.kwargs["details"] == {
        "session_id": "sid-1",
        "reason": "admin_terminated",
        "target_username": "anna",
    }

    inval.return_value = False
    with pytest.raises(HTTPNotFoundError):
        await pwa.terminate_active_session(
            "sid-2", make_request(), current_user=make_user(), _csrf=True
        )
    inval.side_effect = OSError
    with pytest.raises(HTTPInternalError):
        await pwa.terminate_active_session(
            "sid-3", make_request(), current_user=make_user(), _csrf=True
        )
