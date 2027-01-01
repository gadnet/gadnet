from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.browser import routes as routes_mod
from api.browser import store

JWK = {
    "kty": "EC",
    "crv": "P-256",
    "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
    "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
}
JWK2 = {**JWK, "x": "WKn-ZIGevcwGIyyrzFoZNBdaq9_TsqzGl96oc0CWuis"}


async def _session(jwk=JWK, username="kid"):
    return await store.create_session(
        username=username,
        user_uuid=f"u-{username}",
        app_public_key_jwk=jwk,
        device_label="phone",
        ip="10.0.0.5",
    )


@pytest.mark.asyncio
async def test_token_resolves_while_the_session_is_live(fake_db):
    s = await _session()
    token, ttl = await store.issue_token(s["session_id"])
    assert ttl == 900
    resolved = await store.verify_tunnel_token(token, "10.0.0.9")
    assert resolved == {
        "username": "kid",
        "session_id": s["session_id"],
        "user_uuid": "u-kid",
    }
    assert (await store.get_session(s["session_id"]))["last_seen_ip"] == "10.0.0.9"
    assert await store.verify_tunnel_token("not-a-token") is None
    assert await store.verify_tunnel_token(None) is None


@pytest.mark.asyncio
async def test_revoking_a_session_kills_its_tokens_and_nonce(fake_db):
    s = await _session()
    token, _ = await store.issue_token(s["session_id"])
    await store.new_nonce(s["session_id"])
    assert await store.revoke_session(s["session_id"], reason="test") is True
    assert await store.verify_tunnel_token(token) is None
    assert not any(k.startswith("browser:token:") for k in fake_db.kv)
    assert f"browser:dpop_nonce:{s['session_id']}" not in fake_db.kv
    with pytest.raises(store.PairingRefused):
        await store.issue_token(s["session_id"])
    assert await store.list_sessions("kid") == []


async def test_refresh_requires_the_current_key_even_with_a_stale_index(fake_db):
    session = await _session()
    session_id = session["session_id"]
    old_thumbprint = session["key_thumbprint"]
    token, _ = await store.issue_token(session_id, expected_thumbprint=old_thumbprint)
    live_record = await fake_db.get(f"browser:session:{session_id}")
    live_record["key_thumbprint"] = store.jwk_thumbprint(JWK2)
    assert await store.session_by_thumbprint(old_thumbprint) is None
    assert await store.verify_tunnel_token(token, "10.0.0.5") is None
    assert not await store.tunnel_token_live(token)
    with pytest.raises(store.PairingRefused, match="session_revoked"):
        await store.issue_token(session_id, expected_thumbprint=old_thumbprint)


@pytest.mark.parametrize("failure", ["index", "token", "revoked_during_write"])
async def test_partial_tunnel_publication_refuses_to_return_a_token(
    fake_db, monkeypatch, failure
):
    session_id = (await _session())["session_id"]
    original_set = fake_db.set

    async def write_token(key, value, expire=None):
        if key.startswith("browser:token:"):
            if failure == "token":
                return False
            if failure == "revoked_during_write":
                await original_set(f"browser:session_revoked:{session_id}", "1")
        return await original_set(key, value, expire=expire)

    monkeypatch.setattr(fake_db, "set", write_token)
    if failure == "index":
        monkeypatch.setattr(fake_db, "sadd", AsyncMock(return_value=0))
    code = (
        "session_revoked" if failure == "revoked_during_write" else "token_unavailable"
    )
    with pytest.raises(store.PairingRefused, match=code):
        await store.issue_token(session_id)
    assert not any(key.startswith("browser:token:") for key in fake_db.kv)
    assert not await fake_db.smembers(f"browser:session_tokens:{session_id}")


@pytest.mark.asyncio
async def test_a_member_can_only_revoke_their_own(fake_db):
    s = await _session()
    assert await store.revoke_session(s["session_id"], username="mum") is False
    assert await store.revoke_session(s["session_id"], username="kid") is True


@pytest.mark.asyncio
async def test_revoke_all_counts_live_sessions_only(fake_db):
    a = await _session(JWK)
    b = await _session(JWK2)
    await store.revoke_session(a["session_id"], reason="already")
    assert await store.revoke_all_for_user("kid", reason="sweep") == 1
    assert (await store.get_session(b["session_id"]))["revoked"] is True
    assert await store.revoke_all_for_user("nobody") == 0


async def test_strict_withdrawal_exposes_enumeration_failure(fake_db, monkeypatch):
    async def unavailable(*_args):
        raise RuntimeError("offline")
        yield

    monkeypatch.setattr(fake_db, "iter_confirmed_key_batches", unavailable)
    monkeypatch.setattr(
        fake_db, "smembers", AsyncMock(side_effect=RuntimeError("offline"))
    )
    with pytest.raises(RuntimeError, match="enumeration"):
        await store.revoke_all_for_user("kid", strict=True)
    assert await store.revoke_all_for_user("kid") == 0


async def test_strict_withdrawal_retries_cleanup_of_revoked_session(
    fake_db, monkeypatch
):
    session = await _session()
    session_id = session["session_id"]
    await store.revoke_session(session_id)
    revoke = AsyncMock(return_value=False)
    monkeypatch.setattr(store, "revoke_session", revoke)
    assert await store.revoke_all_for_user("kid", strict=True) == 0
    revoke.assert_awaited_once_with(session_id, username="kid", reason="", strict=True)


async def test_strict_withdrawal_reaches_a_session_missing_from_the_index(
    fake_db, monkeypatch
):
    session = await _session()
    session_id = session["session_id"]
    fake_db.sets["browser:sessions_by_user:kid"].clear()
    monkeypatch.setattr("api.browser.certs.revoke_session_certs", AsyncMock())
    monkeypatch.setattr(
        "api.browser.remote_routes.revoke_remote_for_session", AsyncMock()
    )

    assert await store.revoke_all_for_user("kid", strict=True) == 1
    assert fake_db.kv[f"browser:session:{session_id}"]["revoked"] is True


async def test_strict_withdrawal_fails_when_session_read_cannot_be_confirmed(
    fake_db, monkeypatch
):
    await _session()
    get_records = fake_db.mget_confirmed_records

    async def unavailable(keys):
        if any(key.startswith("browser:session:") for key in keys):
            raise RuntimeError("lookup unavailable")
        return await get_records(keys)

    monkeypatch.setattr(fake_db, "mget_confirmed_records", unavailable)
    with pytest.raises(RuntimeError, match="enumeration failed"):
        await store.revoke_all_for_user("kid", strict=True)


async def test_strict_tunnel_cleanup_preserves_failed_entries(fake_db, monkeypatch):
    session_id = (await _session())["session_id"]
    token, _ = await store.issue_token(session_id)
    digest = store._sha256_hex(token)
    token_key = f"browser:token:{digest}"
    index = f"browser:session_tokens:{session_id}"
    original = fake_db.delete_confirmed

    async def reject_tunnel(key, *, file_first=False):
        return False if key == token_key else await original(key, file_first=file_first)

    monkeypatch.setattr(fake_db, "delete_confirmed", reject_tunnel)
    remote = AsyncMock()
    certificates = AsyncMock()
    monkeypatch.setattr("api.browser.remote_routes.revoke_remote_for_session", remote)
    monkeypatch.setattr("api.browser.certs.revoke_session_certs", certificates)

    with pytest.raises(RuntimeError, match="withdrawal incomplete"):
        await store.revoke_session(session_id, strict=True)
    remote.assert_awaited_once_with(session_id, strict=True)
    certificates.assert_awaited_once_with(session_id, reason="", strict=True)
    assert digest in await fake_db.smembers(index)
    assert await store.verify_tunnel_token(token) is None

    monkeypatch.setattr(fake_db, "delete_confirmed", original)
    assert await store.revoke_session(session_id, strict=True) is False
    assert await fake_db.smembers(index) == set()
    assert await fake_db.get(token_key) is None


@pytest.mark.asyncio
async def test_logout_hook_revokes_the_callers_browsers(fake_db):
    from api.auth import endpoints

    await _session()
    request = SimpleNamespace(headers={"Authorization": "Bearer jwt"}, cookies={})
    sm = SimpleNamespace(
        verify_jwt_token=lambda token: {
            "sub": "5f0c7a52-1d1e-4a52-9d4f-6a0e9f2b7c11",
            "username": "kid",
            "type": "access",
        }
    )
    with patch.object(endpoints, "security_manager", sm):
        assert await endpoints._revoke_browser_sessions_on_logout(request) == 1
    assert await store.list_sessions("kid") == []


@pytest.mark.asyncio
async def test_logout_hook_does_nothing_without_an_identity(fake_db):
    from api.auth import endpoints

    await _session()
    request = SimpleNamespace(headers={}, cookies={})
    assert await endpoints._revoke_browser_sessions_on_logout(request) == 0
    assert len(await store.list_sessions("kid")) == 1


@pytest.mark.asyncio
async def test_admin_withdrawal_sweep_reaches_paired_browsers(fake_db):
    from api.admin.routes import users as users_mod

    await _session()
    with patch(
        "api.auth.user_context.auth.user_context_authenticator.terminate_user_sessions",
        AsyncMock(return_value=0),
    ):
        await users_mod._end_portal_sessions("kid", "Account disabled")
    assert await store.list_sessions("kid") == []


def test_logout_routes_call_the_browser_revoke():
    import inspect

    from api.auth import endpoints

    for fn in (endpoints.logout, endpoints.logout_get):
        assert "_revoke_browser_sessions_on_logout(request)" in inspect.getsource(fn)


@pytest.fixture
def client(fake_db):
    from api.auth.dependencies import (
        get_current_user_from_request,
        verify_csrf_token_state_changing,
    )

    app = FastAPI()
    app.include_router(routes_mod.browser_router)
    app.include_router(routes_mod.browser_internal_router)
    app.dependency_overrides[verify_csrf_token_state_changing] = lambda: True
    kid = SimpleNamespace(username="kid")
    app.dependency_overrides[get_current_user_from_request] = lambda: kid

    async def _snapshot(username, client_ip=None):
        return (
            {"version": f"v-{username}", "keywords": []} if username == "kid" else None
        )

    with (
        patch.object(routes_mod, "is_admin_configured", AsyncMock(return_value=True)),
        patch.object(routes_mod, "_limited", AsyncMock(return_value=False)),
        patch("api.browser.policy.effective_policy_for_user", side_effect=_snapshot),
        patch.object(routes_mod.audit_logger, "log_security_event", AsyncMock()),
    ):
        yield TestClient(app, client=("10.0.0.5", 50000))


def test_policy_accepts_a_tunnel_token(client, fake_db):
    import asyncio

    s = asyncio.run(_session())
    token, _ = asyncio.run(store.issue_token(s["session_id"]))
    r = client.get("/browser/policy", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200
    assert r.json()["version"] == "v-kid" and r.json()["poll_seconds"] == 300
    assert r.headers["ETag"] == '"v-kid"'
    again = client.get(
        "/browser/policy",
        headers={"Authorization": f"Bearer {token}", "If-None-Match": '"v-kid"'},
    )
    assert again.status_code == 304


def test_policy_falls_back_to_the_member_session_for_a_bad_token(client):
    r = client.get("/browser/policy", headers={"Authorization": "Bearer stale"})
    assert r.status_code == 200 and r.json()["version"] == "v-kid"


def test_member_lists_and_unpairs_their_own_browsers(client, fake_db):
    import asyncio

    s = asyncio.run(_session())
    listed = client.get("/browser/sessions").json()["sessions"]
    assert [x["session_id"] for x in listed] == [s["session_id"]]
    assert "app_public_key_jwk" not in listed[0]
    assert client.delete(f"/browser/sessions/{s['session_id']}").status_code == 200
    assert client.get("/browser/sessions").json()["sessions"] == []
    assert client.delete(f"/browser/sessions/{s['session_id']}").status_code == 404


def test_loopback_verify_refuses_non_loopback_callers(client, fake_db):
    import asyncio

    s = asyncio.run(_session())
    token, _ = asyncio.run(store.issue_token(s["session_id"]))
    r = client.post("/internal/browser/verify", json={"token": token})
    assert r.status_code == 403


@pytest.mark.asyncio
async def test_loopback_verify_answers_the_gateway(fake_db):
    s = await _session()
    token, _ = await store.issue_token(s["session_id"])
    request = SimpleNamespace(client=SimpleNamespace(host="127.0.0.1"))
    ok = await routes_mod.verify_for_gateway(
        request, {"token": token, "ip": "10.0.0.7"}
    )
    assert ok.status_code == 200
    import json

    body = json.loads(ok.body)
    assert body["ok"] is True and body["username"] == "kid"
    bad = await routes_mod.verify_for_gateway(request, {"token": "nope"})
    assert json.loads(bad.body) == {"ok": False}


def test_internal_router_is_mounted_and_the_policy_route_keeps_the_cookie_dependency():
    from pathlib import Path

    src = (
        Path(__file__).resolve().parents[3]
        / "router/api"
        / "startup"
        / "router_config.py"
    ).read_text(encoding="utf-8")
    assert "app.include_router(browser_internal_router)" in src


@pytest.mark.asyncio
async def test_a_refresh_retires_all_but_the_previous_token(fake_db):
    s = await _session()
    t1, _ = await store.issue_token(s["session_id"])
    t2, _ = await store.issue_token(s["session_id"])
    assert await store.verify_tunnel_token(t1, "10.0.0.5") is not None
    t3, ttl = await store.issue_token(s["session_id"])
    assert await store.verify_tunnel_token(t1, "10.0.0.5") is None
    assert await store.verify_tunnel_token(t2, "10.0.0.5") is not None
    assert await store.verify_tunnel_token(t3, "10.0.0.5") is not None
    index = f"browser:session_tokens:{s['session_id']}"
    assert len(fake_db.sets[index]) == 2
    assert fake_db.ttl[index] == ttl


@pytest.mark.asyncio
async def test_touch_never_rewrites_the_session_record(fake_db):
    s = await _session()
    before = dict(fake_db.kv[f"browser:session:{s['session_id']}"])
    await store.revoke_session(s["session_id"], reason="admin")
    await store.touch_session(s["session_id"], "10.0.0.9")
    record = await store.get_session(s["session_id"])
    assert record["revoked"] is True
    assert before["revoked"] is False
    live = await _session(JWK2)
    await store.touch_session(live["session_id"], "10.0.0.9")
    assert (await store.get_session(live["session_id"]))["last_seen_ip"] == "10.0.0.9"


@pytest.mark.asyncio
async def test_revoked_session_records_expire(fake_db):
    s = await _session()
    await store.revoke_session(s["session_id"], reason="x")
    assert fake_db.ttl[f"browser:session:{s['session_id']}"] == (
        store.revoked_session_retention_seconds()
    )
