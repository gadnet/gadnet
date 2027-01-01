from __future__ import annotations

import asyncio
import re
import secrets
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from test_browser_certificate import ca  # noqa: F401
from test_guardian_code_pairing_flow import AppKey, env, main_app  # noqa: F401

from api.browser import gateway as gw
from api.browser import store

ROOT = Path(__file__).resolve().parents[3]
HOME = "192.0.2.10"
ELSEWHERE = "192.0.2.77"
VERIFIER = secrets.token_urlsafe(48)
CHALLENGE = store.pkce_challenge(VERIFIER)


async def _session(username: str = "kid") -> dict:
    return await store.create_session(
        username=username,
        user_uuid=f"u-{username}",
        app_public_key_jwk=AppKey().jwk,
        device_label="PC",
        ip=HOME,
    )


def _seen_ip(db, session_id: str) -> str | None:
    seen = db.kv.get(f"browser:session_seen:{session_id}")
    return seen.get("ip") if isinstance(seen, dict) else None


@pytest.mark.asyncio
async def test_a_token_binds_to_the_address_of_its_first_use(fake_db):
    s = await _session()
    token, ttl = await store.issue_token(s["session_id"])
    assert (await store.verify_tunnel_token(token, HOME))["username"] == "kid"
    assert (await store.verify_tunnel_token(token, HOME))["username"] == "kid"
    digest = store._sha256_hex(token)
    assert fake_db.kv[f"browser:token_ip:{digest}"] == HOME
    assert 0 < fake_db.ttl[f"browser:token_ip:{digest}"] <= ttl + 1

    with pytest.raises(store.TokenAddressMismatch):
        await store.verify_tunnel_token(token, ELSEWHERE)
    assert _seen_ip(fake_db, s["session_id"]) == HOME
    assert await store.verify_tunnel_token(token, HOME) is not None


@pytest.mark.asyncio
async def test_ipv4_mapped_ipv6_is_the_same_address(fake_db):
    s = await _session()
    token, _ = await store.issue_token(s["session_id"])
    assert await store.verify_tunnel_token(token, f"::ffff:{HOME}") is not None
    assert await store.verify_tunnel_token(token, HOME) is not None
    assert _seen_ip(fake_db, s["session_id"]) == HOME
    assert store.normalise_client_ip(f" ::FFFF:{HOME} ") == HOME
    assert store.normalise_client_ip("fe80::1%br-lan") == "fe80::1"
    assert store.normalise_client_ip("testclient") is None
    assert store.normalise_client_ip("unknown") is None


@pytest.mark.asyncio
async def test_a_caller_that_cannot_name_the_address_gets_nothing(fake_db):
    s = await _session()
    token, _ = await store.issue_token(s["session_id"])
    assert await store.verify_tunnel_token(token) is None
    assert await store.verify_tunnel_token(token, "unknown") is None
    assert await store.verify_tunnel_token(token, ELSEWHERE) is not None


@pytest.mark.asyncio
async def test_the_refreshed_token_binds_on_its_own_first_use(fake_db):
    s = await _session()
    old, _ = await store.issue_token(s["session_id"])
    assert await store.verify_tunnel_token(old, HOME) is not None
    new, _ = await store.issue_token(s["session_id"])
    assert await store.verify_tunnel_token(new, ELSEWHERE) is not None
    with pytest.raises(store.TokenAddressMismatch):
        await store.verify_tunnel_token(new, HOME)
    assert _seen_ip(fake_db, s["session_id"]) == ELSEWHERE


@pytest.mark.asyncio
async def test_revocation_and_retirement_drop_the_bindings(fake_db):
    s = await _session()
    t1, _ = await store.issue_token(s["session_id"])
    await store.verify_tunnel_token(t1, HOME)
    await store.issue_token(s["session_id"])
    await store.issue_token(s["session_id"])
    assert f"browser:token_ip:{store._sha256_hex(t1)}" not in fake_db.kv
    t4, _ = await store.issue_token(s["session_id"])
    await store.verify_tunnel_token(t4, HOME)
    await store.revoke_session(s["session_id"], reason="test")
    assert not [k for k in fake_db.kv if k.startswith("browser:token_ip:")]


@pytest.mark.asyncio
async def test_binding_is_operator_tunable(fake_db):
    s = await _session()
    token, _ = await store.issue_token(s["session_id"])
    with patch.object(store, "token_bind_ip_enabled", return_value=False):
        assert await store.verify_tunnel_token(token, HOME) is not None
        assert await store.verify_tunnel_token(token, ELSEWHERE) is not None
    assert not [k for k in fake_db.kv if k.startswith("browser:token_ip:")]


def test_bind_flag_parsing():
    for raw, expected in (("true", True), ("false", False), ("0", False), ("", True)):
        with patch.object(store, "_get_system_value", return_value=raw):
            assert store.token_bind_ip_enabled() is expected, raw


def test_token_lifetime_defaults_to_15_minutes_in_code_and_system_conf():
    with patch.object(
        store, "_get_system_value", side_effect=lambda _n, default, *_a: default
    ):
        assert store.token_ttl_seconds() == 900
        assert store.token_bind_ip_enabled() is True
    conf = (ROOT / "config" / "system.conf").read_text(encoding="utf-8")
    assert re.search(r'^export BROWSER_TOKEN_TTL_SECONDS="900"$', conf, re.MULTILINE)
    assert re.search(r'^export BROWSER_TOKEN_BIND_IP="true"$', conf, re.MULTILINE)


@pytest.mark.asyncio
async def test_gateway_refuses_a_token_from_another_address(fake_db):
    s = await _session()
    token, _ = await store.issue_token(s["session_id"])
    auth = gw.Authenticator()
    header = f"Bearer {token}"
    with patch.object(gw, "auth_ttl_seconds", return_value=30):
        assert (await auth.from_header(header, HOME)).username == "kid"
        assert await auth.from_header(header, ELSEWHERE) is None
        assert (await auth.from_header(header, f"::ffff:{HOME}")).username == "kid"
    assert _seen_ip(fake_db, s["session_id"]) == HOME


def _adult(db) -> None:
    db.users["mum"] = {
        "username": "mum",
        "uuid": "u-mum",
        "policy_roles": [],
        "is_active": True,
    }


def _flow(client_at, base: str, db) -> None:
    _adult(db)
    home, away = client_at(HOME), client_at(ELSEWHERE)
    code, _ttl = asyncio.run(store.issue_enrol_code(username="mum", user_uuid="u-mum"))
    key = AppKey()
    paired = home.post(
        "/browser/pair/redeem",
        json={"enrol_code": code, "app_public_key_jwk": key.jwk},
        headers={"DPoP": key.proof(f"{base}/browser/pair/redeem")},
    )
    assert paired.status_code == 200, paired.text[:300]
    body = paired.json()
    assert "vault_key" not in body and body["vault_key_withheld"] is True
    token = body["token"]
    nonce = paired.headers["DPoP-Nonce"]

    auth = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    assert home.get("/browser/policy", headers=auth).status_code == 200
    moved = away.get("/browser/policy", headers=auth)
    assert moved.status_code == 401, moved.text[:300]
    assert moved.json()["error"] == "token_ip_mismatch"

    refreshed = away.post(
        "/browser/token",
        headers={"DPoP": key.proof(f"{base}/browser/token", nonce=nonce)},
    )
    assert refreshed.status_code == 200, refreshed.text[:300]
    nonce = refreshed.headers["DPoP-Nonce"]
    fresh = {"Authorization": f"Bearer {refreshed.json()['token']}"}
    assert away.get("/browser/policy", headers=fresh).status_code == 200

    url = f"{base}/browser/vault/unlock"
    guardian, _ = asyncio.run(store.issue_enrol_code(username="mum", user_uuid="u-mum"))
    refused = away.post(
        "/browser/vault/unlock",
        json={"enrol_code": guardian},
        headers={"DPoP": key.proof(url, nonce=nonce)},
    )
    assert refused.status_code == 403, refused.text[:300]
    assert refused.json()["error"] == "vault_passkey_required"
    assert "vault_key" not in refused.json()
    assert not [k for k in db.kv if k.startswith("browser:enrol_code:")]
    nonce = refused.headers.get("DPoP-Nonce", nonce)

    passkey, _ = asyncio.run(
        store.issue_pair_code(
            username="mum",
            user_uuid="u-mum",
            code_challenge=CHALLENGE,
            redirect_uri="gadnet-browser://unlocked",
            device_label="PC",
        )
    )
    unlocked = away.post(
        "/browser/vault/unlock",
        json={"code": passkey, "code_verifier": VERIFIER},
        headers={"DPoP": key.proof(url, nonce=nonce)},
    )
    assert unlocked.status_code == 200, unlocked.text[:300]
    assert unlocked.json()["vault_key"] == asyncio.run(store.vault_key("mum"))


@pytest.fixture
def snapshot():
    with patch(
        "api.browser.policy.effective_policy_for_user",
        AsyncMock(return_value={"version": "v1", "keywords": []}),
    ):
        yield


def test_flow_on_the_browser_api_listener(env, snapshot):
    from fastapi.testclient import TestClient

    from api.browser.listener import create_browser_api_app

    app = create_browser_api_app()
    _flow(
        lambda ip: TestClient(app, base_url="https://gadnet:8445", client=(ip, 50000)),
        "https://gadnet:8445",
        env,
    )


def test_flow_through_the_full_main_app(env, main_app, snapshot):  # noqa: F811
    from fastapi.testclient import TestClient

    with (
        patch("api.core.config.IS_WINDOWS", False),
        patch("api.core.admin_state.household_surface_active", return_value=True),
        patch(
            "api.auth.middleware.ValidationUtils.validate_network_access_async",
            AsyncMock(return_value=True),
        ),
    ):
        _flow(
            lambda ip: TestClient(
                main_app,
                base_url="https://admin.gadnet:8443",
                raise_server_exceptions=False,
                client=(ip, 50000),
            ),
            "https://admin.gadnet:8443",
            env,
        )


@pytest.mark.asyncio
async def test_store_refuses_a_guardian_code_for_an_adults_vault(fake_db):
    _adult(fake_db)
    session = await _session("mum")
    code, _ = await store.issue_enrol_code(username="mum", user_uuid="u-mum")
    with pytest.raises(store.PairingRefused) as refused:
        await store.unlock_vault(session=session, enrol_code=code)
    assert str(refused.value) == "vault_passkey_required"
    assert "browser:vault:mum" not in fake_db.kv
    kid = await _session("kid")
    kid_code, _ = await store.issue_enrol_code(username="kid", user_uuid="u-kid")
    assert await store.unlock_vault(session=kid, enrol_code=kid_code)


def test_household_managed_reads_policy_roles_only():
    assert store.household_managed({"policy_roles": ["child"]}) is True
    assert store.household_managed({"policy_roles": []}) is False
    assert store.household_managed({"policy_roles": [" "]}) is False
    assert store.household_managed({"roles": ["user"]}) is False
    assert store.household_managed(None) is False


@pytest.mark.asyncio
async def test_admin_pairing_code_says_whether_it_opens_the_vault(fake_db):
    from api.browser import routes

    _adult(fake_db)
    admin = SimpleNamespace(username="admin")
    with (
        patch("api.core.database.db", fake_db),
        patch.object(routes.audit_logger, "log_security_event", AsyncMock()),
    ):
        adult = await routes.issue_browser_pairing_code(
            username="mum", current_user=admin, _csrf=True
        )
        kid = await routes.issue_browser_pairing_code(
            username="kid", current_user=admin, _csrf=True
        )
    assert adult["code"] and adult["vault_opens_with_code"] is False
    assert kid["vault_opens_with_code"] is True


def test_the_users_page_carries_the_vault_note_in_both_languages():
    import json

    html = (ROOT / "router/api" / "templates" / "users.html").read_text(
        encoding="utf-8"
    )
    js = (ROOT / "router/api" / "static" / "js" / "users.js").read_text(
        encoding="utf-8"
    )
    pl = json.loads(
        (
            ROOT / "router/api" / "static" / "data" / "i18n" / "pl" / "messages.json"
        ).read_text(encoding="utf-8")
    )
    assert 'id="browser-code-vault-note"' in html
    assert "users.browserCodeVaultNote" in js and "vault_opens_with_code" in js
    assert pl["users.browserCodeVaultNote"].startswith("Ten kod")
