from __future__ import annotations

import asyncio
import time
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from tests.unit.browser.test_pairing_approval_and_rekey import Key

from api.browser import routes as routes_mod
from api.browser import store

BASE = "https://gadnet.lan:8445"
REDEEM_URL = f"{BASE}/browser/pair/redeem"
VERIFIER = "v" * 48
CHALLENGE = store.pkce_challenge(VERIFIER)


@pytest.fixture
def env(fake_db):
    fake_db.users["op"] = {
        "username": "op",
        "uuid": "u-op",
        "roles": ["user", "operator"],
        "policy_roles": [],
        "is_active": True,
    }
    from api.browser.listener import create_browser_api_app

    audit = AsyncMock(return_value="evt")
    with (
        patch.object(routes_mod, "is_admin_configured", AsyncMock(return_value=True)),
        patch.object(routes_mod, "_limited", AsyncMock(return_value=False)),
        patch.object(routes_mod.audit_logger, "log_security_event", audit),
        patch.object(routes_mod, "_notify_new_browser", AsyncMock()),
        patch("api.browser.certs.revoke_session_certs", AsyncMock(return_value=0)),
    ):
        client = TestClient(
            create_browser_api_app(), base_url=BASE, raise_server_exceptions=False
        )
        yield client, fake_db, audit


def _code(username: str) -> str:
    code, _ttl = asyncio.run(
        store.issue_pair_code(
            username=username,
            user_uuid=f"u-{username}",
            code_challenge=CHALLENGE,
            redirect_uri="gadnet-browser://paired/Abc_def-1234567890",
            device_label="GADNET Browser (Windows)",
        )
    )
    return code


def _redeem(client, key: Key, code: str, proof: str | None = None):
    return client.post(
        "/browser/pair/redeem",
        json={
            "code": code,
            "code_verifier": VERIFIER,
            "app_public_key_jwk": key.jwk,
            "device_label": "GADNET Browser (Windows)",
            "key_protection": "tpm",
        },
        headers={"DPoP": proof or key.proof(REDEEM_URL)},
    )


def _refusals(audit) -> list[str]:
    return [
        call.kwargs["details"]["reason"]
        for call in audit.await_args_list
        if call.kwargs.get("event_type") == "browser_pair_refused"
    ]


def test_operator_without_a_policy_role_pairs_on_the_household_listener(env):
    client, fake_db, audit = env
    response = _redeem(client, Key(), _code("op"))
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["username"] == "op" and body["token"]
    assert body["vault_key"] and "vault_key_withheld" not in body
    assert response.headers["DPoP-Nonce"]
    assert not _refusals(audit)


def test_spent_code_is_refused_with_a_reason_and_recorded(env):
    client, _db, audit = env
    code = _code("op")
    assert _redeem(client, Key(), code).status_code == 200
    again = _redeem(client, Key(), code)
    assert again.status_code == 400
    assert again.json()["error"] == "pairing_refused"
    assert again.json()["reason"] == "expired_or_used"
    assert _refusals(audit) == ["invalid"]
    refused = audit.await_args_list[-1].kwargs
    assert code not in str(refused) and VERIFIER not in str(refused)


def test_key_of_another_person_is_named(env):
    client, _db, audit = env
    key = Key()
    assert _redeem(client, key, _code("kid")).status_code == 200
    other = _redeem(client, key, _code("op"))
    assert other.status_code == 400
    assert other.json()["reason"] == "key_in_use"
    assert _refusals(audit) == ["key_in_use"]


def test_disabled_account_gets_no_reason_but_the_log_does(env):
    client, _db, audit = env
    response = _redeem(client, Key(), _code("gone"))
    assert response.status_code == 400
    assert "reason" not in response.json()
    assert _refusals(audit) == ["user_unavailable"]


def test_stale_proof_is_recorded(env):
    client, _db, audit = env
    key = Key()
    stale = key.proof(REDEEM_URL, iat=int(time.time()) - 3600)
    response = _redeem(client, key, _code("op"), proof=stale)
    assert response.status_code == 400
    assert response.json()["error"] == "invalid_dpop_proof"
    assert "stale" in response.json()["message"]
    assert _refusals(audit) == ["dpop_stale"]


def test_failure_after_the_code_is_spent_undoes_the_session(env):
    client, fake_db, _audit = env
    with patch.object(store, "new_nonce", AsyncMock(side_effect=RuntimeError("boom"))):
        response = _redeem(client, Key(), _code("op"))
    assert response.status_code == 500
    assert response.json()["error"] == "pairing_incomplete"
    sessions = [
        v
        for k, v in fake_db.kv.items()
        if k.startswith("browser:session:") and isinstance(v, dict)
    ]
    assert sessions and all(s.get("revoked") for s in sessions)
