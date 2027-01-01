from __future__ import annotations

import asyncio
import base64
import secrets

import pytest
from test_browser_certificate import ca  # noqa: F401
from test_guardian_code_pairing_flow import AppKey, env, main_app  # noqa: F401

from api.browser import store
from api.core.db_utils.constants import SENSITIVE_KEY_PREFIXES

VERIFIER = secrets.token_urlsafe(48)
CHALLENGE = store.pkce_challenge(VERIFIER)
REDIRECT = "gadnet-browser://unlocked"


async def _passkey_code(username: str) -> str:
    code, _ttl = await store.issue_pair_code(
        username=username,
        user_uuid=f"u-{username}",
        code_challenge=CHALLENGE,
        redirect_uri=REDIRECT,
        device_label="PC",
    )
    return code


async def _session(username: str = "kid") -> dict:
    return await store.create_session(
        username=username,
        user_uuid=f"u-{username}",
        app_public_key_jwk=AppKey().jwk,
        device_label="PC",
        ip="192.0.2.10",
    )


def test_the_vault_prefix_is_encrypted_at_rest():
    assert "browser:vault:" in SENSITIVE_KEY_PREFIXES


@pytest.mark.asyncio
async def test_one_stable_32_byte_key_per_person(fake_db):
    first = await store.vault_key("kid")
    assert first == await store.vault_key("kid")
    raw = base64.urlsafe_b64decode(first + "=" * (-len(first) % 4))
    assert len(raw) == 32
    fake_db.users["sib"] = {"username": "sib", "uuid": "u-sib", "is_active": True}
    assert await store.vault_key("sib") != first


@pytest.mark.asyncio
async def test_unlock_needs_a_fresh_passkey_code_of_the_same_person(fake_db):
    session = await _session("kid")
    code = await _passkey_code("kid")
    key = await store.unlock_vault(session=session, code=code, code_verifier=VERIFIER)
    assert key == await store.vault_key("kid")
    with pytest.raises(store.PairingRefused):
        await store.unlock_vault(session=session, code=code, code_verifier=VERIFIER)
    other = await _passkey_code("kid")
    with pytest.raises(store.PairingRefused):
        await store.unlock_vault(
            session=session, code=other, code_verifier=secrets.token_urlsafe(48)
        )


@pytest.mark.asyncio
async def test_someone_elses_sign_in_never_opens_this_profile(fake_db):
    fake_db.users["sib"] = {"username": "sib", "uuid": "u-sib", "is_active": True}
    session = await _session("kid")
    code = await _passkey_code("sib")
    with pytest.raises(store.PairingRefused) as refused:
        await store.unlock_vault(session=session, code=code, code_verifier=VERIFIER)
    assert str(refused.value) == "other_person"
    assert not [k for k in fake_db.kv if k.startswith("browser:pair_code:")]
    assert "browser:vault:sib" not in fake_db.kv


@pytest.mark.asyncio
async def test_a_guardian_code_of_the_same_person_unlocks(fake_db):
    session = await _session("kid")
    code, _ttl = await store.issue_enrol_code(username="kid", user_uuid="u-kid")
    assert await store.unlock_vault(session=session, enrol_code=code) == (
        await store.vault_key("kid")
    )


@pytest.mark.asyncio
async def test_a_disabled_person_gets_no_key(fake_db):
    session = await _session("gone")
    code = await _passkey_code("gone")
    with pytest.raises(store.PairingRefused):
        await store.unlock_vault(session=session, code=code, code_verifier=VERIFIER)


@pytest.mark.asyncio
async def test_revocation_keeps_the_key_account_deletion_erases_it(fake_db):
    key = await store.vault_key("kid")
    await _session("kid")
    await store.revoke_all_for_user("kid", reason="logout")
    assert await store.vault_key("kid") == key
    await store.delete_vault("kid")
    assert "browser:vault:kid" not in fake_db.kv
    assert await store.vault_key("kid") != key


def test_account_deletion_calls_the_vault_erase():
    import inspect

    from api.admin.routes import users

    assert "await _purge_browser_user_data(username)" in inspect.getsource(
        users.delete_user
    )
    assert "await browser_store.delete_vault(username)" in inspect.getsource(
        users._purge_browser_user_data
    )


def _flow(client, base: str, db) -> None:
    db.users["sib"] = {"username": "sib", "uuid": "u-sib", "is_active": True}
    code, _ttl = asyncio.run(store.issue_enrol_code(username="kid", user_uuid="u-kid"))
    key = AppKey()
    paired = client.post(
        "/browser/pair/redeem",
        json={"enrol_code": code, "app_public_key_jwk": key.jwk},
        headers={"DPoP": key.proof(f"{base}/browser/pair/redeem")},
    )
    assert paired.status_code == 200, paired.text[:300]
    vault = paired.json()["vault_key"]
    assert vault
    nonce = paired.headers["DPoP-Nonce"]

    url = f"{base}/browser/vault/unlock"
    fresh = asyncio.run(_passkey_code("kid"))
    unlocked = client.post(
        "/browser/vault/unlock",
        json={"code": fresh, "code_verifier": VERIFIER},
        headers={"DPoP": key.proof(url, nonce=nonce)},
    )
    assert unlocked.status_code == 200, unlocked.text[:300]
    assert unlocked.json()["vault_key"] == vault
    nonce = unlocked.headers["DPoP-Nonce"]

    sibling = asyncio.run(_passkey_code("sib"))
    refused = client.post(
        "/browser/vault/unlock",
        json={"code": sibling, "code_verifier": VERIFIER},
        headers={"DPoP": key.proof(url, nonce=nonce)},
    )
    assert refused.status_code == 400, refused.text[:300]
    assert "vault_key" not in refused.json()

    stranger = AppKey()
    unknown = client.post(
        "/browser/vault/unlock",
        json={"code": "x", "code_verifier": VERIFIER},
        headers={"DPoP": stranger.proof(url)},
    )
    assert unknown.status_code == 401


def test_unlock_on_the_browser_api_listener(env):
    from fastapi.testclient import TestClient

    from api.browser.listener import create_browser_api_app

    client = TestClient(create_browser_api_app(), base_url="https://gadnet:8445")
    _flow(client, "https://gadnet:8445", env)


def test_unlock_through_the_full_main_app(env, main_app):  # noqa: F811
    from unittest.mock import AsyncMock, patch

    from fastapi.testclient import TestClient

    with (
        patch("api.core.config.IS_WINDOWS", False),
        patch("api.core.admin_state.household_surface_active", return_value=True),
        patch(
            "api.auth.middleware.ValidationUtils.validate_network_access_async",
            AsyncMock(return_value=True),
        ),
    ):
        client = TestClient(
            main_app,
            base_url="https://admin.gadnet:8443",
            raise_server_exceptions=False,
        )
        _flow(client, "https://admin.gadnet:8443", env)


def test_the_pair_page_says_unlock_when_the_app_returns_to_unlocked(env):
    from fastapi.testclient import TestClient

    from api.browser.listener import create_browser_api_app

    client = TestClient(create_browser_api_app(), base_url="https://gadnet:8445")
    unlock = client.get(
        "/browser/pair",
        params={"redirect_uri": REDIRECT, "code_challenge": CHALLENGE},
    )
    assert unlock.status_code == 200
    pair = client.get(
        "/browser/pair",
        params={"redirect_uri": "gadnet-browser://paired", "code_challenge": CHALLENGE},
    )
    assert pair.status_code == 200
    assert unlock.text != pair.text
    for page, wanted in (
        (unlock, ("open your profile", "otworzyć swój profil")),
        (pair, ("pair this browser", "sparować tę przeglądarkę")),
    ):
        assert any(w in page.text for w in wanted), page.text[:400]
