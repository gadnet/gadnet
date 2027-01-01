import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.browser import profile_code, routes, store

CODE = "83649172"
VERIFIER = "v" * 48
REDIRECT = "gadnet-browser://unlocked/abcdefghijklmnop"


@pytest.fixture
def code_db(fake_db):
    async def incr(key):
        fake_db.kv[key] = fake_db.kv.get(key, 0) + 1
        return fake_db.kv[key]

    fake_db.incr = incr
    return fake_db


@pytest.mark.asyncio
async def test_private_code_is_hashed_and_never_a_standalone_credential(code_db):
    await profile_code.set_code(code_db, "kid", CODE)
    row = await code_db.get(profile_code.key("kid"))
    assert row["hash"].startswith("$argon2")
    assert CODE not in str(row)
    revision = await profile_code.verify_code(code_db, "kid", CODE, required=True)
    assert revision == row["revision"]
    with pytest.raises(store.PairingRefused):
        await store.unlock_vault(
            session={"username": "kid"}, code=CODE, code_verifier=VERIFIER
        )


@pytest.mark.asyncio
async def test_wrong_codes_are_limited_across_attempts_and_reset_invalidates_proofs(
    code_db,
):
    await profile_code.set_code(code_db, "kid", CODE)
    revision = await profile_code.verify_code(code_db, "kid", CODE)
    for _ in range(5):
        with pytest.raises(ValueError, match="profile_code_invalid"):
            await profile_code.verify_code(code_db, "kid", "00000000")
    with pytest.raises(ValueError, match="profile_code_locked"):
        await profile_code.verify_code(code_db, "kid", CODE)
    await profile_code.set_code(code_db, "kid", "74918362")
    with pytest.raises(ValueError, match="profile_code_required"):
        await profile_code.verify_revision(
            code_db, {"username": "kid", "profile_code_revision": revision}
        )


@pytest.mark.asyncio
async def test_platform_requires_configured_code_and_legacy_proofs_cannot_bypass_it(
    code_db,
):
    with pytest.raises(ValueError, match="profile_code_not_set"):
        await profile_code.verify_code(code_db, "kid", CODE, required=True)
    await profile_code.set_code(code_db, "kid", CODE)
    code, _ = await store.issue_pair_code(
        username="kid",
        user_uuid="u-kid",
        code_challenge=store.pkce_challenge(VERIFIER),
        redirect_uri=REDIRECT,
        device_label="PC",
    )
    with pytest.raises(store.PairingRefused, match="profile_code_required"):
        await store.unlock_vault(
            session={"username": "kid"}, code=code, code_verifier=VERIFIER
        )
    guardian, _ = await store.issue_enrol_code(username="kid", user_uuid="u-kid")
    with pytest.raises(store.PairingRefused, match="profile_code_required"):
        await store.unlock_vault(session={"username": "kid"}, enrol_code=guardian)


@pytest.mark.asyncio
async def test_verified_passkey_and_private_code_open_only_their_own_person(code_db):
    await profile_code.set_code(code_db, "kid", CODE)
    revision = await profile_code.verify_code(code_db, "kid", CODE)

    async def issue():
        code, _ = await store.issue_pair_code(
            username="kid",
            user_uuid="u-kid",
            code_challenge=store.pkce_challenge(VERIFIER),
            redirect_uri=REDIRECT,
            device_label="PC",
            method="native_platform",
            profile_code_revision=revision,
        )
        return code

    with pytest.raises(store.PairingRefused, match="other_person"):
        await store.unlock_vault(
            session={"username": "other"}, code=await issue(), code_verifier=VERIFIER
        )
    assert await store.unlock_vault(
        session={"username": "kid", "user_uuid": "u-kid"},
        code=await issue(),
        code_verifier=VERIFIER,
    )


@pytest.fixture
def client(code_db):
    manager = SimpleNamespace(
        generate_authentication_options=AsyncMock(
            return_value={
                "rpId": "gadnet.lan",
                "challenge": "challenge",
                "allowCredentials": [],
                "userVerification": "required",
            }
        ),
        verify_authentication=AsyncMock(
            return_value=(
                True,
                SimpleNamespace(username="kid", uuid="u-kid", is_active=True),
            )
        ),
    )
    app = FastAPI()
    app.include_router(routes.browser_router)
    with (
        patch.object(routes, "is_admin_configured", AsyncMock(return_value=True)),
        patch.object(routes, "_limited", AsyncMock(return_value=False)),
        patch.object(routes, "_webauthn_manager", return_value=manager),
        patch("api.auth.schemas.WebAuthnAuthenticationResponse", lambda **kw: kw),
        patch.object(routes.audit_logger, "log_auth_attempt", AsyncMock()),
        patch.object(routes.audit_logger, "log_security_event", AsyncMock()),
    ):
        yield SimpleNamespace(
            http=TestClient(app, base_url="https://gadnet.lan:8445"), manager=manager
        )


def complete(client, username="kid", mode="platform"):
    begin = client.http.post(
        "/browser/pair/native/challenge", json={"username": username, "mode": mode}
    )
    assert begin.status_code == 200, begin.text
    assert begin.json()["nativePasskeys"] == 1
    return client.http.post(
        "/browser/pair/native/complete",
        json={
            "credential": {"id": "key"},
            "redirect_uri": REDIRECT,
            "code_challenge": store.pkce_challenge(VERIFIER),
        },
    )


def phone_complete(client, *, unlock=False, passkey_only=False):
    begin = client.http.post("/browser/pair/challenge")
    assert begin.status_code == 200, begin.text
    return client.http.post(
        "/browser/pair/complete",
        json={
            "credential": {"id": "key"},
            "redirect_uri": (
                REDIRECT if unlock else "gadnet-browser://paired/abcdefghijklmnop"
            ),
            "code_challenge": store.pkce_challenge(VERIFIER),
            "device_platform": "android",
            "mobile_passkey_only": passkey_only,
        },
    )


def test_phone_can_explicitly_choose_passkey_only_without_changing_account_pin(
    client, code_db
):
    asyncio.run(profile_code.set_code(code_db, "kid", CODE))
    verified = phone_complete(client)
    assert verified.json()["confirm"]["mobile_code_choice"] is True
    approved = client.http.post(
        "/browser/pair/approve",
        json={
            "approval": verified.json()["confirm"]["approval"],
            "use_profile_code": False,
        },
    )
    assert approved.status_code == 200, approved.text
    assert asyncio.run(profile_code.verify_code(code_db, "kid", CODE))
    code = parse_qs(urlsplit(approved.json()["redirect"]).query)["code"][0]
    assert asyncio.run(
        store.unlock_vault(
            session={
                "username": "kid",
                "user_uuid": "u-kid",
                "profile_code_required": False,
            },
            code=code,
            code_verifier=VERIFIER,
        )
    )


def test_computer_cannot_skip_code_by_adding_phone_fields_to_approval(client):
    verified = complete(client)
    approved = client.http.post(
        "/browser/pair/approve",
        json={
            "approval": verified.json()["confirm"]["approval"],
            "use_profile_code": False,
            "device_platform": "android",
            "mobile_passkey_only": True,
        },
    )
    assert approved.status_code == 403
    assert approved.json()["error"] == "profile_code_change_required"


def test_phone_default_still_requires_additional_pin(client):
    verified = phone_complete(client)
    approved = client.http.post(
        "/browser/pair/approve",
        json={
            "approval": verified.json()["confirm"]["approval"],
        },
    )
    assert approved.status_code == 403
    assert approved.json()["error"] == "profile_code_change_required"


@pytest.mark.parametrize("use_code", [False, True])
def test_phone_choice_is_saved_on_redeemed_device(client, code_db, use_code):
    verified = phone_complete(client)
    approved = client.http.post(
        "/browser/pair/approve",
        json={
            "approval": verified.json()["confirm"]["approval"],
            "use_profile_code": use_code,
            **(
                {"new_profile_code": CODE, "repeat_profile_code": CODE}
                if use_code
                else {}
            ),
        },
    )
    assert approved.status_code == 200, approved.text
    code = parse_qs(urlsplit(approved.json()["redirect"]).query)["code"][0]
    jwk = {
        "kty": "EC",
        "crv": "P-256",
        "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
        "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
    }
    session = asyncio.run(
        store.redeem_pair_code(
            code=code,
            code_verifier=VERIFIER,
            app_public_key_jwk=jwk,
            ip="10.0.0.5",
        )
    )
    assert session["profile_code_required"] is use_code
    saved = asyncio.run(code_db.get("browser:session:" + session["session_id"]))
    assert saved["profile_code_required"] is use_code


@pytest.mark.asyncio
async def test_phone_flag_cannot_weaken_native_or_certificate_proofs(code_db):
    await profile_code.set_code(code_db, "kid", CODE)
    for method in ["native_platform", "native_external", "cert_pin"]:
        with pytest.raises(ValueError, match="profile_code_required"):
            await profile_code.verify_revision(
                code_db,
                {
                    "username": "kid",
                    "method": method,
                    "mobile_passkey_only": True,
                },
            )


def test_passkey_only_phone_proof_cannot_unlock_computer_profile(client, code_db):
    asyncio.run(profile_code.set_code(code_db, "kid", CODE))
    verified = phone_complete(client, unlock=True, passkey_only=True)
    approved = client.http.post(
        "/browser/pair/approve",
        json={
            "approval": verified.json()["confirm"]["approval"],
        },
    )
    assert approved.status_code == 200, approved.text
    code = parse_qs(urlsplit(approved.json()["redirect"]).query)["code"][0]
    with pytest.raises(store.PairingRefused, match="profile_code_required"):
        asyncio.run(
            store.unlock_vault(
                session={"username": "kid"},
                code=code,
                code_verifier=VERIFIER,
            )
        )


def test_native_platform_approval_never_mints_a_code_without_configured_private_code(
    client,
):
    verified = complete(client)
    assert verified.status_code == 200, verified.text
    assert verified.json()["confirm"]["profile_code_required"]
    r = client.http.post(
        "/browser/pair/approve",
        json={"approval": verified.json()["confirm"]["approval"], "profile_code": CODE},
    )
    assert r.status_code == 403
    assert r.json()["error"] == "profile_code_change_required"


def test_native_external_sign_in_can_work_without_private_code_and_rejects_wrong_person(
    client,
):
    wrong = complete(client, username="other", mode="external")
    assert wrong.status_code == 401
    assert wrong.json()["error"] == "other_person"
    good = complete(client, mode="external")
    assert good.status_code == 200, good.text
    assert good.json()["confirm"]["profile_code_setup"]
    approval = client.http.post(
        "/browser/pair/approve",
        json={
            "approval": good.json()["confirm"]["approval"],
            "new_profile_code": CODE,
            "repeat_profile_code": CODE,
        },
    )
    assert approval.status_code == 200, approval.text


def test_temporary_code_requires_current_code_and_mandatory_change(client, code_db):
    asyncio.run(profile_code.set_code(code_db, "kid", CODE, must_change=True))
    verified = complete(client)
    assert verified.json()["confirm"]["profile_code_setup"]
    approval = verified.json()["confirm"]["approval"]
    base = {
        "approval": approval,
        "new_profile_code": "74918362",
        "repeat_profile_code": "74918362",
    }
    wrong = client.http.post("/browser/pair/approve", json=base)
    assert wrong.status_code == 403
    assert wrong.json()["error"] == "profile_code_required"
    same = client.http.post(
        "/browser/pair/approve",
        json={
            **base,
            "profile_code": CODE,
            "new_profile_code": CODE,
            "repeat_profile_code": CODE,
        },
    )
    assert same.json()["error"] == "profile_code_same"
    granted = client.http.post(
        "/browser/pair/approve", json={**base, "profile_code": CODE}
    )
    assert granted.status_code == 200, granted.text
    row = asyncio.run(code_db.get(profile_code.key("kid")))
    assert row["must_change"] is False
    code = parse_qs(urlsplit(granted.json()["redirect"]).query)["code"][0]
    assert asyncio.run(
        store.unlock_vault(
            session={"username": "kid", "user_uuid": "u-kid"},
            code=code,
            code_verifier=VERIFIER,
        )
    )
    again = complete(client)
    assert not again.json()["confirm"]["profile_code_setup"]


@pytest.mark.asyncio
async def test_concurrent_initial_setup_cannot_overwrite_another_verified_setup(
    code_db,
):
    await profile_code.set_code(code_db, "kid", CODE, expected_revision=None)
    with pytest.raises(ValueError, match="profile_code_changed"):
        await profile_code.set_code(code_db, "kid", "74918362", expected_revision=None)
    assert await profile_code.verify_code(code_db, "kid", CODE)


def test_native_ceremony_cannot_complete_without_its_cookie(client):
    client.http.post("/browser/pair/native/challenge", json={"mode": "external"})
    client.http.cookies.clear()
    r = client.http.post(
        "/browser/pair/native/complete",
        json={
            "credential": {"id": "key"},
            "redirect_uri": REDIRECT,
            "code_challenge": store.pkce_challenge(VERIFIER),
        },
    )
    assert r.status_code == 401
    client.manager.verify_authentication.assert_not_awaited()


def test_private_code_http_approval_retries_and_reset_invalidates_granted_code(
    client, code_db
):
    asyncio.run(profile_code.set_code(code_db, "kid", CODE))
    verified = complete(client)
    approval = verified.json()["confirm"]["approval"]
    bad = client.http.post(
        "/browser/pair/approve", json={"approval": approval, "profile_code": "00000000"}
    )
    assert bad.status_code == 403
    assert bad.json()["error"] == "profile_code_invalid"
    granted = client.http.post(
        "/browser/pair/approve", json={"approval": approval, "profile_code": CODE}
    )
    assert granted.status_code == 200, granted.text
    code = parse_qs(urlsplit(granted.json()["redirect"]).query)["code"][0]
    repeated = client.http.post(
        "/browser/pair/approve", json={"approval": approval, "profile_code": CODE}
    )
    assert repeated.status_code != 200
    asyncio.run(profile_code.set_code(code_db, "kid", "74918362"))
    with pytest.raises(store.PairingRefused, match="profile_code_required"):
        asyncio.run(
            store.unlock_vault(
                session={"username": "kid"}, code=code, code_verifier=VERIFIER
            )
        )


@pytest.mark.asyncio
async def test_only_admin_can_set_private_code_and_no_code_is_returned_or_audited(
    code_db,
):
    from httpx import ASGITransport, AsyncClient

    from api.auth.dependencies import (
        get_current_user_from_request,
        verify_csrf_token_state_changing,
    )

    app = FastAPI()
    app.include_router(routes.browser_admin_router)
    app.dependency_overrides[get_current_user_from_request] = lambda: SimpleNamespace(
        username="member", roles=["user"]
    )
    app.dependency_overrides[verify_csrf_token_state_changing] = lambda: True
    audit = AsyncMock()
    with patch.object(routes.audit_logger, "log_security_event", audit):
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="https://gadnet.lan"
        ) as http:
            path = "/users/kid/browser-profile-code"
            denied = await http.put(path, json={"code": CODE})
            assert denied.status_code == 403
            assert await code_db.get(profile_code.key("kid")) is None
            app.dependency_overrides[get_current_user_from_request] = (
                lambda: SimpleNamespace(username="admin", roles=["admin"])
            )
            malformed = await http.put(path, json={"code": "1234"})
            assert malformed.status_code == 422
            saved = await http.put(path, json={"code": CODE})
            assert saved.status_code == 200
            assert CODE not in saved.text
            assert CODE not in str(audit.call_args)
            assert await profile_code.verify_code(code_db, "kid", CODE) is not None


def test_native_challenge_never_hands_out_an_accounts_credentials(client):
    begin = client.http.post(
        "/browser/pair/native/challenge", json={"username": "admin", "mode": "platform"}
    )
    assert begin.status_code == 200, begin.text
    assert (
        client.manager.generate_authentication_options.await_args.kwargs["username"]
        is None
    )


def test_another_persons_passkey_on_a_named_sign_in_is_audited(client):
    wrong = complete(client, username="other", mode="external")
    assert wrong.status_code == 401
    events = [
        c.kwargs.get("event_type")
        for c in routes.audit_logger.log_security_event.await_args_list
    ]
    assert "browser_pair_other_person" in events


@pytest.mark.asyncio
async def test_clearing_a_code_lets_a_guardian_code_through_again(code_db):
    await profile_code.set_code(code_db, "kid", CODE, must_change=True)
    with pytest.raises(ValueError, match="profile_code_change_required"):
        await profile_code.verify_revision(code_db, {"username": "kid"})
    for _ in range(2):
        with pytest.raises(ValueError):
            await profile_code.verify_code(code_db, "kid", "00000000")
    assert await profile_code.clear_code(code_db, "kid") is True
    assert await code_db.get(profile_code.ATTEMPTS + profile_code.key("kid")) is None
    await profile_code.verify_revision(code_db, {"username": "kid"})
    assert await profile_code.clear_code(code_db, "kid") is False


@pytest.mark.asyncio
async def test_attempt_ceiling_comes_from_system_conf(code_db):
    await profile_code.set_code(code_db, "kid", CODE)
    with patch("api.core.config._get_system_value", return_value="2/60"):
        for _ in range(2):
            with pytest.raises(ValueError, match="profile_code_invalid"):
                await profile_code.verify_code(code_db, "kid", "00000000")
        with pytest.raises(ValueError, match="profile_code_locked"):
            await profile_code.verify_code(code_db, "kid", CODE)


@pytest.mark.asyncio
async def test_only_admin_can_remove_a_private_code(code_db):
    from httpx import ASGITransport, AsyncClient

    from api.auth.dependencies import (
        get_current_user_from_request,
        verify_csrf_token_state_changing,
    )

    await profile_code.set_code(code_db, "kid", CODE, must_change=True)
    app = FastAPI()
    app.include_router(routes.browser_admin_router)
    app.dependency_overrides[get_current_user_from_request] = lambda: SimpleNamespace(
        username="member", roles=["user"]
    )
    app.dependency_overrides[verify_csrf_token_state_changing] = lambda: True
    audit = AsyncMock()
    with patch.object(routes.audit_logger, "log_security_event", audit):
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="https://gadnet.lan"
        ) as http:
            path = "/users/kid/browser-profile-code"
            denied = await http.delete(path)
            assert denied.status_code == 403
            assert await code_db.get(profile_code.key("kid")) is not None
            app.dependency_overrides[get_current_user_from_request] = (
                lambda: SimpleNamespace(username="admin", roles=["admin"])
            )
            removed = await http.delete(path)
            assert removed.status_code == 200
            assert removed.json()["removed"] is True
            assert await code_db.get(profile_code.key("kid")) is None
            assert (
                audit.await_args.kwargs["event_type"] == "browser_profile_code_cleared"
            )
