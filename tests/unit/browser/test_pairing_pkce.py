from __future__ import annotations

import re
import secrets
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.browser import routes as routes_mod
from api.browser import store

VERIFIER = secrets.token_urlsafe(48)
CHALLENGE = store.pkce_challenge(VERIFIER)
JWK = {
    "kty": "EC",
    "crv": "P-256",
    "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
    "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
}
REDIRECT = "gadnet-browser://paired"
REDEEM_URL = "http://testserver/browser/pair/redeem"
STATIC = Path(routes_mod.__file__).resolve().parents[1] / "static"


@pytest.mark.parametrize(
    "uri,ok",
    [
        (REDIRECT, True),
        ("gadnet-browser://unlocked", True),
        ("pl.gadnet.browser:/paired/" + "s" * 24, True),
        ("pl.gadnet.browser:/unlocked/" + "s" * 24, True),
        ("pl.gadnet.browser://unlocked/" + "s" * 24, False),
        ("pl.gadnet.browser:/unlocked/short", False),
        ("pl.gadnet.browser:/paired/" + "s" * 24 + "?code=x", False),
        ("gadnet-browser://paired/" + "s" * 16, True),
        ("gadnet-browser://unlocked/Ab-_" + "9" * 60, True),
        ("gadnet-browser://paired/callback", False),
        ("gadnet-browser://paired/" + "s" * 65, False),
        ("gadnet-browser://paired/" + "s" * 16 + "/x", False),
        ("gadnet-browser://paired/" + "s" * 15 + ".", False),
        ("gadnet-browser://evil", False),
        ("gadnet-browser://Paired", False),
        ("gadnet-browser://paired:80", False),
        ("gadnet-browser:///paired", False),
        ("https://evil.example/paired", False),
        ("gadnet-browser://paired?x=1", False),
        ("gadnet-browser://paired#frag", False),
        ("gadnet-browser://user:pw@paired", False),
        ("gadnet-browser://paired?", False),
        ("gadnet-browser://paired#", False),
        ("", False),
        (None, False),
    ],
)
def test_redirect_uri_is_confined_to_the_app_scheme(uri, ok):
    assert store.validate_redirect_uri(uri) is ok


def test_pkce_challenge_is_rfc7636_s256():
    verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    assert (
        store.pkce_challenge(verifier) == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    )


@pytest.mark.asyncio
async def test_issue_stores_only_the_hash(fake_db):
    code, ttl = await store.issue_pair_code(
        username="kid",
        user_uuid="u-kid",
        code_challenge=CHALLENGE,
        redirect_uri=REDIRECT,
        device_label="Kid's phone",
    )
    assert ttl == 60
    keys = list(fake_db.kv)
    assert len(keys) == 1 and keys[0].startswith("browser:pair_code:")
    assert code not in keys[0]
    assert fake_db.ttl[keys[0]] == 60


@pytest.mark.asyncio
async def test_redeem_creates_a_session_bound_to_the_app_key(fake_db):
    code, _ = await store.issue_pair_code(
        username="kid",
        user_uuid="u-kid",
        code_challenge=CHALLENGE,
        redirect_uri=REDIRECT,
        device_label="phone",
    )
    session = await store.redeem_pair_code(
        code=code, code_verifier=VERIFIER, app_public_key_jwk=JWK, ip="10.0.0.5"
    )
    assert session["username"] == "kid"
    assert session["key_thumbprint"] == store.jwk_thumbprint(JWK)
    assert session["app_public_key_jwk"] == JWK
    assert session["last_seen_ip"] == "10.0.0.5"
    assert fake_db.kv[f"browser:session:{session['session_id']}"]["revoked"] is False
    assert session["session_id"] in fake_db.sets["browser:sessions_by_user:kid"]
    assert (
        fake_db.kv[f"browser:session_by_thumbprint:{session['key_thumbprint']}"]
        == session["session_id"]
    )
    assert not any(k.startswith("browser:pair_code:") for k in fake_db.kv)


@pytest.mark.asyncio
async def test_redeem_is_single_use_and_verifier_bound(fake_db):
    code, _ = await store.issue_pair_code(
        username="kid",
        user_uuid="u-kid",
        code_challenge=CHALLENGE,
        redirect_uri=REDIRECT,
        device_label="phone",
    )
    with pytest.raises(store.PairingRefused):
        await store.redeem_pair_code(
            code=code, code_verifier="wrong-verifier", app_public_key_jwk=JWK, ip=None
        )
    await store.redeem_pair_code(
        code=code, code_verifier=VERIFIER, app_public_key_jwk=JWK, ip=None
    )
    with pytest.raises(store.PairingRefused):
        await store.redeem_pair_code(
            code=code, code_verifier=VERIFIER, app_public_key_jwk=JWK, ip=None
        )


@pytest.mark.asyncio
async def test_redeem_refuses_a_private_key_a_bad_curve_and_a_disabled_user(fake_db):
    async def _code(username="kid"):
        code, _ = await store.issue_pair_code(
            username=username,
            user_uuid=f"u-{username}",
            code_challenge=CHALLENGE,
            redirect_uri=REDIRECT,
            device_label="phone",
        )
        return code

    with pytest.raises(store.PairingRefused):
        await store.redeem_pair_code(
            code=await _code(),
            code_verifier=VERIFIER,
            app_public_key_jwk={**JWK, "d": "secret"},
            ip=None,
        )
    with pytest.raises(store.PairingRefused):
        await store.redeem_pair_code(
            code=await _code(),
            code_verifier=VERIFIER,
            app_public_key_jwk={**JWK, "crv": "P-384"},
            ip=None,
        )
    with pytest.raises(store.PairingRefused):
        await store.redeem_pair_code(
            code=await _code("gone"),
            code_verifier=VERIFIER,
            app_public_key_jwk=JWK,
            ip=None,
        )


@pytest.mark.asyncio
async def test_re_pairing_the_same_key_replaces_the_old_session(fake_db):
    first = await store.create_session(
        username="kid",
        user_uuid="u-kid",
        app_public_key_jwk=JWK,
        device_label="a",
        ip=None,
    )
    second = await store.create_session(
        username="kid",
        user_uuid="u-kid",
        app_public_key_jwk=JWK,
        device_label="b",
        ip=None,
    )
    assert (await store.get_session(first["session_id"]))["revoked"] is True
    assert await store.session_by_thumbprint(store.jwk_thumbprint(JWK)) == (
        await store.get_session(second["session_id"])
    )
    assert [s["session_id"] for s in await store.list_sessions("kid")] == [
        second["session_id"]
    ]


@pytest.mark.asyncio
async def test_a_key_paired_to_someone_else_is_refused(fake_db):
    kids = await store.create_session(
        username="kid",
        user_uuid="u-kid",
        app_public_key_jwk=JWK,
        device_label="a",
        ip=None,
    )
    with pytest.raises(store.PairingRefused):
        await store.create_session(
            username="parent",
            user_uuid="u-parent",
            app_public_key_jwk=JWK,
            device_label="b",
            ip=None,
        )
    assert (await store.get_session(kids["session_id"]))["revoked"] is False
    assert (await store.session_by_thumbprint(store.jwk_thumbprint(JWK)))[
        "username"
    ] == "kid"


def test_code_verifier_follows_rfc7636():
    assert store.valid_code_verifier("a" * 43)
    assert store.valid_code_verifier("A-._~" * 20 + "abcdefgh")
    assert not store.valid_code_verifier("a" * 42)
    assert not store.valid_code_verifier("a" * 129)
    assert not store.valid_code_verifier("é" * 50)
    assert not store.valid_code_verifier("a b" * 20)


@pytest.fixture
def client(fake_db):
    app = FastAPI()
    app.include_router(routes_mod.browser_router)
    kid = SimpleNamespace(username="kid", uuid="u-kid", is_active=True)
    manager = SimpleNamespace(
        generate_authentication_options=AsyncMock(
            return_value={"challenge": "abc", "rpId": "gadnet"}
        ),
        verify_authentication=AsyncMock(return_value=(True, kid)),
    )
    with (
        patch.object(routes_mod, "is_admin_configured", AsyncMock(return_value=True)),
        patch.object(routes_mod, "_limited", AsyncMock(return_value=False)),
        patch.object(routes_mod, "_webauthn_manager", return_value=manager),
        patch("api.auth.schemas.WebAuthnAuthenticationResponse", lambda **kw: kw),
        patch.object(routes_mod.audit_logger, "log_auth_attempt", AsyncMock()),
        patch.object(routes_mod.audit_logger, "log_security_event", AsyncMock()),
    ):
        yield TestClient(app), manager


def test_pair_page_renders_for_a_valid_request_and_400s_otherwise(client):
    c, _ = client
    ok = c.get(
        "/browser/pair",
        params={
            "redirect_uri": REDIRECT,
            "code_challenge": CHALLENGE,
            "device_label": "phone",
        },
    )
    assert ok.status_code == 200
    assert f'data-code-challenge="{CHALLENGE}"' in ok.text
    assert 'data-redirect-uri="gadnet-browser://paired"' in ok.text
    assert "/static/js/browser-pair.js" in ok.text

    bad = c.get(
        "/browser/pair",
        params={"redirect_uri": "https://evil.example/", "code_challenge": CHALLENGE},
    )
    assert bad.status_code == 400
    assert "data-code-challenge" not in bad.text


APPROVE_PROFILE_CODE_REFUSALS = (
    "profile_code_change_required",
    "profile_code_format",
    "profile_code_mismatch",
    "profile_code_same",
    "profile_code_required",
    "profile_code_invalid",
    "profile_code_locked",
    "profile_code_changed",
)


def _pair_page(c) -> str:
    response = c.get(
        "/browser/pair",
        params={"redirect_uri": REDIRECT, "code_challenge": CHALLENGE},
    )
    assert response.status_code == 200
    return response.text


def _element_attrs(html: str, element_id: str) -> dict[str, str]:
    from html.parser import HTMLParser

    found: dict[str, str] = {}

    class _Find(HTMLParser):
        def handle_starttag(self, tag, attrs):
            values = {k: v or "" for k, v in attrs}
            if values.get("id") == element_id and not found:
                found.update(values, _tag=tag)

    _Find().feed(html)
    assert found, element_id
    return found


def test_every_approve_refusal_has_its_own_page_message(client):
    c, _ = client
    form = _element_attrs(_pair_page(c), "pair-form")
    script = (STATIC / "js" / "browser-pair.js").read_text(encoding="utf-8")
    for code in APPROVE_PROFILE_CODE_REFUSALS:
        attr = "data-msg-" + code.replace("_", "-")
        assert form.get(attr), attr
        assert form[attr] != form["data-msg-profile-code"], attr
        assert f"{code}: form.dataset." in script, code


def test_continue_keeps_its_distance_from_the_code_fields(client):
    c, _ = client
    html = _pair_page(c)
    assert "portal-form-mt-xl" in _element_attrs(html, "pair-approve")["class"]
    assert "portal-message" in _element_attrs(html, "pair-confirm-error")["class"]
    assert html.index('id="pair-confirm-error"') < html.index('id="pair-approve"')
    assert (
        "portal-form-group" in _element_attrs(html, "pair-profile-code-field")["class"]
    )
    for field in (
        "pair-profile-code",
        "pair-profile-code-new",
        "pair-profile-code-repeat",
    ):
        assert _element_attrs(html, field)["pattern"] == "[0-9]*"
    new_fields = html.split('id="pair-profile-code-new-fields"', 1)[1].split(
        "</section>", 1
    )[0]
    assert new_fields.count('class="portal-form-group') == 2


@pytest.mark.parametrize(
    "script",
    ["browser-pair.js", "member-enrol.js", "member-login.js", "member-home.js"],
)
def test_household_pages_make_their_message_boxes_visible(script):
    css = (STATIC / "css" / "setup-portal.css").read_text(encoding="utf-8")
    assert re.search(r"\.portal-message\s*\{[^}]*display:\s*none", css)
    assert re.search(r"\.portal-message\.show\s*\{[^}]*display:\s*block", css)
    source = (STATIC / "js" / script).read_text(encoding="utf-8")
    toggle = "classList.toggle('show', Boolean(text))"
    assert toggle in source or (
        "classList.add('show')" in source and "classList.remove('show')" in source
    )


def test_router_advertises_the_rfc8252_pairing_redirect(client):
    c, _ = client
    response = c.head("/browser/pair")
    assert response.status_code == 204
    assert response.headers["GADNET-Pair-Redirect-Scheme"] == "pl.gadnet.browser"
    assert store.redirect_purpose("pl.gadnet.browser:/unlocked/" + "s" * 24) == "unlock"


def test_pairing_is_stage_two_only(client):
    c, _ = client
    with patch.object(routes_mod, "is_admin_configured", AsyncMock(return_value=False)):
        assert (
            c.get("/browser/pair", params={"redirect_uri": REDIRECT}).status_code == 404
        )
        assert c.post("/browser/pair/challenge").status_code == 404
        assert c.post("/browser/pair/redeem", json={}).status_code == 404
        assert c.post("/browser/token").status_code == 404


def test_full_pairing_flow_ends_with_a_token_and_a_nonce(client, fake_db):
    c, manager = client
    assert c.post("/browser/pair/challenge").status_code == 200
    manager.generate_authentication_options.assert_awaited_once()

    done = c.post(
        "/browser/pair/complete",
        json={
            "credential": {"id": "x"},
            "redirect_uri": REDIRECT,
            "code_challenge": CHALLENGE,
            "device_label": "Kid's phone",
        },
    )
    assert done.status_code == 200, done.text
    assert "redirect" not in done.json()
    assert done.json()["confirm"]["username"] == "kid"
    assert done.json()["confirm"]["purpose"] == "pair"
    assert not any(k.startswith("browser:pair_code:") for k in fake_db.kv)
    from tests.unit.browser._pair_approval import approve

    approved = approve(c, done)
    assert approved.status_code == 200, approved.text
    redirect = approved.json()["redirect"]
    assert redirect.startswith(REDIRECT + "?code=")
    code = redirect.split("code=", 1)[1]

    from tests.unit.browser.test_dpop import Key

    key = Key()
    body = {"code": code, "code_verifier": VERIFIER, "app_public_key_jwk": key.jwk}
    unsigned = c.post("/browser/pair/redeem", json=body)
    assert unsigned.status_code == 400
    assert unsigned.json()["error"] == "invalid_dpop_proof"
    other = c.post(
        "/browser/pair/redeem",
        json=body,
        headers={"DPoP": Key().proof(htu=REDEEM_URL)},
    )
    assert other.status_code == 400
    assert other.json()["error"] == "invalid_dpop_proof"

    redeemed = c.post(
        "/browser/pair/redeem",
        json=body,
        headers={"DPoP": key.proof(htu=REDEEM_URL)},
    )
    assert redeemed.status_code == 200, redeemed.text
    body = redeemed.json()
    assert body["username"] == "kid" and body["token_type"] == "Bearer"
    assert body["expires_in"] == 900 and body["policy_poll_seconds"] == 300
    assert redeemed.headers["DPoP-Nonce"]
    assert body["token"] not in "".join(fake_db.kv)


def test_complete_refuses_a_failed_assertion_and_a_bad_redirect(client):
    c, manager = client
    manager.verify_authentication.return_value = (False, None)
    r = c.post(
        "/browser/pair/complete",
        json={"credential": {}, "redirect_uri": REDIRECT, "code_challenge": CHALLENGE},
    )
    assert r.status_code == 401 and r.json()["error"] == "passkey_failed"

    manager.verify_authentication.return_value = (
        True,
        SimpleNamespace(username="kid", uuid="u-kid", is_active=True),
    )
    r = c.post(
        "/browser/pair/complete",
        json={
            "credential": {},
            "redirect_uri": "https://evil/",
            "code_challenge": CHALLENGE,
        },
    )
    assert r.status_code == 400


def test_redeem_with_a_wrong_verifier_is_refused_without_detail(client):
    c, _ = client
    from tests.unit.browser._pair_approval import code_after_approval

    done = c.post(
        "/browser/pair/complete",
        json={"credential": {}, "redirect_uri": REDIRECT, "code_challenge": CHALLENGE},
    )
    code = code_after_approval(c, done)
    from tests.unit.browser.test_dpop import Key

    key = Key()
    for verifier in ("nope", "é" * 50, secrets.token_urlsafe(48)):
        r = c.post(
            "/browser/pair/redeem",
            json={
                "code": code,
                "code_verifier": verifier,
                "app_public_key_jwk": key.jwk,
            },
            headers={"DPoP": key.proof(htu=REDEEM_URL)},
        )
        assert r.status_code == 400 and r.json()["error"] == "pairing_refused"


def test_pairing_and_token_paths_bypass_the_session_and_csrf_gates():
    from api.auth.middleware import AuthenticationMiddleware
    from api.infrastructure.middleware.csrf.exempt import is_csrf_exempt
    from api.infrastructure.middleware.csrf.middleware import CSRFProtectionMiddleware

    mw = AuthenticationMiddleware()
    for path in (
        "/browser/pair",
        "/browser/pair/challenge",
        "/browser/pair/redeem",
        "/browser/token",
    ):
        assert mw._is_exempt_path(path), path
    for path in ("/browser/pair/challenge", "/browser/pair/redeem", "/browser/token"):
        assert is_csrf_exempt(path, "POST"), path
    for path in ("/browser/policy", "/browser/sessions", "/browser/sessions/abc"):
        assert not mw._is_exempt_path(path), path
        assert not is_csrf_exempt(path, "POST"), path
    csrf = CSRFProtectionMiddleware(app=None)
    assert "/browser/pair/redeem" in csrf.excluded_prefixes
    assert "/browser/token" in csrf.excluded_prefixes
    assert "/browser/rekey" in csrf.excluded_prefixes
    assert "/browser/pair/" not in csrf.excluded_prefixes
    assert "/browser/pair/" in csrf.origin_only_prefixes
