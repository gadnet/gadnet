from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.responses import JSONResponse

from api.auth.member import login as member_login

STAGE2 = patch.object(member_login, "is_admin_configured", AsyncMock(return_value=True))
OPEN = patch.object(member_login, "_limited", AsyncMock(return_value=False))
ORIGIN = {"Origin": "https://gadnet:8445", "Sec-Fetch-Site": "same-origin"}
CREDENTIAL = {
    "id": "cred-1",
    "rawId": "Y3JlZC0x",
    "type": "public-key",
    "response": {
        "clientDataJSON": "e30",
        "authenticatorData": "AA",
        "signature": "AA",
    },
}


@pytest.fixture
def client():
    from fastapi.testclient import TestClient

    from api.browser.listener import create_browser_api_app

    return TestClient(create_browser_api_app(), base_url="https://gadnet:8445")


def test_safe_redirect_only_names_member_pages():
    assert member_login.safe_redirect(None) == "/member/"
    assert member_login.safe_redirect("/admin/") == "/member/"
    assert member_login.safe_redirect("//evil.example/member/") == "/member/"
    assert member_login.safe_redirect("/member/?tab=roles") == "/member/?tab=roles"
    assert member_login.safe_redirect("https://evil.example/member") == "/member/"


def test_the_page_is_served_on_the_listener(client):
    with STAGE2, OPEN:
        page = client.get("/auth/member-login?redirect=/admin/")
    assert page.status_code == 200
    assert "Sign in with passkey" in page.text
    assert 'data-redirect="/member/"' in page.text
    assert "/static/js/member-login.js" in page.text
    assert page.headers["x-frame-options"] == "DENY"
    assert page.headers["cache-control"] == "no-store"


def test_stage_1_hides_the_page(client):
    with (
        patch.object(
            member_login, "is_admin_configured", AsyncMock(return_value=False)
        ),
        OPEN,
    ):
        assert client.get("/auth/member-login").status_code == 404
        assert (
            client.post("/auth/member-login/challenge", headers=ORIGIN).status_code
            == 404
        )


def test_challenge_is_discoverable_and_bound_to_a_ceremony_cookie(client):
    manager = SimpleNamespace(
        generate_authentication_options=AsyncMock(
            return_value={"challenge": "abc", "allowCredentials": []}
        )
    )
    with STAGE2, OPEN, patch.object(member_login, "_webauthn_manager", lambda: manager):
        r = client.post("/auth/member-login/challenge", headers=ORIGIN)
    assert r.status_code == 200
    kwargs = manager.generate_authentication_options.await_args.kwargs
    assert kwargs["username"] is None
    assert kwargs["ceremony_binding"]


def test_cross_origin_posts_are_refused_before_the_route(client):
    with STAGE2, OPEN:
        r = client.post(
            "/auth/member-login/challenge",
            headers={"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"},
        )
    assert r.status_code == 403


def test_a_failed_assertion_is_401(client):
    manager = SimpleNamespace(
        verify_authentication=AsyncMock(return_value=(False, None))
    )
    with (
        STAGE2,
        OPEN,
        patch.object(member_login, "_webauthn_manager", lambda: manager),
        patch.object(member_login, "audit_logger") as audit,
    ):
        audit.log_auth_attempt = AsyncMock()
        r = client.post(
            "/auth/member-login/complete",
            json={
                "credential": {
                    "id": "x",
                    "rawId": "x",
                    "response": {},
                    "type": "public-key",
                }
            },
            headers=ORIGIN,
        )
    assert r.status_code == 401
    assert "set-cookie" not in r.headers


def test_invalid_member_assertion_is_not_copied_into_logs(client, caplog):
    marker = "demo-invalid-member-assertion"
    assertion = {**CREDENTIAL, "response": marker}
    with (
        STAGE2,
        OPEN,
        patch.object(member_login.audit_logger, "log_auth_attempt", AsyncMock()),
    ):
        response = client.post(
            "/auth/member-login/complete",
            headers=ORIGIN,
            json={"credential": assertion},
        )

    assert response.status_code == 401
    assert "member login passkey verification failed" in caplog.text
    assert marker not in caplog.text


def test_a_disabled_account_is_refused_even_with_a_valid_passkey(client):
    user = SimpleNamespace(username="gone", is_active=False, uuid="u-gone")
    manager = SimpleNamespace(
        verify_authentication=AsyncMock(return_value=(True, user))
    )
    with (
        STAGE2,
        OPEN,
        patch.object(member_login, "_webauthn_manager", lambda: manager),
        patch.object(member_login, "audit_logger") as audit,
    ):
        audit.log_auth_attempt = AsyncMock()
        r = client.post(
            "/auth/member-login/complete",
            json={"credential": CREDENTIAL},
            headers=ORIGIN,
        )
    assert r.status_code == 401
    assert (
        audit.log_auth_attempt.await_args.kwargs["failure_reason"] == "account_disabled"
    )


def test_success_sets_the_session_cookies_and_keeps_tokens_out_of_the_body(client):
    user = SimpleNamespace(username="kid", is_active=True, uuid="u-kid")
    manager = SimpleNamespace(
        verify_authentication=AsyncMock(return_value=(True, user))
    )

    minted_with: dict = {}

    async def _minted(*_a, **kw):
        minted_with.update(kw)
        resp = JSONResponse(content={"access_token": "SECRET", "refresh_token": "S2"})
        resp.set_cookie("gadnet_access_token", "jwt-access", path="/", httponly=True)
        resp.set_cookie(
            "gadnet_refresh_token", "jwt-refresh", path="/auth", httponly=True
        )
        return resp

    with (
        STAGE2,
        OPEN,
        patch.object(member_login, "_webauthn_manager", lambda: manager),
        patch("api.auth.endpoints._create_webauthn_success_response", _minted),
        patch.object(member_login, "audit_logger") as audit,
    ):
        audit.log_auth_attempt = AsyncMock()
        r = client.post(
            "/auth/member-login/complete",
            json={"credential": CREDENTIAL, "redirect": "/member/?tab=roles"},
            headers=ORIGIN,
        )
    assert r.status_code == 200
    body = r.json()
    assert body == {
        "success": True,
        "username": "kid",
        "redirect": "/member/?tab=roles",
    }
    cookies = r.headers.get_list("set-cookie")
    assert any(c.startswith("gadnet_access_token=jwt-access") for c in cookies)
    assert any(c.startswith("gadnet_refresh_token=jwt-refresh") for c in cookies)
    assert "SECRET" not in r.text
    assert minted_with["extra_claims"] == {"session_scope": "household"}


def test_member_home_is_mounted_behind_the_session_and_posts_pass_the_origin_gate(
    client,
):
    assert client.get("/member/").status_code == 401
    assert client.get("/member/api/me").status_code == 401
    r = client.post(
        "/member/api/sessions/AA:BB:CC:DD:EE:FF/end",
        headers={"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"},
    )
    assert r.status_code == 403
    r = client.post("/member/api/sessions/AA:BB:CC:DD:EE:FF/end", headers=ORIGIN)
    assert r.status_code == 401


def test_safe_redirect_refuses_a_lookalike_prefix():
    assert member_login.safe_redirect("/memberx/steal") == "/member/"
    assert member_login.safe_redirect("/member") == "/member"


@pytest.mark.parametrize(
    "target",
    [
        "/member/../admin/",
        "/member/%2e%2e/admin/",
        "/member/.%2e/admin/",
        "/member/%2f%2fevil.example",
        "/member/%5cadmin",
        "/member/%00",
        "/member/" + "x" * 256,
        {},
        42,
    ],
)
def test_redirect_rejects_normalised_escape_and_invalid_types(target):
    assert member_login.safe_redirect(target) == "/member/"


@pytest.mark.parametrize(
    "path",
    [
        "/member/api/sessions/AA:BB:CC:DD:EE:FF/end",
        "/member/api/unlock-requests",
        "/auth/refresh",
    ],
)
def test_cookie_mutations_require_origin_evidence(client, path):
    response = client.post(path, json={})
    assert response.status_code == 403
    assert response.json()["error"] == "origin_required"


@pytest.mark.parametrize("path", ["/admin/", "/admin/api/users", "/auth/token-stats"])
def test_household_listener_does_not_expose_admin_routes(client, path):
    assert client.get(path).status_code == 404


def test_member_without_trailing_slash_reaches_the_sign_in_page(client):
    response = client.get(
        "/member", headers={"Accept": "text/html"}, follow_redirects=False
    )
    assert response.status_code == 307
    assert response.headers["location"] == "https://gadnet:8445/member/"


def test_a_signed_out_page_request_goes_to_the_sign_in_page(client):
    html = {"Accept": "text/html,application/xhtml+xml"}
    r = client.get("/member/", headers=html, follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"] == "/auth/member-login?redirect=/member/"
    api = client.get("/member/api/me", headers=html, follow_redirects=False)
    assert api.status_code == 401


def test_session_refresh_is_served_behind_the_origin_gate(client):
    r = client.post(
        "/auth/refresh",
        json={},
        headers={"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"},
    )
    assert r.status_code == 403
    r = client.post("/auth/refresh", json={}, headers=ORIGIN)
    assert r.status_code != 404
    assert "gadnet_access_token=" not in "".join(r.headers.get_list("set-cookie"))


def test_pages_carry_the_main_apps_security_headers_with_a_nonce():
    from fastapi.testclient import TestClient

    from api.browser.listener import create_browser_api_app

    with patch("api.infrastructure.middleware.security_headers.IS_WINDOWS", False):
        client = TestClient(create_browser_api_app(), base_url="https://gadnet:8445")
    with STAGE2, OPEN:
        page = client.get("/auth/member-login")
    csp = page.headers["content-security-policy"]
    assert "frame-ancestors 'none'" in csp
    script_src = next(p for p in csp.split(";") if p.strip().startswith("script-src"))
    assert "'unsafe-inline'" not in script_src
    nonce = script_src.split("'nonce-", 1)[1].split("'", 1)[0]
    assert f'nonce="{nonce}"' in page.text
    assert "strict-transport-security" not in page.headers
    assert page.headers["referrer-policy"] == "no-referrer"


def test_logout_on_the_listener_clears_cookies_and_returns_to_sign_in(client):
    with (
        patch(
            "api.auth.endpoints._revoke_browser_sessions_on_logout",
            AsyncMock(return_value=0),
        ),
        patch("api.auth.endpoints._extract_token_from_request", lambda _r: None),
    ):
        r = client.get(
            "/auth/logout",
            headers={"Sec-Fetch-Site": "same-origin"},
            follow_redirects=False,
        )
    assert r.status_code == 302
    assert r.headers["location"] == "/auth/member-login"
    cookies = r.headers.get_list("set-cookie")
    assert any(
        c.startswith("gadnet_access_token=") and "Max-Age=0" in c for c in cookies
    )
    assert any(
        c.startswith("gadnet_refresh_token=") and "Max-Age=0" in c for c in cookies
    )


def test_account_withdrawn_after_assertion_is_401_without_cookies(client):
    from api.core.exceptions import AuthenticationError

    user = SimpleNamespace(username="kid", is_active=True, uuid="u-kid")
    manager = SimpleNamespace(
        verify_authentication=AsyncMock(return_value=(True, user))
    )
    with (
        STAGE2,
        OPEN,
        patch.object(member_login, "_webauthn_manager", lambda: manager),
        patch(
            "api.auth.endpoints._create_webauthn_success_response",
            AsyncMock(side_effect=AuthenticationError("account unavailable")),
        ),
    ):
        response = client.post(
            "/auth/member-login/complete",
            json={"credential": CREDENTIAL},
            headers=ORIGIN,
        )
    assert response.status_code == 401
    assert "set-cookie" not in response.headers
    assert response.json()["error"] == "passkey_failed"
