from __future__ import annotations

import asyncio
import base64
import json
import logging
import time
import uuid
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from fastapi import FastAPI
from fastapi.testclient import TestClient
from tests.unit.browser._pair_approval import approve

from api.auth.webauthn.utils import CEREMONY_COOKIE_NAME
from api.browser import routes as routes_mod
from api.browser import store

BASE = "https://admin.gadnet"
REKEY_URL = f"{BASE}/browser/rekey"
TOKEN_URL = f"{BASE}/browser/token"
VERIFIER = "v" * 48
CHALLENGE = store.pkce_challenge(VERIFIER)
STATE = "Abc_def-1234567890"


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


class Key:

    def __init__(self) -> None:
        self.private = ec.generate_private_key(ec.SECP256R1())
        numbers = self.private.public_key().public_numbers()
        self.jwk = {
            "kty": "EC",
            "crv": "P-256",
            "x": _b64(numbers.x.to_bytes(32, "big")),
            "y": _b64(numbers.y.to_bytes(32, "big")),
        }

    @property
    def thumbprint(self) -> str:
        return store.jwk_thumbprint(self.jwk)

    def proof(self, htu: str, *, nonce: str | None = None, **extra) -> str:
        header = {"typ": "dpop+jwt", "alg": "ES256", "jwk": self.jwk}
        claims = {
            "htm": "POST",
            "htu": htu,
            "iat": int(time.time()),
            "jti": uuid.uuid4().hex,
            **extra,
        }
        if nonce is not None:
            claims["nonce"] = nonce
        signing_input = (
            f"{_b64(json.dumps(header).encode())}.{_b64(json.dumps(claims).encode())}"
        )
        der = self.private.sign(signing_input.encode(), ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der)
        return f"{signing_input}.{_b64(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


@pytest.fixture
def client(fake_db):
    app = FastAPI()
    app.include_router(routes_mod.browser_router)
    kid = SimpleNamespace(username="kid", uuid="u-kid", is_active=True)
    manager = SimpleNamespace(
        generate_authentication_options=AsyncMock(return_value={"challenge": "c"}),
        verify_authentication=AsyncMock(return_value=(True, kid)),
    )
    revoke_certs = AsyncMock(return_value=0)
    with (
        patch.object(routes_mod, "is_admin_configured", AsyncMock(return_value=True)),
        patch.object(routes_mod, "_limited", AsyncMock(return_value=False)),
        patch.object(routes_mod, "_webauthn_manager", return_value=manager),
        patch("api.auth.schemas.WebAuthnAuthenticationResponse", lambda **kw: kw),
        patch.object(routes_mod.audit_logger, "log_auth_attempt", AsyncMock()),
        patch.object(routes_mod.audit_logger, "log_security_event", AsyncMock()),
        patch.object(routes_mod, "_notify_new_browser", AsyncMock()),
        patch("api.browser.certs.revoke_session_certs", revoke_certs),
    ):
        yield SimpleNamespace(
            http=TestClient(app, base_url=BASE), manager=manager, certs=revoke_certs
        )


def _complete(c, redirect: str = f"gadnet-browser://paired/{STATE}"):
    return c.http.post(
        "/browser/pair/complete",
        json={
            "credential": {"id": "x"},
            "redirect_uri": redirect,
            "code_challenge": CHALLENGE,
            "device_label": "Totally Legit Phone",
        },
    )


def test_sign_in_names_the_account_and_mints_nothing(client, fake_db):
    done = _complete(client)
    assert done.status_code == 200, done.text
    body = done.json()
    assert "redirect" not in body
    assert body["confirm"]["username"] == "kid"
    assert body["confirm"]["purpose"] == "pair"
    assert len(body["confirm"]["approval"]) >= 43
    assert not [k for k in fake_db.kv if k.startswith("browser:pair_code:")]
    approvals = {
        k: v for k, v in fake_db.kv.items() if k.startswith("browser:pair_approval:")
    }
    assert len(approvals) == 1
    key, record = next(iter(approvals.items()))
    assert body["confirm"]["approval"] not in key
    cookie = done.cookies.get(CEREMONY_COOKIE_NAME)
    assert cookie and cookie not in json.dumps(record)
    assert fake_db.ttl[key] == 120


@pytest.mark.parametrize(
    "callback",
    [f"gadnet-browser://paired/{STATE}", f"pl.gadnet.browser:/paired/{STATE}"],
)
def test_approve_mints_the_code_for_exactly_the_stored_redirect(
    client, fake_db, callback
):
    done = _complete(client, callback)
    approved = approve(client.http, done)
    assert approved.status_code == 200, approved.text
    redirect = approved.json()["redirect"]
    prefix = f"{callback}?code="
    assert redirect.startswith(prefix)
    code = redirect[len(prefix) :]
    stored = [v for k, v in fake_db.kv.items() if k.startswith("browser:pair_code:")]
    assert stored and stored[0]["redirect_uri"] == callback
    assert store._sha256_hex(code) in "".join(fake_db.kv)
    again = approve(client.http, done)
    assert again.status_code == 400 and again.json()["error"] == "approval_invalid"


def test_approve_needs_the_browser_that_signed_in(client, fake_db):
    done = _complete(client)
    approval = done.json()["confirm"]["approval"]
    client.http.cookies.clear()
    no_cookie = client.http.post("/browser/pair/approve", json={"approval": approval})
    assert no_cookie.status_code == 400
    other = client.http.post(
        "/browser/pair/approve",
        json={"approval": approval},
        headers={"Cookie": f"{CEREMONY_COOKIE_NAME}=someone-elses-cookie"},
    )
    assert other.status_code == 400
    assert not [k for k in fake_db.kv if k.startswith("browser:pair_code:")]
    assert approve(client.http, done).status_code == 200


def test_cancel_drops_the_approval(client, fake_db):
    done = _complete(client)
    cookie = done.cookies.get(CEREMONY_COOKIE_NAME)
    cancelled = client.http.post(
        "/browser/pair/cancel",
        json={"approval": done.json()["confirm"]["approval"]},
        headers={"Cookie": f"{CEREMONY_COOKIE_NAME}={cookie}"},
    )
    assert cancelled.status_code == 200 and cancelled.json()["cancelled"] is True
    assert approve(client.http, done).status_code == 400
    assert not [k for k in fake_db.kv if k.startswith("browser:pair_")]


def test_unlock_purpose_is_named(client):
    done = _complete(client, "gadnet-browser://unlocked")
    assert done.json()["confirm"]["purpose"] == "unlock"


def test_failed_assertion_parks_nothing(client, fake_db):
    client.manager.verify_authentication.return_value = (False, None)
    r = _complete(client)
    assert r.status_code == 401
    assert not [k for k in fake_db.kv if k.startswith("browser:pair_approval:")]
    assert CEREMONY_COOKIE_NAME not in r.cookies


def test_redeem_pushes_a_new_browser_notice_to_admins_and_the_person(fake_db):
    queued: list[dict] = []
    subs = {
        "push_subscription:u-boss:1": {"user_uuid": "u-boss"},
        "push_subscription:u-kid:1": {"user_uuid": "u-kid"},
        "push_subscription:guest:x:1": {"user_uuid": "guest:x"},
        "users:u-boss": {"uuid": "u-boss", "roles": ["admin"], "is_active": True},
        "users:u-kid": {"uuid": "u-kid", "roles": ["user"], "is_active": True},
    }

    class PushDb:
        async def scan(self, cursor=0, match=None, count=100):
            prefix = (match or "").rstrip("*")
            return 0, [k for k in subs if k.startswith(prefix)]

        async def mget(self, keys):
            return [subs[k] for k in keys]

        async def rpush(self, key, job):
            queued.append(job)

        async def get_user_by_username(self, username):
            return {"username": "kid", "roles": ["user"]}

    with patch("api.core.database.db", PushDb()):
        asyncio.run(
            routes_mod._notify_new_browser({"username": "kid", "user_uuid": "u-kid"})
        )
    assert len(queued) == 2
    to_admins, to_person = queued
    assert to_admins["target_keys"] == ["push_subscription:u-boss:1"]
    assert to_admins["url"] == "/admin/users"
    assert to_person["target_keys"] == ["push_subscription:u-kid:1"]
    assert to_person["url"] == "/member/"
    assert "kid" in to_person["body"]


def test_a_failing_notification_never_fails_the_pairing():
    with patch("api.core.database.db", SimpleNamespace()):
        asyncio.run(routes_mod._notify_new_browser({"username": "kid"}))


@pytest.mark.parametrize(
    "uri,ok",
    [
        ("gadnet-browser://paired", True),
        ("gadnet-browser://unlocked", True),
        (f"gadnet-browser://paired/{STATE}", True),
        ("gadnet-browser://paired/short", False),
        ("gadnet-browser://elsewhere", False),
        (f"gadnet-browser://paired/{STATE}?code=x", False),
        (f"gadnet-browser://paired/{STATE}/more", False),
        ("gadnet-browser://me@paired", False),
    ],
)
def test_redirect_uri_rules(uri, ok):
    assert store.validate_redirect_uri(uri) is ok


def _pair(key: Key, username: str = "kid") -> dict:
    return asyncio.run(
        store.create_session(
            username=username,
            user_uuid=f"u-{username}",
            app_public_key_jwk=key.jwk,
            device_label="pc",
            ip=None,
        )
    )


def _nonce(c, key: Key) -> str:
    first = c.http.post(
        "/browser/rekey", json={}, headers={"DPoP": key.proof(REKEY_URL)}
    )
    assert first.status_code == 401 and first.json()["error"] == "use_dpop_nonce"
    return first.headers["DPoP-Nonce"]


def _rekey(c, old: Key, new: Key, nonce: str, **overrides):
    body = {
        "new_public_key_jwk": new.jwk,
        "new_key_proof": new.proof(REKEY_URL, nonce=nonce, old_jkt=old.thumbprint),
        "key_protection": "tpm",
    }
    body.update(overrides)
    return c.http.post(
        "/browser/rekey",
        json=body,
        headers={"DPoP": old.proof(REKEY_URL, nonce=nonce)},
    )


def test_rekey_moves_the_session_to_the_new_key(client, fake_db):
    old, new = Key(), Key()
    session = _pair(old)
    nonce = _nonce(client, old)
    r = _rekey(client, old, new, nonce)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["success"] and body["token_type"] == "Bearer"
    assert body["expires_in"] == 900 and body["policy_poll_seconds"] == 300
    assert r.headers["DPoP-Nonce"] and r.headers["DPoP-Nonce"] != nonce
    sid = session["session_id"]

    record = fake_db.kv[f"browser:session:{sid}"]
    assert record["key_thumbprint"] == new.thumbprint
    assert record["app_public_key_jwk"] == new.jwk
    assert record["key_protection"] == "tpm"
    assert fake_db.kv[f"browser:session_by_thumbprint:{new.thumbprint}"] == sid
    assert f"browser:session_by_thumbprint:{old.thumbprint}" not in fake_db.kv
    client.certs.assert_awaited_once()
    assert (
        asyncio.run(store.verify_tunnel_token(body["token"], "10.0.0.9"))["session_id"]
        == sid
    )
    listed = asyncio.run(store.list_sessions("kid"))
    assert listed[0]["key_protection"] == "tpm"

    stale = client.http.post(
        "/browser/token",
        headers={"DPoP": old.proof(TOKEN_URL, nonce=r.headers["DPoP-Nonce"])},
    )
    assert stale.status_code == 401 and stale.json()["error"] == "unknown_key"
    fresh = client.http.post(
        "/browser/token",
        headers={"DPoP": new.proof(TOKEN_URL, nonce=r.headers["DPoP-Nonce"])},
    )
    assert fresh.status_code == 200, fresh.text


def test_rekey_reports_storage_failure_and_keeps_old_key(client, fake_db, monkeypatch):
    old, new = Key(), Key()
    session = _pair(old)
    session_id = session["session_id"]
    nonce = _nonce(client, old)
    write = fake_db.set

    async def reject_session_write(key, value, expire=None):
        if key == f"browser:session:{session_id}":
            return False
        return await write(key, value, expire=expire)

    monkeypatch.setattr(fake_db, "set", reject_session_write)
    reply = _rekey(client, old, new, nonce)
    assert reply.status_code == 503 and reply.json()["error"] == "rekey_unavailable"
    assert (
        fake_db.kv[f"browser:session:{session_id}"]["key_thumbprint"] == old.thumbprint
    )
    assert fake_db.kv[f"browser:session_by_thumbprint:{old.thumbprint}"] == session_id
    assert f"browser:session_by_thumbprint:{new.thumbprint}" not in fake_db.kv
    client.certs.assert_not_awaited()


def test_rekey_refuses_a_proof_by_another_key_than_the_new_one(client, fake_db):
    old, new, impostor = Key(), Key(), Key()
    _pair(old)
    nonce = _nonce(client, old)
    r = _rekey(
        client,
        old,
        new,
        nonce,
        new_key_proof=impostor.proof(REKEY_URL, nonce=nonce, old_jkt=old.thumbprint),
    )
    assert r.status_code == 400 and r.json()["error"] == "invalid_new_key_proof"
    assert fake_db.kv[f"browser:session_by_thumbprint:{old.thumbprint}"]


@pytest.mark.parametrize("bad", ["old_jkt", "nonce", "htu"])
def test_rekey_refuses_a_new_key_proof_with_wrong_claims(client, fake_db, bad):
    old, new = Key(), Key()
    _pair(old)
    nonce = _nonce(client, old)
    kwargs = {"nonce": nonce, "old_jkt": old.thumbprint}
    htu = REKEY_URL
    if bad == "old_jkt":
        kwargs["old_jkt"] = Key().thumbprint
    elif bad == "nonce":
        kwargs["nonce"] = "another-nonce"
    else:
        htu = f"{BASE}/browser/token"
    r = _rekey(client, old, new, nonce, new_key_proof=new.proof(htu, **kwargs))
    assert r.status_code == 400 and r.json()["error"] == "invalid_new_key_proof"
    assert (
        fake_db.kv[f"browser:session:{_only_session(fake_db)}"]["key_thumbprint"]
        == old.thumbprint
    )


def _only_session(fake_db) -> str:
    ids = [k.split(":", 2)[2] for k in fake_db.kv if k.startswith("browser:session:")]
    assert len(ids) == 1
    return ids[0]


def test_rekey_refuses_a_key_bound_elsewhere_or_the_same_key(client, fake_db):
    old, taken = Key(), Key()
    _pair(old)
    _pair(taken, "kid")
    nonce = _nonce(client, old)
    r = _rekey(client, old, taken, nonce)
    assert r.status_code == 400 and r.json()["error"] == "key_in_use"

    nonce = _nonce(client, old)
    same = _rekey(client, old, old, nonce)
    assert same.status_code == 400 and same.json()["error"] == "key_in_use"


def test_rekey_refuses_an_unknown_key_protection_and_a_bad_jwk(client, fake_db):
    old, new = Key(), Key()
    _pair(old)
    nonce = _nonce(client, old)
    r = _rekey(client, old, new, nonce, key_protection="hsm")
    assert r.status_code == 400 and r.json()["error"] == "bad_request"
    nonce = _nonce(client, old)
    r = _rekey(client, old, new, nonce, new_public_key_jwk={**new.jwk, "d": "x"})
    assert r.status_code == 400 and r.json()["error"] == "invalid_key"


def test_rekey_needs_the_current_key_and_its_nonce(client, fake_db):
    old, new = Key(), Key()
    _pair(old)
    stranger = client.http.post(
        "/browser/rekey", json={}, headers={"DPoP": Key().proof(REKEY_URL)}
    )
    assert stranger.status_code == 401 and stranger.json()["error"] == "unknown_key"
    nonce = _nonce(client, old)
    proof = new.proof(REKEY_URL, nonce=nonce, old_jkt=old.thumbprint)
    ok = _rekey(client, old, new, nonce, new_key_proof=proof)
    assert ok.status_code == 200
    replay = _rekey(client, new, Key(), ok.headers["DPoP-Nonce"], new_key_proof=proof)
    assert replay.status_code == 400


def test_a_revocation_racing_a_rekey_wins(fake_db):
    old, new = Key(), Key()
    session = _pair(old)
    sid = session["session_id"]
    fake_db.kv[f"browser:session_revoked:{sid}"] = "1"
    with (
        patch("api.browser.certs.revoke_session_certs", AsyncMock(return_value=0)),
        pytest.raises(store.PairingRefused),
    ):
        asyncio.run(
            store.rekey_session(
                session_id=sid,
                old_thumbprint=old.thumbprint,
                new_public_key_jwk=new.jwk,
            )
        )
    assert f"browser:session_by_thumbprint:{new.thumbprint}" not in fake_db.kv


def test_concurrent_rotations_publish_only_one_key(fake_db):
    old = Key()
    first, second = Key(), Key()
    session = _pair(old)
    session_id = session["session_id"]

    async def rotate(new_key):
        return await store.rekey_session(
            session_id=session_id,
            old_thumbprint=old.thumbprint,
            new_public_key_jwk=new_key.jwk,
        )

    async def run():
        return await asyncio.gather(
            rotate(first), rotate(second), return_exceptions=True
        )

    with patch("api.browser.certs.revoke_session_certs", AsyncMock()):
        results = asyncio.run(run())
    (winner,) = [result for result in results if isinstance(result, dict)]
    (refusal,) = [
        result for result in results if isinstance(result, store.PairingRefused)
    ]
    assert str(refusal) == "session_revoked"
    assert fake_db.kv[f"browser:session:{session_id}"] == winner
    for key in (first, second):
        owner = fake_db.kv.get(f"browser:session_by_thumbprint:{key.thumbprint}")
        assert owner == (
            session_id if key.thumbprint == winner["key_thumbprint"] else None
        )


def test_redeem_records_key_protection(client, fake_db):
    done = _complete(client)
    code = approve(client.http, done).json()["redirect"].split("?code=", 1)[1]
    key = Key()
    url = f"{BASE}/browser/pair/redeem"
    bad = client.http.post(
        "/browser/pair/redeem",
        json={
            "code": code,
            "code_verifier": VERIFIER,
            "app_public_key_jwk": key.jwk,
            "key_protection": "magic",
        },
        headers={"DPoP": key.proof(url)},
    )
    assert bad.status_code == 400
    ok = client.http.post(
        "/browser/pair/redeem",
        json={
            "code": code,
            "code_verifier": VERIFIER,
            "app_public_key_jwk": key.jwk,
            "key_protection": "keystore",
        },
        headers={"DPoP": key.proof(url)},
    )
    assert ok.status_code == 200, ok.text
    sid = ok.json()["session_id"]
    assert fake_db.kv[f"browser:session:{sid}"]["key_protection"] == "keystore"
    routes_mod._notify_new_browser.assert_awaited_once()


def test_rekey_is_exempt_like_token_refresh():
    from api.auth.middleware import AuthenticationMiddleware
    from api.browser.listener import OPEN_PREFIXES, PAGE_POST_PREFIXES
    from api.infrastructure.middleware.csrf.exempt import is_csrf_exempt

    assert AuthenticationMiddleware()._is_exempt_path("/browser/rekey")
    assert is_csrf_exempt("/browser/rekey", "POST")
    assert "/browser/rekey".startswith(OPEN_PREFIXES)
    for path in ("/browser/pair/approve", "/browser/pair/cancel"):
        assert path.startswith(PAGE_POST_PREFIXES)


def _csrf_request(path: str, headers: dict[str, str]):
    from starlette.requests import Request

    scope = {
        "type": "http",
        "method": "POST",
        "path": path,
        "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()],
        "query_string": b"",
    }
    return Request(scope)


def test_page_posts_are_origin_gated_but_redeem_is_not():
    from api.infrastructure.middleware.csrf.middleware import CSRFProtectionMiddleware

    csrf = CSRFProtectionMiddleware(app=None)
    for path in (
        "/browser/pair/cert-pin",
        "/browser/pair/complete",
        "/browser/pair/challenge",
        "/browser/pair/approve",
        "/browser/pair/cancel",
    ):
        assert not csrf._should_exclude_path(path), path
        assert path.startswith(csrf.origin_only_prefixes), path
        cross = _csrf_request(
            path, {"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"}
        )
        assert not csrf._validate_origin_only(cross)
        assert not csrf._validate_origin_only(_csrf_request(path, {}))
    for path in ("/browser/pair/redeem", "/browser/token", "/browser/rekey"):
        assert csrf._should_exclude_path(path), path


def test_uvicorn_access_records_lose_enrolment_tokens_and_codes():
    from api.infrastructure.middleware.access_log import (
        UvicornAccessRedactionFilter,
        install_uvicorn_access_redaction,
    )

    install_uvicorn_access_redaction()
    install_uvicorn_access_redaction()
    target = logging.getLogger("uvicorn.access")
    assert sum(isinstance(f, UvicornAccessRedactionFilter) for f in target.filters) == 1

    token = "T0kenT0kenT0kenT0kenT0kenT0kenT0kenT0ken12"
    record = logging.LogRecord(
        "uvicorn.access",
        logging.INFO,
        __file__,
        1,
        '%s - "%s %s HTTP/%s" %d',
        ("10.0.0.5:5555", "GET", f"/auth/enrol/{token}?x=1", "1.1", 200),
        None,
    )
    for flt in target.filters:
        assert flt.filter(record) is True
    line = record.getMessage()
    assert token not in line
    assert "/auth/enrol/<redacted>?x=1" in line

    code = "c0dec0dec0dec0dec0dec0de"
    record = logging.LogRecord(
        "uvicorn.access",
        logging.INFO,
        __file__,
        1,
        '%s - "%s %s HTTP/%s" %d',
        ("10.0.0.5:5555", "GET", f"/browser/pair/x?state=1&code={code}", "1.1", 200),
        None,
    )
    UvicornAccessRedactionFilter().filter(record)
    assert code not in record.getMessage()
    assert "code=<redacted>" in record.getMessage()

    plain = logging.LogRecord(
        "uvicorn.access",
        logging.INFO,
        __file__,
        1,
        f"GET /auth/enrol/{token} 200",
        None,
        None,
    )
    UvicornAccessRedactionFilter().filter(plain)
    assert token not in plain.getMessage()


@pytest.fixture
def listener():
    from api.browser.listener import create_browser_api_app

    revoke = AsyncMock(return_value=0)
    with (
        patch("api.auth.endpoints._revoke_browser_sessions_on_logout", revoke),
        patch("api.auth.endpoints._extract_token_from_request", lambda _r: None),
    ):
        yield (
            TestClient(create_browser_api_app(), base_url="https://gadnet.lan:8445"),
            revoke,
        )


def test_logout_get_without_fetch_metadata_does_not_sign_out(listener):
    http, revoke = listener
    for headers in (
        {},
        {"Sec-Fetch-Site": "cross-site"},
        {"Sec-Fetch-Site": "same-site"},
    ):
        r = http.get("/auth/logout", headers=headers, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/member/"
    revoke.assert_not_awaited()


def test_logout_get_as_same_origin_or_typed_navigation_signs_out(listener):
    http, revoke = listener
    for site in ("same-origin", "none"):
        r = http.get(
            "/auth/logout", headers={"Sec-Fetch-Site": site}, follow_redirects=False
        )
        assert r.status_code == 302 and r.headers["location"] == "/auth/member-login"
    assert revoke.await_count == 2


def test_logout_post_needs_its_own_origin(listener):
    http, revoke = listener
    assert http.post("/auth/logout", follow_redirects=False).status_code == 403
    cross = http.post(
        "/auth/logout",
        headers={"Origin": "https://evil.example"},
        follow_redirects=False,
    )
    assert cross.status_code == 403
    revoke.assert_not_awaited()
    ok = http.post(
        "/auth/logout",
        headers={"Origin": "https://gadnet.lan:8445", "Sec-Fetch-Site": "same-origin"},
        follow_redirects=False,
    )
    assert ok.status_code == 302
    revoke.assert_awaited_once()


def test_pair_page_approve_is_origin_gated_on_the_listener(listener):
    http, _revoke = listener
    with patch.object(routes_mod, "is_admin_configured", AsyncMock(return_value=True)):
        r = http.post(
            "/browser/pair/approve",
            json={"approval": "x"},
            headers={"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"},
        )
    assert r.status_code == 403


def test_gateway_cached_token_stops_at_revocation(fake_db):
    from api.browser import gateway as gw

    key = Key()
    session = _pair(key)
    token, _ttl = asyncio.run(store.issue_token(session["session_id"]))
    auth = gw.Authenticator()

    async def run():
        first = await auth.from_header(f"Bearer {token}", "10.0.0.5")
        assert first is not None and first.username == "kid"
        with patch("api.browser.certs.revoke_session_certs", AsyncMock()):
            await store.revoke_session(session["session_id"], reason="test")
        return await auth.from_header(f"Bearer {token}", "10.0.0.5")

    assert asyncio.run(run()) is None
