from __future__ import annotations

import asyncio
import base64
import json
import time
import uuid
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from fastapi.testclient import TestClient
from starlette.testclient import WebSocketDenialResponse
from starlette.websockets import WebSocketDisconnect
from tests.unit.browser.conftest import FakeDb

from api.browser import remote_admission, remote_connector, remote_routes, store
from api.browser.remote_admission import AdmissionSnapshot
from api.browser.remote_config import TRANSPORT_KEY, relay_url

BASE = "https://gadnet.lan:8445"
MAC = "aa:bb:cc:dd:ee:ff"
NAS_IP = "192.168.20.10"
RESOURCE_ID = "12345678-1234-4123-8123-123456789012"


@pytest.mark.asyncio
async def test_strict_remote_withdrawal_keeps_retry_records_and_signals_stream(
    fake_db, monkeypatch
):
    session_id = "paired-session"
    token_digest = remote_routes.digest("test-token")
    grant_digest = remote_routes.digest("test-grant")
    ticket_digest = remote_routes.digest("test-ticket")
    token_index = remote_routes.SESSION_TOKENS_PREFIX + session_id
    grant_index = remote_routes.SESSION_GRANTS_PREFIX + session_id
    token_key = remote_routes.TOKEN_PREFIX + token_digest
    grant_key = remote_routes.GRANT_PREFIX + grant_digest
    pending = remote_routes.PENDING_PREFIX + session_id
    ticket = remote_routes.TICKET_PREFIX + ticket_digest
    result = remote_routes.RESULT_PREFIX + ticket_digest
    for key in (token_key, grant_key, ticket, result):
        await fake_db.set(key, {"session_id": session_id})
    await fake_db.set(pending, ticket_digest)
    await fake_db.sadd(token_index, token_digest)
    await fake_db.sadd(grant_index, grant_digest)
    stream = remote_routes._OpenStream(
        session_id, RESOURCE_ID, {}, key_thumbprint="current-key"
    )
    monkeypatch.setattr(remote_routes, "_open", {1: stream})
    monkeypatch.setattr("api.core.database.db", fake_db)
    original = fake_db.delete_confirmed

    async def reject_selected(key, *, file_first=False):
        assert stream.cancel.is_set()
        return (
            False
            if key in (token_key, result)
            else await original(key, file_first=file_first)
        )

    monkeypatch.setattr(fake_db, "delete_confirmed", reject_selected)
    with pytest.raises(RuntimeError, match="withdrawal incomplete"):
        await remote_routes.revoke_remote_for_session(session_id, strict=True)
    assert stream.reason == "revoked"
    assert await fake_db.smembers(token_index) == {token_digest}
    assert await fake_db.smembers(grant_index) == set()
    assert await fake_db.get(pending) == ticket_digest
    assert await fake_db.get(result) is not None

    monkeypatch.setattr(fake_db, "delete_confirmed", original)
    await remote_routes.revoke_remote_for_session(session_id, strict=True)
    assert await fake_db.smembers(token_index) == set()
    assert await fake_db.get(pending) is None
    assert await fake_db.get(result) is None


TRANSPORT = {
    "channel": "channel-" + "c" * 24,
    "client_secret": "s" * 43,
    "connector_secret": "k" * 43,
}


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _auth_data(flags: int) -> str:
    return _b64(b"\0" * 32 + bytes([flags]) + (1).to_bytes(4, "big"))


PASSKEY = {"id": "x", "response": {"authenticatorData": _auth_data(0x05)}}


class _Assertion:

    def __init__(self, **kw):
        self.response = kw.get("response")


class Key:
    def __init__(self):
        self.private = ec.generate_private_key(ec.SECP256R1())
        numbers = self.private.public_key().public_numbers()
        self.jwk = {
            "kty": "EC",
            "crv": "P-256",
            "x": _b64(numbers.x.to_bytes(32, "big")),
            "y": _b64(numbers.y.to_bytes(32, "big")),
        }

    def proof(self, htm, htu, nonce=None, access_token=None):
        header = {"typ": "dpop+jwt", "alg": "ES256", "jwk": self.jwk}
        claims = {
            "htm": htm,
            "htu": htu,
            "iat": int(time.time()),
            "jti": uuid.uuid4().hex,
        }
        if access_token is not None:
            from api.browser.dpop import access_token_hash

            claims["ath"] = access_token_hash(access_token)
        if nonce is not None:
            claims["nonce"] = nonce
        signing_input = (
            f"{_b64(json.dumps(header).encode())}.{_b64(json.dumps(claims).encode())}"
        )
        der = self.private.sign(signing_input.encode(), ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der)
        return f"{signing_input}.{_b64(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


class RemoteDb(FakeDb):
    async def keys(self, pattern="*"):
        prefix = pattern.rstrip("*")
        return [k for k in self.kv if k.startswith(prefix)]

    async def get_user_safe(self, username):
        return self.users.get(username)


async def test_grant_is_withdrawn_if_session_is_revoked_during_publication(
    db, monkeypatch
):
    session = await _paired(Key())
    session_id = session["session_id"]
    ticket = uuid.uuid4().hex
    ticket_digest = remote_routes.digest(ticket)
    await db.set(remote_routes.PENDING_PREFIX + session_id, ticket_digest)
    write = db.set

    async def write_then_revoke(key, value, expire=None):
        saved = await write(key, value, expire=expire)
        if key.startswith(remote_routes.GRANT_PREFIX):
            await write(f"browser:session_revoked:{session_id}", {"revoked": True})
        return saved

    monkeypatch.setattr(db, "set", write_then_revoke)
    with pytest.raises(remote_routes.HTTPException, match="wrong_app_key"):
        await remote_routes._publish_remote_grant(
            ticket, {"session_id": session_id}, session, 300
        )
    assert not any(key.startswith(remote_routes.GRANT_PREFIX) for key in db.kv)
    assert await db.get(remote_routes.RESULT_PREFIX + ticket_digest) is None
    assert not await db.smembers(remote_routes.SESSION_GRANTS_PREFIX + session_id)


async def test_remote_token_write_failure_preserves_no_token(db, monkeypatch):
    session = await _paired(Key())
    write = db.set

    async def reject_token(key, value, expire=None):
        if key.startswith(remote_routes.TOKEN_PREFIX):
            return False
        return await write(key, value, expire=expire)

    monkeypatch.setattr(db, "set", reject_token)
    with pytest.raises(remote_routes.HTTPException, match="token_unavailable"):
        await remote_routes._publish_remote_token(session)
    assert not await db.smembers(
        remote_routes.SESSION_TOKENS_PREFIX + session["session_id"]
    )


async def test_failed_replacement_ticket_leaves_previous_ticket_pending(
    db, monkeypatch
):
    session = await _paired(Key())
    ticket = await remote_routes._publish_unlock_ticket(session, RESOURCE_ID, "app")
    pending_key = remote_routes.PENDING_PREFIX + session["session_id"]
    write = db.set

    async def reject_ticket(key, value, expire=None):
        if key.startswith(remote_routes.TICKET_PREFIX):
            return False
        return await write(key, value, expire=expire)

    monkeypatch.setattr(db, "set", reject_ticket)
    with pytest.raises(remote_routes.HTTPException, match="unlock_unavailable"):
        await remote_routes._publish_unlock_ticket(session, RESOURCE_ID, "app")
    assert await db.get(pending_key) == remote_routes.digest(ticket)
    assert await db.get(remote_routes.TICKET_PREFIX + remote_routes.digest(ticket))


def _resource(enabled=True, users=("kid",)):
    return {
        "id": RESOURCE_ID,
        "label": "Family NAS",
        "device_mac": MAC,
        "service": "https",
        "port": 5001,
        "users": list(users),
        "user_uuids": {u: f"u-{u}" for u in users},
        "enabled": enabled,
        "sensitive": True,
        "expires_at": None,
        "device_binding": {
            "assignment_id": "asg-1",
            "assigned_at": "2026-10-01T10:00:00+00:00",
            "zone_id": "trusted",
        },
        "updated_at": "2026-10-01T10:00:00+00:00",
    }


def _snapshot(ip=NAS_IP, lease=NAS_IP):
    return AdmissionSnapshot(
        candidates=[
            {
                "device_mac": MAC,
                "label": "nas",
                "zone_id": "trusted",
                "assignment_id": "asg-1",
                "assigned_at": "2026-10-01T10:00:00+00:00",
                "current_ip": ip,
            }
        ],
        leases={MAC: lease},
        router_addresses={"192.168.20.1"},
    )


@pytest.fixture
def db():
    fake = RemoteDb(
        users={
            "kid": {"username": "kid", "uuid": "u-kid", "is_active": True},
            "mum": {"username": "mum", "uuid": "u-mum", "is_active": True},
        }
    )
    fake.kv["browser:remote:settings"] = {"requested_enabled": True}
    fake.kv["browser:remote:resource:" + RESOURCE_ID] = _resource()
    fake.kv[TRANSPORT_KEY] = dict(TRANSPORT)
    remote_admission.invalidate()
    with (
        patch("api.browser.store.db", fake),
        patch("api.core.database.db", fake),
        patch.object(remote_routes, "snapshot", AsyncMock(return_value=_snapshot())),
        patch(
            "api.devices.presence.presence_by_mac", AsyncMock(return_value={MAC: False})
        ),
    ):
        yield fake


@pytest.fixture
def remote_client(db):
    return TestClient(remote_connector.remote_app(), base_url=BASE)


@pytest.fixture
def lan_client(db):
    from api.browser.listener import create_browser_api_app

    app = create_browser_api_app()
    return TestClient(app, base_url=BASE, client=("10.0.0.5", 51000))


@pytest.mark.parametrize("path", ["stream", "mux"])
def test_household_listener_never_mounts_remote_streams(lan_client, path):
    with (
        patch.object(remote_routes, "identity", AsyncMock()) as identity,
        pytest.raises(WebSocketDisconnect),
        lan_client.websocket_connect("/browser/remote/" + path),
    ):
        pass
    identity.assert_not_called()


@pytest.mark.parametrize("path", ["resources", "unlock/test", "page/test"])
def test_household_listener_exposes_only_remote_bootstrap(lan_client, path):
    assert lan_client.get("/browser/remote/" + path).status_code == 404


async def _paired(key: Key, username="kid") -> dict:
    return await store.create_session(
        username=username,
        user_uuid=f"u-{username}",
        app_public_key_jwk=key.jwk,
        device_label="laptop",
        ip=None,
    )


def _remote_token(client, key):
    url = f"{BASE}/browser/token"
    first = client.post("/browser/token", headers={"DPoP": key.proof("POST", url)})
    assert first.status_code == 401 and first.json()["error"] == "use_dpop_nonce"
    nonce = first.headers["DPoP-Nonce"]
    second = client.post(
        "/browser/token", headers={"DPoP": key.proof("POST", url, nonce=nonce)}
    )
    assert second.status_code == 200, second.text
    return second.json()["token"], second.headers["DPoP-Nonce"]


def _call(client, key, token, nonce, method, path, **kw):
    headers = {
        "Authorization": "DPoP " + token,
        "DPoP": key.proof(method, BASE + path, nonce=nonce, access_token=token),
    }
    response = client.request(method, path, headers=headers, **kw)
    return response, response.headers.get("DPoP-Nonce", nonce)


@pytest.mark.parametrize(
    "scheme,hash_token", [("Bearer", "same"), ("DPoP", None), ("DPoP", "another-token")]
)
def test_resources_refuse_bearer_missing_hash_and_token_substitution(
    remote_client, db, scheme, hash_token
):
    key = Key()
    asyncio.run(_paired(key))
    token, nonce = _remote_token(remote_client, key)
    response = remote_client.get(
        "/browser/remote/resources",
        headers={
            "Authorization": scheme + " " + token,
            "DPoP": key.proof(
                "GET",
                BASE + "/browser/remote/resources",
                nonce=nonce,
                access_token=token if hash_token == "same" else hash_token,
            ),
        },
    )
    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"].startswith("DPoP")


def test_remote_app_has_no_bootstrap_and_bounds_its_requests(remote_client):
    assert remote_client.get("/browser/remote/bootstrap").status_code == 404
    big = remote_client.post(
        "/browser/token", content=b"x" * 20000, headers={"DPoP": "x"}
    )
    assert big.status_code == 413
    odd = remote_client.post(
        "/browser/token", content=b"{}", headers={"Content-Length": "abc"}
    )
    assert odd.status_code in (400, 413)
    assert remote_client.get("/browser/remote/resources").status_code == 401


def test_catalogue_unlock_passkey_grant_and_single_use_ticket(remote_client, db):
    key = Key()
    session = asyncio.run(_paired(key))
    token, nonce = _remote_token(remote_client, key)
    listing, nonce = _call(
        remote_client, key, token, nonce, "GET", "/browser/remote/resources"
    )
    assert listing.status_code == 200, listing.text
    assert listing.json()["resources"][0] == {
        "id": RESOURCE_ID,
        "label": "Family NAS",
        "service": "https",
        "port": 5001,
        "sensitive": True,
        "address": NAS_IP,
        "available": True,
        "is_online": False,
        "identity": None,
    }
    assert db.sets["browser:remote:session_tokens:" + session["session_id"]]

    unlock, nonce = _call(
        remote_client,
        key,
        token,
        nonce,
        "POST",
        f"/browser/remote/unlock/{RESOURCE_ID}",
    )
    assert unlock.status_code == 200, unlock.text
    ticket = unlock.json()["ticket"]

    page = remote_client.get(f"/browser/remote/page/{ticket}")
    assert page.status_code == 200
    assert "Family NAS" in page.text and "kid" in page.text
    assert "Potwierd" not in page.text
    assert 'data-verified="' in page.text and "viewport" in page.text
    assert "no-store" in page.headers["Cache-Control"]
    assert remote_client.get("/browser/remote/page/not-a-ticket").status_code == 404

    wrong_origin = remote_client.post(
        f"/browser/remote/page/{ticket}/challenge",
        headers={"Origin": "https://evil.example"},
    )
    assert wrong_origin.status_code == 403

    class Manager:
        async def generate_authentication_options(self, **kw):
            assert kw["ceremony_binding"] == ticket
            return {"publicKey": {"challenge": "AAAA"}}

        async def verify_authentication(self, assertion, **kw):
            assert kw["ceremony_binding"] == ticket
            return True, SimpleNamespace(uuid="u-kid")

    origin = {"Origin": BASE}
    with (
        patch("api.browser.routes._webauthn_manager", lambda: Manager()),
        patch("api.auth.schemas.WebAuthnAuthenticationResponse", _Assertion),
    ):
        challenge = remote_client.post(
            f"/browser/remote/page/{ticket}/challenge", headers=origin
        )
        assert challenge.status_code == 200
        done = remote_client.post(
            f"/browser/remote/page/{ticket}/complete", json=PASSKEY, headers=origin
        )
        assert done.status_code == 200, done.text
        again = remote_client.post(
            f"/browser/remote/page/{ticket}/complete", json=PASSKEY, headers=origin
        )
        assert again.status_code == 409

    result, nonce = _call(
        remote_client, key, token, nonce, "GET", f"/browser/remote/result/{ticket}"
    )
    assert result.status_code == 200
    grant = result.json()["grant"]
    assert result.json()["expires_in"] == 300
    grant_key = "browser:remote:grant:" + remote_routes.digest(grant)
    assert db.kv[grant_key]["address"] == NAS_IP and db.ttl[grant_key] == 300
    assert db.sets["browser:remote:session_grants:" + session["session_id"]]

    other = Key()
    asyncio.run(_paired(other, "mum"))
    other_token, other_nonce = _remote_token(remote_client, other)
    foreign, _ = _call(
        remote_client,
        other,
        other_token,
        other_nonce,
        "GET",
        f"/browser/remote/result/{ticket}",
    )
    assert foreign.status_code == 403

    assert asyncio.run(store.revoke_session(session["session_id"], reason="t"))
    assert grant_key not in db.kv
    assert "browser:remote:token:" + remote_routes.digest(token) not in db.kv
    assert "browser:remote:token:" + remote_routes.digest(other_token) in db.kv
    assert "browser:remote:session_grants:" + session["session_id"] not in db.sets
    refused, _ = _call(
        remote_client, key, token, nonce, "GET", "/browser/remote/resources"
    )
    assert refused.status_code == 401


def test_catalogue_skips_what_the_person_may_not_reach(remote_client, db):
    key = Key()
    asyncio.run(_paired(key, "mum"))
    token, nonce = _remote_token(remote_client, key)
    listing, nonce = _call(
        remote_client, key, token, nonce, "GET", "/browser/remote/resources"
    )
    assert listing.json() == {"resources": []}
    unlock, _ = _call(
        remote_client,
        key,
        token,
        nonce,
        "POST",
        f"/browser/remote/unlock/{RESOURCE_ID}",
    )
    assert unlock.status_code == 403
    assert unlock.json()["detail"] == "resource_unavailable"


def test_stream_without_a_grant_is_closed_before_any_connection(remote_client, db):
    key = Key()
    asyncio.run(_paired(key))
    token, nonce = _remote_token(remote_client, key)
    headers = {
        "Authorization": "DPoP " + token,
        "DPoP": key.proof(
            "GET", f"{BASE}/browser/remote/stream", nonce=nonce, access_token=token
        ),
        "X-GADNET-Grant": "g" * 43,
    }
    with (
        patch("asyncio.open_connection", AsyncMock()) as dial,
        pytest.raises(WebSocketDisconnect),
        remote_client.websocket_connect("/browser/remote/stream", headers=headers),
    ):
        pass
    dial.assert_not_called()
    assert remote_routes._streams == {}


def test_bootstrap_on_the_household_listener_needs_the_paired_app(lan_client, db):
    assert lan_client.get("/browser/remote/bootstrap").status_code == 401
    key = Key()
    session = asyncio.run(_paired(key))
    tunnel, _ttl = asyncio.run(store.issue_token(session["session_id"]))
    nonce = asyncio.run(store.new_nonce(session["session_id"]))
    headers = {
        "Authorization": "DPoP " + tunnel,
        "DPoP": key.proof(
            "GET", f"{BASE}/browser/remote/bootstrap", nonce=nonce, access_token=tunnel
        ),
    }
    response = lan_client.get("/browser/remote/bootstrap", headers=headers)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body == {
        "relay_url": relay_url(),
        "channel": TRANSPORT["channel"],
        "client_secret": TRANSPORT["client_secret"],
    }
    assert "connector_secret" not in response.text
    db.kv.pop(TRANSPORT_KEY)
    nonce = asyncio.run(store.new_nonce(session["session_id"]))
    headers["DPoP"] = key.proof(
        "GET", f"{BASE}/browser/remote/bootstrap", nonce=nonce, access_token=tunnel
    )
    assert (
        lan_client.get("/browser/remote/bootstrap", headers=headers).status_code == 503
    )


def test_open_stream_outlives_its_grant_but_not_a_policy_change():
    admitted = {"address": NAS_IP, "port": 5001, "revision": "r1"}
    answers = iter([dict(admitted), {**admitted, "revision": "r2"}])

    async def target(resource_id, session, audit_refusal=False):
        assert resource_id == RESOURCE_ID
        return _resource(), next(answers)

    async def run():
        stream = remote_routes._OpenStream(
            "sid-1", RESOURCE_ID, admitted, key_thumbprint="current-key"
        )
        remote_routes._open[id(stream)] = stream
        try:
            with (
                patch.object(remote_routes, "target", target),
                patch.object(remote_routes, "snapshot", AsyncMock()),
                patch.object(remote_routes, "snapshot_ttl_seconds", return_value=0),
                patch.object(
                    store,
                    "get_session",
                    AsyncMock(
                        return_value={
                            "session_id": "sid-1",
                            "key_thumbprint": "current-key",
                        }
                    ),
                ),
            ):
                task = asyncio.create_task(remote_routes._recheck_open_streams())
                await asyncio.wait_for(stream.cancel.wait(), 2)
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
        finally:
            remote_routes._open.pop(id(stream), None)
        return stream

    stream = asyncio.run(run())
    assert stream.reason == "resource_changed"


@pytest.mark.parametrize("phone_passkey_only", [False, True])
def test_a_person_with_a_private_code_gives_it_with_the_passkey(
    remote_client, db, phone_passkey_only
):
    from api.browser import profile_code

    key = Key()
    session = asyncio.run(_paired(key))
    if phone_passkey_only:
        session["profile_code_required"] = False
        asyncio.run(db.set("browser:session:" + session["session_id"], session))
    asyncio.run(profile_code.set_code(db, "kid", "24681357"))
    token, nonce = _remote_token(remote_client, key)
    unlock, nonce = _call(
        remote_client,
        key,
        token,
        nonce,
        "POST",
        f"/browser/remote/unlock/{RESOURCE_ID}",
    )
    ticket = unlock.json()["ticket"]
    page = remote_client.get(f"/browser/remote/page/{ticket}")
    assert (
        'data-required="0"' if phone_passkey_only else 'data-required="1"'
    ) in page.text

    class Manager:
        async def verify_authentication(self, assertion, **kw):
            return True, SimpleNamespace(uuid="u-kid")

    class Assertion:
        def __init__(self, **kw):
            assert "assertion" not in kw and "profile_code" not in kw
            self.response = kw.get("response")

    origin = {"Origin": BASE}
    url = f"/browser/remote/page/{ticket}/complete"
    with (
        patch("api.browser.routes._webauthn_manager", lambda: Manager()),
        patch("api.auth.schemas.WebAuthnAuthenticationResponse", Assertion),
    ):
        bare = remote_client.post(url, json=PASSKEY, headers=origin)
        if phone_passkey_only:
            assert bare.status_code == 200, bare.text
            assert any(k.startswith("browser:remote:grant:") for k in db.kv)
            return
        assert (
            bare.status_code == 403 and bare.json()["detail"] == "profile_code_required"
        )
        wrong = remote_client.post(
            url,
            json={"assertion": PASSKEY, "profile_code": "11111111"},
            headers=origin,
        )
        assert (
            wrong.status_code == 403
            and wrong.json()["detail"] == "profile_code_invalid"
        )
        assert not any(k.startswith("browser:remote:grant:") for k in db.kv)
        right = remote_client.post(
            url,
            json={"assertion": PASSKEY, "profile_code": "24681357"},
            headers=origin,
        )
        assert right.status_code == 200, right.text
    assert any(k.startswith("browser:remote:grant:") for k in db.kv)


def test_a_temporary_code_must_be_replaced_before_remote_access(remote_client, db):
    from api.browser import profile_code

    key = Key()
    asyncio.run(_paired(key))
    asyncio.run(profile_code.set_code(db, "kid", "24681357", must_change=True))
    token, nonce = _remote_token(remote_client, key)
    unlock, nonce = _call(
        remote_client,
        key,
        token,
        nonce,
        "POST",
        f"/browser/remote/unlock/{RESOURCE_ID}",
    )
    ticket = unlock.json()["ticket"]

    class Manager:
        async def verify_authentication(self, assertion, **kw):
            return True, SimpleNamespace(uuid="u-kid")

    with (
        patch("api.browser.routes._webauthn_manager", lambda: Manager()),
        patch("api.auth.schemas.WebAuthnAuthenticationResponse", _Assertion),
    ):
        refused = remote_client.post(
            f"/browser/remote/page/{ticket}/complete",
            json={"assertion": PASSKEY, "profile_code": "24681357"},
            headers={"Origin": BASE},
        )
    assert refused.status_code == 403
    assert refused.json()["detail"] == "profile_code_change_required"


def test_an_idle_stream_is_closed_and_audited():
    admitted = {"address": NAS_IP, "port": 5001, "revision": "r1"}

    async def target(resource_id, session, audit_refusal=False):
        return _resource(), dict(admitted)

    async def run():
        stream = remote_routes._OpenStream(
            "sid-1", RESOURCE_ID, admitted, key_thumbprint="current-key"
        )
        stream.last -= 10_000
        remote_routes._open[id(stream)] = stream
        try:
            with (
                patch.object(remote_routes, "target", target),
                patch.object(remote_routes, "snapshot", AsyncMock()),
                patch.object(remote_routes, "snapshot_ttl_seconds", return_value=0),
                patch.object(remote_routes, "idle_seconds", return_value=60),
                patch.object(
                    store,
                    "get_session",
                    AsyncMock(
                        return_value={
                            "session_id": "sid-1",
                            "key_thumbprint": "current-key",
                        }
                    ),
                ),
            ):
                task = asyncio.create_task(remote_routes._recheck_open_streams())
                await asyncio.wait_for(stream.cancel.wait(), 2)
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
        finally:
            remote_routes._open.pop(id(stream), None)
        return stream

    assert asyncio.run(run()).reason == "idle"
    assert "idle" in remote_routes._POLICY_CLOSE_REASONS
    assert "session_limit" in remote_routes._POLICY_CLOSE_REASONS


WS_BASE = "http://testserver"


def _native_resource():
    return _resource() | {
        "service": "http",
        "port": 8123,
        "sensitive": False,
        "native_access": True,
        "extra_ports": [5001],
        "allowed_packages": ["io.homeassistant.companion.android"],
        "device_grant_hours": 8,
    }


def _passkey_grant(client, key, token, nonce, mode="device"):

    class Manager:
        async def generate_authentication_options(self, **kw):
            return {"publicKey": {"challenge": "AAAA"}}

        async def verify_authentication(self, assertion, **kw):
            return True, SimpleNamespace(uuid="u-kid")

    unlock, nonce = _call(
        client,
        key,
        token,
        nonce,
        "POST",
        f"/browser/remote/unlock/{RESOURCE_ID}?mode={mode}",
    )
    assert unlock.status_code == 200, unlock.text
    ticket = unlock.json()["ticket"]
    with (
        patch("api.browser.routes._webauthn_manager", lambda: Manager()),
        patch("api.auth.schemas.WebAuthnAuthenticationResponse", _Assertion),
    ):
        done = client.post(
            f"/browser/remote/page/{ticket}/complete",
            json=PASSKEY,
            headers={"Origin": BASE},
        )
        assert done.status_code == 200, done.text
    result, nonce = _call(
        client, key, token, nonce, "GET", f"/browser/remote/result/{ticket}"
    )
    return result.json()["grant"], result.json()["expires_in"], nonce


class _Link:
    def __init__(self):
        self.reader = asyncio.StreamReader()
        self.written = bytearray()

    def write(self, data):
        self.written.extend(data)
        self.reader.feed_data(bytes(data))

    async def drain(self):
        return None

    def can_write_eof(self):
        return True

    def write_eof(self):
        self.reader.feed_eof()

    def close(self):
        pass


def test_device_grant_opens_only_the_multiplexed_stream(remote_client, db):
    db.kv["browser:remote:resource:" + RESOURCE_ID] = _native_resource()
    key = Key()
    asyncio.run(_paired(key))
    token, nonce = _remote_token(remote_client, key)
    listing, nonce = _call(
        remote_client, key, token, nonce, "GET", "/browser/remote/resources"
    )
    assert listing.json()["resources"][0]["native"] == {
        "ports": [5001, 8123],
        "allowed_packages": ["io.homeassistant.companion.android"],
        "grant_hours": 8,
    }
    grant, expires_in, nonce = _passkey_grant(remote_client, key, token, nonce)
    assert expires_in == 8 * 3600

    def headers(path, nonce):
        return {
            "Authorization": "DPoP " + token,
            "DPoP": key.proof("GET", WS_BASE + path, nonce=nonce, access_token=token),
            "X-GADNET-Grant": grant,
        }

    links: list[_Link] = []

    async def dial(address, port):
        assert (address, port) in {(NAS_IP, 8123), (NAS_IP, 5001)}
        links.append(_Link())
        return links[-1].reader, links[-1]

    live = TestClient(remote_connector.remote_app(), base_url=BASE)
    with live, patch("asyncio.open_connection", dial):
        with (
            pytest.raises(WebSocketDisconnect),
            live.websocket_connect(
                "/browser/remote/stream",
                headers=headers("/browser/remote/stream", nonce),
            ) as ws,
        ):
            ws.receive_bytes()
        assert links == []
        _mux_round_trip(live, headers("/browser/remote/mux", nonce))
        for _ in range(100):
            if not remote_routes._streams:
                break
            time.sleep(0.02)
    assert len(links) == 1 and bytes(links[0].written) == b"ping"
    assert remote_routes._streams == {} and remote_routes._mux_connections == 0


def _mux_round_trip(client, headers):
    import struct

    from api.browser import remote_mux

    with client.websocket_connect("/browser/remote/mux", headers=headers) as ws:
        ws.send_bytes(remote_mux.frame(remote_mux.OPEN, 1, struct.pack(">H", 8123)))
        assert ws.receive_bytes() == remote_mux.frame(
            remote_mux.OPENED, 1, struct.pack(">I", 262144)
        )
        ws.send_bytes(remote_mux.frame(remote_mux.OPEN, 2, struct.pack(">H", 22)))
        assert ws.receive_bytes() == remote_mux.frame(
            remote_mux.REFUSED, 2, b"port_not_granted"
        )
        ws.send_bytes(remote_mux.frame(remote_mux.DATA, 1, b"ping"))
        seen = {ws.receive_bytes(), ws.receive_bytes()}
        assert remote_mux.frame(remote_mux.DATA, 1, b"ping") in seen
        assert remote_mux.frame(remote_mux.WINDOW, 1, struct.pack(">I", 4)) in seen
        ws.send_bytes(b"")
        with pytest.raises(WebSocketDisconnect) as closed:
            ws.receive_bytes()
        assert (closed.value.code, closed.value.reason) == (4000, "frame_size")


def test_app_grant_never_opens_the_multiplexed_stream(remote_client, db):
    db.kv["browser:remote:resource:" + RESOURCE_ID] = _native_resource()
    key = Key()
    asyncio.run(_paired(key))
    token, nonce = _remote_token(remote_client, key)
    grant, expires_in, nonce = _passkey_grant(
        remote_client, key, token, nonce, mode="app"
    )
    assert expires_in == 30 * 60
    headers = {
        "Authorization": "DPoP " + token,
        "DPoP": key.proof(
            "GET", f"{WS_BASE}/browser/remote/mux", nonce=nonce, access_token=token
        ),
        "X-GADNET-Grant": grant,
    }
    with (
        patch("asyncio.open_connection", AsyncMock()) as dial,
        pytest.raises(WebSocketDisconnect),
        remote_client.websocket_connect("/browser/remote/mux", headers=headers) as ws,
    ):
        ws.receive_bytes()
    dial.assert_not_called()


def test_device_unlock_needs_native_access(remote_client, db):
    key = Key()
    asyncio.run(_paired(key))
    token, nonce = _remote_token(remote_client, key)
    refused, nonce = _call(
        remote_client,
        key,
        token,
        nonce,
        "POST",
        f"/browser/remote/unlock/{RESOURCE_ID}?mode=device",
    )
    assert refused.status_code == 403
    assert refused.json()["detail"] == "native_access_disabled"
    odd, _ = _call(
        remote_client,
        key,
        token,
        nonce,
        "POST",
        f"/browser/remote/unlock/{RESOURCE_ID}?mode=root",
    )
    assert odd.status_code == 422


def _ws_headers(key, token, nonce, path, grant=None):
    headers = {
        "Authorization": "DPoP " + token,
        "DPoP": key.proof("GET", WS_BASE + path, nonce=nonce, access_token=token),
    }
    if grant is not None:
        headers["X-GADNET-Grant"] = grant
    return headers


def _denied(client, path, headers):
    with (
        pytest.raises(WebSocketDenialResponse) as denied,
        client.websocket_connect(path, headers=headers),
    ):
        pass
    return denied.value


def test_a_refused_stream_answers_status_code_and_fresh_nonce(remote_client, db):
    key = Key()
    asyncio.run(_paired(key))
    token, nonce = _remote_token(remote_client, key)
    path = "/browser/remote/stream"
    stale = _denied(remote_client, path, _ws_headers(key, token, "stale", path, "g"))
    assert stale.status_code == 401
    assert stale.json() == {"error": "use_dpop_nonce"}
    fresh = stale.headers["DPoP-Nonce"]
    expired = _denied(remote_client, path, _ws_headers(key, token, fresh, path, "g"))
    assert (expired.status_code, expired.json()) == (403, {"error": "grant_expired"})
    assert "no-store" in expired.headers["Cache-Control"]
    mux = "/browser/remote/mux"
    nonce_less = _denied(remote_client, mux, _ws_headers(key, token, None, mux, "g"))
    assert nonce_less.json() == {"error": "use_dpop_nonce"}
    assert nonce_less.headers["DPoP-Nonce"]


def test_stream_limits_count_mux_connections_and_answer_429(remote_client, db):
    key = Key()
    asyncio.run(_paired(key))
    token, nonce = _remote_token(remote_client, key)
    grant, _, nonce = _passkey_grant(remote_client, key, token, nonce, mode="app")
    path = "/browser/remote/stream"
    remote_routes._mux_connections = 64
    try:
        with patch("asyncio.open_connection", AsyncMock()) as dial:
            busy = _denied(
                remote_client, path, _ws_headers(key, token, nonce, path, grant)
            )
        dial.assert_not_called()
    finally:
        remote_routes._mux_connections = 0
    assert (busy.status_code, busy.json()) == (429, {"error": "too_many_streams"})
    assert remote_routes._streams == {}


def test_an_unreachable_device_is_502(remote_client, db):
    key = Key()
    asyncio.run(_paired(key))
    token, nonce = _remote_token(remote_client, key)
    grant, _, nonce = _passkey_grant(remote_client, key, token, nonce, mode="app")
    path = "/browser/remote/stream"
    refused = AsyncMock(side_effect=ConnectionRefusedError)
    with patch("asyncio.open_connection", refused):
        down = _denied(remote_client, path, _ws_headers(key, token, nonce, path, grant))
    assert (down.status_code, down.json()) == (502, {"error": "device_unreachable"})
    assert remote_routes._streams == {}


def test_stream_close_codes_tell_an_ordinary_end_from_a_decision(db):
    key = Key()
    asyncio.run(_paired(key))
    path = "/browser/remote/stream"

    async def quiet_device(address, port):
        reader = asyncio.StreamReader()
        reader.feed_eof()
        return reader, _Link()

    async def busy_device(address, port):
        link = _Link()
        return link.reader, link

    live = TestClient(remote_connector.remote_app(), base_url=BASE)
    with live:
        token, nonce = _remote_token(live, key)
        grant, _, nonce = _passkey_grant(live, key, token, nonce, mode="app")
        with patch("asyncio.open_connection", quiet_device):
            with live.websocket_connect(
                path, headers=_ws_headers(key, token, nonce, path, grant)
            ) as ws:
                with pytest.raises(WebSocketDisconnect) as ended:
                    ws.receive_bytes()
            assert (ended.value.code, ended.value.reason) == (1000, "closed")
        with patch("asyncio.open_connection", busy_device):
            with (
                patch.object(
                    remote_routes, "sensitive_session_seconds", return_value=0
                ),
                live.websocket_connect(
                    path, headers=_ws_headers(key, token, nonce, path, grant)
                ) as ws,
            ):
                with pytest.raises(WebSocketDisconnect) as capped:
                    ws.receive_bytes()
            assert (capped.value.code, capped.value.reason) == (4000, "session_limit")
        for _ in range(100):
            if not remote_routes._streams:
                break
            time.sleep(0.02)
    assert remote_routes._streams == {}


def test_without_the_denial_extension_the_refusal_is_a_1008_close():
    class Ws:
        closed = None

        async def send_denial_response(self, response):
            raise RuntimeError("no websocket.http.response")

        async def close(self, code=1000, reason=None):
            Ws.closed = code

    exc = remote_routes.HTTPException(429, "too_many_streams")
    code = asyncio.run(remote_routes._refuse_before_accept(Ws(), exc))
    assert code == "too_many_streams" and Ws.closed == 1008


def test_close_reasons_are_short_ascii_codes():
    class Ws:
        async def close(self, code=1000, reason=None):
            self.result = (code, reason)

    for reason, expected in (
        ("closed", (1000, "closed")),
        ("revoked", (4000, "revoked")),
        ("KeyError", (4000, "internal_error")),
        ("x" * 200, (4000, "internal_error")),
    ):
        ws = Ws()
        asyncio.run(remote_routes._close_accepted(ws, reason))
        assert ws.result == expected
    assert remote_routes._reason(WebSocketDisconnect(1001)) == "closed"
    assert remote_routes._reason(ConnectionResetError()) == "closed"


def test_a_remote_grant_requires_user_verification(remote_client, db):
    key = Key()
    asyncio.run(_paired(key))
    token, nonce = _remote_token(remote_client, key)
    unlock, nonce = _call(
        remote_client,
        key,
        token,
        nonce,
        "POST",
        f"/browser/remote/unlock/{RESOURCE_ID}",
    )
    ticket = unlock.json()["ticket"]

    class Manager:
        async def verify_authentication(self, assertion, **kw):
            return True, SimpleNamespace(uuid="u-kid")

    no_uv = {"id": "x", "response": {"authenticatorData": _auth_data(0x01)}}
    url = f"/browser/remote/page/{ticket}/complete"
    origin = {"Origin": BASE}
    with (
        patch("api.browser.routes._webauthn_manager", lambda: Manager()),
        patch("api.auth.schemas.WebAuthnAuthenticationResponse", _Assertion),
    ):
        refused = remote_client.post(url, json=no_uv, headers=origin)
        assert refused.status_code == 401
        assert refused.json()["detail"] == "user_verification_required"
        missing = remote_client.post(
            url, json={"id": "x", "response": {}}, headers=origin
        )
        assert missing.status_code == 401
        assert not any(k.startswith("browser:remote:grant:") for k in db.kv)
        done = remote_client.post(url, json=PASSKEY, headers=origin)
        assert done.status_code == 200, done.text
    assert any(k.startswith("browser:remote:grant:") for k in db.kv)


def _run_ticks(streams, target, snapshot, ticks, failure_ticks=2):

    async def run():
        for s in streams:
            remote_routes._open[id(s)] = s
        sleeps = 0

        async def sleep(_seconds):
            nonlocal sleeps
            sleeps += 1
            if sleeps > ticks:
                raise asyncio.CancelledError

        try:
            with (
                patch.object(remote_routes, "target", target),
                patch.object(remote_routes, "snapshot", snapshot),
                patch.object(remote_routes.asyncio, "sleep", sleep),
                patch.object(
                    remote_routes, "recheck_failure_ticks", return_value=failure_ticks
                ),
                patch.object(
                    store,
                    "get_session",
                    AsyncMock(
                        side_effect=lambda sid, **_: {
                            "session_id": sid,
                            "key_thumbprint": "current-key",
                        }
                    ),
                ),
            ):
                try:
                    await remote_routes._recheck_open_streams()
                except asyncio.CancelledError:
                    pass
        finally:
            for s in streams:
                remote_routes._open.pop(id(s), None)

    asyncio.run(run())


ADMITTED = {"address": NAS_IP, "port": 5001, "revision": "r1"}


def test_one_failed_snapshot_is_tolerated_a_second_closes_every_stream():
    calls = 0

    async def target(resource_id, session, audit_refusal=False):
        return _resource(), dict(ADMITTED)

    async def flaky(fresh=False):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise ConnectionError("redis hiccup")

    stream = remote_routes._OpenStream(
        "sid-1", RESOURCE_ID, dict(ADMITTED), key_thumbprint="current-key"
    )
    _run_ticks([stream], target, flaky, ticks=3)
    assert not stream.cancel.is_set()

    async def down(fresh=False):
        raise LookupError("lease_state_unavailable")

    stream = remote_routes._OpenStream(
        "sid-1", RESOURCE_ID, dict(ADMITTED), key_thumbprint="current-key"
    )
    _run_ticks([stream], target, down, ticks=1)
    assert not stream.cancel.is_set()
    _run_ticks([stream], target, down, ticks=2)
    assert stream.reason == "lease_state_unavailable"


def test_one_broken_stream_does_not_close_the_others():
    other_id = "87654321-4321-4321-8321-210987654321"
    calls: list[tuple[str, str]] = []

    async def target(resource_id, session, audit_refusal=False):
        calls.append((session["session_id"], resource_id))
        if resource_id == other_id:
            raise RuntimeError("bad record")
        return _resource(), dict(ADMITTED)

    good = remote_routes._OpenStream(
        "sid-1", RESOURCE_ID, dict(ADMITTED), key_thumbprint="current-key"
    )
    twin = remote_routes._OpenStream(
        "sid-1", RESOURCE_ID, dict(ADMITTED), key_thumbprint="current-key"
    )
    bad = remote_routes._OpenStream(
        "sid-2", other_id, dict(ADMITTED), key_thumbprint="current-key"
    )
    _run_ticks([good, twin, bad], target, AsyncMock(), ticks=1)
    assert not bad.cancel.is_set() and bad.failures == 1
    assert calls.count(("sid-1", RESOURCE_ID)) == 1
    _run_ticks([good, twin, bad], target, AsyncMock(), ticks=1)
    assert bad.reason == "recheck_failed"
    assert not good.cancel.is_set() and not twin.cancel.is_set()


async def test_recheck_closes_only_streams_with_a_retired_key(monkeypatch):
    retired = remote_routes._OpenStream(
        "sid-1", RESOURCE_ID, dict(ADMITTED), key_thumbprint="retired-key"
    )
    current = remote_routes._OpenStream(
        "sid-1", RESOURCE_ID, dict(ADMITTED), key_thumbprint="current-key"
    )
    monkeypatch.setattr(remote_routes, "_open", {1: retired, 2: current})
    get_session = AsyncMock(
        return_value={"session_id": "sid-1", "key_thumbprint": "current-key"}
    )
    monkeypatch.setattr(store, "get_session", get_session)
    admit = AsyncMock(return_value=(_resource(), dict(ADMITTED)))
    monkeypatch.setattr(remote_routes, "target", admit)

    await remote_routes._recheck_tick()

    assert retired.cancel.is_set() and retired.reason == "revoked"
    assert not current.cancel.is_set()
    get_session.assert_awaited_once_with("sid-1", with_seen=False)
    admit.assert_awaited_once()


async def test_rotation_signals_old_streams_after_saving_the_key(db, monkeypatch):
    key = Key()
    new_key = Key()
    session = await _paired(key)
    sid = session["session_id"]
    previous = remote_routes._OpenStream(
        sid, RESOURCE_ID, dict(ADMITTED), key_thumbprint=session["key_thumbprint"]
    )
    unrelated = remote_routes._OpenStream(
        "other", RESOURCE_ID, dict(ADMITTED), key_thumbprint=session["key_thumbprint"]
    )
    monkeypatch.setattr(remote_routes, "_open", {1: previous, 2: unrelated})
    monkeypatch.setattr("api.browser.certs.revoke_session_certs", AsyncMock())

    await store.rekey_session(
        session_id=sid,
        old_thumbprint=session["key_thumbprint"],
        new_public_key_jwk=new_key.jwk,
    )

    assert previous.cancel.is_set() and previous.reason == "revoked"
    assert not unrelated.cancel.is_set()
