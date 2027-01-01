from __future__ import annotations

import base64
import json
import time
import uuid
from unittest.mock import AsyncMock, patch

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.browser import routes as routes_mod
from api.browser import store
from api.browser.dpop import DPoPError, canonical_htu, verify_proof

URL = "https://admin.gadnet/browser/token"


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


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

    def proof(self, *, htm="POST", htu=URL, iat=None, jti=None, nonce=None, **hdr):
        header = {"typ": "dpop+jwt", "alg": "ES256", "jwk": self.jwk, **hdr}
        claims = {
            "htm": htm,
            "htu": htu,
            "iat": int(time.time()) if iat is None else iat,
            "jti": jti or uuid.uuid4().hex,
        }
        if nonce is not None:
            claims["nonce"] = nonce
        signing_input = (
            f"{_b64(json.dumps(header).encode())}.{_b64(json.dumps(claims).encode())}"
        )
        der = self.private.sign(signing_input.encode(), ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der)
        return f"{signing_input}.{_b64(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


def test_valid_proof_verifies_and_yields_the_thumbprint():
    key = Key()
    out = verify_proof(key.proof(), method="POST", url=URL)
    assert out["thumbprint"] == store.jwk_thumbprint(key.jwk)
    assert out["claims"]["htm"] == "POST"


def test_thumbprint_matches_rfc7638_vector():
    jwk = {
        "kty": "EC",
        "crv": "P-256",
        "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
        "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
    }
    canonical = json.dumps(
        {"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"], "y": jwk["y"]},
        separators=(",", ":"),
        sort_keys=True,
    ).encode()
    import hashlib

    assert store.jwk_thumbprint(jwk) == _b64(hashlib.sha256(canonical).digest())


@pytest.mark.parametrize(
    "mutate,code",
    [
        (lambda k: k.proof(typ="jwt"), "malformed"),
        (lambda k: k.proof(alg="HS256"), "unsupported_alg"),
        (lambda k: k.proof(htm="GET"), "htm_mismatch"),
        (lambda k: k.proof(htm="post"), "htm_mismatch"),
        (lambda k: k.proof(htu=1), "malformed"),
        (lambda k: k.proof(htu="https://["), "malformed"),
        (lambda k: k.proof(htu="https://admin.gadnet/browser/policy"), "htu_mismatch"),
        (lambda k: k.proof(iat=int(time.time()) - 600), "stale"),
        (lambda k: k.proof(iat=int(time.time()) + 600), "stale"),
        (lambda k: k.proof(iat=float("nan")), "malformed"),
        (lambda k: k.proof(iat=float("inf")), "malformed"),
        (lambda k: k.proof(iat=str(int(time.time()))), "malformed"),
        (lambda k: k.proof(iat=True), "malformed"),
        (lambda k: "not.a.jws", "malformed"),
        (lambda k: "", "missing"),
        (lambda k: None, "missing"),
    ],
)
def test_refusals_name_their_reason(mutate, code):
    with pytest.raises(DPoPError) as err:
        verify_proof(mutate(Key()), method="POST", url=URL)
    assert err.value.code == code


def test_tampered_payload_fails_the_signature():
    key = Key()
    proof = key.proof()
    h, p, s = proof.split(".")
    claims = json.loads(base64.urlsafe_b64decode(p + "=="))
    claims["htm"] = "POST"
    claims["jti"] = "forged"
    tampered = f"{h}.{_b64(json.dumps(claims).encode())}.{s}"
    with pytest.raises(DPoPError) as err:
        verify_proof(tampered, method="POST", url=URL)
    assert err.value.code == "bad_signature"


def test_another_key_is_a_key_mismatch():
    key, other = Key(), Key()
    with pytest.raises(DPoPError) as err:
        verify_proof(
            key.proof(),
            method="POST",
            url=URL,
            expected_thumbprint=store.jwk_thumbprint(other.jwk),
        )
    assert err.value.code == "key_mismatch"


def test_htu_ignores_query_and_fragment_and_case():
    assert canonical_htu("HTTPS://Admin.GADNET/browser/token?x=1#f") == (
        "https://admin.gadnet/browser/token"
    )
    key = Key()
    verify_proof(key.proof(htu=URL + "?nonce=1"), method="POST", url=URL)


def test_a_private_key_in_the_header_is_refused():
    key = Key()
    with pytest.raises(DPoPError) as err:
        verify_proof(key.proof(jwk={**key.jwk, "d": "x"}), method="POST", url=URL)
    assert err.value.code == "unsupported_key"


@pytest.fixture
def client(fake_db):
    app = FastAPI()
    app.include_router(routes_mod.browser_router)
    with (
        patch.object(routes_mod, "is_admin_configured", AsyncMock(return_value=True)),
        patch.object(routes_mod, "_limited", AsyncMock(return_value=False)),
    ):
        yield TestClient(app, base_url="https://admin.gadnet")


@pytest.mark.asyncio
async def _paired(key: Key) -> dict:
    return await store.create_session(
        username="kid",
        user_uuid="u-kid",
        app_public_key_jwk=key.jwk,
        device_label="p",
        ip=None,
    )


def test_dpop_error_includes_http_challenge():
    reply = routes_mod._json_error(
        401,
        "use_dpop_nonce",
        "Retry with the DPoP-Nonce header value.",
        **{"DPoP-Nonce": "test-nonce"},
    )
    assert reply.headers["WWW-Authenticate"] == 'DPoP error="use_dpop_nonce"'
    assert reply.headers["DPoP-Nonce"] == "test-nonce"


def test_refresh_needs_a_nonce_then_issues_a_token(client, fake_db):
    import asyncio

    key = Key()
    session = asyncio.run(_paired(key))

    first = client.post("/browser/token", headers={"DPoP": key.proof()})
    assert first.status_code == 401 and first.json()["error"] == "use_dpop_nonce"
    assert first.headers["WWW-Authenticate"] == 'DPoP error="use_dpop_nonce"'
    nonce = first.headers["DPoP-Nonce"]
    assert nonce

    second = client.post("/browser/token", headers={"DPoP": key.proof(nonce=nonce)})
    assert second.status_code == 200, second.text
    body = second.json()
    assert body["token"] and body["expires_in"] == 900
    assert second.headers["DPoP-Nonce"] != nonce
    assert asyncio.run(store.verify_tunnel_token(body["token"], "10.0.0.5"))[
        "session_id"
    ] == (session["session_id"])


def test_replayed_proof_and_unknown_key_are_refused(client, fake_db):
    import asyncio

    key = Key()
    asyncio.run(_paired(key))
    nonce = client.post("/browser/token", headers={"DPoP": key.proof()}).headers[
        "DPoP-Nonce"
    ]
    proof = key.proof(nonce=nonce)
    assert client.post("/browser/token", headers={"DPoP": proof}).status_code == 200
    replay = client.post("/browser/token", headers={"DPoP": proof})
    assert replay.status_code == 401
    assert replay.json()["error"] in {"use_dpop_nonce", "invalid_dpop_proof"}
    assert "token" not in replay.json()

    stranger = Key()
    r = client.post("/browser/token", headers={"DPoP": stranger.proof()})
    assert r.status_code == 401 and r.json()["error"] == "unknown_key"


def test_a_revoked_session_cannot_refresh(client, fake_db):
    import asyncio

    key = Key()
    session = asyncio.run(_paired(key))
    asyncio.run(store.revoke_session(session["session_id"], reason="test"))
    r = client.post("/browser/token", headers={"DPoP": key.proof()})
    assert r.status_code == 401 and r.json()["error"] == "unknown_key"
