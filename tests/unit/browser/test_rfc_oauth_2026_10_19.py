from __future__ import annotations

import base64
import json
import secrets
import time
import uuid

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from starlette.datastructures import Headers

from api.browser import store
from api.browser.dpop import DPoPError, access_token_hash, dpop_header, verify_proof

URL = "https://gadnet.lan:8445/browser/remote/profile"
VERIFIER = secrets.token_urlsafe(48)
JWK = {
    "kty": "EC",
    "crv": "P-256",
    "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
    "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
}


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _proof(**extra_claims) -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    numbers = key.public_key().public_numbers()
    jwk = {
        "kty": "EC",
        "crv": "P-256",
        "x": _b64(numbers.x.to_bytes(32, "big")),
        "y": _b64(numbers.y.to_bytes(32, "big")),
    }
    header = {"typ": "dpop+jwt", "alg": "ES256", "jwk": jwk}
    claims = {
        "htm": "GET",
        "htu": URL,
        "iat": int(time.time()),
        "jti": uuid.uuid4().hex,
        **extra_claims,
    }
    signing_input = (
        f"{_b64(json.dumps(header).encode())}.{_b64(json.dumps(claims).encode())}"
    )
    der = key.sign(signing_input.encode(), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    return f"{signing_input}.{_b64(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


class _Req:
    def __init__(self, raw: list[tuple[bytes, bytes]]):
        self.headers = Headers(raw=raw)


def test_single_dpop_header_is_returned():
    assert dpop_header(_Req([(b"dpop", b"a.b.c")])) == "a.b.c"
    assert dpop_header(_Req([])) is None


def test_two_dpop_headers_are_refused():
    with pytest.raises(DPoPError) as exc:
        dpop_header(_Req([(b"dpop", b"a.b.c"), (b"dpop", b"d.e.f")]))
    assert exc.value.code == "multiple_headers"


def test_ath_matching_the_token_passes():
    token = "tunnel-token-value"
    proof = _proof(ath=access_token_hash(token))
    verify_proof(proof, method="GET", url=URL, access_token=token, require_ath=True)


def test_ath_for_another_token_is_refused():
    proof = _proof(ath=access_token_hash("other-token"))
    with pytest.raises(DPoPError) as exc:
        verify_proof(proof, method="GET", url=URL, access_token="tunnel-token-value")
    assert exc.value.code == "ath_mismatch"


def test_missing_ath_is_refused_for_every_protected_resource():
    proof = _proof()
    with pytest.raises(DPoPError) as exc:
        verify_proof(proof, method="GET", url=URL, access_token="tok", require_ath=True)
    assert exc.value.code == "missing_claim"


def test_ath_hash_is_rfc9449_encoding():
    assert (
        access_token_hash("Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU")
        == "fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo"
    )


@pytest.mark.asyncio
async def test_reused_pair_code_with_verifier_revokes_the_session(fake_db):
    code, _ = await store.issue_pair_code(
        username="kid",
        user_uuid="u-kid",
        code_challenge=store.pkce_challenge(VERIFIER),
        redirect_uri="gadnet-browser://paired",
        device_label="phone",
    )
    session = await store.redeem_pair_code(
        code=code, code_verifier=VERIFIER, app_public_key_jwk=JWK, ip=None
    )
    sid = session["session_id"]
    assert fake_db.kv[f"browser:session:{sid}"]["revoked"] is False

    with pytest.raises(store.PairingRefused):
        await store.redeem_pair_code(
            code=code,
            code_verifier=secrets.token_urlsafe(48),
            app_public_key_jwk=JWK,
            ip=None,
        )
    assert fake_db.kv[f"browser:session:{sid}"]["revoked"] is False

    with pytest.raises(store.PairingRefused):
        await store.redeem_pair_code(
            code=code, code_verifier=VERIFIER, app_public_key_jwk=JWK, ip=None
        )
    assert fake_db.kv[f"browser:session:{sid}"]["revoked"] is False

    with pytest.raises(store.PairingRefused):
        await store.redeem_pair_code(
            code=code,
            code_verifier=VERIFIER,
            app_public_key_jwk=_other_jwk(),
            ip=None,
        )
    record = fake_db.kv[f"browser:session:{sid}"]
    assert record["revoked"] is True
    assert record["revoked_reason"] == "pair_code_reused"


def _other_jwk() -> dict[str, str]:
    numbers = ec.generate_private_key(ec.SECP256R1()).public_key().public_numbers()
    return {
        "kty": "EC",
        "crv": "P-256",
        "x": _b64(numbers.x.to_bytes(32, "big")),
        "y": _b64(numbers.y.to_bytes(32, "big")),
    }
