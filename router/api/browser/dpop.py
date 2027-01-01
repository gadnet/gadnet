#!/usr/bin/env python3

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import time
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from .store import jwk_thumbprint


class DPoPError(ValueError):

    def __init__(self, code: str, message: str | None = None) -> None:
        super().__init__(message or code)
        self.code = code


def _b64url_decode(value: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise DPoPError("malformed")
    padding = "=" * (-len(value) % 4)
    try:
        return base64.urlsafe_b64decode(value + padding)
    except (ValueError, TypeError) as exc:
        raise DPoPError("malformed") from exc


def public_key_from_jwk(jwk: dict[str, Any]) -> ec.EllipticCurvePublicKey:
    if not isinstance(jwk, dict) or jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
        raise DPoPError("unsupported_key")
    x = int.from_bytes(_b64url_decode(str(jwk.get("x", ""))), "big")
    y = int.from_bytes(_b64url_decode(str(jwk.get("y", ""))), "big")
    try:
        return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
    except ValueError as exc:
        raise DPoPError("unsupported_key") from exc


def dpop_header(request: Any) -> str | None:
    headers = request.headers
    getlist = getattr(headers, "getlist", None)
    if getlist is not None:
        values = list(getlist("DPoP"))
    else:
        value = headers.get("DPoP")
        values = [] if value is None else [value]
    if len(values) > 1:
        raise DPoPError("multiple_headers")
    return values[0] if values else None


def access_token_hash(token: str) -> str:
    digest = hashlib.sha256(token.encode("ascii", "replace")).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def canonical_htu(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path, "", ""))


def verify_proof(
    proof: str | None,
    *,
    method: str,
    url: str,
    expected_thumbprint: str | None = None,
    skew_seconds: int = 60,
    now: float | None = None,
    access_token: str | None = None,
    require_ath: bool = True,
) -> dict[str, Any]:
    if not proof:
        raise DPoPError("missing")
    if len(proof) > 4096:
        raise DPoPError("malformed")
    parts = proof.split(".")
    if len(parts) != 3:
        raise DPoPError("malformed")
    try:
        header = json.loads(_b64url_decode(parts[0]))
        claims = json.loads(_b64url_decode(parts[1]))
    except (ValueError, TypeError) as exc:
        raise DPoPError("malformed") from exc
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise DPoPError("malformed")
    if header.get("typ") != "dpop+jwt":
        raise DPoPError("malformed")
    if header.get("alg") != "ES256":
        raise DPoPError("unsupported_alg")
    jwk = header.get("jwk")
    if not isinstance(jwk, dict) or "d" in jwk:
        raise DPoPError("unsupported_key")

    public_key = public_key_from_jwk(jwk)
    signature = _b64url_decode(parts[2])
    if len(signature) != 64:
        raise DPoPError("bad_signature")
    der = encode_dss_signature(
        int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
    )
    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
    try:
        public_key.verify(der, signing_input, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature as exc:
        raise DPoPError("bad_signature") from exc

    for claim in ("htm", "htu", "iat", "jti"):
        if claim not in claims:
            raise DPoPError("missing_claim", f"missing {claim}")
    if claims["htm"] != method:
        raise DPoPError("htm_mismatch")
    htu = claims["htu"]
    if not isinstance(htu, str):
        raise DPoPError("malformed")
    try:
        proof_uri = canonical_htu(htu)
    except ValueError as exc:
        raise DPoPError("malformed") from exc
    if proof_uri != canonical_htu(url):
        raise DPoPError("htu_mismatch")
    iat = claims["iat"]
    if isinstance(iat, bool) or not isinstance(iat, (int, float)):
        raise DPoPError("malformed")
    if not math.isfinite(iat):
        raise DPoPError("malformed")
    current = time.time() if now is None else now
    if abs(current - iat) > skew_seconds:
        raise DPoPError("stale")

    if access_token is not None:
        ath = claims.get("ath")
        if ath is None:
            if require_ath:
                raise DPoPError("missing_claim", "missing ath")
        elif not isinstance(ath, str) or not hmac.compare_digest(
            ath, access_token_hash(access_token)
        ):
            raise DPoPError("ath_mismatch")

    thumbprint = jwk_thumbprint(jwk)
    if expected_thumbprint is not None and thumbprint != expected_thumbprint:
        raise DPoPError("key_mismatch")
    return {"header": header, "claims": claims, "thumbprint": thumbprint}


__all__ = [
    "DPoPError",
    "access_token_hash",
    "canonical_htu",
    "dpop_header",
    "public_key_from_jwk",
    "verify_proof",
]
