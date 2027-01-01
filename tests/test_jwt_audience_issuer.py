from __future__ import annotations

import datetime as _dt

import jwt as pyjwt
import pytest

from api.auth.tokens.manager import TokenManager
from api.core.config import get_config


@pytest.fixture
def manager() -> TokenManager:
    return TokenManager()


def _now_utc() -> _dt.datetime:
    return _dt.datetime.now(_dt.UTC)


def test_created_token_contains_aud_and_iss(manager) -> None:
    token = manager.create_token({"sub": "alice", "type": "access"})
    decoded = pyjwt.decode(
        token,
        get_config().security.JWT_SECRET_KEY,
        algorithms=["HS256"],
        options={"verify_aud": False, "verify_iss": False},
    )
    assert decoded["aud"] == get_config().security.JWT_AUDIENCE
    assert decoded["iss"] == get_config().security.JWT_ISSUER
    assert decoded["sub"] == "alice"


def test_verify_token_accepts_own_minted_token(manager) -> None:
    token = manager.create_token({"sub": "alice", "type": "access"})
    payload = manager.verify_token(token)
    assert payload is not None
    assert payload["sub"] == "alice"
    assert payload["aud"] == get_config().security.JWT_AUDIENCE


def test_verify_token_rejects_wrong_audience(manager) -> None:
    secret = get_config().security.JWT_SECRET_KEY
    payload = {
        "sub": "alice",
        "type": "access",
        "exp": _now_utc() + _dt.timedelta(minutes=15),
        "iat": _now_utc(),
        "aud": "some-other-service",
        "iss": get_config().security.JWT_ISSUER,
    }
    token = pyjwt.encode(payload, secret, algorithm="HS256")

    assert manager.verify_token(token) is None


def test_verify_token_rejects_wrong_issuer(manager) -> None:
    secret = get_config().security.JWT_SECRET_KEY
    payload = {
        "sub": "alice",
        "type": "access",
        "exp": _now_utc() + _dt.timedelta(minutes=15),
        "iat": _now_utc(),
        "aud": get_config().security.JWT_AUDIENCE,
        "iss": "rogue-issuer",
    }
    token = pyjwt.encode(payload, secret, algorithm="HS256")

    assert manager.verify_token(token) is None


def test_legacy_unscoped_token_rejected(manager) -> None:
    secret = get_config().security.JWT_SECRET_KEY
    payload = {
        "sub": "alice",
        "type": "access",
        "exp": _now_utc() + _dt.timedelta(minutes=15),
        "iat": _now_utc(),
    }
    legacy_token = pyjwt.encode(payload, secret, algorithm="HS256")

    assert manager.verify_token(legacy_token) is None
