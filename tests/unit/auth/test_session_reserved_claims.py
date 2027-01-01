import asyncio
import importlib
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from api.auth.session.manager import EnhancedSessionManager, SessionInfo, SessionStatus
from api.core.exceptions import AuthenticationError, SessionCreationError
from api.infrastructure.security.crypto_utils import CryptoUtils

module = importlib.import_module("api.auth.session.manager")

RESERVED = {
    "sub": "attacker",
    "username": "attacker",
    "roles": ["admin"],
    "type": "refresh",
    "sid": "other-session",
    "dfp": "other-device",
    "device_fingerprint": "other-device",
    "iat": 1,
    "jti": "reused",
    "exp": 9e12,
    "nbf": 1,
    "iss": "other-issuer",
    "aud": "other-audience",
}


@pytest.fixture
def harness(monkeypatch):
    manager = EnhancedSessionManager()
    now = datetime.now(UTC)
    session = SessionInfo(
        session_id="session-1",
        user_id="boss",
        device_fingerprint="fp",
        ip_address="192.168.1.50",
        user_agent="test",
        created_at=now.isoformat(),
        last_activity=now.isoformat(),
        expires_at=(now + timedelta(days=1)).isoformat(),
        status=SessionStatus.ACTIVE,
        access_token_hash="old-access",
        refresh_token_hash=CryptoUtils.hash_string("presented", "salt"),
        session_salt="salt",
    )
    values = {}

    async def write(key, value, expire=None):
        values[key] = deepcopy(value)
        return True

    store = SimpleNamespace(
        set=AsyncMock(side_effect=write),
        get=AsyncMock(side_effect=lambda key: deepcopy(values.get(key))),
        delete=AsyncMock(return_value=True),
        delete_confirmed=AsyncMock(return_value=True),
        zadd=AsyncMock(return_value=True),
        get_user_safe=AsyncMock(
            return_value={
                "username": "boss",
                "uuid": "account-uuid",
                "roles": ["user"],
                "is_active": True,
            }
        ),
    )
    real_mint = module.security_manager.create_jwt_token
    real_verify = module.security_manager.verify_jwt_token
    mint = MagicMock(side_effect=real_mint)
    security = SimpleNamespace(
        create_jwt_token=mint,
        verify_jwt_token=MagicMock(
            return_value={"type": "refresh", "sid": session.session_id}
        ),
    )
    monkeypatch.setattr(module, "db", store)
    monkeypatch.setattr(module, "security_manager", security)
    manager.active_sessions[session.session_id] = deepcopy(session)
    monkeypatch.setattr(manager, "_get_session", AsyncMock(return_value=session))
    monkeypatch.setattr(
        manager, "_find_duplicate_session", AsyncMock(return_value=None)
    )
    monkeypatch.setattr(manager, "_enforce_session_limits", AsyncMock())
    monkeypatch.setattr(manager, "_store_session", AsyncMock(return_value=True))
    monkeypatch.setattr(manager, "_record_replay_grace", AsyncMock())
    monkeypatch.setattr(
        "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
        AsyncMock(),
    )
    return SimpleNamespace(
        manager=manager, session=session, store=store, mint=mint, verify=real_verify
    )


async def issue(h, path, claims):
    if path == "create":
        return await h.manager.create_session(
            "boss",
            ["user"],
            "fp",
            "192.168.1.50",
            "test",
            extra_claims=claims,
            user_uuid="account-uuid",
        )
    if path == "rotate":
        return await h.manager.reissue_tokens_for_session(
            h.session, ["user"], claims, "account-uuid", None
        )
    h.session.extra_claims = claims
    h.manager.active_sessions[h.session.session_id].extra_claims = deepcopy(claims)
    return await h.manager.refresh_tokens("presented", "192.168.1.50", "fp")


@pytest.mark.parametrize("path", ["create", "rotate", "refresh"])
@pytest.mark.parametrize("field,value", list(RESERVED.items()))
async def test_reserved_extensions_are_rejected_before_mint_or_mutation(
    harness, path, field, value
):
    h = harness
    original = (h.session.access_token_hash, h.session.refresh_token_hash)
    with pytest.raises((AuthenticationError, SessionCreationError)):
        await issue(h, path, {field: value})
    h.mint.assert_not_called()
    h.store.set.assert_not_awaited()
    h.store.delete.assert_not_awaited()
    h.manager._store_session.assert_not_awaited()
    h.manager._record_replay_grace.assert_not_awaited()
    assert (h.session.access_token_hash, h.session.refresh_token_hash) == original


@pytest.mark.parametrize("path", ["create", "rotate", "refresh"])
@pytest.mark.parametrize("claims", [[("roles", ["admin"])], "roles", {1: "value"}])
async def test_malformed_extension_mapping_is_rejected_before_mutation(
    harness, path, claims
):
    h = harness
    with pytest.raises((AuthenticationError, SessionCreationError)):
        await issue(h, path, claims)
    h.mint.assert_not_called()
    h.store.delete.assert_not_awaited()
    h.store.set.assert_not_awaited()


@pytest.mark.parametrize("path", ["create", "rotate", "refresh"])
async def test_legitimate_authentication_extensions_are_preserved(harness, path):
    h = harness
    claims = {
        "auth_method": "webauthn",
        "2fa_verified": True,
        "session_scope": "household",
        "extension": {"items": ["one"]},
    }
    before = deepcopy(claims)
    access, refresh, *_ = await issue(h, path, claims)
    payload = h.verify(access, "fp")
    assert payload["sub"] == "account-uuid"
    assert payload["username"] == "boss"
    assert payload["roles"] == ["user"]
    assert payload["type"] == "access"
    for key, value in claims.items():
        assert payload[key] == value
    assert h.verify(refresh, "fp")["type"] == "refresh"
    assert claims == before


@pytest.mark.parametrize("path", ["create", "rotate", "refresh"])
async def test_input_changes_during_await_cannot_override_authority(harness, path):
    h = harness
    claims = {"extension": {"items": ["one"]}}

    async def mutate(*args, **kwargs):
        claims["roles"] = ["admin"]
        claims["extension"]["items"].append("late")
        return None if path == "create" else True

    if path == "create":
        h.manager._find_duplicate_session.side_effect = mutate
    else:
        h.store.delete.side_effect = mutate
    access, *_ = await issue(h, path, claims)
    payload = h.verify(access, "fp")
    assert payload["roles"] == ["user"]
    assert payload["extension"] == {"items": ["one"]}


@pytest.mark.parametrize("reason", ["absolute_timeout", "idle_timeout"])
async def test_invalid_extensions_do_not_suppress_existing_timeout_revocation(
    harness, monkeypatch, reason
):
    h = harness
    h.session.extra_claims = {"roles": ["admin"]}
    revoke = AsyncMock(wraps=h.manager._revoke_session_locked)
    monkeypatch.setattr(h.manager, "_revoke_session_locked", revoke)
    monkeypatch.setattr(
        module.security_manager, "log_security_event", AsyncMock(), raising=False
    )
    idle = None
    if reason == "absolute_timeout":
        h.session.created_at = (
            datetime.now(UTC)
            - timedelta(
                seconds=module.get_config().security.SESSION_ABSOLUTE_TIMEOUT_SECONDS
                + 60
            )
        ).isoformat()
    else:
        idle = module.get_config().security.SESSION_TIMEOUT_MINUTES * 60 + 1
    with pytest.raises(AuthenticationError, match="Session expired"):
        await asyncio.wait_for(
            h.manager.refresh_tokens(
                "presented", h.session.ip_address, "fp", idle_seconds=idle
            ),
            timeout=2,
        )
    revoke.assert_awaited_once_with(h.session.session_id, reason)
    assert h.session.session_id not in h.manager.active_sessions
    h.mint.assert_not_called()
