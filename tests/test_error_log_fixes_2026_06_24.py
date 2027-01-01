from __future__ import annotations

import time
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.auth.services.ip_reconciler import IPReconciler
from api.auth.session.manager import (
    EnhancedSessionManager,
    SessionInfo,
    SessionStatus,
)
from api.core.exceptions import AuthenticationError

_ADMIN_MAC = "08:be:ac:11:22:33"
_STUCK_KEY = f"ip_reconciler:stuck:{_ADMIN_MAC}"


class _FakeDB:

    def __init__(self, range_start: str, range_end: str) -> None:
        self.store: dict = {}
        self._range = (range_start, range_end)

    async def keys(self, pattern, user_context=None):
        return ["cert_ip_binding:device:UUID1"]

    async def mget(self, keys):
        return [
            {
                "zone": "admin",
                "mac_address": _ADMIN_MAC,
                "certificate_serial": "CERT1",
                "username": "admin",
            }
        ]

    async def get(self, key):
        if key == "network_zone:admin":
            return {
                "dhcp_range_start": self._range[0],
                "dhcp_range_end": self._range[1],
            }
        return self.store.get(key)

    async def set(self, key, value, expire=None):
        self.store[key] = value
        return True

    async def delete(self, key):
        self.store.pop(key, None)
        return True


def _make_reconciler() -> IPReconciler:
    r = IPReconciler()
    r._phase_a_macs = set()
    return r


def _make_dhcp() -> MagicMock:
    dhcp = MagicMock()
    dhcp.generate_flat_mode_hosts = AsyncMock()
    dhcp.reload_dnsmasq = AsyncMock()
    dhcp.release_and_remove_lease = AsyncMock(return_value=True)
    dhcp.verify_admin_pin_present = AsyncMock(return_value=True)
    dhcp.ensure_admin_pin = AsyncMock(return_value=True)
    dhcp.nudge_client_redhcp = AsyncMock(return_value=True)
    return dhcp


@pytest.mark.asyncio
async def test_phase_a_does_not_force_release_before_threshold() -> None:
    reconciler = _make_reconciler()
    fake = _FakeDB("192.168.1.2", "192.168.1.10")
    dhcp = _make_dhcp()

    with (
        patch("api.auth.services.ip_reconciler.db", new=fake),
        patch.object(
            reconciler, "_get_lease_ip", new=AsyncMock(return_value="192.168.1.250")
        ),
        patch.object(
            reconciler, "_is_device_in_transition", new=AsyncMock(return_value=False)
        ),
        patch.object(reconciler, "_fix_admin_static_ip", new=AsyncMock()),
        patch.object(reconciler, "_ensure_cross_bridge_grant", new=AsyncMock()),
        patch(
            "api.core.admin_state.is_admin_configured",
            new=AsyncMock(return_value=True),
        ),
    ):
        await reconciler._reconcile_admin_devices(is_flat=True, dhcp_svc=dhcp)

    dhcp.release_and_remove_lease.assert_not_awaited()
    assert fake.store.get(_STUCK_KEY) == 1


@pytest.mark.asyncio
async def test_phase_a_force_releases_stale_lease_at_threshold() -> None:
    reconciler = _make_reconciler()
    fake = _FakeDB("192.168.1.2", "192.168.1.10")
    fake.store[_STUCK_KEY] = IPReconciler.FORCE_RELEASE_AFTER_ATTEMPTS - 1
    dhcp = _make_dhcp()

    with (
        patch("api.auth.services.ip_reconciler.db", new=fake),
        patch.object(
            reconciler, "_get_lease_ip", new=AsyncMock(return_value="192.168.1.76")
        ),
        patch.object(
            reconciler, "_is_device_in_transition", new=AsyncMock(return_value=False)
        ),
        patch.object(reconciler, "_fix_admin_static_ip", new=AsyncMock()),
        patch.object(reconciler, "_ensure_cross_bridge_grant", new=AsyncMock()),
        patch(
            "api.core.admin_state.is_admin_configured",
            new=AsyncMock(return_value=True),
        ),
    ):
        await reconciler._reconcile_admin_devices(is_flat=True, dhcp_svc=dhcp)

    dhcp.release_and_remove_lease.assert_awaited_once()
    args, kwargs = dhcp.release_and_remove_lease.call_args
    assert args[0] == _ADMIN_MAC
    assert kwargs.get("lease_ip_hint") == "192.168.1.76"
    assert _STUCK_KEY not in fake.store


@pytest.mark.asyncio
async def test_phase_a_converged_device_clears_counter() -> None:
    reconciler = _make_reconciler()
    fake = _FakeDB("192.168.1.2", "192.168.1.10")
    fake.store[_STUCK_KEY] = 5
    dhcp = _make_dhcp()

    with (
        patch("api.auth.services.ip_reconciler.db", new=fake),
        patch.object(
            reconciler, "_get_lease_ip", new=AsyncMock(return_value="192.168.1.5")
        ),
        patch.object(
            reconciler, "_is_device_in_transition", new=AsyncMock(return_value=False)
        ),
        patch.object(reconciler, "_fix_admin_static_ip", new=AsyncMock()),
        patch.object(reconciler, "_ensure_cross_bridge_grant", new=AsyncMock()),
        patch(
            "api.core.admin_state.is_admin_configured",
            new=AsyncMock(return_value=True),
        ),
    ):
        await reconciler._reconcile_admin_devices(is_flat=True, dhcp_svc=dhcp)

    dhcp.release_and_remove_lease.assert_not_awaited()
    assert _STUCK_KEY not in fake.store


def _make_session() -> SessionInfo:
    return SessionInfo(
        session_id="sess_x",
        user_id="u",
        device_fingerprint=None,
        ip_address="1.2.3.4",
        user_agent="ua",
        created_at="t",
        last_activity="t",
        expires_at="t",
        status=SessionStatus.ACTIVE,
        access_token_hash="OLD_ACCESS",
        refresh_token_hash="CURRENT_HASH_DOES_NOT_MATCH_INCOMING",
        session_salt="salt",
    )


@pytest.mark.asyncio
async def test_replay_rotated_tokens_returns_current_pair_within_fixed_grace():
    sess = _make_session()
    entry = {
        "access": "A",
        "refresh": "R",
        "sid": sess.session_id,
        "expires_at": time.time() + 10,
    }
    fake_db = MagicMock(get=AsyncMock(return_value=entry), set=AsyncMock())
    with (
        patch("api.auth.session.manager.db", fake_db),
        patch(
            "api.auth.session.manager.CryptoUtils.hash_string",
            return_value=sess.refresh_token_hash,
        ),
    ):
        assert await EnhancedSessionManager()._replay_rotated_tokens(
            "hash123", sess
        ) == ("A", "R")
    fake_db.set.assert_not_awaited()


@pytest.mark.asyncio
async def test_replay_never_extends_grace_or_serves_legacy_entries():
    fake_db = MagicMock(
        get=AsyncMock(return_value={"access": "A", "refresh": "R", "sid": "sess_x"}),
        set=AsyncMock(),
    )
    with patch("api.auth.session.manager.db", fake_db):
        assert (
            await EnhancedSessionManager()._replay_rotated_tokens(
                "hash123", _make_session()
            )
            is None
        )
    fake_db.set.assert_not_awaited()


@pytest.mark.asyncio
async def test_record_replay_grace_ttl_spans_generations() -> None:
    from api.core.config import get_config

    cfg = get_config().security
    fake_db = MagicMock(set=AsyncMock())
    with patch("api.auth.session.manager.db", new=fake_db):
        await EnhancedSessionManager()._record_replay_grace(
            "old_hash", "A", "R", "sess_x"
        )
    fake_db.set.assert_awaited_once()
    _, kwargs = fake_db.set.await_args
    expected = cfg.REFRESH_REPLAY_GRACE_SECONDS
    assert kwargs.get("expire") == expected


@pytest.mark.asyncio
async def test_replay_rotated_tokens_none_when_expired() -> None:
    fake_db = MagicMock(get=AsyncMock(return_value=None), set=AsyncMock())
    with patch("api.auth.session.manager.db", new=fake_db):
        assert (
            await EnhancedSessionManager()._replay_rotated_tokens("x", _make_session())
            is None
        )
    fake_db.set.assert_not_awaited()


@pytest.mark.asyncio
async def test_refresh_without_independent_access_proof_revokes_even_with_grace():
    mgr = EnhancedSessionManager()
    revoke_spy = AsyncMock()
    fake_db = MagicMock(
        get=AsyncMock(return_value={"access": "NEW_A", "refresh": "NEW_R"}),
        set=AsyncMock(),
    )
    with (
        patch("api.auth.session.manager.security_manager") as sm,
        patch.object(mgr, "_get_session", AsyncMock(return_value=_make_session())),
        patch.object(mgr, "_revoke_session_locked", revoke_spy),
        patch("api.auth.session.manager.db", fake_db),
    ):
        sm.verify_jwt_token.return_value = {"type": "refresh", "sid": "sess_x"}
        with pytest.raises(AuthenticationError):
            await mgr.refresh_tokens("incoming_old_token", "1.2.3.4")
    revoke_spy.assert_awaited_once_with("sess_x", "security_token_reuse")


@pytest.mark.asyncio
async def test_refresh_rejects_without_revoke_on_mismatch_outside_grace() -> None:
    mgr = EnhancedSessionManager()
    revoke_spy = AsyncMock()
    fake_db = MagicMock(get=AsyncMock(return_value=None))

    with (
        patch("api.auth.session.manager.security_manager") as sm,
        patch.object(mgr, "_get_session", new=AsyncMock(return_value=_make_session())),
        patch.object(mgr, "_revoke_session_locked", new=revoke_spy),
        patch("api.auth.session.manager.db", new=fake_db),
        pytest.raises(AuthenticationError),
    ):
        sm.verify_jwt_token.return_value = {"type": "refresh", "sid": "sess_x"}
        await mgr.refresh_tokens("incoming_old_token", "1.2.3.4")

    revoke_spy.assert_awaited_once_with("sess_x", "security_token_reuse")


class _StoreDB:

    def __init__(self) -> None:
        self.store: dict = {}

    async def get(self, key):
        return self.store.get(key)

    async def set(self, key, value, expire=None):
        self.store[key] = value
        return True

    async def delete(self, key):
        self.store.pop(key, None)

    async def get_user_safe(self, user_id):
        return {"roles": ["admin"], "uuid": "uuid-1", "username": "admin"}


def _verify_refresh_and_access(token, fp=None):
    if token == "valid_access_cookie":
        return {"type": "access", "sid": "sess_x"}
    if token == "bad_access_cookie":
        return None
    return {"type": "refresh", "sid": "sess_x"}


@pytest.mark.asyncio
async def test_rotate_tokens_in_session_records_replay_grace() -> None:
    mgr = EnhancedSessionManager()
    store = _StoreDB()
    sess = _make_session()
    mgr.active_sessions[sess.session_id] = sess
    old_hash = sess.refresh_token_hash

    with (
        patch("api.auth.session.manager.security_manager") as sm,
        patch("api.auth.session.manager.db", new=store),
    ):
        sm.create_jwt_token.side_effect = ["ACC", "REF"]
        await mgr._rotate_tokens_in_session(sess, ["admin"], None, "uuid-1", None)

    entry = store.store.get(f"refresh_replay:{old_hash}")
    assert entry is not None
    assert entry["access"] == "ACC"
    assert entry["refresh"] == "REF"
    assert entry["sid"] == "sess_x"


@pytest.mark.asyncio
async def test_dedup_grace_requires_access_proof_before_replaying():
    mgr = EnhancedSessionManager()
    sess = _make_session()
    mgr.active_sessions[sess.session_id] = sess
    store = _StoreDB()
    old_hash = sess.refresh_token_hash
    revoke_spy = AsyncMock()
    with (
        patch("api.auth.session.manager.security_manager") as sm,
        patch("api.auth.session.manager.db", store),
    ):
        sm.create_jwt_token.side_effect = ["DEDUP_ACC", "DEDUP_REF"]
        await mgr._rotate_tokens_in_session(sess, ["admin"], None, "uuid-1", None)
    with (
        patch("api.auth.session.manager.security_manager") as sm,
        patch.object(mgr, "_get_session", AsyncMock(return_value=sess)),
        patch.object(mgr, "_revoke_session_locked", revoke_spy),
        patch("api.auth.session.manager.db", store),
        patch(
            "api.auth.session.manager.CryptoUtils.hash_string",
            side_effect=lambda token, salt: (
                old_hash if token == "stale_old_token" else sess.refresh_token_hash
            ),
        ),
    ):
        sm.verify_jwt_token.side_effect = _verify_refresh_and_access
        sm.validate_jwt_token = AsyncMock(
            return_value={"sid": "sess_x", "type": "access"}
        )
        pair = await mgr.refresh_tokens(
            "stale_old_token", "1.2.3.4", access_token="valid_access_cookie"
        )
    assert pair == ("DEDUP_ACC", "DEDUP_REF")
    revoke_spy.assert_not_awaited()


@pytest.mark.asyncio
async def test_proven_desync_outside_grace_never_remints_or_revokes():
    mgr = EnhancedSessionManager()
    revoke_spy = AsyncMock()
    with (
        patch("api.auth.session.manager.security_manager") as sm,
        patch.object(mgr, "_get_session", AsyncMock(return_value=_make_session())),
        patch.object(mgr, "_revoke_session_locked", revoke_spy),
        patch("api.auth.session.manager.db", _StoreDB()),
    ):
        sm.verify_jwt_token.side_effect = _verify_refresh_and_access
        sm.validate_jwt_token = AsyncMock(
            return_value={"sid": "sess_x", "type": "access"}
        )
        with pytest.raises(AuthenticationError):
            await mgr.refresh_tokens(
                "incoming_old_token", "1.2.3.4", access_token="valid_access_cookie"
            )
        sm.create_jwt_token.assert_not_called()
    revoke_spy.assert_not_awaited()


@pytest.mark.asyncio
async def test_soft_desync_rejects_without_revoke_when_no_valid_access_token() -> None:
    mgr = EnhancedSessionManager()
    revoke_spy = AsyncMock()
    store = _StoreDB()

    with (
        patch("api.auth.session.manager.security_manager") as sm,
        patch.object(mgr, "_get_session", new=AsyncMock(return_value=_make_session())),
        patch.object(mgr, "_revoke_session_locked", new=revoke_spy),
        patch("api.auth.session.manager.db", new=store),
        pytest.raises(AuthenticationError),
    ):
        sm.verify_jwt_token.side_effect = _verify_refresh_and_access
        await mgr.refresh_tokens(
            "incoming_old_token", "1.2.3.4", access_token="bad_access_cookie"
        )

    revoke_spy.assert_awaited_once_with("sess_x", "security_token_reuse")


@pytest.mark.asyncio
async def test_soft_desync_rejects_without_revoke_on_ip_divergence() -> None:
    mgr = EnhancedSessionManager()
    revoke_spy = AsyncMock()
    store = _StoreDB()

    with (
        patch("api.auth.session.manager.security_manager") as sm,
        patch.object(mgr, "_get_session", new=AsyncMock(return_value=_make_session())),
        patch.object(mgr, "_revoke_session_locked", new=revoke_spy),
        patch("api.auth.session.manager.db", new=store),
        pytest.raises(AuthenticationError),
    ):
        sm.verify_jwt_token.side_effect = _verify_refresh_and_access
        await mgr.refresh_tokens(
            "incoming_old_token", "9.9.9.9", access_token="valid_access_cookie"
        )

    revoke_spy.assert_awaited_once_with("sess_x", "security_token_reuse")


@pytest.mark.asyncio
async def test_soft_desync_disabled_by_flag_revokes() -> None:
    from api.core.config import get_config

    mgr = EnhancedSessionManager()
    revoke_spy = AsyncMock()
    store = _StoreDB()

    with (
        patch("api.auth.session.manager.security_manager") as sm,
        patch.object(mgr, "_get_session", new=AsyncMock(return_value=_make_session())),
        patch.object(mgr, "_revoke_session_locked", new=revoke_spy),
        patch.object(get_config().security, "REFRESH_SOFT_DESYNC_RECOVERY", False),
        patch("api.auth.session.manager.db", new=store),
        pytest.raises(AuthenticationError),
    ):
        sm.verify_jwt_token.side_effect = _verify_refresh_and_access
        await mgr.refresh_tokens(
            "incoming_old_token", "1.2.3.4", access_token="valid_access_cookie"
        )

    revoke_spy.assert_awaited_once()


@pytest.mark.asyncio
async def test_error_middleware_maps_client_disconnect_to_499() -> None:
    from api.infrastructure.middleware.error import ErrorHandlingMiddleware

    mw = ErrorHandlingMiddleware()

    async def call_next(_request):
        raise RuntimeError("No response returned.")

    resp = await mw(MagicMock(), call_next)
    assert resp.status_code == 499


@pytest.mark.asyncio
async def test_error_middleware_maps_starlette_clientdisconnect_to_499() -> None:
    from starlette.requests import ClientDisconnect

    from api.infrastructure.middleware.error import ErrorHandlingMiddleware

    mw = ErrorHandlingMiddleware()

    async def call_next(_request):
        raise ClientDisconnect()

    resp = await mw(MagicMock(), call_next)
    assert resp.status_code == 499
