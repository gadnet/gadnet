from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.infrastructure.middleware.admin_cert import AdminCertificateMiddleware

def _middleware() -> AdminCertificateMiddleware:
    return AdminCertificateMiddleware(app=MagicMock())


def _request_with_jwt(token: str | None) -> MagicMock:
    req = MagicMock()
    req.cookies = {"gadnet_access_token": token} if token else {}
    req.headers = {}
    return req


@pytest.mark.asyncio
async def test_absent_jwt_returns_none() -> None:
    mw = _middleware()
    result = await mw._verify_jwt_if_present(
        _request_with_jwt(None), "SERIAL", MagicMock()
    )
    assert result is None


@pytest.mark.asyncio
async def test_expired_but_authentic_jwt_is_treated_as_absent() -> None:
    mw = _middleware()
    with (
        patch(
            "api.core.lazy.get_security_manager",
            return_value=MagicMock(verify_jwt_token=MagicMock(return_value=None)),
        ),
        patch.object(
            AdminCertificateMiddleware,
            "_jwt_is_merely_expired",
            staticmethod(lambda _t: True),
        ),
    ):
        result = await mw._verify_jwt_if_present(
            _request_with_jwt("expired.but.ours"), "SERIAL", MagicMock()
        )
    assert result is None


@pytest.mark.asyncio
async def test_tampered_jwt_returns_false_and_denies() -> None:
    mw = _middleware()
    with (
        patch(
            "api.core.lazy.get_security_manager",
            return_value=MagicMock(verify_jwt_token=MagicMock(return_value=None)),
        ),
        patch.object(
            AdminCertificateMiddleware,
            "_jwt_is_merely_expired",
            staticmethod(lambda _t: False),
        ),
    ):
        result = await mw._verify_jwt_if_present(
            _request_with_jwt("forged.token.here"), "SERIAL", MagicMock()
        )
    assert result is False


def test_jwt_is_merely_expired_rejects_garbage() -> None:
    assert AdminCertificateMiddleware._jwt_is_merely_expired("not-a-jwt") is False
    assert AdminCertificateMiddleware._jwt_is_merely_expired("") is False


_FAKE_CONFIG = SimpleNamespace(
    security=SimpleNamespace(SESSION_ABSOLUTE_TIMEOUT_SECONDS=28800)
)


def _session(created_at: datetime, *, setup: bool = False) -> SimpleNamespace:
    return SimpleNamespace(
        created_at=created_at.isoformat(),
        expires_at=(datetime.now(UTC) + timedelta(hours=12)).isoformat(),
        extra_claims={"setup_session": True} if setup else {},
    )


def _manager():
    from api.auth.session.manager import EnhancedSessionManager

    return EnhancedSessionManager.__new__(EnhancedSessionManager)


def test_absolute_ceiling_exceeded_for_an_old_session() -> None:
    mgr = _manager()
    now = datetime.now(UTC)
    stale = _session(now - timedelta(hours=20, minutes=21))
    with patch("api.auth.session.manager.get_config", return_value=_FAKE_CONFIG):
        assert mgr._exceeds_absolute_timeout(stale, now) is True


def test_absolute_ceiling_not_exceeded_for_a_young_session() -> None:
    mgr = _manager()
    now = datetime.now(UTC)
    fresh = _session(now - timedelta(hours=1))
    with patch("api.auth.session.manager.get_config", return_value=_FAKE_CONFIG):
        assert mgr._exceeds_absolute_timeout(fresh, now) is False


def test_setup_sessions_keep_their_24h_carve_out() -> None:
    mgr = _manager()
    now = datetime.now(UTC)
    wizard = _session(now - timedelta(hours=12), setup=True)
    with patch("api.auth.session.manager.get_config", return_value=_FAKE_CONFIG):
        assert mgr._exceeds_absolute_timeout(wizard, now) is False


def test_unparseable_created_at_does_not_revoke() -> None:
    mgr = _manager()
    broken = SimpleNamespace(created_at="not-a-date", expires_at="", extra_claims={})
    with patch("api.auth.session.manager.get_config", return_value=_FAKE_CONFIG):
        assert mgr._exceeds_absolute_timeout(broken, datetime.now(UTC)) is False


@pytest.mark.asyncio
async def test_sweeper_revokes_on_absolute_timeout_without_any_refresh() -> None:
    mgr = _manager()
    now = datetime.now(UTC)
    old = _session(now - timedelta(hours=20))
    mgr.active_sessions = {"sess_old": old}
    mgr.revoke_session = AsyncMock(return_value=True)

    class _NullLock:
        async def __aenter__(self):
            return None

        async def __aexit__(self, *exc):
            return False

    mgr._get_session_lock = lambda: _NullLock()

    with patch("api.auth.session.manager.get_config", return_value=_FAKE_CONFIG):
        await mgr._cleanup_expired_sessions()

    mgr.revoke_session.assert_awaited_once_with("sess_old", "absolute_timeout")


def _wifi_config():
    from api.network.wireless.wifi_config import WiFiConfig, WiFiSecurityMode

    return WiFiConfig(
        ssid="GadNet-Test",
        password="supersecret123",
        interface="wlan0",
        channel=6,
        security_mode=WiFiSecurityMode.WPA2,
        last_modified=datetime.now(UTC),
        modified_by="tester",
    )


def _hostapd(ap_isolation: bool) -> str:
    from api.network.wireless.wifi_config import WiFiConfigManager

    fake_cfg = SimpleNamespace(
        security=SimpleNamespace(WIFI_WPA3_SAE_AP_ENABLED=False),
        network=SimpleNamespace(AP_ISOLATION=ap_isolation, WIFI_DFS_AP_ENABLED=False),
    )
    with patch("api.network.wireless.wifi_config.get_config", return_value=fake_cfg):
        return WiFiConfigManager()._generate_hostapd_config(_wifi_config())


def test_hostapd_emits_ap_isolate_by_default() -> None:
    out = _hostapd(True)
    assert "ap_isolate=1" in out
    assert "bridge=br-lan" in out


def test_hostapd_ap_isolate_is_operator_tunable() -> None:
    assert "ap_isolate=0" in _hostapd(False)


@pytest.mark.asyncio
async def test_logout_helper_unbinds_the_presented_certificate() -> None:
    from api.auth.endpoints import _revoke_cert_binding_on_logout

    req = MagicMock()
    req.state = SimpleNamespace(cert_serial="ABC123DEF456")
    unbind = AsyncMock(return_value=True)

    with (
        patch(
            "api.certificates.network.ip_binding.cert_ip_binding_manager",
            SimpleNamespace(unbind=unbind),
        ),
        patch("api.auth.endpoints.security_manager", None),
        patch("api.auth.endpoints.get_client_ip", return_value="192.168.1.4"),
    ):
        result = await _revoke_cert_binding_on_logout(req, "logout")

    assert result is True
    unbind.assert_awaited_once_with("ABC123DEF456")


@pytest.mark.asyncio
async def test_logout_helper_is_a_noop_without_a_certificate() -> None:
    from api.auth.endpoints import _revoke_cert_binding_on_logout

    req = MagicMock()
    req.state = SimpleNamespace()
    req.headers = {}
    req.cookies = {}
    req.scope = {}
    unbind = AsyncMock(return_value=True)
    no_ids = AsyncMock(return_value={"device_uuid": None, "certificate_serial": None})

    with (
        patch(
            "api.certificates.network.ip_binding.cert_ip_binding_manager",
            SimpleNamespace(unbind=unbind, get_identifiers_for_ip=no_ids),
        ),
        patch("api.auth.endpoints.get_client_ip", return_value="192.168.1.4"),
    ):
        result = await _revoke_cert_binding_on_logout(req, "logout")

    assert result is False
    unbind.assert_not_awaited()


@pytest.mark.asyncio
async def test_logout_helper_never_raises() -> None:
    from api.auth.endpoints import _revoke_cert_binding_on_logout

    req = MagicMock()
    req.state = SimpleNamespace(cert_serial="ABC123DEF456")

    with patch(
        "api.certificates.network.ip_binding.cert_ip_binding_manager",
        SimpleNamespace(unbind=AsyncMock(side_effect=RuntimeError("redis down"))),
    ):
        assert await _revoke_cert_binding_on_logout(req, "logout") is False


@pytest.mark.asyncio
async def test_emergency_recovery_sweeps_every_binding() -> None:
    from api.admin.routes.recovery import _revoke_all_cert_bindings

    page1 = [
        SimpleNamespace(certificate_serial="AAA"),
        SimpleNamespace(certificate_serial="BBB"),
    ]
    page2 = [SimpleNamespace(certificate_serial="CCC")]
    pages = [(page1, 7), (page2, 0)]

    async def fake_get_all(limit=100, cursor=0):
        return pages.pop(0)

    unbind = AsyncMock(return_value=True)
    with patch(
        "api.certificates.network.ip_binding.cert_ip_binding_manager",
        SimpleNamespace(get_all_bindings=fake_get_all, unbind=unbind),
    ):
        revoked = await _revoke_all_cert_bindings()

    assert revoked == 3
    assert [c.args[0] for c in unbind.await_args_list] == ["AAA", "BBB", "CCC"]


@pytest.mark.asyncio
async def test_emergency_recovery_sweep_survives_one_bad_binding() -> None:
    from api.admin.routes.recovery import _revoke_all_cert_bindings

    bindings = [
        SimpleNamespace(certificate_serial="AAA"),
        SimpleNamespace(certificate_serial="BBB"),
    ]

    async def fake_get_all(limit=100, cursor=0):
        return (bindings, 0)

    async def flaky(serial):
        if serial == "AAA":
            raise RuntimeError("locked")
        return True

    with patch(
        "api.certificates.network.ip_binding.cert_ip_binding_manager",
        SimpleNamespace(
            get_all_bindings=fake_get_all, unbind=AsyncMock(side_effect=flaky)
        ),
    ):
        assert await _revoke_all_cert_bindings() == 1
