from __future__ import annotations

import logging
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest


class _Db:
    def __init__(self, store=None):
        self.store = dict(store or {})

    async def get(self, key):
        return self.store.get(key)

    async def set(self, key, value, expire=None):
        self.store[key] = value
        return True

    async def set_nx(self, key, value, expire=None):
        if key in self.store:
            return False
        self.store[key] = value
        return True

    async def delete(self, key):
        self.store.pop(key, None)
        return True

    async def get_user_safe(self, ident):
        for value in self.store.values():
            if isinstance(value, dict) and ident in (
                value.get("username"),
                value.get("uuid"),
            ):
                return value
        return None


SERIAL = "402726984611272734639787274810153720499687256353"


def _request(state=None, ua="Mozilla/5.0 (Linux; Android 10; K) Chrome/152"):
    return SimpleNamespace(
        headers={"user-agent": ua},
        state=state if state is not None else SimpleNamespace(),
        client=SimpleNamespace(host="192.168.1.5"),
    )


@pytest.fixture
def middleware():
    from api.infrastructure.middleware.admin_cert import AdminCertificateMiddleware

    return AdminCertificateMiddleware.__new__(AdminCertificateMiddleware)


@pytest.mark.asyncio
async def test_not_presented_is_recorded_and_logged_once_per_hour(
    middleware, monkeypatch, caplog
):
    db = _Db()
    monkeypatch.setattr("api.core.database.db", db)
    with patch("api.certificates.mtls_mode.mtls_active", return_value=True), patch(
        "api.certificates.network.ip_binding.is_passkey_cert",
        AsyncMock(return_value=False),
    ), caplog.at_level(logging.INFO):
        await middleware._note_certificate_not_presented(
            _request(), SERIAL, "192.168.1.5"
        )
        await middleware._note_certificate_not_presented(
            _request(), SERIAL, "192.168.1.5"
        )

    assert db.store[f"cert_presented:{SERIAL}"]["presented"] is False
    assert db.store[f"cert_presented:{SERIAL}"]["ip"] == "192.168.1.5"
    infos = [r for r in caplog.records if "requires session proof" in r.getMessage()]
    assert len(infos) == 1 and infos[0].levelno == logging.INFO


@pytest.mark.asyncio
async def test_not_presented_is_silent_for_passkey_admins_and_cert_none(
    middleware, monkeypatch
):
    db = _Db()
    monkeypatch.setattr("api.core.database.db", db)
    with patch("api.certificates.mtls_mode.mtls_active", return_value=False):
        await middleware._note_certificate_not_presented(_request(), SERIAL, "1.2.3.4")
    assert db.store == {}
    with patch("api.certificates.mtls_mode.mtls_active", return_value=True), patch(
        "api.certificates.network.ip_binding.is_passkey_cert",
        AsyncMock(return_value=True),
    ):
        await middleware._note_certificate_not_presented(_request(), SERIAL, "1.2.3.4")
    assert db.store == {}


@pytest.mark.asyncio
async def test_a_presented_certificate_clears_the_state(middleware, monkeypatch):
    db = _Db({f"cert_not_presented:{SERIAL}": "ts"})
    monkeypatch.setattr("api.core.database.db", db)
    await middleware._note_certificate_presented(SERIAL, "192.168.1.5")
    assert db.store[f"cert_presented:{SERIAL}"]["presented"] is True
    assert f"cert_not_presented:{SERIAL}" not in db.store


def _user():
    return SimpleNamespace(username="admin", uuid="u1")


CERT_ADMIN = {
    "users:u1": {
        "username": "admin",
        "uuid": "u1",
        "roles": ["admin"],
        "certificate_serial": SERIAL,
    },
    f"cert_pin:{SERIAL}": {"pin_hash": "x"},
}


@pytest.mark.asyncio
async def test_wifi_apply_is_refused_for_a_binding_only_certificate_session(
    monkeypatch,
):
    from api.admin.routes import wifi

    monkeypatch.setattr(wifi, "db", _Db(CERT_ADMIN))
    monkeypatch.setattr(wifi, "get_client_ip", lambda request: "192.168.1.5")
    with patch("api.certificates.mtls_mode.mtls_active", return_value=True):
        refusal = await wifi._refuse_without_presented_certificate(
            _request(SimpleNamespace(tls_cert_verified=False)), _user()
        )
    assert refusal is not None and refusal.status_code == 409
    assert b"certificate_not_presented" in refusal.body


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("mtls", "state", "store"),
    [
        (False, SimpleNamespace(tls_cert_verified=False), CERT_ADMIN),
        (True, SimpleNamespace(tls_cert_verified=True), CERT_ADMIN),
        (True, SimpleNamespace(), CERT_ADMIN),
        (
            True,
            SimpleNamespace(tls_cert_verified=False),
            {
                "users:u1": {"username": "admin", "uuid": "u1", "roles": ["admin"]},
                "user_webauthn_creds:u1": [{"id": "cred"}],
            },
        ),
    ],
    ids=["cert_none_listener", "certificate_presented", "no_tls_step", "passkey_admin"],
)
async def test_wifi_apply_passes_everywhere_else(monkeypatch, mtls, state, store):
    from api.admin.routes import wifi

    monkeypatch.setattr(wifi, "db", _Db(store))
    with patch("api.certificates.mtls_mode.mtls_active", return_value=mtls):
        assert (
            await wifi._refuse_without_presented_certificate(_request(state), _user())
            is None
        )
