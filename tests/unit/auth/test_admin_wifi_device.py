from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from api.auth.services import admin_wifi_device as awd


class _FakeDb:
    def __init__(self) -> None:
        self.kv: dict[str, Any] = {}
        self.sets: dict[str, set[str]] = {}

    async def get(self, key: str) -> Any:
        return self.kv.get(key)

    async def set(self, key: str, value: Any, expire: int | None = None) -> bool:
        self.kv[key] = value
        return True

    async def set_nx(self, key: str, value: Any, expire: int | None = None) -> bool:
        if key in self.kv:
            return False
        self.kv[key] = value
        return True

    async def delete(self, key: str) -> bool:
        self.kv.pop(key, None)
        self.sets.pop(key, None)
        return True

    async def sadd(self, key: str, *members: Any) -> int:
        self.sets.setdefault(key, set()).update(map(str, members))
        return len(members)

    async def srem(self, key: str, *members: Any) -> int:
        self.sets.get(key, set()).difference_update(map(str, members))
        return len(members)

    async def smembers(self, key: str) -> set[str]:
        return set(self.sets.get(key, set()))


def _pem() -> tuple[str, str]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "admin")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return (
        cert.public_bytes(serialization.Encoding.PEM).decode(),
        str(cert.serial_number),
    )


@pytest.fixture
def db(monkeypatch) -> _FakeDb:
    fake = _FakeDb()
    monkeypatch.setattr("api.core.database.db", fake)
    return fake


@pytest.fixture
def wired(monkeypatch, db):
    pem, serial = _pem()
    asyncio.run(
        awd.register_issued(
            serial,
            "admin",
            "uuid-1",
            "webauthn:abc",
            datetime.now(UTC) + timedelta(days=47),
        )
    )
    verify = AsyncMock(return_value=(True, None))
    monkeypatch.setattr("api.certificates.tls_peer.verify_peer_cert_for", verify)
    monkeypatch.setattr(awd, "_active_admin", AsyncMock(return_value=True))
    target = {
        "device_uuid": "webauthn:abc",
        "cert_serial": "webauthn:abc",
        "username": "admin",
        "client_ip": "192.168.1.233",
    }
    provisioning = AsyncMock(return_value=dict(target))
    monkeypatch.setattr(
        "api.auth.services.passkey_rebind.provisioning_for", provisioning
    )
    spawned: list[Any] = []

    def _spawn(coro, **_kw):
        spawned.append(coro)
        coro.close()

    monkeypatch.setattr(awd, "spawn_bg", _spawn)
    return {
        "pem": pem,
        "serial": serial,
        "verify": verify,
        "provisioning": provisioning,
        "spawned": spawned,
    }


def test_registered_certificate_from_isolation_schedules_the_repin(wired, db):
    assert asyncio.run(awd.recognize(wired["pem"], "192.168.1.233")) is True
    assert len(wired["spawned"]) == 1
    wired["verify"].assert_awaited_once_with(wired["pem"], wired["serial"], "admin")
    assert wired["provisioning"].await_args.args == (
        "webauthn:abc",
        "admin",
        "192.168.1.233",
    )
    assert asyncio.run(awd.recognize(wired["pem"], "192.168.1.233")) is False
    assert len(wired["spawned"]) == 1


def test_no_certificate_or_unregistered_one_recognises_nothing(wired, db):
    assert asyncio.run(awd.recognize(None, "192.168.1.233")) is False
    other_pem, _ = _pem()
    assert asyncio.run(awd.recognize(other_pem, "192.168.1.233")) is False
    assert asyncio.run(awd.recognize("not a pem", "192.168.1.233")) is False
    wired["verify"].assert_not_awaited()
    assert wired["spawned"] == []


def test_revoked_or_chain_failing_certificate_is_refused(wired):
    wired["verify"].return_value = (False, "certificate_chain_verification_failed")
    assert asyncio.run(awd.recognize(wired["pem"], "192.168.1.233")) is False
    assert wired["spawned"] == []


def test_former_admin_is_not_recognised(wired, monkeypatch):
    monkeypatch.setattr(awd, "_active_admin", AsyncMock(return_value=False))
    assert asyncio.run(awd.recognize(wired["pem"], "192.168.1.233")) is False
    assert wired["spawned"] == []


def test_phone_already_on_its_reservation_is_left_alone(wired):
    wired["provisioning"].return_value = None
    assert asyncio.run(awd.recognize(wired["pem"], "192.168.1.4")) is False
    assert wired["spawned"] == []


def test_reservation_serial_requires_the_caller_on_its_reserved_address(
    monkeypatch,
):
    from api.certificates.network import cert_ip_binding_manager as mgr

    monkeypatch.setattr(
        mgr,
        "get_identifiers_for_ip",
        AsyncMock(return_value={"certificate_serial": "webauthn:abc"}),
    )
    monkeypatch.setattr(
        mgr, "get_reserved_static_ip", AsyncMock(return_value="192.168.1.4")
    )
    assert asyncio.run(awd.reservation_serial_for("192.168.1.4")) == "webauthn:abc"
    assert asyncio.run(awd.reservation_serial_for("192.168.1.233")) is None
    monkeypatch.setattr(mgr, "get_identifiers_for_ip", AsyncMock(return_value=None))
    assert asyncio.run(awd.reservation_serial_for("192.168.1.4")) is None


def test_revoke_for_user_revokes_and_forgets_every_device(wired, db, monkeypatch):
    ca = type("CA", (), {})()
    ca.revoke_certificate = AsyncMock(return_value={"success": True})
    monkeypatch.setattr(
        "api.certificates.internal_ca.get_internal_ca_manager", lambda: ca
    )
    assert asyncio.run(awd.revoke_for_user("admin")) == 1
    assert ca.revoke_certificate.await_args.args == (int(wired["serial"]),)
    assert ca.revoke_certificate.await_args.kwargs["reason"] == "privilege_withdrawn"
    assert awd.REGISTRY_PREFIX + wired["serial"] not in db.kv
    assert asyncio.run(awd.recognize(wired["pem"], "192.168.1.233")) is False


def test_strict_revocation_failure_keeps_the_index_for_the_retry(
    wired, db, monkeypatch
):
    ca = type("CA", (), {})()
    ca.revoke_certificate = AsyncMock(return_value={"success": False, "error": "x"})
    monkeypatch.setattr(
        "api.certificates.internal_ca.get_internal_ca_manager", lambda: ca
    )
    with pytest.raises(RuntimeError):
        asyncio.run(awd.revoke_for_user("admin", strict=True))
    assert db.sets[awd.USER_INDEX_PREFIX + "admin"] == {wired["serial"]}


def test_recovery_withdraws_the_admin_devices_channel():
    from api.auth.recovery import withdrawal

    assert "admin_devices" in withdrawal._CHANNELS


def test_recognize_url_points_at_the_household_listener():
    from api.browser.listener import (
        ADMIN_DEVICE_RECOGNIZE_PATH,
        ISOLATION_APP_PREFIXES,
        OPEN_PREFIXES,
        _matches,
    )

    assert awd.recognize_url().endswith(ADMIN_DEVICE_RECOGNIZE_PATH)
    assert ":8445" in awd.recognize_origin()
    assert _matches(ADMIN_DEVICE_RECOGNIZE_PATH, ISOLATION_APP_PREFIXES)
    assert _matches(ADMIN_DEVICE_RECOGNIZE_PATH, OPEN_PREFIXES)
    assert not _matches("/admin-device/recognized", ISOLATION_APP_PREFIXES)
    assert not _matches("/admin-device", ISOLATION_APP_PREFIXES)
