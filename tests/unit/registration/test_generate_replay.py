from __future__ import annotations

import base64
import hashlib
import json
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from api.registration.certificate import core_routes
from api.registration.certificate.core_routes import (
    CertificateGenerateRequest,
    generate_client_certificate,
)

pytestmark = pytest.mark.asyncio

_SETUP_ID = "s" * 24
_TOKEN = "t" * 40
_OTHER_TOKEN = "u" * 40
_ORIGINAL_IP = "192.168.1.143"
_REPLAY_IP = "192.168.1.4"
_PIN_HASH = "ab" * 32
_PIN_SALT = "cd" * 16

_PAYLOAD = {
    "success": True,
    "message": "Certificate generated successfully",
    "certificate_pem": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----",
    "device_uuid": "55037714-0000-4000-8000-000000000000",
    "expires_at": "2027-09-21T10:25:49+00:00",
    "ca_chain_pem": "-----BEGIN CERTIFICATE-----\nMIIC\n-----END CERTIFICATE-----",
    "verification_token": "v" * 43,
    "redirect_url": "https://setup.gadnet:8443/registration/certificate/service-restarting",
}


class _FakeDB:

    def __init__(self) -> None:
        self.store: dict[str, Any] = {}
        self.writes: list[str] = []

    async def get(self, key: str) -> Any:
        return self.store.get(key)

    async def set(self, key: str, value: Any, expire: int | None = None) -> bool:
        self.store[key] = value
        self.writes.append(key)
        return True

    async def delete(self, key: str) -> bool:
        self.store.pop(key, None)
        return True

    async def get_user_safe(self, username: str) -> Any:
        return None


def _keypair() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _spki_pem(key: rsa.RSAPrivateKey) -> str:
    return (
        key.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("utf-8")
    )


def _custom_csr(
    key: rsa.RSAPrivateKey, challenge: str = "gadnet-csr-challenge-1"
) -> str:
    spki = key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    signature = key.sign(challenge.encode("utf-8"), padding.PKCS1v15(), hashes.SHA256())
    body = base64.b64encode(
        json.dumps(
            {
                "publicKey": base64.b64encode(spki).decode(),
                "subject": "admin",
                "challenge": challenge,
                "signature": base64.b64encode(signature).decode(),
            }
        ).encode()
    ).decode()
    lines = "\n".join(body[i : i + 64] for i in range(0, len(body), 64))
    return (
        "-----BEGIN CERTIFICATE REQUEST-----\n"
        + lines
        + "\n-----END CERTIFICATE REQUEST-----"
    )


def _body(key: rsa.RSAPrivateKey, token: str = _TOKEN, **overrides: Any):
    fields = {
        "setup_id": _SETUP_ID,
        "session_token": token,
        "csr_pem": _custom_csr(key),
        "cert_pin_hash": _PIN_HASH,
        "cert_pin_salt": _PIN_SALT,
        "admin_username": "admin",
    }
    fields.update(overrides)
    return CertificateGenerateRequest(**fields)


def _issued_record(key: rsa.RSAPrivateKey, token: str = _TOKEN) -> dict[str, Any]:
    return {
        "session_token_hash": hashlib.sha256(token.encode()).hexdigest(),
        "public_key_pem": _spki_pem(key),
        "username": "admin",
        "user_uuid": "112dea68-0000-4000-8000-000000000000",
        "device_uuid": _PAYLOAD["device_uuid"],
        "cert_serial": "312134746780295095634928329832356384401819221945",
        "created_ip": _ORIGINAL_IP,
        "issued_at": "2026-09-21T10:25:49+00:00",
        "payload": _PAYLOAD,
    }


def _request() -> MagicMock:
    req = MagicMock()
    req.headers.get = MagicMock(return_value="setup.gadnet:8443")
    return req


@pytest.fixture
def fake_db():
    db = _FakeDB()
    with patch.object(core_routes, "db", db):
        yield db


@pytest.fixture
def audit_events():
    events: list[dict[str, Any]] = []

    async def _record(**kwargs: Any) -> None:
        events.append(kwargs)

    with patch.object(core_routes.audit_logger, "log_security_event", _record):
        yield events


@pytest.fixture
def admin_configured():
    with patch(
        "api.network.setup_ap_manager.is_admin_configured",
        AsyncMock(return_value=True),
    ):
        yield


def _from(ip: str):
    return patch.object(core_routes, "get_client_ip", return_value=ip)


async def _call(body, ip: str = _REPLAY_IP):
    with _from(ip):
        return await generate_client_certificate(_request(), body)


def _json(resp) -> dict[str, Any]:
    return json.loads(resp.body)


async def test_retry_from_new_address_gets_the_issued_certificate(
    fake_db, audit_events, admin_configured
):
    key = _keypair()
    fake_db.store[f"cert_issued:{_SETUP_ID}"] = _issued_record(key)
    fake_db.store[f"cert_pin:{_issued_record(key)['cert_serial']}"] = {
        "pin_hash": "original",
        "pin_salt": "original",
    }

    body = _body(key, cert_pin_hash="ef" * 32, cert_pin_salt="01" * 16)
    body.csr_pem = _custom_csr(key, challenge="gadnet-csr-challenge-2")
    resp = await _call(body)

    assert resp.status_code == 200
    assert _json(resp) == _PAYLOAD, "replay must return the original bytes"

    proof = fake_db.store[f"setup_verified_key:{_REPLAY_IP}"]
    assert proof["username"] == "admin"
    assert proof["device_uuid"] == _PAYLOAD["device_uuid"]
    assert proof["auth_method"] == "certificate"

    assert fake_db.store[f"cert_pin:{_issued_record(key)['cert_serial']}"] == {
        "pin_hash": "original",
        "pin_salt": "original",
    }

    assert [e["event_type"] for e in audit_events] == ["admin_certificate_replayed"]
    assert audit_events[0]["details"]["original_ip"] == _ORIGINAL_IP
    assert audit_events[0]["details"]["replay_ip"] == _REPLAY_IP


async def test_wrong_session_token_is_refused_by_the_admin_gate(
    fake_db, audit_events, admin_configured
):
    key = _keypair()
    fake_db.store[f"cert_issued:{_SETUP_ID}"] = _issued_record(key)

    resp = await _call(_body(key, token=_OTHER_TOKEN))

    assert resp.status_code == 403
    assert "already configured" in _json(resp)["message"]
    assert f"setup_verified_key:{_REPLAY_IP}" not in fake_db.store
    assert audit_events == []


async def test_different_key_is_refused_even_with_the_right_token(
    fake_db, audit_events, admin_configured
):
    issued_key = _keypair()
    fake_db.store[f"cert_issued:{_SETUP_ID}"] = _issued_record(issued_key)

    resp = await _call(_body(_keypair()))

    assert resp.status_code == 403
    assert f"setup_verified_key:{_REPLAY_IP}" not in fake_db.store
    assert audit_events == []


async def test_no_record_and_no_marker_keeps_todays_refusal(
    fake_db, audit_events, admin_configured
):
    resp = await _call(_body(_keypair()))

    assert resp.status_code == 403
    assert "already configured" in _json(resp)["message"]


async def test_retry_during_the_original_waits_for_its_record(
    fake_db, audit_events, admin_configured
):
    key = _keypair()
    fake_db.store[f"cert_issue_inflight:{_SETUP_ID}"] = {
        "session_token_hash": hashlib.sha256(_TOKEN.encode()).hexdigest(),
        "started_at": "2026-09-21T10:25:41+00:00",
    }
    sleeps = 0

    async def _sleep(_seconds: float) -> None:
        nonlocal sleeps
        sleeps += 1
        if sleeps == 2:
            fake_db.store[f"cert_issued:{_SETUP_ID}"] = _issued_record(key)

    with patch.object(core_routes.asyncio, "sleep", _sleep):
        resp = await _call(_body(key))

    assert resp.status_code == 200
    assert _json(resp) == _PAYLOAD
    assert sleeps == 2


async def test_retry_gives_up_when_the_original_never_finishes(
    fake_db, audit_events, admin_configured
):
    key = _keypair()
    fake_db.store[f"cert_issue_inflight:{_SETUP_ID}"] = {
        "session_token_hash": hashlib.sha256(_TOKEN.encode()).hexdigest(),
        "started_at": "2026-09-21T10:25:41+00:00",
    }
    sleeps = 0

    async def _sleep(_seconds: float) -> None:
        nonlocal sleeps
        sleeps += 1

    with patch.object(core_routes.asyncio, "sleep", _sleep):
        resp = await _call(_body(key))

    assert resp.status_code == 403
    assert sleeps == core_routes._REPLAY_POLL_ATTEMPTS


async def test_marker_with_foreign_token_does_not_wait(
    fake_db, audit_events, admin_configured
):
    key = _keypair()
    fake_db.store[f"cert_issue_inflight:{_SETUP_ID}"] = {
        "session_token_hash": hashlib.sha256(_OTHER_TOKEN.encode()).hexdigest(),
        "started_at": "2026-09-21T10:25:41+00:00",
    }
    sleep = AsyncMock()

    with patch.object(core_routes.asyncio, "sleep", sleep):
        resp = await _call(_body(key))

    assert resp.status_code == 403
    sleep.assert_not_awaited()


async def test_issue_writes_the_replay_record_and_marker(fake_db, audit_events):
    key = _keypair()
    session_ok = MagicMock(is_valid=True, error_message=None)
    user_ok = MagicMock(success=True)
    zone_ok = MagicMock(success=True)
    cert_result = {
        "success": True,
        "certificate_pem": _PAYLOAD["certificate_pem"],
        "serial_number": 312134746780295095634928329832356384401819221945,
        "expires_at": _PAYLOAD["expires_at"],
        "ca_chain_pem": _PAYLOAD["ca_chain_pem"],
    }
    ca_manager = MagicMock()
    ca_manager.ensure_ca_infrastructure = AsyncMock(return_value={"success": True})
    ca_manager.ensure_ca_bundle = AsyncMock()

    with (
        patch(
            "api.network.setup_ap_manager.is_admin_configured",
            AsyncMock(return_value=False),
        ),
        patch(
            "api.network.setup_ap_manager.is_client_on_setup_ap",
            return_value=False,
        ),
        patch.object(
            core_routes.session_validator,
            "validate_for_certificate",
            AsyncMock(return_value=session_ok),
        ),
        patch("api.certificates.InternalCAManager", return_value=ca_manager),
        patch.object(
            core_routes, "sign_client_certificate", AsyncMock(return_value=cert_result)
        ),
        patch.object(
            core_routes.admin_user_factory,
            "create_admin_user",
            AsyncMock(return_value=user_ok),
        ),
        patch("api.startup.first_boot.mark_first_boot_complete"),
        patch("api.infrastructure.setup.invalidate_pre_admin_cache"),
        patch(
            "api.admin.setup.setup_manager.complete_initial_admin_setup", AsyncMock()
        ),
        patch.object(
            core_routes.zone_assigner,
            "assign_admin_device",
            AsyncMock(return_value=zone_ok),
        ),
        patch.object(core_routes.setup_pin_manager, "cleanup", AsyncMock()),
    ):
        resp = await _call(_body(key), ip=_ORIGINAL_IP)

    assert resp.status_code == 200, _json(resp)
    payload = _json(resp)

    marker = fake_db.store[f"cert_issue_inflight:{_SETUP_ID}"]
    assert marker["session_token_hash"] == hashlib.sha256(_TOKEN.encode()).hexdigest()

    record = fake_db.store[f"cert_issued:{_SETUP_ID}"]
    assert record["payload"] == payload
    assert record["public_key_pem"] == _spki_pem(key)
    assert record["session_token_hash"] == marker["session_token_hash"]
    assert record["created_ip"] == _ORIGINAL_IP
    assert record["device_uuid"] == payload["device_uuid"]

    assert fake_db.store[f"setup_verified_key:{_ORIGINAL_IP}"]["username"] == "admin"

    assert fake_db.writes.index(
        f"cert_issue_inflight:{_SETUP_ID}"
    ) < fake_db.writes.index(f"setup_verified_key:{_ORIGINAL_IP}")
    assert fake_db.writes[-1] == f"cert_issued:{_SETUP_ID}"
