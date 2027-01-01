from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from api.registration.certificate import tls_probe
from api.registration.certificate.schemas import (
    TLSProbeResult,
    VerifyInstallationRequest,
)

TOKEN = "v" * 40
SERIAL = "402726984611272734639787274810153720499687256353"
PEM = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"


class _Db:
    def __init__(self, store=None):
        self.store = dict(store or {})
        self.deleted: list[str] = []

    async def get(self, key):
        return self.store.get(key)

    async def set(self, key, value, expire=None):
        self.store[key] = value
        return True

    async def delete(self, key):
        self.deleted.append(key)
        self.store.pop(key, None)
        return True

    async def get_user_safe(self, ident):
        for key, value in self.store.items():
            if key.startswith("users:") and isinstance(value, dict):
                if value.get("username") == ident or value.get("uuid") == ident:
                    return dict(value)
        return None


def _request(ua="Mozilla/5.0 (Linux; Android 10; K) Chrome/152"):
    return SimpleNamespace(
        headers={"user-agent": ua},
        client=SimpleNamespace(host="192.168.1.81"),
        state=SimpleNamespace(),
    )


def _body(probe: TLSProbeResult | None) -> VerifyInstallationRequest:
    return VerifyInstallationRequest(
        device_uuid="9e4cef24-1d3f-43aa-9c1e-000000000000",
        verification_token=TOKEN,
        challenge="gadnet-verify-1234567890-abcdef",
        cert_pin="1234",
        signature="c2ln",
        tls_probe=probe,
    )


VERIFICATION = {"cert_serial": SERIAL, "username": "admin", "device_uuid": "9e4cef24"}


@pytest.fixture
def evaluate():
    from api.registration.certificate.verification_routes import (
        _evaluate_keystore_proof,
    )

    return _evaluate_keystore_proof


@pytest.fixture
def main_loop(monkeypatch):
    db = _Db()
    monkeypatch.setattr("api.core.database.db", db)
    monkeypatch.setattr(tls_probe, "keystore_proof_waived", lambda: False)
    monkeypatch.setattr(
        "api.registration.certificate.verification_routes.get_client_ip",
        lambda request: "192.168.1.81",
    )
    monkeypatch.setattr(
        "api.registration.certificate.verification_routes.audit_logger.log_security_event",
        AsyncMock(),
    )
    return db


@pytest.mark.asyncio
async def test_attested_matching_pem_records_the_verdict(evaluate, main_loop):
    probe = TLSProbeResult(
        presented=True, cert_pem=PEM, attestation=tls_probe.attest(TOKEN, PEM)
    )
    with patch(
        "api.certificates.tls_peer.verify_peer_cert_for",
        AsyncMock(return_value=(True, None)),
    ) as verify:
        ok, reason, error = await evaluate(
            _request(), _body(probe), VERIFICATION, False
        )
    assert (ok, reason, error) == (True, "verified", None)
    verify.assert_awaited_once_with(PEM, SERIAL, "admin")
    assert main_loop.store[tls_probe.keystore_verified_key(SERIAL)]["client_ip"] == (
        "192.168.1.81"
    )


@pytest.mark.asyncio
async def test_no_certificate_presented_means_not_installed(evaluate, main_loop):
    probe = TLSProbeResult(
        presented=False, cert_pem=None, attestation=tls_probe.attest(TOKEN, None)
    )
    ok, reason, error = await evaluate(_request(), _body(probe), VERIFICATION, False)
    assert (ok, reason, error) == (False, "certificate_not_installed", None)
    assert tls_probe.keystore_verified_key(SERIAL) not in main_loop.store


@pytest.mark.asyncio
async def test_a_forged_attestation_is_refused_outright(evaluate, main_loop):
    probe = TLSProbeResult(presented=True, cert_pem=PEM, attestation="0" * 64)
    ok, reason, error = await evaluate(_request(), _body(probe), VERIFICATION, False)
    assert (ok, reason) == (False, "probe_attestation_invalid")
    assert error is not None and error.status_code == 400


@pytest.mark.asyncio
async def test_another_certificate_is_a_mismatch(evaluate, main_loop):
    probe = TLSProbeResult(
        presented=True, cert_pem=PEM, attestation=tls_probe.attest(TOKEN, PEM)
    )
    with patch(
        "api.certificates.tls_peer.verify_peer_cert_for",
        AsyncMock(return_value=(False, "certificate_serial_mismatch")),
    ):
        ok, reason, error = await evaluate(
            _request(), _body(probe), VERIFICATION, False
        )
    assert (ok, reason, error) == (False, "certificate_mismatch", None)


@pytest.mark.asyncio
async def test_missing_probe_result_is_not_a_proof(evaluate, main_loop):
    ok, reason, error = await evaluate(_request(), _body(None), VERIFICATION, False)
    assert (ok, reason, error) == (False, "probe_missing", None)


@pytest.mark.asyncio
async def test_passkey_and_waived_environments_pass(evaluate, main_loop, monkeypatch):
    assert (await evaluate(_request(), _body(None), VERIFICATION, True))[:2] == (
        True,
        "not_applicable",
    )
    monkeypatch.setattr(tls_probe, "keystore_proof_waived", lambda: True)
    assert (await evaluate(_request(), _body(None), VERIFICATION, False))[:2] == (
        True,
        "waived",
    )


@pytest.mark.asyncio
async def test_an_earlier_verdict_survives_a_retry(evaluate, main_loop):
    await tls_probe.mark_keystore_verified(SERIAL, "192.168.1.81", "ua")
    ok, reason, _ = await evaluate(_request(), _body(None), VERIFICATION, False)
    assert (ok, reason) == (True, "already_verified")


@pytest.mark.asyncio
async def test_finalize_gate_names_the_unverified_certificate(monkeypatch):
    from api.registration.certificate import core_routes

    db = _Db(
        {
            "users:admin": {
                "username": "admin",
                "uuid": "u1",
                "roles": ["admin"],
                "certificate_serial": SERIAL,
            },
            f"cert_pin:{SERIAL}": {"pin_hash": "x"},
        }
    )
    monkeypatch.setattr(core_routes, "db", db)
    monkeypatch.setattr("api.core.database.db", db)
    monkeypatch.setattr(tls_probe, "keystore_proof_waived", lambda: False)

    assert (
        await core_routes._certificate_serial_missing_keystore_proof("admin") == SERIAL
    )

    await tls_probe.mark_keystore_verified(SERIAL, "192.168.1.5", "ua")
    assert await core_routes._certificate_serial_missing_keystore_proof("admin") is None


@pytest.mark.asyncio
async def test_finalize_gate_ignores_passkey_admins(monkeypatch):
    from api.registration.certificate import core_routes

    db = _Db(
        {
            "users:admin": {"username": "admin", "uuid": "u1", "roles": ["admin"]},
            "user_webauthn_creds:u1": [{"id": "cred"}],
        }
    )
    monkeypatch.setattr(core_routes, "db", db)
    monkeypatch.setattr("api.core.database.db", db)
    monkeypatch.setattr(tls_probe, "keystore_proof_waived", lambda: False)
    assert await core_routes._certificate_serial_missing_keystore_proof("admin") is None


def _generate_body(supersede):
    from api.registration.certificate.core_routes import (
        CertificateGenerateRequest,
        SupersedeProof,
    )

    return CertificateGenerateRequest(
        setup_id="Et8XF9BPR04i9vwS4twD5A",
        session_token="s" * 40,
        csr_pem="-----BEGIN CERTIFICATE REQUEST-----\n"
        + "A" * 80
        + "\n-----END CERTIFICATE REQUEST-----",
        cert_pin_hash="a" * 64,
        cert_pin_salt="b" * 32,
        admin_username="admin",
        supersede=SupersedeProof(**supersede) if supersede else None,
    )


@pytest.fixture
def supersede_env(monkeypatch, tmp_path):
    from api.registration.certificate import core_routes

    db = _Db(
        {
            f"cert_verification:{TOKEN}": {
                "device_uuid": "9e4cef24",
                "cert_serial": SERIAL,
                "username": "admin",
            },
            "users:admin": {
                "username": "admin",
                "uuid": "u1",
                "roles": ["admin"],
                "certificate_serial": SERIAL,
            },
            f"cert_pin:{SERIAL}": {"pin_hash": "x"},
            "cert_pin:device:9e4cef24": {"pin_hash": "x"},
            f"device_auth_pending:{SERIAL}": {"status": "confirmed"},
        }
    )
    monkeypatch.setattr(core_routes, "db", db)
    monkeypatch.setattr("api.core.database.db", db)
    monkeypatch.setattr(
        "api.network.wireless.setup_ap._SETUP_COMPLETE_FLAG",
        str(tmp_path / ".setup-complete"),
    )
    revoked: list[tuple[int, str]] = []

    class _CA:
        async def revoke_certificate(self, serial, reason="unspecified", actor=None):
            revoked.append((serial, reason))
            return {"success": True}

    monkeypatch.setattr("api.certificates.internal_ca.InternalCAManager", _CA)
    unbound: list[str] = []
    monkeypatch.setattr(
        "api.certificates.network.cert_ip_binding_manager.unbind_by_uuid",
        AsyncMock(side_effect=lambda uuid: unbound.append(uuid) or True),
    )
    monkeypatch.setattr(core_routes.audit_logger, "log_security_event", AsyncMock())
    return SimpleNamespace(db=db, revoked=revoked, unbound=unbound, routes=core_routes)


@pytest.mark.asyncio
async def test_supersede_revokes_unbinds_and_detaches_the_old_serial(supersede_env):
    env = supersede_env
    body = _generate_body({"device_uuid": "9e4cef24", "verification_token": TOKEN})
    assert await env.routes._supersede_previous_issuance(body, "192.168.1.81") is None
    assert env.revoked == [(int(SERIAL), "superseded")]
    assert env.unbound == ["9e4cef24"]
    for key in (
        f"cert_pin:{SERIAL}",
        "cert_pin:device:9e4cef24",
        f"cert_verification:{TOKEN}",
    ):
        assert key not in env.db.store
    assert "certificate_serial" not in env.db.store["users:admin"]


@pytest.mark.asyncio
async def test_supersede_refuses_a_wrong_token_or_user(supersede_env):
    env = supersede_env
    bad_token = _generate_body(
        {"device_uuid": "9e4cef24", "verification_token": "x" * 40}
    )
    assert (
        await env.routes._supersede_previous_issuance(bad_token, "1.2.3.4")
    ).status_code == 403
    wrong_device = _generate_body({"device_uuid": "other", "verification_token": TOKEN})
    assert (
        await env.routes._supersede_previous_issuance(wrong_device, "1.2.3.4")
    ).status_code == 403
    assert env.revoked == []
    assert f"cert_pin:{SERIAL}" in env.db.store


@pytest.mark.asyncio
async def test_supersede_refuses_after_finalize(supersede_env):
    env = supersede_env
    env.db.store["restart:in_progress"] = "1234"
    body = _generate_body({"device_uuid": "9e4cef24", "verification_token": TOKEN})
    assert (
        await env.routes._supersede_previous_issuance(body, "1.2.3.4")
    ).status_code == 403
    assert env.revoked == []
