from __future__ import annotations

from types import SimpleNamespace

import pytest
from _cov_routes_helpers import AuditRecorder, FakeCAManager, FakeDB, TestPKI
from fastapi import FastAPI
from fastapi.testclient import TestClient

import api.certificates.internal_ca as ica
import api.infrastructure.logging.audit_logger as audit_mod
import api.routes.provisioning as prov
from api.auth.dependencies import get_current_user_from_request
from api.auth.models import User
from api.routes import scep

MAC = "aa:bb:cc:dd:ee:ff"
TOKEN = "0123abcd-0000-4000-8000-0123456789ab"


class FakeIssuer:
    def __init__(self):
        self.calls = []
        self.result = {
            "success": True,
            "token": TOKEN,
            "common_name": "alice-aabbccddeeff",
            "certificate": "-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----",
        }

    async def issue_device_certificate(self, **kw):
        self.calls.append(kw)
        return self.result


@pytest.fixture
def prov_env(monkeypatch, tmp_path):
    db = FakeDB()
    audit = AuditRecorder()
    issuer = FakeIssuer()
    state = SimpleNamespace(mac=MAC)

    async def mac_from_ip(ip):
        return state.mac

    monkeypatch.setattr(prov, "db", db)
    monkeypatch.setattr(scep, "db", db)
    monkeypatch.setattr(prov, "provisioning_manager", issuer)
    monkeypatch.setattr(prov, "get_mac_from_ip", mac_from_ip)
    monkeypatch.setattr(audit_mod, "audit_logger", audit)
    pki = TestPKI(tmp_path / "ca")
    pki.write()
    monkeypatch.setattr(ica, "get_internal_ca_manager", lambda: FakeCAManager(pki))

    app = FastAPI()
    app.include_router(prov.router)
    user = User(
        uuid="uuid-alice",
        username="alice",
        full_name="Alice",
        email="alice@example.com",
        hashed_password="x",
        roles=["user"],
    )
    yield SimpleNamespace(
        app=app,
        client=TestClient(app),
        db=db,
        audit=audit,
        issuer=issuer,
        state=state,
        user=user,
        pki=pki,
    )
    app.dependency_overrides.clear()


def _login(env):
    env.app.dependency_overrides[get_current_user_from_request] = lambda: env.user


def _own(env, mac=MAC, **row):
    env.db.data[f"device_ownership:{mac.replace(':', '').lower()}"] = row


def _ownership_key(mac):
    from api.core.database_keys import DatabaseKeys

    return f"device_ownership:{DatabaseKeys.normalize_mac_for_key(mac)}"


def test_request_certificate_requires_session(prov_env):
    resp = prov_env.client.post(
        "/api/v1/provisioning/request-certificate", json={"device_mac": MAC}
    )
    assert resp.status_code == 401
    assert prov_env.issuer.calls == []


def test_owner_by_uuid_gets_certificate(prov_env):
    _login(prov_env)
    prov_env.db.data[_ownership_key(MAC)] = {"owner_uuid": "uuid-alice"}
    resp = prov_env.client.post(
        "/api/v1/provisioning/request-certificate",
        json={"device_mac": "AA-BB-CC-DD-EE-FF", "csr_pem": "CSR"},
        headers={"User-Agent": "Phone/1"},
    )
    assert resp.status_code == 200
    assert resp.json()["token"] == TOKEN
    call = prov_env.issuer.calls[0]
    assert call["device_mac"] == MAC
    assert call["fingerprint"] == "Phone/1"
    assert call["csr_pem"] == "CSR"
    assert prov_env.audit.types() == ["device_certificate_issued"]


def test_uuid_wins_over_reused_username(prov_env):
    _login(prov_env)
    prov_env.db.data[_ownership_key(MAC)] = {
        "owner_uuid": "uuid-previous-alice",
        "owner": "alice",
    }
    resp = prov_env.client.post(
        "/api/v1/provisioning/request-certificate", json={"device_mac": MAC}
    )
    assert resp.status_code == 403
    assert prov_env.issuer.calls == []
    ev = prov_env.audit.events[0]
    assert ev["event_type"] == "device_certificate_request_refused"
    assert ev["details"]["reason"] == "not_owner"


def test_legacy_owner_name_and_auto_detect(prov_env):
    _login(prov_env)
    prov_env.db.data[_ownership_key(MAC)] = {"owner": "alice"}
    resp = prov_env.client.post(
        "/api/v1/provisioning/request-certificate",
        json={"device_mac": "auto-detect", "device_fingerprint": "fp-1"},
    )
    assert resp.status_code == 200
    assert prov_env.issuer.calls[0]["fingerprint"] == "fp-1"


def test_auto_detect_without_lease_and_unknown_device(prov_env):
    _login(prov_env)
    prov_env.state.mac = None
    resp = prov_env.client.post(
        "/api/v1/provisioning/request-certificate", json={"device_mac": "auto-detect"}
    )
    assert resp.status_code == 400
    resp = prov_env.client.post(
        "/api/v1/provisioning/request-certificate", json={"device_mac": MAC}
    )
    assert resp.status_code == 403


def test_invalid_mac_is_422(prov_env):
    _login(prov_env)
    resp = prov_env.client.post(
        "/api/v1/provisioning/request-certificate", json={"device_mac": "nope"}
    )
    assert resp.status_code == 422


def test_issuer_failure_hides_internal_error(prov_env):
    _login(prov_env)
    prov_env.db.data[_ownership_key(MAC)] = {"owner_uuid": "uuid-alice"}
    prov_env.issuer.result = {"success": False, "error": "/etc/gadnet/ca/key locked"}
    resp = prov_env.client.post(
        "/api/v1/provisioning/request-certificate", json={"device_mac": MAC}
    )
    assert resp.status_code == 500
    assert "/etc/gadnet" not in resp.text
    assert prov_env.audit.types() == ["device_certificate_issue_failed"]


def test_download_is_single_use(prov_env):
    prov_env.db.data[f"provisioning_token:{TOKEN}"] = {
        "certificate": "PEMDATA",
        "device_mac": MAC,
    }
    resp = prov_env.client.get(f"/api/v1/provisioning/download/{TOKEN}")
    assert resp.status_code == 200
    assert resp.content == b"PEMDATA"
    assert "device_cert_aabbccddeeff.crt" in resp.headers["content-disposition"]
    assert (
        prov_env.client.get(f"/api/v1/provisioning/download/{TOKEN}").status_code == 404
    )


def test_download_rejects_malformed_token(prov_env):
    assert prov_env.client.get("/api/v1/provisioning/download/../etc").status_code in (
        400,
        404,
    )
    assert (
        prov_env.client.get("/api/v1/provisioning/download/not-a-uuid").status_code
        == 400
    )


def test_apple_scep_profile_binds_challenge_to_current_admin(prov_env, monkeypatch):
    import plistlib
    from unittest.mock import AsyncMock

    from api.certificates import scep_enrollment

    create = AsyncMock(
        return_value=SimpleNamespace(challenge_password="one-use-password")
    )
    monkeypatch.setattr(scep, "create_scep_challenge", create)
    monkeypatch.setattr(
        scep_enrollment,
        "identity",
        AsyncMock(return_value=(None, None, prov_env.pki.int_cert)),
    )
    prov_env.app.dependency_overrides[prov.require_admin] = lambda: SimpleNamespace(
        username="admin", roles=["admin"]
    )
    try:
        resp = prov_env.client.get("/api/v1/provisioning/apple-scep-profile")
    finally:
        prov_env.app.dependency_overrides.pop(prov.require_admin, None)
    assert resp.status_code == 200
    create.assert_awaited_once_with("admin")
    payload = plistlib.loads(resp.content)["PayloadContent"][0]
    assert payload["KeyIsExtractable"] is False
    assert payload["Key Type"] == "RSA"
    assert "Secure Enclave" not in resp.text


def test_apple_scep_profile_requires_admin(prov_env):
    assert (
        prov_env.client.get("/api/v1/provisioning/apple-scep-profile").status_code
        == 401
    )
    _login(prov_env)
    assert prov_env.client.get(
        "/api/v1/provisioning/apple-scep-profile"
    ).status_code in (401, 403)
    assert not any(k.startswith("scep_challenge:") for k in prov_env.db.data)
