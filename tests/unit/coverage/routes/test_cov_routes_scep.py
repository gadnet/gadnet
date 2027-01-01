from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_routes_helpers import FakeCAManager, FakeDB, TestPKI
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs7
from fastapi import FastAPI
from fastapi.testclient import TestClient

import api.certificates.internal_ca as ica
from api.auth.dependencies import require_admin
from api.auth.models import User
from api.certificates import scep_enrollment as enrollment
from api.routes import scep


@pytest.fixture
def scep_env(tmp_path, monkeypatch):
    pki = TestPKI(tmp_path / "ca")
    pki.write()
    manager = FakeCAManager(pki)
    db = FakeDB()
    monkeypatch.setattr(ica, "get_internal_ca_manager", lambda: manager)
    monkeypatch.setattr(scep, "db", db)
    monkeypatch.setattr(enrollment, "db", db)
    monkeypatch.setattr(enrollment, "_enrollment_lock", asyncio.Lock())
    monkeypatch.setattr(enrollment, "_identity_lock", asyncio.Lock())
    user = User(
        username="alice",
        full_name="Alice",
        email="alice@example.com",
        hashed_password="test",
        roles=["admin"],
    )

    async def get_user(username):
        return user.model_dump() if username == "alice" else None

    monkeypatch.setattr("api.auth.dependencies.get_user_by_username", get_user)

    async def set_nx(key, value, expire=None):
        if key in db.data:
            return False
        await db.set(key, value, expire=expire)
        return True

    db.set_nx = set_nx
    key = rsa.generate_private_key(65537, 2048)
    now = datetime.now(UTC)
    ra = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "RA")]))
        .issuer_name(pki.int_cert.subject)
        .public_key(key.public_key())
        .serial_number(30)
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=10))
        .sign(pki.int_key, hashes.SHA256())
    )
    monkeypatch.setattr(
        enrollment, "identity", AsyncMock(return_value=(ra, key, pki.int_cert))
    )
    app = FastAPI()
    app.include_router(scep.scep_router)
    return SimpleNamespace(
        pki=pki,
        manager=manager,
        db=db,
        app=app,
        client=TestClient(app),
        user=user,
        ra=ra,
        ra_key=key,
    )


async def test_challenge_lifecycle_is_single_use(scep_env):
    db = scep_env.db
    ch = await scep.create_scep_challenge("alice")
    key = enrollment.challenge_key(ch.challenge_password)
    assert db.expiry[key] == scep.CHALLENGE_VALIDITY_SECONDS
    assert ch.expires_at - ch.created_at == timedelta(seconds=300)
    assert len(ch.challenge_password) >= 40

    got = await scep.validate_scep_challenge(ch.challenge_password)
    assert got is not None and got.username == "alice" and got.used is True
    assert db.expiry[key + ":consumed"] == 600
    assert await scep.validate_scep_challenge(ch.challenge_password) is None


async def test_unknown_and_expired_challenges_are_refused(scep_env):
    assert await scep.validate_scep_challenge("nope") is None
    past = datetime.now(UTC) - timedelta(minutes=10)
    ch = scep.SCEPChallenge(
        challenge_id="x",
        challenge_password="p" * 43,
        username="bob",
        created_at=past,
        expires_at=past + timedelta(minutes=5),
    )
    key = enrollment.challenge_key("p" * 43)
    scep_env.db.data[key] = ch.model_dump_json()
    assert await scep.validate_scep_challenge("p" * 43) is None
    assert key + ":consumed" not in scep_env.db.data


def test_get_ca_cert_returns_intermediate_der(scep_env):
    resp = scep_env.client.get("/scep", params={"operation": "GetCACert"})
    assert resp.status_code == 200
    assert set(
        c.serial_number for c in pkcs7.load_der_pkcs7_certificates(resp.content)
    ) == {2, 30}
    assert resp.headers["content-type"] == "application/x-x509-ca-ra-cert"


def test_get_ca_cert_missing_or_corrupt_is_500(scep_env, monkeypatch):
    monkeypatch.setattr(
        enrollment, "identity", AsyncMock(side_effect=RuntimeError("CA unavailable"))
    )
    scep_env.client = TestClient(scep_env.app, raise_server_exceptions=False)
    path = scep_env.pki.ca_dir / "intermediate_ca.crt"
    path.write_bytes(b"junk")
    assert scep_env.client.get("/scep?operation=GetCACert").status_code == 500
    path.unlink()
    assert scep_env.client.get("/scep?operation=GetCACert").status_code == 500


def test_unknown_operation_is_422(scep_env):
    assert scep_env.client.get("/scep?operation=Nope").status_code == 422
    assert scep_env.client.get("/scep").status_code == 422


def test_get_ca_caps_advertises_supported_initial_enrollment(scep_env):
    resp = scep_env.client.get("/scep", params={"operation": "GetCACaps"})
    assert resp.status_code == 200
    assert set(resp.text.split()) == {"AES", "SHA-256", "POSTPKIOperation"}
    for cap in ("SCEPStandard", "Renewal"):
        assert cap not in resp.text
    assert resp.headers["cache-control"] == "no-store"


@pytest.mark.parametrize("method", ["get", "post"])
async def test_pki_operation_rejects_cleartext_and_issues_nothing(scep_env, method):
    ch = await scep.create_scep_challenge("alice")
    body = b"\x00" + ch.challenge_password.encode() + b"\x00" + b"\x30" * 64
    if method == "post":
        resp = scep_env.client.post("/scep?operation=PKIOperation", content=body)
    else:
        resp = scep_env.client.get(
            "/scep", params={"operation": "PKIOperation", "message": "QUJD"}
        )
    assert resp.status_code == 422
    assert scep_env.manager.recorded == []
    assert (
        enrollment.challenge_key(ch.challenge_password) + ":consumed"
        not in scep_env.db.data
    )


def test_cleartext_pipeline_is_gone():
    for name in (
        "_handle_pki_operation",
        "_extract_challenge_from_pkcs7",
        "_extract_csr_from_pkcs7",
        "_scep_success_response",
        "_sign_csr",
    ):
        assert not hasattr(scep, name), name


def test_challenge_route_refuses_anonymous(scep_env):
    resp = scep_env.client.post(
        "/scep/challenge", json={"username": "alice", "session_token": "t" * 32}
    )
    assert resp.status_code == 401
    assert not any(k.startswith("scep_challenge:") for k in scep_env.db.data)


@pytest.fixture
def admin_scep(scep_env):
    scep_env.app.dependency_overrides[require_admin] = lambda: SimpleNamespace(
        username="admin", roles=["admin"]
    )
    yield scep_env
    scep_env.app.dependency_overrides.clear()


def test_challenge_route_rejects_another_identity_and_mints_nothing(admin_scep):
    admin_scep.db.users["alice"] = {"username": "alice"}
    resp = admin_scep.client.post(
        "/scep/challenge", json={"username": "alice", "session_token": "t" * 32}
    )
    assert resp.status_code == 422
    assert not any(k.startswith("scep_challenge:") for k in admin_scep.db.data)
