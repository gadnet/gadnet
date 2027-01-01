from __future__ import annotations

import base64
import inspect
import json
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, MagicMock

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from pydantic import ValidationError

from api.certificates.manager import CertificateManager
from api.core.config import WPAgentConfig
from api.core.database import UnifiedDatabase
from api.infrastructure.notifications import dispatch
from api.wp_agent import ingest, service, store
from api.wp_agent.models import CreateAgentRequest, EnrollTokenRecord


class FakeDB:
    def __init__(self) -> None:
        self.data: dict[str, str] = {}

    async def get(self, key: str):
        raw = self.data.get(key)
        if raw is None:
            return None
        try:
            return json.loads(raw)
        except Exception:
            return raw

    async def set(self, key: str, value, expire=None, **_kw):
        self.data[key] = value if isinstance(value, str) else json.dumps(value)
        return True

    async def set_nx(self, key: str, value, expire=None, **_kw):
        if key in self.data:
            return False
        await self.set(key, value, expire=expire)
        return True

    async def delete(self, key: str):
        self.data.pop(key, None)
        return True


def _make_mini_ca():
    root_key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(UTC)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Root CA")])
    root_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(root_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(root_key.public_key()),
            critical=False,
        )
        .sign(root_key, hashes.SHA256())
    )
    return root_key, root_cert


def _make_csr(agent_id: str, priv_key=None):
    key = priv_key or ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"wp-agent:{agent_id}")])
        )
        .sign(key, hashes.SHA256())
    )
    return key, csr.public_bytes(serialization.Encoding.PEM).decode("ascii")


@pytest.mark.asyncio
async def test_enroll_single_use_pop_revoke_and_admin_reject(monkeypatch) -> None:
    fake_db = FakeDB()
    monkeypatch.setattr(store, "db", fake_db)
    monkeypatch.setattr(service, "db", fake_db)
    monkeypatch.setattr(ingest, "db", fake_db)
    monkeypatch.setattr(
        "api.core.config._get_system_value",
        lambda k, d=None, t=None: {
            "WP_AGENT_ENABLED": True,
            "WP_AGENT_RELAY_URL": "wss://relay.example.test/remote/v1",
            "WP_AGENT_DIRECT_ENABLED": False,
        }.get(k, d),
    )
    await fake_db.set(
        service.TRANSPORT_KEY,
        {
            "channel": "ch_test",
            "client_secret": "sec_test",
            "connector_secret": "conn_test",
        },
    )

    root_key, root_cert = _make_mini_ca()
    ledger: dict[int, dict] = {}
    revoked_serials: set[int] = set()

    fake_ca = MagicMock()

    async def fake_sign_external(**kwargs):
        now = datetime.now(UTC)
        serial = x509.random_serial_number()
        cert = (
            x509.CertificateBuilder()
            .subject_name(
                x509.Name(
                    [x509.NameAttribute(NameOID.COMMON_NAME, kwargs["common_name"])]
                )
            )
            .issuer_name(root_cert.subject)
            .public_key(kwargs["public_key"])
            .serial_number(serial)
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=kwargs["validity_days"]))
            .add_extension(
                x509.ExtendedKeyUsage(kwargs["extended_key_usages"]),
                critical=kwargs["eku_critical"],
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    root_key.public_key()
                ),
                critical=False,
            )
            .sign(root_key, hashes.SHA256())
        )
        ledger[serial] = {
            "certificate_type": kwargs["certificate_type"],
            "status": "active",
            "common_name": kwargs["common_name"],
        }
        return {
            "success": True,
            "certificate": cert.public_bytes(serialization.Encoding.PEM).decode(
                "ascii"
            ),
            "serial_number": serial,
        }

    async def fake_get_by_serial(serial: int):
        return ledger.get(serial)

    async def fake_revoke(
        serial: int, reason: str = "unspecified", actor: str | None = None
    ):
        revoked_serials.add(serial)
        if serial in ledger:
            ledger[serial]["status"] = "revoked"
        return {"success": True}

    fake_ca._sign_external_public_key = fake_sign_external
    fake_ca.get_certificate_by_serial = fake_get_by_serial
    fake_ca.revoke_certificate = fake_revoke

    assert hasattr(CertificateManager, "load_ca_certificate")
    assert hasattr(CertificateManager, "load_intermediate_ca_certificate")
    assert "expire" in inspect.signature(UnifiedDatabase.set).parameters
    assert "expire" in inspect.signature(UnifiedDatabase.set_nx).parameters
    assert "target_keys" in inspect.signature(dispatch.enqueue_push).parameters
    fake_cm = MagicMock()
    fake_cm.load_ca_certificate = lambda: root_cert
    fake_cm.load_intermediate_ca_certificate = lambda: None
    fake_cm._revocation_checker.check_certificate_revocation = AsyncMock(
        side_effect=lambda cert, issuer=None: cert.serial_number not in revoked_serials
    )

    monkeypatch.setattr(service, "get_internal_ca_manager", lambda: fake_ca)
    monkeypatch.setattr(service, "get_certificate_manager", lambda: fake_cm)
    monkeypatch.setattr(service.audit_logger, "log_security_event", AsyncMock())
    monkeypatch.setattr(
        ingest,
        "collect_subscription_keys",
        AsyncMock(return_value=["push_subscription:admin-1"]),
    )
    monkeypatch.setattr(ingest, "enqueue_push", AsyncMock())

    bundle = await service.create_agent_enrollment(
        CreateAgentRequest(label="srv-waw-01", transport_mode="relay"),
        actor="admin",
    )
    assert bundle.transport.relay_url == "wss://relay.example.test/remote/v1"
    assert bundle.enroll_token not in json.dumps(fake_db.data)

    agent_key, csr_pem = _make_csr(bundle.agent_id)
    res = await service.enroll_agent_csr(bundle.enroll_token, csr_pem)
    assert res.agent_id == bundle.agent_id

    with pytest.raises(service.WPAgentAuthError):
        await service.enroll_agent_csr(bundle.enroll_token, csr_pem)

    verified_id, cert_obj = await service.verify_agent_cert(res.cert_pem)
    assert verified_id == bundle.agent_id

    real_cm_verifier = CertificateManager._verified_client_issuer(
        cert_obj, root_cert, None, f"wp-agent:{bundle.agent_id}"
    )
    assert real_cm_verifier is None

    nonce = base64.urlsafe_b64encode(b"0" * 32).decode("ascii")
    ts = datetime.now(UTC).isoformat()
    real_srv_sha = "a" * 64
    transcript = service.build_pop_transcript(
        agent_id=bundle.agent_id,
        nonce_b64=nonce,
        server_cert_sha256=real_srv_sha,
        ts_iso=ts,
    )
    sig_b64 = base64.b64encode(
        agent_key.sign(transcript, ec.ECDSA(hashes.SHA256()))
    ).decode("ascii")
    service.verify_pop_signature(
        cert_obj,
        agent_id=bundle.agent_id,
        nonce_b64=nonce,
        server_cert_sha256=real_srv_sha,
        ts_iso=ts,
        sig_b64=sig_b64,
    )
    with pytest.raises(service.WPAgentAuthError):
        service.verify_pop_signature(
            cert_obj,
            agent_id=bundle.agent_id,
            nonce_b64=nonce,
            server_cert_sha256="b" * 64,
            ts_iso=ts,
            sig_b64=sig_b64,
        )

    await service.revoke_agent(bundle.agent_id, actor="admin")
    with pytest.raises(service.WPAgentForbiddenError):
        await service.verify_agent_cert(res.cert_pem)


@pytest.mark.asyncio
async def test_relay_enrollment_bootstraps_transport_and_rejects_mismatch(
    monkeypatch,
) -> None:
    fake_db = FakeDB()
    monkeypatch.setattr(store, "db", fake_db)
    monkeypatch.setattr(service, "db", fake_db)
    monkeypatch.setattr(ingest, "db", fake_db)
    monkeypatch.setattr(
        "api.core.config._get_system_value",
        lambda k, d=None, t=None: {
            "WP_AGENT_ENABLED": True,
            "WP_AGENT_RELAY_URL": "wss://wp-relay.example.test/remote/v1",
            "BROWSER_REMOTE_RELAY_URL": "wss://browser-relay.example.test/remote/v1",
        }.get(k, d),
    )

    _, root_cert = _make_mini_ca()
    fake_cm = MagicMock()
    fake_cm.load_ca_certificate = lambda: root_cert
    fake_cm.load_intermediate_ca_certificate = lambda: None
    monkeypatch.setattr(service, "get_certificate_manager", lambda: fake_cm)
    monkeypatch.setattr(service.audit_logger, "log_security_event", AsyncMock())

    bundle = await service.create_agent_enrollment(
        CreateAgentRequest(label="vps-bootstrap", transport_mode="relay"),
        actor="admin",
    )
    assert bundle.transport.relay_channel_id
    assert bundle.transport.relay_client_secret
    assert bundle.transport.relay_url == "wss://wp-relay.example.test/remote/v1"
    saved = await fake_db.get(service.TRANSPORT_KEY)
    assert (
        isinstance(saved, dict)
        and saved["channel"] == bundle.transport.relay_channel_id
    )

    await fake_db.set(service.SETTINGS_KEY, {"requested_enabled": True})
    with pytest.raises(service.WPAgentConfigError, match="wp_agent_relay_url_mismatch"):
        await service.create_agent_enrollment(
            CreateAgentRequest(label="vps-mismatch", transport_mode="relay"),
            actor="admin",
        )


@pytest.mark.asyncio
async def test_create_agent_enrollment_no_orphan_on_token_save_error(
    monkeypatch,
) -> None:
    fake_db = FakeDB()
    monkeypatch.setattr(store, "db", fake_db)
    monkeypatch.setattr(service, "db", fake_db)
    monkeypatch.setattr(ingest, "db", fake_db)
    monkeypatch.setattr(
        "api.core.config._get_system_value",
        lambda k, d=None, t=None: {
            "WP_AGENT_ENABLED": True,
            "WP_AGENT_RELAY_URL": "wss://relay.example.test/remote/v1",
        }.get(k, d),
    )

    _, root_cert = _make_mini_ca()
    fake_cm = MagicMock()
    fake_cm.load_ca_certificate = lambda: root_cert
    fake_cm.load_intermediate_ca_certificate = lambda: None
    monkeypatch.setattr(service, "get_certificate_manager", lambda: fake_cm)
    monkeypatch.setattr(service.audit_logger, "log_security_event", AsyncMock())

    async def boom(*_args, **_kwargs) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(store, "save_enroll_token", boom)

    with pytest.raises(RuntimeError, match="boom"):
        await service.create_agent_enrollment(
            CreateAgentRequest(label="orphan-check", transport_mode="relay"),
            actor="admin",
        )

    assert await store.list_agents() == []


def test_hosting_token_lives_longer_and_only_over_the_relay():
    cfg = WPAgentConfig.model_construct(
        WP_AGENT_ENROLL_TOKEN_TTL_SECONDS=900,
        WP_AGENT_HOSTING_ENROLL_TOKEN_TTL_SECONDS=86400,
    )
    server = CreateAgentRequest(label="shop")
    hosting = CreateAgentRequest(label="shop", install_method="hosting")
    chosen = CreateAgentRequest(label="shop", enroll_token_ttl_seconds=60)
    assert service._enroll_token_ttl(cfg, server) == 900
    assert service._enroll_token_ttl(cfg, hosting) == 86400
    assert service._enroll_token_ttl(cfg, chosen) == 60
    cfg.WP_AGENT_HOSTING_ENROLL_TOKEN_TTL_SECONDS = 10**9
    assert service._enroll_token_ttl(cfg, hosting) == 86400
    with pytest.raises(ValidationError):
        CreateAgentRequest(
            label="shop", install_method="hosting", transport_mode="direct"
        )


@pytest.mark.asyncio
async def test_used_mark_outlives_a_hosting_token(monkeypatch):
    now = datetime.now(UTC)
    raw = "0011223344556677.secret-part"
    token = EnrollTokenRecord(
        token_id="0011223344556677",
        token_hash=service._sha256_hex(raw),
        agent_id="agent-0001",
        created_by="admin",
        created_at=now.isoformat(),
        expires_at=(now + timedelta(hours=20)).isoformat(),
    )
    monkeypatch.setattr(store, "get_enroll_token", AsyncMock(return_value=token))
    monkeypatch.setattr(
        store, "get_agent", AsyncMock(return_value=MagicMock(status="pending"))
    )
    monkeypatch.setattr(service, "_validate_csr", MagicMock())
    consume = AsyncMock(return_value=False)
    monkeypatch.setattr(store, "consume_enroll_token", consume)
    monkeypatch.setattr(service, "get_certificate_manager", lambda: fake_cm)
    monkeypatch.setattr(service.audit_logger, "log_security_event", AsyncMock())
    with pytest.raises(service.WPAgentAuthError, match="token_already_used"):
        await service.enroll_agent_csr(raw, "csr")
    assert consume.await_args.args[1] >= 20 * 3600


@pytest.mark.asyncio
async def test_per_agent_relay_secrets_are_unique_digested_and_revoked(
    monkeypatch,
) -> None:
    fake_db = FakeDB()
    monkeypatch.setattr(store, "db", fake_db)
    monkeypatch.setattr(service, "db", fake_db)
    monkeypatch.setattr(
        "api.core.config._get_system_value",
        lambda k, d=None, t=None: {
            "WP_AGENT_ENABLED": True,
            "WP_AGENT_RELAY_URL": "wss://relay.example.test/remote/v1",
        }.get(k, d),
    )
    await fake_db.set(
        service.TRANSPORT_KEY,
        {
            "channel": "ch_shared_0123456789abcd",
            "client_secret": "browser_shared_client_secret",
            "connector_secret": "router_connector_secret",
        },
    )
    _, root_cert = _make_mini_ca()
    fake_cm = MagicMock()
    fake_cm.load_ca_certificate = lambda: root_cert
    fake_cm.load_intermediate_ca_certificate = lambda: None
    monkeypatch.setattr(service, "get_certificate_manager", lambda: fake_cm)
    monkeypatch.setattr(service.audit_logger, "log_security_event", AsyncMock())
    monkeypatch.setattr(
        service,
        "get_internal_ca_manager",
        lambda: MagicMock(revoke_certificate=AsyncMock(return_value={"success": True})),
    )

    b1 = await service.create_agent_enrollment(
        CreateAgentRequest(label="site-a", transport_mode="relay"), actor="admin"
    )
    b2 = await service.create_agent_enrollment(
        CreateAgentRequest(label="site-b", transport_mode="relay"), actor="admin"
    )
    s1 = b1.transport.relay_client_secret
    s2 = b2.transport.relay_client_secret
    assert s1 and s2 and s1 != s2
    assert "browser_shared_client_secret" not in (s1, s2)
    for tok in (s1, s2, b1.enroll_token.split(".", 1)[1]):
        assert len(base64.urlsafe_b64decode(tok + "==")) >= 32
    dumped = json.dumps(fake_db.data)
    assert s1 not in dumped and s2 not in dumped

    d1 = service._sha256_hex(s1)
    d2 = service._sha256_hex(s2)
    assert await store.active_relay_secret_digests() == sorted([d1, d2])

    await service.revoke_agent(b1.agent_id, actor="admin")
    assert await store.active_relay_secret_digests() == [d2]
    assert (await store.get_agent(b1.agent_id)).relay_secret_digest is None


@pytest.mark.asyncio
async def test_relay_enrollment_refuses_beyond_max_relay_agents(monkeypatch) -> None:
    fake_db = FakeDB()
    monkeypatch.setattr(store, "db", fake_db)
    monkeypatch.setattr(service, "db", fake_db)
    monkeypatch.setattr(
        "api.core.config._get_system_value",
        lambda k, d=None, t=None: {
            "WP_AGENT_ENABLED": True,
            "WP_AGENT_RELAY_URL": "wss://relay.example.test/remote/v1",
        }.get(k, d),
    )
    monkeypatch.setattr(
        store,
        "active_relay_secret_digests",
        AsyncMock(return_value=[f"{i:064x}" for i in range(service.MAX_RELAY_AGENTS)]),
    )
    with pytest.raises(
        service.WPAgentValidationError, match="max_relay_agents_reached"
    ):
        await service.create_agent_enrollment(
            CreateAgentRequest(label="site-65", transport_mode="relay"), actor="admin"
        )
