from __future__ import annotations

import asyncio
import base64
import shlex
import ssl
from fnmatch import fnmatch
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from api.admin.routes.est import _client_commands
from api.certificates import est_enrollment as mod
from api.certificates import ssl_manager
from api.certificates.internal_ca import InternalCAManager
from api.certificates.manager import CertificateManager
from api.certificates.tls_groups import negotiated_group
from api.core.config import ESTConfig
from api.est import routes as est_routes
from api.est.listener import create_est_app
from api.infrastructure.logging.audit_entities import entity_refs
from api.infrastructure.middleware.rate_limiting import RateLimitStatus


class _MemDB:
    def __init__(self) -> None:
        self.store: dict[str, str] = {}

    async def get(self, key: str):
        return self.store.get(key)

    async def set(self, key: str, value, expire: int | None = None) -> bool:
        self.store[key] = value if isinstance(value, str) else str(value)
        return True

    async def set_nx(self, key: str, value, expire: int | None = None) -> bool:
        if key in self.store:
            return False
        self.store[key] = value if isinstance(value, str) else str(value)
        return True

    async def delete(self, key: str) -> bool:
        return self.store.pop(key, None) is not None

    async def keys(self, pattern: str = "*") -> list[str]:
        return [k for k in list(self.store) if fnmatch(k, pattern)]


def _basic(user: str, secret: str) -> str:
    return "Basic " + base64.b64encode(f"{user}:{secret}".encode()).decode()


def _make_csr(
    cn: str = "iot.gadnet.lan",
    *,
    extra_cns: list[str] | None = None,
    dns_sans: list[str] | None = None,
    hash_alg: hashes.HashAlgorithm = hashes.SHA256(),
    key=None,
) -> bytes:
    priv = key or ec.generate_private_key(ec.SECP256R1())
    attrs = [x509.NameAttribute(NameOID.COMMON_NAME, cn)]
    for extra in extra_cns or []:
        attrs.append(x509.NameAttribute(NameOID.COMMON_NAME, extra))
    builder = x509.CertificateSigningRequestBuilder().subject_name(x509.Name(attrs))
    if dns_sans:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(d) for d in dns_sans]),
            critical=False,
        )
    csr = builder.sign(priv, hash_alg)
    return base64.encodebytes(csr.public_bytes(serialization.Encoding.DER))


@pytest.fixture
def est_sec_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    ca_dir = tmp_path / "ca"
    ca_dir.mkdir(parents=True, exist_ok=True)
    ca = InternalCAManager()
    ca.ca_dir = ca_dir
    ca.root_ca_cert = ca_dir / "root_ca.crt"
    ca.root_ca_key = ca_dir / "root_ca.key"
    ca.intermediate_ca_cert = ca_dir / "intermediate_ca.crt"
    ca.intermediate_ca_key = ca_dir / "intermediate_ca.key"
    ca.root_crl_file = ca_dir / "root_ca.crl"
    ca.intermediate_crl_file = ca_dir / "intermediate_ca.crl"
    ca.crl_dir = ca_dir / "crl"
    ca.serial_file = ca_dir / "serial.txt"
    ca.crl_number_file = ca_dir / "crlnumber.txt"
    ca.certs_db_file = ca_dir / "certificates.json"
    ca.pq_dir = ca_dir / "pq"
    ca.pq_root_ca_cert = ca.pq_dir / "root_ca_pq.crt"
    ca.pq_root_ca_key = ca.pq_dir / "root_ca_pq.key"
    ca.pq_intermediate_ca_cert = ca.pq_dir / "intermediate_ca_pq.crt"
    ca.pq_intermediate_ca_key = ca.pq_dir / "intermediate_ca_pq.key"

    mem = _MemDB()
    monkeypatch.setattr(mod, "db", mem)
    monkeypatch.setattr(
        mod, "audit_logger", SimpleNamespace(log_security_event=AsyncMock())
    )
    monkeypatch.setattr(
        mod, "get_mac_from_ip", AsyncMock(return_value="aa:bb:cc:dd:ee:ff")
    )
    cfg = ESTConfig(
        EST_ENABLED=True, EST_REENROLL_ENABLED=True, EST_BIND_SOURCE_MAC=True
    )
    monkeypatch.setattr(mod, "resolve_effective_est_config", lambda: (cfg, "default"))

    cm = CertificateManager()
    cm.ca_cert_path = str(ca.root_ca_cert)
    cm.intermediate_ca_cert_path = str(ca.intermediate_ca_cert)
    cm.revocation_list_file = str(tmp_path / "revoked.txt")
    monkeypatch.setattr(cm, "_issuer_revocation_status", AsyncMock(return_value=True))

    monkeypatch.setattr("api.certificates.manager.certificate_manager", cm)
    monkeypatch.setattr(
        "api.certificates.internal_ca.get_internal_ca_manager", lambda: ca
    )
    monkeypatch.setattr(mod, "get_internal_ca_manager", lambda: ca)
    return SimpleNamespace(ca=ca, db=mem, cfg=cfg, cm=cm)


def test_rfc7030_http_content_type_host_validation_and_retry_headers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = ESTConfig(EST_ENABLED=True, EST_MAX_CSR_BYTES=4096)
    monkeypatch.setattr(
        est_routes, "resolve_effective_est_config", lambda: (cfg, "default")
    )
    monkeypatch.setattr(
        est_routes,
        "redis_rate_limiter",
        SimpleNamespace(
            check_rate_limit=AsyncMock(return_value=(RateLimitStatus.ALLOWED, {}))
        ),
    )
    client = TestClient(create_est_app())

    for path in ("/.well-known/est/simpleenroll", "/.well-known/est/simplereenroll"):
        r_missing = client.post(path, content=b"AAAA")
        assert r_missing.status_code == 415
        r_json = client.post(
            path, content=b"{}", headers={"Content-Type": "application/json"}
        )
        assert r_json.status_code == 415

    monkeypatch.setattr(
        est_routes, "simple_enroll", AsyncMock(return_value=base64.encodebytes(b"CERT"))
    )
    r_param = client.post(
        "/.well-known/est/simpleenroll",
        content=b"AAAA",
        headers={"Content-Type": "application/pkcs10; charset=utf-8"},
    )
    assert r_param.status_code == 200

    r_evil = client.get(
        "/.well-known/est/cacerts", headers={"Host": "evil.attacker:8447"}
    )
    assert r_evil.status_code == 421

    monkeypatch.setattr(est_routes, "get_ca_certs", AsyncMock(return_value=b"Q0FD\n"))
    r_ip = client.get("/.well-known/est/cacerts", headers={"Host": "192.168.1.1:8447"})
    assert r_ip.status_code == 200
    r_pki = client.get(
        "/.well-known/est/cacerts", headers={"Host": "pki.gadnet.lan:8447"}
    )
    assert r_pki.status_code == 200

    monkeypatch.setattr(
        est_routes,
        "get_ca_certs",
        AsyncMock(side_effect=mod.ESTNotFoundError("Unknown EST profile label")),
    )
    assert client.get("/.well-known/est/unknownlabel/cacerts").status_code == 404

    monkeypatch.setattr(
        est_routes,
        "get_ca_certs",
        AsyncMock(side_effect=mod.ESTUnavailableError("Unavailable")),
    )
    r_503 = client.get("/.well-known/est/cacerts")
    assert r_503.status_code == 503
    assert r_503.headers["retry-after"] == "30"

    monkeypatch.setattr(
        est_routes,
        "redis_rate_limiter",
        SimpleNamespace(
            check_rate_limit=AsyncMock(return_value=(RateLimitStatus.BLOCKED, {}))
        ),
    )
    r_429 = client.get("/.well-known/est/cacerts")
    assert r_429.status_code == 429
    assert r_429.headers["retry-after"] == "60"


def test_shell_command_generation_is_safe_and_cn_sanitized() -> None:
    malicious_cn = "dev'; rm -rf /; echo '"
    csr_cmd, curl_cmd = _client_commands(
        common_name=malicious_cn,
        username="est-123",
        secret="sec$()`ret",
        enroll_url="https://pki.gadnet.lan:8447/.well-known/est/client/simpleenroll",
        signature_algorithm="classical",
    )
    assert f"-subj {shlex.quote('/CN=' + malicious_cn)}" in csr_cmd
    assert f"-u {shlex.quote('est-123:sec$()`ret')}" in curl_cmd
    assert "--fail-with-body" in curl_cmd


@pytest.mark.asyncio
async def test_weak_csr_and_unauthorized_san_do_not_burn_token(
    est_sec_env, monkeypatch: pytest.MonkeyPatch
) -> None:
    await est_sec_env.ca.ensure_ca_infrastructure()

    with pytest.raises(mod.ESTValidationError):
        await mod.create_enrollment_token(
            common_name="bad/cn",
            created_by="admin",
            device_mac="aa:bb:cc:dd:ee:ff",
        )

    rec, secret = await mod.create_enrollment_token(
        common_name="sensor.gadnet.lan",
        created_by="admin",
        device_mac="aa:bb:cc:dd:ee:ff",
        profile="client",
        san_domains=[],
        ca_manager=est_sec_env.ca,
    )

    from api.certificates import est_crypto

    orig_load = est_crypto.x509.load_der_x509_csr
    stub_csr = SimpleNamespace(
        is_signature_valid=True, signature_hash_algorithm=hashes.SHA1()
    )
    monkeypatch.setattr(est_crypto.x509, "load_der_x509_csr", lambda _d: stub_csr)
    with pytest.raises(mod.ESTValidationError, match="SHA-1"):
        await mod.simple_enroll(
            base64.encodebytes(b"FAKE-DER"),
            auth_header=_basic(rec.token_id, secret),
            client_ip="192.168.10.30",
        )
    monkeypatch.setattr(est_crypto.x509, "load_der_x509_csr", orig_load)
    assert len(await mod.list_active_tokens()) == 1

    weak_rsa = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    rsa1024_csr = _make_csr("sensor.gadnet.lan", key=weak_rsa)
    with pytest.raises(mod.ESTValidationError, match="RSA-1024"):
        await mod.simple_enroll(
            rsa1024_csr,
            auth_header=_basic(rec.token_id, secret),
            client_ip="192.168.10.30",
        )
    assert len(await mod.list_active_tokens()) == 1

    bad_san_csr = _make_csr("sensor.gadnet.lan", dns_sans=["other.gadnet.lan"])
    with pytest.raises(mod.ESTValidationError, match="outside authorized policy"):
        await mod.simple_enroll(
            bad_san_csr,
            auth_header=_basic(rec.token_id, secret),
            client_ip="192.168.10.30",
        )
    assert len(await mod.list_active_tokens()) == 1

    good_csr = _make_csr("sensor.gadnet.lan")
    results = await asyncio.gather(
        mod.simple_enroll(
            good_csr,
            auth_header=_basic(rec.token_id, secret),
            client_ip="192.168.10.30",
        ),
        mod.simple_enroll(
            good_csr,
            auth_header=_basic(rec.token_id, secret),
            client_ip="192.168.10.30",
        ),
        return_exceptions=True,
    )
    successes = [r for r in results if isinstance(r, bytes)]
    failures = [r for r in results if isinstance(r, mod.ESTAuthError)]
    assert len(successes) == 1
    assert len(failures) == 1


@pytest.mark.asyncio
async def test_reenroll_zero_trust_mac_eku_cn_and_audit_indexing(
    est_sec_env, monkeypatch: pytest.MonkeyPatch
) -> None:
    await est_sec_env.ca.ensure_ca_infrastructure()

    srv_rec, srv_secret = await mod.create_enrollment_token(
        common_name="srv.gadnet.lan",
        created_by="admin",
        device_mac="aa:bb:cc:dd:ee:ff",
        profile="server",
        san_domains=["srv.gadnet.lan"],
        ca_manager=est_sec_env.ca,
    )
    srv_p7b = await mod.simple_enroll(
        _make_csr("srv.gadnet.lan", dns_sans=["srv.gadnet.lan"]),
        auth_header=_basic(srv_rec.token_id, srv_secret),
        client_ip="192.168.10.40",
    )
    srv_leaf = pkcs7.load_der_pkcs7_certificates(base64.b64decode(srv_p7b))[0]
    srv_pem = srv_leaf.public_bytes(serialization.Encoding.PEM).decode()

    with pytest.raises(mod.ESTForbiddenError, match="clientAuth"):
        await mod.simple_reenroll(
            _make_csr("srv.gadnet.lan"),
            peer_cert_pem=srv_pem,
            client_ip="192.168.10.40",
        )

    cli_rec, cli_secret = await mod.create_enrollment_token(
        common_name="cli.gadnet.lan",
        created_by="admin",
        device_mac="aa:bb:cc:dd:ee:ff",
        profile="client",
        ca_manager=est_sec_env.ca,
    )
    cli_p7b = await mod.simple_enroll(
        _make_csr("cli.gadnet.lan"),
        auth_header=_basic(cli_rec.token_id, cli_secret),
        client_ip="192.168.10.41",
    )
    cli_leaf = pkcs7.load_der_pkcs7_certificates(base64.b64decode(cli_p7b))[0]
    cli_pem = cli_leaf.public_bytes(serialization.Encoding.PEM).decode()

    monkeypatch.setattr(
        mod, "get_mac_from_ip", AsyncMock(return_value="99:88:77:66:55:44")
    )
    with pytest.raises(mod.ESTForbiddenError, match="MAC"):
        await mod.simple_reenroll(
            _make_csr("cli.gadnet.lan"),
            peer_cert_pem=cli_pem,
            client_ip="192.168.10.99",
        )
    monkeypatch.setattr(
        mod, "get_mac_from_ip", AsyncMock(return_value="aa:bb:cc:dd:ee:ff")
    )

    dup_cn_csr = _make_csr("cli.gadnet.lan", extra_cns=["admin.gadnet.lan"])
    with pytest.raises(mod.ESTForbiddenError, match="Common Name"):
        await mod.simple_reenroll(
            dup_cn_csr, peer_cert_pem=cli_pem, client_ip="192.168.10.41"
        )

    est_sec_env.db.store["device_info:aa:bb:cc:dd:ee:ff"] = {"zone": "isolation"}
    with pytest.raises(mod.ESTForbiddenError, match="isolated"):
        await mod.simple_reenroll(
            _make_csr("cli.gadnet.lan"),
            peer_cert_pem=cli_pem,
            client_ip="192.168.10.41",
        )

    refs = entity_refs(
        {
            "event_type": "est_reenroll_succeeded",
            "username": "system-est",
            "details": {"device_mac": "aa:bb:cc:dd:ee:ff"},
        }
    )
    assert ("device", "aa:bb:cc:dd:ee:ff") in refs
    assert not any(kind == "user" for kind, _ in refs)


@pytest.mark.asyncio
async def test_live_tls13_strict_mlkem768_loopback_handshake(tmp_path: Path) -> None:
    if not ssl_manager.probe_pqc_kem_available():
        pytest.skip("OpenSSL ML-KEM support unavailable")

    ca_dir = tmp_path / "ca"
    ca_dir.mkdir(parents=True, exist_ok=True)
    ca = InternalCAManager()
    ca.ca_dir = ca_dir
    ca.root_ca_cert = ca_dir / "root_ca.crt"
    ca.root_ca_key = ca_dir / "root_ca.key"
    ca.intermediate_ca_cert = ca_dir / "intermediate_ca.crt"
    ca.intermediate_ca_key = ca_dir / "intermediate_ca.key"
    ca.root_crl_file = ca_dir / "root_ca.crl"
    ca.intermediate_crl_file = ca_dir / "intermediate_ca.crl"
    ca.crl_dir = ca_dir / "crl"
    ca.serial_file = ca_dir / "serial.txt"
    ca.crl_number_file = ca_dir / "crlnumber.txt"
    ca.certs_db_file = ca_dir / "certificates.json"

    res = await ca.ensure_ca_infrastructure()
    assert res["success"]
    srv = await ca.generate_server_certificate(
        common_name="pki.gadnet.lan",
        san_domains=["pki.gadnet.lan"],
        san_ips=["127.0.0.1"],
    )
    assert srv["success"]

    cert_file = tmp_path / "srv.pem"
    key_file = tmp_path / "srv.key"
    cert_file.write_text(srv["certificate"], encoding="utf-8")
    key_file.write_text(srv["private_key"], encoding="utf-8")

    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
    ssl_manager.apply_est_tls_options(server_ctx, "strict")

    observed_groups: list[str | None] = []
    observed_versions: list[str | None] = []

    async def handle_client(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        ssl_obj = writer.get_extra_info("ssl_object")
        observed_groups.append(negotiated_group(ssl_obj))
        observed_versions.append(ssl_obj.version() if ssl_obj else None)
        writer.write(b"OK")
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_server(
        handle_client, host="127.0.0.1", port=0, ssl=server_ctx
    )
    port = server.sockets[0].getsockname()[1]

    try:
        pqc_client = ssl.create_default_context(cafile=str(ca.root_ca_cert))
        pqc_client.minimum_version = ssl.TLSVersion.TLSv1_3
        assert ssl_manager._apply_named_groups(pqc_client, "X25519MLKEM768")

        reader, writer = await asyncio.open_connection(
            "127.0.0.1", port, ssl=pqc_client, server_hostname="pki.gadnet.lan"
        )
        data = await reader.read(16)
        assert data == b"OK"
        writer.close()
        await writer.wait_closed()

        assert observed_versions[-1] == "TLSv1.3"
        assert observed_groups[-1] == "X25519MLKEM768"

        classical_client = ssl.create_default_context(cafile=str(ca.root_ca_cert))
        classical_client.minimum_version = ssl.TLSVersion.TLSv1_3
        assert ssl_manager._apply_named_groups(classical_client, "X25519")

        with pytest.raises((ssl.SSLError, ConnectionResetError, EOFError, OSError)):
            await asyncio.open_connection(
                "127.0.0.1",
                port,
                ssl=classical_client,
                server_hostname="pki.gadnet.lan",
            )
        assert len(observed_groups) == 1
    finally:
        server.close()
        await server.wait_closed()
