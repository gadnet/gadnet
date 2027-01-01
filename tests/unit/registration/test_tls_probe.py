from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from starlette.testclient import TestClient

from api.registration.certificate import tls_probe


def _self_signed_der() -> tuple[bytes, str]:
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
        cert.public_bytes(serialization.Encoding.DER),
        cert.public_bytes(serialization.Encoding.PEM).decode(),
    )


class _SSLObject:
    def __init__(self, der: bytes | None):
        self._der = der

    def getpeercert(self, binary_form: bool = False):
        return self._der if binary_form else ({"subject": ()} if self._der else None)


class _Transport:

    def __init__(self, der: bytes | None):
        self._der = der

    def get_extra_info(self, name: str):
        if name == "peercert":
            return {"subject": ()} if self._der else None
        if name == "ssl_object":
            return _SSLObject(self._der)
        return None


def _client(der: bytes | None) -> TestClient:
    async def app(scope, receive, send):
        if scope["type"] == "http":
            scope["transport"] = _Transport(der)
        await tls_probe.tls_probe_app(scope, receive, send)

    return TestClient(app, base_url="https://testserver")


TOKEN = "t" * 40


def test_presented_certificate_is_returned_with_a_valid_attestation():
    der, pem = _self_signed_der()
    res = _client(der).get(tls_probe.PROBE_PATH, params={"token": TOKEN})
    assert res.status_code == 200
    body = res.json()
    assert body["presented"] is True
    assert body["cert_pem"] == pem
    assert tls_probe.attestation_matches(TOKEN, pem, body["attestation"])
    assert res.headers["cache-control"] == "no-store"


def test_no_certificate_is_reported_and_still_attested():
    res = _client(None).get(tls_probe.PROBE_PATH, params={"token": TOKEN})
    body = res.json()
    assert body["presented"] is False
    assert body["cert_pem"] is None
    assert tls_probe.attestation_matches(TOKEN, None, body["attestation"])


def test_attestation_binds_token_and_pem():
    der, pem = _self_signed_der()
    body = _client(der).get(tls_probe.PROBE_PATH, params={"token": TOKEN}).json()
    assert not tls_probe.attestation_matches("u" * 40, pem, body["attestation"])
    assert not tls_probe.attestation_matches(TOKEN, pem + "\n", body["attestation"])
    assert not tls_probe.attestation_matches(TOKEN, None, body["attestation"])
    assert not tls_probe.attestation_matches(TOKEN, pem, "")


def test_token_is_required():
    res = _client(None).get(tls_probe.PROBE_PATH)
    assert res.status_code == 400
    assert res.json()["error"] == "token_required"


@pytest.mark.parametrize(
    ("origin", "granted"),
    [
        ("https://testserver", True),
        ("https://TESTSERVER:8443", True),
        ("http://testserver", False),
        ("https://evil.example", False),
        ("null", False),
    ],
)
def test_cors_is_granted_only_to_the_same_host_over_https(origin, granted):
    res = _client(None).get(
        tls_probe.PROBE_PATH, params={"token": TOKEN}, headers={"Origin": origin}
    )
    assert res.status_code == 200
    assert res.headers.get("vary") == "Origin"
    if granted:
        assert res.headers["access-control-allow-origin"] == origin
        assert res.headers["access-control-allow-credentials"] == "true"
    else:
        assert "access-control-allow-origin" not in res.headers


def test_preflight_answers_204_with_the_same_grant():
    res = _client(None).options(
        tls_probe.PROBE_PATH, headers={"Origin": "https://testserver"}
    )
    assert res.status_code == 204
    assert res.headers["access-control-allow-origin"] == "https://testserver"


def test_probe_port_comes_from_system_conf(monkeypatch):
    monkeypatch.setattr(
        tls_probe, "_get_system_value", lambda key, default=None, **kw: "9444"
    )
    assert tls_probe.probe_port() == 9444


@pytest.mark.asyncio
async def test_probe_never_starts_once_an_admin_exists(monkeypatch):
    monkeypatch.setattr("api.core.config.IS_WINDOWS", False)
    monkeypatch.setattr("api.core.config.IS_DEVELOPMENT", False)

    async def configured():
        return True

    monkeypatch.setattr("api.core.admin_state.is_admin_configured", configured)
    started = []
    monkeypatch.setattr(
        tls_probe.tls_probe_server_manager,
        "start",
        lambda *a, **k: started.append(1) or True,
    )
    assert await tls_probe.start_tls_probe_for_setup() is False
    assert started == []


def _probe_files(monkeypatch, tmp_path, *, bundle_written_by_helper: bool):
    from types import SimpleNamespace

    from api import certificates
    from api.certificates import ca_bundle

    key = tmp_path / "server.key"
    cert = tmp_path / "server.pem"
    bundle = tmp_path / "ca-bundle.crt"
    key.write_text("k")
    cert.write_text("c")
    monkeypatch.setattr(
        certificates,
        "certificate_manager",
        SimpleNamespace(key_path=str(key), cert_path=str(cert)),
        raising=False,
    )
    monkeypatch.setattr(
        tls_probe,
        "get_config",
        lambda: SimpleNamespace(
            security=SimpleNamespace(CA_BUNDLE_PATH=str(bundle)),
            network=SimpleNamespace(API_HOST="0.0.0.0"),
        ),
    )
    helper_calls = []

    def fake_ensure():
        helper_calls.append(1)
        if bundle_written_by_helper:
            bundle.write_text("ca")
        return bundle_written_by_helper

    monkeypatch.setattr(ca_bundle, "ensure_ca_bundle_sync", fake_ensure)
    return bundle, helper_calls


@pytest.mark.asyncio
async def test_probe_writes_the_missing_ca_bundle_before_listening(
    monkeypatch, tmp_path
):
    from api.network.captive_portal.server_manager import HTTPServerManager

    _bundle, helper_calls = _probe_files(
        monkeypatch, tmp_path, bundle_written_by_helper=True
    )
    started = []

    async def fake_start(self, host=None, port=None, app=None):
        started.append(port)
        return True

    monkeypatch.setattr(HTTPServerManager, "start", fake_start)
    assert await tls_probe.TLSProbeServerManager().start() is True
    assert helper_calls == [1]
    assert started == [tls_probe.probe_port()]


@pytest.mark.asyncio
async def test_probe_names_the_missing_file_instead_of_dying(monkeypatch, tmp_path):
    from api.network.captive_portal.server_manager import HTTPServerManager

    bundle, _calls = _probe_files(monkeypatch, tmp_path, bundle_written_by_helper=False)
    started = []

    async def fake_start(self, host=None, port=None, app=None):
        started.append(port)
        return True

    monkeypatch.setattr(HTTPServerManager, "start", fake_start)
    assert await tls_probe.TLSProbeServerManager().start() is False
    assert started == [], "uvicorn must not be launched against a missing file"
    assert tls_probe.TLSProbeServerManager._missing_tls_files() == [str(bundle)]


def test_run_server_is_a_coroutine_on_the_callers_loop():
    import asyncio

    assert asyncio.iscoroutinefunction(tls_probe.TLSProbeServerManager._run_server)
    assert not asyncio.iscoroutinefunction(
        tls_probe.TLSProbeServerManager._build_config
    )


def test_probe_config_asks_for_a_client_certificate(monkeypatch, tmp_path):
    import ssl

    _probe_files(monkeypatch, tmp_path, bundle_written_by_helper=True)
    manager = tls_probe.TLSProbeServerManager()
    config = manager._build_config()
    assert config.app is tls_probe.tls_probe_app
    assert config.port == tls_probe.probe_port()
    assert config.ssl_cert_reqs == ssl.CERT_OPTIONAL
    assert config.lifespan == "off"
    assert config.ssl_keyfile and config.ssl_certfile and config.ssl_ca_certs


@pytest.mark.asyncio
async def test_probe_serves_on_the_running_loop(monkeypatch, tmp_path):
    import uvicorn

    from api.network.captive_portal.server_manager import HTTPServerStatus

    _probe_files(monkeypatch, tmp_path, bundle_written_by_helper=True)

    served = []

    async def serve(server, sockets=None):
        served.append(server.config.port)
        server.started = True
        while not server.should_exit:
            await _sleep(0)

    from asyncio import sleep as _sleep

    monkeypatch.setattr(uvicorn.Server, "serve", serve)
    manager = tls_probe.TLSProbeServerManager()
    assert await manager.start(host="127.0.0.1") is True
    assert manager.status is HTTPServerStatus.RUNNING
    assert manager._task is not None and not manager._task.done()
    assert served == [tls_probe.probe_port()]
    assert await manager.stop() is True
    assert manager.status is HTTPServerStatus.STOPPED
