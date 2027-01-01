from __future__ import annotations

import asyncio
import datetime
import ssl
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

class _FakeTransport:

    def __init__(self, extra: dict[str, object] | None = None) -> None:
        self._extra = extra or {}
        self.written = bytearray()
        self.closed = False

    def get_extra_info(self, name: str, default: object = None) -> object:
        return self._extra.get(name, default)

    def write(self, data: bytes) -> None:
        self.written.extend(data)

    def close(self) -> None:
        self.closed = True

    def is_closing(self) -> bool:
        return self.closed

    def pause_reading(self) -> None:
        pass

    def resume_reading(self) -> None:
        pass


@pytest.fixture
def restore_uvicorn_cycles():
    import importlib

    from api.infrastructure.middleware.tls_handshake_telemetry import (
        _UVICORN_HTTP_PROTOCOL_MODULES,
    )

    saved: list[tuple[object, object]] = []
    for name in _UVICORN_HTTP_PROTOCOL_MODULES:
        try:
            module = importlib.import_module(name)
        except Exception:
            continue
        saved.append((module, module.RequestResponseCycle))
    yield
    for module, cls in saved:
        module.RequestResponseCycle = cls


def _run_one_request_through_uvicorn() -> dict:
    from uvicorn.config import Config
    from uvicorn.protocols.http.h11_impl import H11Protocol
    from uvicorn.server import ServerState

    seen: dict[str, dict] = {}

    async def app(scope, receive, send):  # noqa: ANN001
        seen["scope"] = scope
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-length", b"0")],
            }
        )
        await send({"type": "http.response.body", "body": b""})

    async def _drive() -> dict:
        config = Config(app=app, log_config=None)
        config.load()
        protocol = H11Protocol(config=config, server_state=ServerState(), app_state={})
        transport = _FakeTransport(
            {
                "sockname": ("127.0.0.1", 8443),
                "peername": ("192.0.2.10", 51000),
            }
        )
        protocol.connection_made(transport)
        protocol.data_received(b"GET /healthz HTTP/1.1\r\nHost: admin\r\n\r\n")
        for _ in range(50):
            await asyncio.sleep(0)
            if "scope" in seen:
                break
        return seen.get("scope", {})

    return asyncio.run(_drive())


def _uninstall_transport_scope() -> None:
    import importlib

    from api.infrastructure.middleware.tls_handshake_telemetry import (
        _UVICORN_HTTP_PROTOCOL_MODULES,
    )

    for name in _UVICORN_HTTP_PROTOCOL_MODULES:
        try:
            module = importlib.import_module(name)
        except Exception:
            continue
        cls = module.RequestResponseCycle
        if getattr(cls, "_gadnet_exposes_transport", False):
            module.RequestResponseCycle = cls.__mro__[1]


def test_uvicorn_scope_lacks_transport_without_the_installer(restore_uvicorn_cycles):
    _uninstall_transport_scope()
    scope = _run_one_request_through_uvicorn()
    assert scope, "the ASGI app was never called - test harness is broken"
    assert "transport" not in scope


def test_installer_puts_the_transport_in_the_asgi_scope(restore_uvicorn_cycles):
    from api.infrastructure.middleware.tls_handshake_telemetry import (
        install_uvicorn_transport_scope,
    )

    _uninstall_transport_scope()
    assert install_uvicorn_transport_scope() >= 1

    scope = _run_one_request_through_uvicorn()
    assert scope, "the ASGI app was never called - test harness is broken"
    assert isinstance(scope.get("transport"), _FakeTransport)


def test_installer_is_idempotent(restore_uvicorn_cycles):
    import importlib

    from api.infrastructure.middleware.tls_handshake_telemetry import (
        install_uvicorn_transport_scope,
    )

    module = importlib.import_module("uvicorn.protocols.http.h11_impl")
    install_uvicorn_transport_scope()
    first = module.RequestResponseCycle
    install_uvicorn_transport_scope()
    assert module.RequestResponseCycle is first


def test_installer_reports_zero_when_uvicorn_is_absent(monkeypatch):
    import importlib

    from api.infrastructure.middleware import tls_handshake_telemetry as mod

    def _boom(name: str) -> object:
        raise ImportError(name)

    monkeypatch.setattr(importlib, "import_module", _boom)
    assert mod.install_uvicorn_transport_scope() == 0


def _self_signed_pair(tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "admin.gadnet")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("admin.gadnet")]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / "leaf.crt"
    key_path = tmp_path / "leaf.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return str(cert_path), str(key_path)


def _handshake_in_memory(tmp_path) -> ssl.SSLObject:
    cert_path, key_path = _self_signed_pair(tmp_path)

    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(cert_path, key_path)
    client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client_ctx.check_hostname = False
    client_ctx.verify_mode = ssl.CERT_NONE

    s_in, s_out = ssl.MemoryBIO(), ssl.MemoryBIO()
    c_in, c_out = ssl.MemoryBIO(), ssl.MemoryBIO()
    server = server_ctx.wrap_bio(s_in, s_out, server_side=True)
    client = client_ctx.wrap_bio(c_in, c_out, server_hostname="admin.gadnet")

    for _ in range(20):
        for side, out_bio, peer_in in ((client, c_out, s_in), (server, s_out, c_in)):
            try:
                side.do_handshake()
            except ssl.SSLWantReadError:
                pass
            data = out_bio.read()
            if data:
                peer_in.write(data)
        try:
            server.cipher()
            client.cipher()
        except ssl.SSLError:  # pragma: no cover
            continue
        if server.cipher() and client.cipher():
            break
    return server


def test_extract_ssl_facts_reads_a_real_handshake(tmp_path):
    from api.infrastructure.middleware.tls_handshake_telemetry import (
        _extract_ssl_facts,
    )

    ssl_object = _handshake_in_memory(tmp_path)
    transport = _FakeTransport({"ssl_object": ssl_object})
    request = MagicMock()
    request.scope = {"transport": transport}

    facts = _extract_ssl_facts(request)
    assert facts is not None
    assert facts["tls_version"] in {"TLSv1.2", "TLSv1.3"}
    assert isinstance(facts["cipher"], str) and facts["cipher"]
    assert facts["session_id"]
    if hasattr(ssl_object, "group"):
        assert facts["group"] == ssl_object.group()


def test_middleware_emits_for_a_real_handshake(tmp_path):
    from api.infrastructure.middleware import tls_handshake_telemetry as mod

    mod._TLS_TELEMETRY_CACHE.clear()
    ssl_object = _handshake_in_memory(tmp_path)
    transport = _FakeTransport({"ssl_object": ssl_object})

    request = MagicMock()
    request.scope = {"transport": transport, "client": ("192.0.2.10", 51000)}
    request.headers = {}
    request.client = MagicMock(host="192.0.2.10")

    async def call_next(_req):  # noqa: ANN001
        return "response"

    mock_logger = MagicMock()
    mock_logger.log_security_event = AsyncMock()

    async def _drive() -> None:
        middleware = mod.TLSHandshakeTelemetryMiddleware()
        with patch("api.infrastructure.logging.audit_logger.audit_logger", mock_logger):
            assert await middleware(request, call_next) == "response"
            assert await middleware(request, call_next) == "response"
            for _ in range(50):
                await asyncio.sleep(0)
                if mock_logger.log_security_event.await_count:
                    break
            await asyncio.sleep(0)

    asyncio.run(_drive())

    assert mock_logger.log_security_event.await_count == 1
    kwargs = mock_logger.log_security_event.await_args.kwargs
    assert kwargs["event_type"] == "tls_handshake"
    assert kwargs["details"]["tls_version"] in {"TLSv1.2", "TLSv1.3"}


def test_session_id_falls_back_to_transport_identity():
    from api.infrastructure.middleware.tls_handshake_telemetry import (
        _extract_ssl_facts,
    )

    ssl_object = MagicMock(spec=["cipher", "session"])
    ssl_object.cipher = MagicMock(
        return_value=("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
    )
    ssl_object.session = None

    transport = _FakeTransport({"ssl_object": ssl_object})
    request = MagicMock()
    request.scope = {"transport": transport}

    facts = _extract_ssl_facts(request)
    assert facts is not None
    assert facts["session_id"] == f"t{id(transport):x}"
