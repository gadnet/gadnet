from __future__ import annotations

import asyncio
import contextlib
import hashlib
import ipaddress
import json
import ssl
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.federation import gateway as G
from api.federation import handshake as H
from api.federation import serve as SV
from api.federation import service as S
from api.federation import terms as T
from api.federation import web_proxy as WP

ZONES = {
    "trusted": {"name": "Trusted", "subnet": "10.0.1.0/24", "gateway": "10.0.1.1"},
    "admin": {"name": "Admin", "subnet": "10.0.9.0/24", "gateway": "10.0.9.1"},
    "isolation": {
        "name": "Isolation",
        "subnet": "10.0.99.0/24",
        "gateway": "10.0.99.1",
    },
}
CERT_SHA = "aa" * 32


@pytest.fixture
def zones(monkeypatch):
    monkeypatch.setattr(T, "_zones", lambda: ZONES)
    monkeypatch.setattr(T, "_router_addresses", set)
    monkeypatch.setattr(
        T, "_excluded_targets", lambda: frozenset({"admin", "isolation"})
    )


def _self_signed_cert(hostname: str, tmp_path, stem: str):
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(UTC)
    cn = hostname if len(hostname) <= 64 else hostname[:60]
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=7))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(hostname)]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    cert_path = tmp_path / f"{stem}.pem"
    key_path = tmp_path / f"{stem}.key"
    cert_path.write_bytes(cert_pem)
    key_path.write_bytes(key_pem)
    sha256 = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    return cert_path, key_path, sha256


class _Pair:

    def __init__(self, ws):
        self._ws = ws

    async def receive_bytes(self) -> bytes:
        return await asyncio.to_thread(self._ws.receive_bytes)

    async def send_bytes(self, data: bytes) -> None:
        await asyncio.to_thread(self._ws.send_bytes, data)


def test_upstream_terms_validation_and_offer_exclusion(routers, zones):
    from tests.unit.federation.test_federation_terms import _pair

    _fp_a, fp_b = _pair(routers)
    routers.use("a")

    base = {
        "name": "Panel",
        "protocol": "https",
        "port": 443,
        "target_host": "10.0.1.20",
        "public_name": "panel.firma.lan",
        "upstream_host": "Panel.Firma.PL.",
        "upstream_cert_sha256": "AB" * 32,
    }
    view = T.set_terms(fp_b, [base], [], {"mode": "router"})
    assert view["offered"][0]["upstream_host"] == "panel.firma.pl"
    assert view["offered"][0]["upstream_cert_sha256"] == "ab" * 32
    assert view["offered_links"][0]["upstream_host"] == "panel.firma.pl"

    offer = T.create_offer(fp_b)
    dumped = json.dumps(offer)
    assert "upstream_host" not in dumped
    assert "upstream_cert_sha256" not in dumped
    assert "panel.firma.pl" not in dumped

    with pytest.raises(S.FederationError) as exc:
        T.set_terms(
            fp_b,
            [dict(base, public_name="panel.firma.pl")],
            [],
            {"mode": "router"},
        )
    assert exc.value.code == "service_upstream_local_name"

    for local_name in (
        "panel.lan",
        "panel.internal",
        "panel.home.arpa",
        "panel.gadnet",
        "panel.gadnet.local",
    ):
        T.set_terms(
            fp_b,
            [dict(base, public_name=local_name, upstream_cert_sha256=None)],
            [],
            {"mode": "router"},
        )

    for proto in ("tcp", "udp", "ws", "wss", "turn"):
        with pytest.raises(S.FederationError) as exc:
            T.set_terms(
                fp_b,
                [
                    dict(
                        base,
                        protocol=proto,
                        upstream_cert_sha256=None,
                    )
                ],
                [],
                {"mode": "router"},
            )
        assert exc.value.code == "service_invalid"

    with pytest.raises(S.FederationError) as exc:
        T.set_terms(
            fp_b,
            [dict(base, protocol="http", public_name="panel.firma.pl")],
            [],
            {"mode": "router"},
        )
    assert exc.value.code == "service_invalid"

    T.set_terms(
        fp_b,
        [
            dict(
                base,
                protocol="http",
                port=8080,
                public_name="panel.firma.pl",
                upstream_cert_sha256=None,
            )
        ],
        [],
        {"mode": "router"},
    )


def test_local_tls_eligible():
    assert WP.local_tls_eligible("0123456789ab.panel.lan")
    assert WP.local_tls_eligible("0123456789ab.panel.internal")
    assert WP.local_tls_eligible("0123456789ab.panel.home.arpa")
    assert WP.local_tls_eligible("0123456789ab.panel.gadnet")
    assert WP.local_tls_eligible("0123456789ab.panel.gadnet.local")
    assert not WP.local_tls_eligible("0123456789ab.panel.firma.pl")
    assert not WP.local_tls_eligible("admin.gadnet.lan")
    assert not WP.local_tls_eligible(None)


def test_handshake_proxy_tls_and_ready_mode(routers):
    routers.use("b")
    key_b = S.ensure_key()
    hello, _nonce = H.client_hello(key_b, "0a1b2c3d", proxy_tls=True)
    assert H.hello_proxy_tls(hello) is True
    hello_plain, _nonce2 = H.client_hello(key_b, "0a1b2c3d")
    assert H.hello_proxy_tls(hello_plain) is False

    assert H.ready_mode(H.ready("http_proxy")) == "http_proxy"
    assert H.ready_mode(H.ready()) is None

    with pytest.raises(H.HandshakeError) as exc:
        H.decode(H.refused("proxy_tls_required"), "ready")
    assert exc.value.code == "proxy_tls_required"


@pytest.mark.asyncio
async def test_http_proxy_rewrites_headers_cookies_location_and_guards(monkeypatch):
    seen_requests: list[str] = []

    async def backend(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        try:
            raw = await reader.readuntil(b"\r\n\r\n")
            seen_requests.append(raw.decode("latin-1"))
            if b"POST /login " in raw:
                body = (
                    f"HTTP/1.1 302 Found\r\n"
                    f"Location: http://panel.firma.pl:{port}/dashboard\r\n"
                    f"Set-Cookie: sid=abc; Domain=.firma.pl; Path=/; HttpOnly\r\n"
                    f"Set-Cookie: other=1; Domain=other.example; Path=/\r\n"
                    f"Content-Length: 0\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("latin-1")
                writer.write(body)
            else:
                writer.write(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                )
            await writer.drain()
        finally:
            writer.close()

    server = await asyncio.start_server(backend, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    ext_host = "0123456789ab.panel.firma.pl"
    svc = T.LocalService(
        id="0a1b2c3d",
        name="Panel",
        protocol="http",
        port=port,
        target_host="127.0.0.1",
        public_name="panel.firma.pl",
        upstream_host="panel.firma.pl",
    )

    class _FakeWs:
        def __init__(self, payload: bytes):
            self._q: asyncio.Queue[bytes | None] = asyncio.Queue()
            self._q.put_nowait(payload)
            self._q.put_nowait(None)
            self.sent = bytearray()

        async def receive_bytes(self) -> bytes:
            item = await self._q.get()
            if item is None:
                raise EOFError
            return item

        async def send_bytes(self, data: bytes) -> None:
            self.sent.extend(data)

    async def never_judge() -> str:
        await asyncio.Event().wait()
        return "idle"

    try:
        req = (
            f"POST /login HTTP/1.1\r\n"
            f"Host: {ext_host}:{port}\r\n"
            f"Origin: http://{ext_host}:{port}\r\n"
            f"Referer: http://{ext_host}:{port}/form?a=1\r\n"
            f"X-Forwarded-Host: evil.example\r\n"
            f"X-Forwarded-Proto: ftp\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("latin-1")
        ws = _FakeWs(req)
        await WP.proxy_http_stream(ws, svc, ext_host, never_judge(), lambda: None)
        out = bytes(ws.sent).decode("latin-1")
        assert f"Location: http://{ext_host}:{port}/dashboard\r\n" in out
        assert "Set-Cookie: sid=abc; Path=/; HttpOnly\r\n" in out
        assert "Set-Cookie: other=1; Domain=other.example; Path=/\r\n" in out

        upstream_req = seen_requests[-1]
        assert f"Host: panel.firma.pl:{port}\r\n" in upstream_req
        assert f"Origin: http://panel.firma.pl:{port}\r\n" in upstream_req
        assert f"Referer: http://panel.firma.pl:{port}/form?a=1\r\n" in upstream_req
        assert "X-Forwarded-Host" not in upstream_req
        assert "X-Forwarded-Proto: http\r\n" in upstream_req

        bad_host = _FakeWs(
            b"GET / HTTP/1.1\r\nHost: wrong.example\r\nConnection: close\r\n\r\n"
        )
        reason = await WP.proxy_http_stream(
            bad_host, svc, ext_host, never_judge(), lambda: None
        )
        assert reason == "misdirected"
        assert bytes(bad_host.sent).startswith(b"HTTP/1.1 421 Misdirected Request")

        smuggle = _FakeWs(
            f"POST / HTTP/1.1\r\nHost: {ext_host}\r\n"
            "Content-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n".encode("latin-1")
        )
        reason = await WP.proxy_http_stream(
            smuggle, svc, ext_host, never_judge(), lambda: None
        )
        assert reason == "protocol"
        assert bytes(smuggle.sent).startswith(b"HTTP/1.1 400 Bad Request")
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.asyncio
async def test_https_split_tls_pin_and_ca_and_websocket_upgrade(tmp_path, monkeypatch):
    backend_cert, backend_key, backend_pin = _self_signed_cert(
        "panel.firma.pl", tmp_path, "backend"
    )
    proxy_cert, proxy_key, _proxy_pin = _self_signed_cert(
        "0123456789ab.panel.firma.lan", tmp_path, "proxy"
    )

    observed_sni: list[str] = []
    observed_host: list[str] = []

    async def tls_backend(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        try:
            raw = await reader.readuntil(b"\r\n\r\n")
            text = raw.decode("latin-1")
            for line in text.split("\r\n")[1:]:
                if line.lower().startswith("host:"):
                    observed_host.append(line.split(":", 1)[1].strip())
            if "Upgrade: websocket" in text:
                writer.write(
                    b"HTTP/1.1 101 Switching Protocols\r\n"
                    b"Upgrade: websocket\r\n"
                    b"Connection: Upgrade\r\n\r\n"
                )
                await writer.drain()
                data = await reader.readexactly(5)
                writer.write(b"ECHO:" + data)
                await writer.drain()
                return
            writer.write(
                f"HTTP/1.1 302 Found\r\n"
                f"Location: https://panel.firma.pl:{backend_port}/home\r\n"
                f"Content-Length: 0\r\n"
                f"Connection: close\r\n\r\n".encode("latin-1")
            )
            await writer.drain()
        finally:
            writer.close()

    backend_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    backend_ssl.minimum_version = ssl.TLSVersion.TLSv1_2
    backend_ssl.load_cert_chain(str(backend_cert), str(backend_key))
    backend_ssl.sni_callback = lambda _ssl, name, _ctx: observed_sni.append(name or "")
    backend_server = await asyncio.start_server(
        tls_backend, "127.0.0.1", 0, ssl=backend_ssl
    )
    backend_port = backend_server.sockets[0].getsockname()[1]

    ext_host = "0123456789ab.panel.firma.lan"
    svc = T.LocalService(
        id="0a1b2c3d",
        name="Panel",
        protocol="https",
        port=backend_port,
        target_host="127.0.0.1",
        public_name="panel.firma.lan",
        upstream_host="panel.firma.pl",
        upstream_cert_sha256=backend_pin,
    )

    class _QueueWs:
        def __init__(self):
            self.inbox: asyncio.Queue[bytes | None] = asyncio.Queue()
            self.outbox: asyncio.Queue[bytes] = asyncio.Queue()

        async def receive_bytes(self) -> bytes:
            item = await self.inbox.get()
            if item is None:
                raise EOFError
            return item

        async def send_bytes(self, data: bytes) -> None:
            await self.outbox.put(data)

    async def never_judge() -> str:
        await asyncio.Event().wait()
        return "idle"

    try:
        qws = _QueueWs()
        qws.inbox.put_nowait(
            f"GET /login HTTP/1.1\r\nHost: {ext_host}:{backend_port}\r\nConnection: close\r\n\r\n".encode(
                "latin-1"
            )
        )
        await WP.proxy_http_stream(qws, svc, ext_host, never_judge(), lambda: None)
        collected = bytearray()
        while not qws.outbox.empty():
            collected.extend(qws.outbox.get_nowait())
        assert (
            f"Location: https://{ext_host}:{backend_port}/home\r\n"
            in collected.decode("latin-1")
        )
        assert observed_sni[-1] == "panel.firma.pl"
        assert observed_host[-1] == f"panel.firma.pl:{backend_port}"

        bad_svc = svc.model_copy(update={"upstream_cert_sha256": "ff" * 32})
        qws_bad = _QueueWs()
        qws_bad.inbox.put_nowait(
            f"GET / HTTP/1.1\r\nHost: {ext_host}:{backend_port}\r\nConnection: close\r\n\r\n".encode(
                "latin-1"
            )
        )
        await WP.proxy_http_stream(
            qws_bad, bad_svc, ext_host, never_judge(), lambda: None
        )
        assert (await qws_bad.outbox.get()).startswith(b"HTTP/1.1 502 Bad Gateway")

        qws_up = _QueueWs()
        qws_up.inbox.put_nowait(
            f"GET /ws HTTP/1.1\r\nHost: {ext_host}:{backend_port}\r\n"
            f"Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n".encode("latin-1")
        )
        task = asyncio.create_task(
            WP.proxy_http_stream(qws_up, svc, ext_host, never_judge(), lambda: None)
        )
        head = await asyncio.wait_for(qws_up.outbox.get(), timeout=2)
        assert head.startswith(b"HTTP/1.1 101 Switching Protocols")
        qws_up.inbox.put_nowait(b"hello")
        echoed = await asyncio.wait_for(qws_up.outbox.get(), timeout=2)
        assert echoed == b"ECHO:hello"
        await asyncio.wait_for(task, timeout=2)

        monkeypatch.setattr(
            "api.core.config.get_config",
            lambda: type(
                "C",
                (),
                {"security": type("S", (), {"CA_DIR": str(tmp_path)})()},
            )(),
        )
        (tmp_path / "root_ca.crt").write_bytes(backend_cert.read_bytes())
        ca_svc = svc.model_copy(update={"upstream_cert_sha256": None})
        qws_ca = _QueueWs()
        qws_ca.inbox.put_nowait(
            f"GET /ca HTTP/1.1\r\nHost: {ext_host}:{backend_port}\r\nConnection: close\r\n\r\n".encode(
                "latin-1"
            )
        )
        await WP.proxy_http_stream(
            qws_ca, ca_svc, ext_host, never_judge(), lambda: None
        )
        assert (await qws_ca.outbox.get()).startswith(b"HTTP/1.1 302 Found")

        def _provider(hostname: str) -> ssl.SSLContext:
            assert hostname == ext_host
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            ctx.load_cert_chain(str(proxy_cert), str(proxy_key))
            return ctx

        monkeypatch.setattr(WP, "_test_ssl_context_provider", _provider)
        assert WP.can_proxy_tls(ext_host)

        async def split_handler(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ):
            writer.transport.pause_reading()
            await asyncio.sleep(0.02)
            ctx = await WP.proxy_ssl_context(ext_host)
            assert ctx is not None
            tls_reader, tls_writer = await WP.upgrade_client_tls(reader, writer, ctx)
            try:
                req_line = await tls_reader.readline()
                assert req_line.startswith(b"GET /hello ")
                tls_writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                await tls_writer.drain()
            finally:
                tls_writer.close()

        gw_server = await asyncio.start_server(split_handler, "127.0.0.1", 0)
        gw_port = gw_server.sockets[0].getsockname()[1]
        try:
            client_ctx = ssl.create_default_context(cafile=str(proxy_cert))
            creader, cwriter = await asyncio.open_connection(
                "127.0.0.1",
                gw_port,
                ssl=client_ctx,
                server_hostname=ext_host,
            )
            cwriter.write(
                f"GET /hello HTTP/1.1\r\nHost: {ext_host}\r\nConnection: close\r\n\r\n".encode()
            )
            await cwriter.drain()
            resp = await asyncio.wait_for(creader.read(), timeout=3)
            assert resp.endswith(b"OK")
            cwriter.close()
        finally:
            gw_server.close()
            await gw_server.wait_closed()
    finally:
        backend_server.close()
        await backend_server.wait_closed()


def test_serve_refuses_https_upstream_without_proxy_tls(routers, monkeypatch):
    from tests.unit.federation.test_federation_terms import _pair

    fp_a, fp_b = _pair(routers)
    routers.use("a")
    monkeypatch.setattr(T, "_zones", lambda: ZONES)
    monkeypatch.setattr(T, "_router_addresses", set)
    monkeypatch.setattr(SV, "own_certificate_sha256", lambda: CERT_SHA)
    T.set_terms(
        fp_b,
        [
            {
                "id": "0a1b2c3d",
                "name": "Panel",
                "protocol": "https",
                "port": 443,
                "target_host": "10.0.1.20",
                "public_name": "panel.firma.lan",
                "upstream_host": "panel.firma.pl",
            }
        ],
        [],
        {"mode": "router"},
    )
    app = FastAPI()
    app.include_router(SV.federation_stream_router)
    routers.use("b")
    key_b = S.ensure_key()
    routers.use("a")
    with TestClient(app) as client, client.websocket_connect(
        "/federation/v1/stream"
    ) as ws:
        hello, nonce = H.client_hello(key_b, "0a1b2c3d", proxy_tls=False)
        ws.send_bytes(hello)
        challenge = ws.receive_bytes()
        proof = H.client_proof(
            key_b,
            challenge,
            expected_server=fp_a,
            observed_cert=CERT_SHA,
            client_nonce=nonce,
            service="0a1b2c3d",
        )
        ws.send_bytes(proof)
        reply = json.loads(ws.receive_bytes())
        assert reply == {"type": "refused", "reason": "proxy_tls_required"}


@pytest.mark.asyncio
async def test_serve_kick_recheck_closes_active_proxy_stream(monkeypatch, zones):
    svc = T.LocalService(
        id="0a1b2c3d",
        name="Panel",
        protocol="http",
        port=8080,
        target_host="10.0.1.20",
        public_name="panel.firma.lan",
        upstream_host="panel.firma.pl",
    )
    fp = "ab" * 32
    state = {"suspended": False}
    monkeypatch.setattr(
        S,
        "trusted_routers",
        lambda: [
            {
                "fingerprint": fp,
                "label": "B",
                "offered": [svc.model_dump(mode="json")],
                "suspended": state["suspended"],
            }
        ],
    )
    monkeypatch.setattr(SV, "recheck_seconds", lambda: 60)

    class _IdleWs:
        async def receive_bytes(self):
            await asyncio.Event().wait()

        async def send_bytes(self, _data):
            pass

    last = {"io": 0.0}
    import time

    last["io"] = time.monotonic()
    task = asyncio.create_task(
        WP.proxy_http_stream(
            _IdleWs(),
            svc,
            "0123456789ab.panel.firma.lan",
            SV._judge(fp, svc, last),
            lambda: None,
        )
    )
    await asyncio.sleep(0.05)
    state["suspended"] = True
    SV.kick_recheck()
    assert await asyncio.wait_for(task, timeout=2.0) == "suspended"


def test_source_allowed_unwraps_ipv4_mapped_ipv6():
    assert G._source_allowed("::ffff:192.168.10.50", ("192.168.10.0/24",)) is True
    assert G._source_allowed("::ffff:10.0.0.5", ("192.168.10.0/24",)) is False


@pytest.mark.asyncio
async def test_upgrade_client_tls_survives_writer_rebind_and_keepalive(
    tmp_path, monkeypatch
):
    import gc

    host = "0123456789ab.panel.firma.lan"
    cert_path, key_path, _pin = _self_signed_cert(host, tmp_path, "keepalive")

    def _provider(hostname: str) -> ssl.SSLContext:
        assert hostname == host
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(str(cert_path), str(key_path))
        return ctx

    monkeypatch.setattr(WP, "_test_ssl_context_provider", _provider)

    async def split_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        writer.transport.pause_reading()
        await asyncio.sleep(0.02)
        ctx = await WP.proxy_ssl_context(host)
        assert ctx is not None
        reader, writer = await WP.upgrade_client_tls(reader, writer, ctx)
        gc.collect()
        try:
            for idx in range(2):
                head = await reader.readuntil(b"\r\n\r\n")
                if b"POST /big " in head:
                    body_in = await reader.readexactly(256 * 1024)
                    assert len(body_in) == 256 * 1024
                await asyncio.sleep(0.02)
                body = f"resp-{idx}".encode()
                writer.write(
                    f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\n\r\n".encode()
                    + body
                )
                await writer.drain()
        finally:
            writer.close()

    server = await asyncio.start_server(split_handler, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        cli_ctx = ssl.create_default_context(cafile=str(cert_path))
        cr, cw = await asyncio.open_connection(
            "127.0.0.1", port, ssl=cli_ctx, server_hostname=host
        )
        cw.write(f"GET /first HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
        await cw.drain()
        await cr.readuntil(b"\r\n\r\n")
        assert await asyncio.wait_for(cr.readexactly(6), timeout=3) == b"resp-0"

        payload = b"X" * (256 * 1024)
        cw.write(
            f"POST /big HTTP/1.1\r\nHost: {host}\r\nContent-Length: {len(payload)}\r\n\r\n".encode()
            + payload
        )
        await cw.drain()
        await cr.readuntil(b"\r\n\r\n")
        assert await asyncio.wait_for(cr.readexactly(6), timeout=3) == b"resp-1"
        cw.close()
    finally:
        server.close()
        await server.wait_closed()


from _federation_helpers import requires_pq


@requires_pq
@pytest.mark.asyncio
async def test_split_tls_end_to_end_real_ca_and_relay(tmp_path, monkeypatch):
    import functools
    import socket
    import sys
    import threading
    import time
    from pathlib import Path

    import uvicorn
    from aiohttp import web

    from api.browser import remote_config, remote_transport
    from api.certificates import internal_ca as ica_mod
    from api.certificates import manager as mgr_mod
    from api.core import database
    from api.core.config import get_config
    from api.federation import protocol as P
    from api.federation import relays as R
    from api.federation.crypto import HybridPrivateKey

    fed_b_dir = tmp_path / "fed_b"
    backend_dir = tmp_path / "backend"
    relay_dir = tmp_path / "relay"
    for d in (fed_b_dir, backend_dir, relay_dir):
        d.mkdir()

    def _local_write_priv(path, content, mode="644", owner=None, **kwargs):
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            p.write_bytes(content)
        else:
            p.write_text(content, encoding="utf-8")

    monkeypatch.chdir(tmp_path)
    cfg = get_config()
    monkeypatch.setattr(ica_mod, "_write_file_privileged", _local_write_priv)
    monkeypatch.setattr(ica_mod, "IS_DEVELOPMENT", True)
    monkeypatch.setattr(cfg.security, "CA_DIR", str(tmp_path / "config" / "ca"))
    monkeypatch.setattr(S, "state_dir", lambda: fed_b_dir)

    ca_b = ica_mod.InternalCAManager()
    assert (await ca_b._create_root_ca()).get("success")
    assert (await ca_b._create_intermediate_ca()).get("success")

    monkeypatch.setattr(ica_mod, "get_internal_ca_manager", lambda: ca_b)
    monkeypatch.setattr(mgr_mod, "get_internal_ca_manager", lambda: ca_b)
    monkeypatch.setattr(
        ca_b, "ensure_ca_infrastructure", lambda: _async_val({"success": True})
    )
    monkeypatch.setattr(WP, "_test_ssl_context_provider", None)

    be_cert, be_key, be_pin = _self_signed_cert("panel.firma.pl", backend_dir, "be")
    be_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    be_ssl.load_cert_chain(str(be_cert), str(be_key))
    be_seen: list[tuple[str, str | None, str | None, str | None, str | None]] = []

    async def backend_handler(r: asyncio.StreamReader, w: asyncio.StreamWriter):
        try:
            while True:
                head = await r.readuntil(b"\r\n\r\n")
                lines = head.decode("latin-1").split("\r\n")
                req_line = lines[0]
                hdrs = {
                    k.strip().lower(): v.strip()
                    for line in lines[1:]
                    if ":" in line
                    for k, v in [line.split(":", 1)]
                }
                be_seen.append(
                    (
                        req_line,
                        hdrs.get("host"),
                        hdrs.get("origin"),
                        hdrs.get("referer"),
                        hdrs.get("x-forwarded-proto"),
                    )
                )
                if req_line.startswith("GET /login "):
                    body = b"redirecting"
                    resp = (
                        f"HTTP/1.1 302 Found\r\n"
                        f"Location: https://panel.firma.pl:{be_port}/dashboard\r\n"
                        f"Set-Cookie: sid=secret123; Domain=panel.firma.pl; Path=/; HttpOnly; Secure\r\n"
                        f"Content-Length: {len(body)}\r\n\r\n"
                    ).encode("latin-1") + body
                    w.write(resp)
                    await w.drain()
                elif req_line.startswith("GET /dashboard "):
                    body = b"<html><body>Tajny panel firmy A!</body></html>"
                    resp = (
                        f"HTTP/1.1 200 OK\r\n"
                        f"Content-Type: text/html; charset=utf-8\r\n"
                        f"Content-Length: {len(body)}\r\n\r\n"
                    ).encode("latin-1") + body
                    w.write(resp)
                    await w.drain()
                    break
                else:
                    break
        except asyncio.IncompleteReadError:
            pass
        finally:
            w.close()

    be_srv = await asyncio.start_server(backend_handler, "127.0.0.1", 0, ssl=be_ssl)
    be_port = be_srv.sockets[0].getsockname()[1]

    relay_cert, relay_key, relay_pin = _self_signed_cert(
        "relay.local", relay_dir, "relay"
    )
    relay_code = Path(__file__).resolve().parents[3] / "services" / "browser-relay"
    sys.path.insert(0, str(relay_code))
    try:
        import server as relay_mod
    finally:
        sys.path.remove(str(relay_code))
    relay_app = relay_mod.create_app({})
    relay_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    relay_ssl.load_cert_chain(str(relay_cert), str(relay_key))
    relay_runner = web.AppRunner(relay_app)
    await relay_runner.setup()
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        relay_port = s.getsockname()[1]
    await web.TCPSite(
        relay_runner, "127.0.0.1", relay_port, ssl_context=relay_ssl
    ).start()
    relay_url = f"wss://127.0.0.1:{relay_port}/v1"

    key_a = HybridPrivateKey.generate()
    key_b = HybridPrivateKey.generate()
    a_cert, a_key, a_sha = _self_signed_cert("router-a.lan", fed_b_dir, "a")
    published_name = P.partner_name(key_a.public.fingerprint, "panel.firma.lan")
    assert published_name is not None

    app_a = FastAPI()
    app_a.include_router(SV.federation_stream_router)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        a_port = s.getsockname()[1]

    svc_id = "11223344"
    a_trusted = [
        {
            "fingerprint": key_b.public.fingerprint,
            "label": "Router B",
            "offered": [
                {
                    "id": svc_id,
                    "name": "Panel Firmy",
                    "protocol": "https",
                    "port": be_port,
                    "target_host": "127.0.0.1",
                    "public_name": "panel.firma.lan",
                    "upstream_host": "panel.firma.pl",
                    "upstream_cert_sha256": be_pin,
                }
            ],
        }
    ]

    class _RouterBService:
        def _load_key(self):
            return key_b

        def trusted_routers(self):
            return [{"fingerprint": key_a.public.fingerprint, "label": "Router A"}]

        def __getattr__(self, name):
            return getattr(S, name)

    class _Db:
        def __init__(self):
            self.rows = {}

        async def get(self, k):
            return self.rows.get(k)

        async def set(self, k, v):
            self.rows[k] = v
            return True

    async def enrol(config, relay=None, pin=None, extra_client_digests=None):
        relay_app["relay"].add_channel(
            config["channel"],
            remote_transport.role_digests(config, extra_client_digests),
        )

    monkeypatch.setattr(database, "db", _Db())
    monkeypatch.setattr(remote_config, "relay_url", lambda: "wss://unused.example/v1")
    monkeypatch.setattr(remote_transport, "register_transport", enrol)
    monkeypatch.setattr(G, "_relay_connector", remote_transport.relay_connector)
    monkeypatch.setattr(G, "S", _RouterBService())
    monkeypatch.setattr(R, "custom_relays", lambda: {relay_url: relay_pin})
    monkeypatch.setattr(SV, "own_certificate_sha256", lambda: a_sha)
    monkeypatch.setattr(S, "_load_key", lambda: key_a)
    monkeypatch.setattr(S, "trusted_routers", lambda: a_trusted)
    monkeypatch.setattr(
        T,
        "_zones",
        lambda: {"lan": {"subnet": "127.0.0.0/8", "gateway": "127.255.255.254"}},
    )
    monkeypatch.setattr(T, "check_received_relay", lambda _relay: None)

    uv_srv = uvicorn.Server(
        uvicorn.Config(
            app_a,
            host="127.0.0.1",
            port=a_port,
            ssl_certfile=str(a_cert),
            ssl_keyfile=str(a_key),
            log_level="warning",
            ws="websockets",
            lifespan="off",
        )
    )
    t_a = threading.Thread(target=uv_srv.run, daemon=True)
    t_a.start()
    deadline = time.monotonic() + 15
    while not uv_srv.started:
        assert time.monotonic() < deadline, "router A did not start"
        await asyncio.sleep(0.05)

    gw_srv = None
    gw_port = None
    try:
        await R._reconcile(a_port)
        deadline = time.monotonic() + 10
        while not R.STATE.get(relay_url, {}).get("connected"):
            assert time.monotonic() < deadline, R.STATE
            await asyncio.sleep(0.05)

        admission = await R.transport_for(
            {"mode": "custom", "url": relay_url, "certificate_sha256": relay_pin}
        )
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            gw_port = s.getsockname()[1]

        route = G.Route(
            partner=key_a.public.fingerprint,
            partner_label="Router A",
            service=svc_id,
            name="Panel Firmy",
            public_name=published_name,
            protocol="https",
            port=be_port,
            address="198.18.77.1",
            local_port=gw_port,
            sources=("127.0.0.0/8",),
            relay=admission,
        )
        G._routes[gw_port] = route
        gw_srv = await asyncio.start_server(
            functools.partial(G._handle, gw_port), "127.0.0.1", gw_port
        )

        browser_ssl = ssl.create_default_context(cafile=str(ca_b.root_ca_cert))
        browser_ssl.check_hostname = True
        browser_ssl.verify_mode = ssl.CERT_REQUIRED

        cr, cw = await asyncio.open_connection(
            "127.0.0.1", gw_port, ssl=browser_ssl, server_hostname=published_name
        )
        try:
            ssl_obj = cw.get_extra_info("ssl_object")
            assert ssl_obj.version() == "TLSv1.3"
            sans = ssl_obj.getpeercert().get("subjectAltName", ())
            assert ("DNS", published_name) in sans

            cp, kp = WP._proxy_cert_paths(published_name)
            assert WP._cached_cert_valid(cp, kp, published_name) is True

            req1 = (
                f"GET /login HTTP/1.1\r\n"
                f"Host: {published_name}:{be_port}\r\n"
                f"Origin: https://{published_name}:{be_port}\r\n"
                f"Referer: https://{published_name}:{be_port}/start\r\n\r\n"
            ).encode("latin-1")
            cw.write(req1)
            await cw.drain()
            resp1_head = (
                await asyncio.wait_for(cr.readuntil(b"\r\n\r\n"), timeout=5)
            ).decode("latin-1")
            resp1_body = await asyncio.wait_for(
                cr.readexactly(len(b"redirecting")), timeout=5
            )
            assert resp1_head.startswith("HTTP/1.1 302 Found")
            assert (
                f"Location: https://{published_name}:{be_port}/dashboard" in resp1_head
            )
            assert "Domain=panel.firma.pl" not in resp1_head
            assert "sid=secret123" in resp1_head
            assert resp1_body == b"redirecting"

            req2 = (
                f"GET /dashboard HTTP/1.1\r\n"
                f"Host: {published_name}:{be_port}\r\n"
                f"Cookie: sid=secret123\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("latin-1")
            cw.write(req2)
            await cw.drain()
            resp2_head = (
                await asyncio.wait_for(cr.readuntil(b"\r\n\r\n"), timeout=5)
            ).decode("latin-1")
            resp2_body = await asyncio.wait_for(cr.read(), timeout=5)
            assert resp2_head.startswith("HTTP/1.1 200 OK")
            assert "Tajny panel firmy A!" in resp2_body.decode("utf-8")

            assert be_seen[0][1] == f"panel.firma.pl:{be_port}"
            assert be_seen[0][2] == f"https://panel.firma.pl:{be_port}"
            assert be_seen[0][3] == f"https://panel.firma.pl:{be_port}/start"
            assert be_seen[0][4] == "https"
        finally:
            cw.close()
    finally:
        if gw_port is not None:
            G._routes.pop(gw_port, None)
        if gw_srv is not None:
            gw_srv.close()
            await gw_srv.wait_closed()
        await R.stop()
        uv_srv.should_exit = True
        t_a.join(timeout=5)
        await relay_runner.cleanup()
        be_srv.close()
        await be_srv.wait_closed()


async def _async_val(value):
    return value
