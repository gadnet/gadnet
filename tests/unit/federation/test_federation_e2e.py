from __future__ import annotations

import asyncio
import contextlib
import datetime as dt
import functools
import socket
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from _federation_helpers import requires_pq

from api.federation import gateway as G
from api.federation import handshake as H
from api.federation import serve as SV
from api.federation import service as S
from api.federation import terms as T
from api.federation.crypto import HybridPrivateKey

pytestmark = requires_pq

SERVICE = "0a1b2c3d"


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _self_signed(directory: Path) -> tuple[str, str, str]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "gadnet.lan")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = directory / "a.crt", directory / "a.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    digest = H.certificate_sha256(cert.public_bytes(serialization.Encoding.DER))
    return str(cert_path), str(key_path), digest


class _KeyOf:

    def __init__(self, key: HybridPrivateKey, peer: str | None = None) -> None:
        self._key = key
        self._peer = peer

    def _load_key(self) -> HybridPrivateKey:
        return self._key

    def trusted_routers(self) -> list[dict[str, Any]]:
        if self._peer is None:
            return []
        return [{"fingerprint": self._peer}]

    def __getattr__(self, name: str) -> Any:
        return getattr(S, name)


@pytest.fixture
def pair(routers, monkeypatch, tmp_path):
    import uvicorn
    from fastapi import FastAPI

    routers.use("a")
    key_a = S.ensure_key()
    key_b = HybridPrivateKey.generate()
    cert, cert_key, cert_sha = _self_signed(tmp_path)
    monkeypatch.setattr(SV, "own_certificate_sha256", lambda: cert_sha)
    monkeypatch.setattr(
        T,
        "_zones",
        lambda: {"lan": {"subnet": "127.0.0.0/8", "gateway": "127.255.255.254"}},
    )
    monkeypatch.setattr(SV, "recheck_seconds", lambda: 0.2)

    state: dict[str, Any] = {"trusted": True, "echo_port": 0, "protocol": "tcp"}

    def trusted() -> list[dict[str, Any]]:
        if not state["trusted"]:
            return []
        return [
            {
                "fingerprint": key_b.public.fingerprint,
                "label": "B",
                "offered": [
                    {
                        "id": SERVICE,
                        "name": "Echo",
                        "protocol": state["protocol"],
                        "port": state["echo_port"],
                        "target_host": "127.0.0.1",
                        "public_name": "echo.example",
                    }
                ],
            }
        ]

    monkeypatch.setattr(S, "trusted_routers", trusted)

    app = FastAPI()
    app.include_router(SV.federation_stream_router)
    a_port = _free_port()
    server = uvicorn.Server(
        uvicorn.Config(
            app,
            host="127.0.0.1",
            port=a_port,
            ssl_certfile=cert,
            ssl_keyfile=cert_key,
            log_level="warning",
            ws="websockets",
            lifespan="off",
        )
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 15
    while not server.started:
        assert time.monotonic() < deadline, "router A did not start"
        time.sleep(0.05)

    import aiohttp

    from api.core import config

    monkeypatch.setattr(config, "router_hostname", lambda: "gadnet.lan")
    monkeypatch.setattr(G, "S", _KeyOf(key_b, peer=key_a.public.fingerprint))
    monkeypatch.setattr(
        G, "_relay_connector", lambda pin: aiohttp.TCPConnector(ssl=False)
    )
    monkeypatch.setattr(G.T, "check_received_relay", lambda relay: None)
    yield SimpleNamespace(
        key_a=key_a, key_b=key_b, a_port=a_port, state=state, server=server
    )
    server.should_exit = True
    thread.join(10)


async def _relay(a_port: int) -> tuple[Any, str]:
    from aiohttp import WSMsgType, web

    async def client(request: web.Request) -> web.WebSocketResponse:
        assert request.headers["Authorization"] == "Bearer " + "s" * 43
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        reader, writer = await asyncio.open_connection("127.0.0.1", a_port)
        await ws.send_json({"ready": True})

        async def down() -> None:
            while data := await reader.read(65536):
                await ws.send_bytes(data)
            await ws.close()

        task = asyncio.create_task(down())
        async for message in ws:
            if message.type != WSMsgType.BINARY:
                break
            writer.write(message.data)
            await writer.drain()
        task.cancel()
        writer.close()
        return ws

    app = web.Application()
    app.router.add_get("/remote/v1/client/{channel}", client)
    runner = web.AppRunner(app)
    await runner.setup()
    port = _free_port()
    await web.TCPSite(runner, "127.0.0.1", port).start()
    return runner, f"ws://127.0.0.1:{port}/remote/v1"


async def _echo() -> tuple[asyncio.Server, int]:
    async def handle(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        with contextlib.suppress(ConnectionError):
            while data := await reader.read(4096):
                writer.write(data.upper())
                await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    return server, int(server.sockets[0].getsockname()[1])


@contextlib.asynccontextmanager
async def _gateway_b(pair, relay_url: str, sources: tuple[str, ...]):
    local = _free_port()
    route = G.Route(
        partner=pair.key_a.public.fingerprint,
        partner_label="A",
        service=SERVICE,
        name="Echo",
        public_name="echo.example",
        protocol="tcp",
        port=pair.state["echo_port"],
        address="198.18.77.1",
        local_port=local,
        sources=sources,
        relay={
            "url": relay_url,
            "certificate_sha256": None,
            "channel": "c" * 32,
            "client_secret": "s" * 43,
        },
    )
    G._routes[local] = route
    server = await asyncio.start_server(
        functools.partial(G._handle, local), "127.0.0.1", local
    )
    try:
        yield local
    finally:
        G._routes.pop(local, None)
        server.close()
        await server.wait_closed()


async def _read_until_closed(reader: asyncio.StreamReader, timeout: float) -> bytes:
    try:
        return await asyncio.wait_for(reader.read(), timeout)
    except ConnectionResetError:
        return b""


async def test_a_device_in_b_reaches_the_service_behind_a(pair):
    echo, pair.state["echo_port"] = await _echo()
    runner, relay_url = await _relay(pair.a_port)
    try:
        async with _gateway_b(pair, relay_url, ("127.0.0.0/8",)) as local:
            reader, writer = await asyncio.open_connection("127.0.0.1", local)
            writer.write(b"hello from b\n")
            await writer.drain()
            assert await asyncio.wait_for(reader.readline(), 20) == b"HELLO FROM B\n"
            writer.write(b"second line\n")
            await writer.drain()
            assert await asyncio.wait_for(reader.readline(), 10) == b"SECOND LINE\n"
            writer.close()
    finally:
        await runner.cleanup()
        echo.close()


async def test_withdrawing_trust_in_a_closes_the_open_stream(pair):
    echo, pair.state["echo_port"] = await _echo()
    runner, relay_url = await _relay(pair.a_port)
    try:
        async with _gateway_b(pair, relay_url, ("127.0.0.0/8",)) as local:
            reader, writer = await asyncio.open_connection("127.0.0.1", local)
            writer.write(b"ping\n")
            await writer.drain()
            assert await asyncio.wait_for(reader.readline(), 20) == b"PING\n"
            pair.state["trusted"] = False
            assert await _read_until_closed(reader, 10) == b""
            writer.close()
    finally:
        await runner.cleanup()
        echo.close()


async def test_a_zone_b_did_not_allow_gets_nothing(pair):
    echo, pair.state["echo_port"] = await _echo()
    runner, relay_url = await _relay(pair.a_port)
    try:
        async with _gateway_b(pair, relay_url, ("10.0.1.0/24",)) as local:
            reader, writer = await asyncio.open_connection("127.0.0.1", local)
            writer.write(b"ping\n")
            await writer.drain()
            assert await _read_until_closed(reader, 10) == b""
            writer.close()
    finally:
        await runner.cleanup()
        echo.close()


async def test_a_router_a_does_not_trust_is_refused_after_the_handshake(pair):
    echo, pair.state["echo_port"] = await _echo()
    pair.state["trusted"] = False
    runner, relay_url = await _relay(pair.a_port)
    try:
        async with _gateway_b(pair, relay_url, ("127.0.0.0/8",)) as local:
            reader, writer = await asyncio.open_connection("127.0.0.1", local)
            assert await _read_until_closed(reader, 20) == b""
            writer.close()
        assert (
            G.STATE["errors"][f"{pair.key_a.public.fingerprint}:{SERVICE}"]["code"]
            == "untrusted"
        )
    finally:
        await runner.cleanup()
        echo.close()


class _UdpPeer(asyncio.DatagramProtocol):
    def __init__(self, upper: bool) -> None:
        self.upper = upper
        self.received: asyncio.Queue[bytes] = asyncio.Queue()
        self.transport: Any = None

    def connection_made(self, transport: Any) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, addr: Any) -> None:
        if self.upper:
            self.transport.sendto(data.upper(), addr)
        else:
            self.received.put_nowait(data)


async def _udp(upper: bool = False) -> tuple[_UdpPeer, int]:
    loop = asyncio.get_running_loop()
    transport, peer = await loop.create_datagram_endpoint(
        lambda: _UdpPeer(upper), local_addr=("127.0.0.1", 0)
    )
    return peer, int(transport.get_extra_info("sockname")[1])


async def test_udp_datagrams_cross_both_routers_per_device_flow(pair):
    echo, pair.state["echo_port"] = await _udp(upper=True)
    pair.state["protocol"] = "udp"
    runner, relay_url = await _relay(pair.a_port)
    local = _free_port()
    route = G.Route(
        partner=pair.key_a.public.fingerprint,
        partner_label="A",
        service=SERVICE,
        name="Echo",
        public_name="echo.example",
        protocol="udp",
        port=pair.state["echo_port"],
        address="198.18.77.1",
        local_port=local,
        sources=("127.0.0.0/8",),
        relay={
            "url": relay_url,
            "certificate_sha256": None,
            "channel": "c" * 32,
            "client_secret": "s" * 43,
        },
        gateways=(("127.0.0.0/8", "127.0.0.1"),),
    )
    one, _ = await _udp()
    two, _ = await _udp()
    try:
        await G._sync_listeners([route])
        assert G._listening(route)
        one.transport.sendto(b"datagram one", ("127.0.0.1", local))
        two.transport.sendto(b"datagram two", ("127.0.0.1", local))
        assert await asyncio.wait_for(one.received.get(), 20) == b"DATAGRAM ONE"
        assert await asyncio.wait_for(two.received.get(), 20) == b"DATAGRAM TWO"
        one.transport.sendto(b"x" * 1400, ("127.0.0.1", local))
        one.transport.sendto(b"y", ("127.0.0.1", local))
        assert await asyncio.wait_for(one.received.get(), 10) == b"X" * 1400
        assert await asyncio.wait_for(one.received.get(), 10) == b"Y"
        assert G.udp_flows() == 2
        pair.state["trusted"] = False
        for _ in range(100):
            if G.udp_flows() == 0:
                break
            await asyncio.sleep(0.1)
        assert G.udp_flows() == 0
    finally:
        await G._sync_listeners([])
        assert not G._listening(route)
        for peer in (one, two, echo):
            peer.transport.close()
        await runner.cleanup()


async def test_a_call_device_in_b_allocates_on_as_turn_relay(pair, monkeypatch):
    import os
    import struct

    from api.browser import gateway as browser_gateway
    from api.browser import turn

    secret = b"t" * 32

    async def load_secret() -> bytes:
        return secret

    async def alive(_sid: str) -> bool:
        return False

    monkeypatch.setattr(turn, "load_secret", load_secret)
    relay_server = turn.TurnServer(
        realm="gadnet.lan",
        secret=load_secret,
        session_alive=alive,
        peer_allowed=lambda ip: False,
        relay_ip=lambda: None,
        federation_grant=browser_gateway._federation_grant,
    )
    await relay_server.serve_federation("127.0.0.1", 0)
    fed_port = relay_server._federation_servers[0].sockets[0].getsockname()[1]
    monkeypatch.setattr(turn, "federation_turn_port", lambda: fed_port)
    pair.state.update(protocol="turn", echo_port=3478)
    runner, relay_url = await _relay(pair.a_port)

    async def read(reader: asyncio.StreamReader) -> turn.Message:
        head = await asyncio.wait_for(reader.readexactly(20), 20)
        body = await reader.readexactly(struct.unpack_from("!H", head, 2)[0])
        msg = turn.parse_message(head + body)
        assert msg is not None
        return msg

    try:
        async with _gateway_b(pair, relay_url, ("127.0.0.0/8",)) as local:
            reader, writer = await asyncio.open_connection("127.0.0.1", local)
            want = [(turn.ATTR_REQUESTED_TRANSPORT, b"\x11\0\0\0")]
            writer.write(
                turn.encode_message(turn.ALLOCATE, turn.REQUEST, os.urandom(12), want)
            )
            challenge = await read(reader)
            assert challenge.cls == turn.ERROR
            creds = {
                "username": turn.FEDERATION_USERNAME,
                "credential": turn.password_for(secret, turn.FEDERATION_USERNAME),
            }
            key = turn.long_term_key(
                creds["username"], "gadnet.lan", creds["credential"]
            )
            writer.write(
                turn.encode_message(
                    turn.ALLOCATE,
                    turn.REQUEST,
                    os.urandom(12),
                    [
                        *want,
                        (turn.ATTR_USERNAME, creds["username"].encode()),
                        (turn.ATTR_REALM, b"gadnet.lan"),
                        (turn.ATTR_NONCE, challenge.get(turn.ATTR_NONCE)),
                    ],
                    key=key,
                )
            )
            reply = await read(reader)
            assert reply.cls == turn.SUCCESS
            relayed = turn.decode_xor_address(
                reply.get(turn.ATTR_XOR_RELAYED_ADDRESS), reply.tid
            )
            assert relayed is not None and relayed[0] == "127.0.0.1"
            (alloc,) = relay_server.allocations.values()
            assert alloc.session_id == f"fed:{pair.key_b.public.fingerprint}:{SERVICE}"
            assert alloc.client.federation.peers == frozenset({"127.0.0.1"})
            pair.state["trusted"] = False
            assert await _read_until_closed(reader, 10) == b""
            await relay_server.sweep()
            assert not relay_server.allocations
            writer.close()
    finally:
        await runner.cleanup()
        await relay_server.close()
