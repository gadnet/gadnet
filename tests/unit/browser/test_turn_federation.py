from __future__ import annotations

import asyncio
import os
import struct
import time

import pytest

from api.browser import turn as t

REALM = "gadnet.lan"
SECRET = b"f" * 32
PARTNER = "ab" * 32
SERVICE = "0a1b2c3d"


class _Peer(asyncio.DatagramProtocol):
    def __init__(self) -> None:
        self.got: asyncio.Queue[tuple[bytes, tuple]] = asyncio.Queue()
        self.transport = None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.got.put_nowait((data, addr))


class _Stream:

    def __init__(self, reader, writer) -> None:
        self.reader, self.writer = reader, writer

    async def ask(self, payload: bytes) -> t.Message:
        self.writer.write(payload)
        await self.writer.drain()
        return await self.read()

    async def read(self) -> t.Message:
        head = await asyncio.wait_for(self.reader.readexactly(20), 3)
        length = struct.unpack_from("!H", head, 2)[0]
        body = await asyncio.wait_for(self.reader.readexactly(length), 3)
        msg = t.parse_message(head + body)
        assert msg is not None
        return msg


def _req(method, attrs, key=None):
    return t.encode_message(method, t.REQUEST, os.urandom(12), attrs, key=key)


def _code(msg: t.Message) -> int:
    raw = msg.get(t.ATTR_ERROR_CODE)
    assert raw is not None
    return raw[2] * 100 + raw[3]


def _key(username: str = t.FEDERATION_USERNAME) -> bytes:
    return t.long_term_key(username, REALM, t.password_for(SECRET, username))


@pytest.fixture
async def relay():
    grants: dict[tuple[str, str], t.FederationGrant | None] = {}

    async def secret():
        return SECRET

    async def session_alive(_sid):
        return True

    async def federation_grant(partner, service_id):
        return grants.get((partner, service_id))

    server = t.TurnServer(
        realm=REALM,
        secret=secret,
        session_alive=session_alive,
        peer_allowed=lambda ip: True,
        relay_ip=lambda: "192.0.2.1",
        relay_bind="127.0.0.1",
        federation_grant=federation_grant,
    )
    await server.serve_federation("127.0.0.1", 0)
    port = server._federation_servers[0].sockets[0].getsockname()[1]
    yield server, port, grants
    await server.close()


def _grant(peers=("127.0.0.1",), relay_ip="127.0.0.1"):
    return t.FederationGrant(
        partner=PARTNER, service_id=SERVICE, peers=frozenset(peers), relay_ip=relay_ip
    )


async def _open(port, *, partner=PARTNER, service=SERVICE, secret=SECRET, at=None):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(t.federation_header(secret, partner, service, int(at or time.time())))
    await writer.drain()
    return _Stream(reader, writer)


async def _allocate(stream: _Stream, username: str = t.FEDERATION_USERNAME):
    first = await stream.ask(
        _req(t.ALLOCATE, [(t.ATTR_REQUESTED_TRANSPORT, b"\x11\0\0\0")])
    )
    assert _code(first) == 401
    nonce = first.get(t.ATTR_NONCE)
    key = _key(username)
    reply = await stream.ask(
        _req(
            t.ALLOCATE,
            [
                (t.ATTR_REQUESTED_TRANSPORT, b"\x11\0\0\0"),
                (t.ATTR_USERNAME, username.encode()),
                (t.ATTR_REALM, REALM.encode()),
                (t.ATTR_NONCE, nonce),
            ],
            key=key,
        )
    )
    return reply, key, nonce


def _auth(username, nonce):
    return [
        (t.ATTR_USERNAME, username.encode()),
        (t.ATTR_REALM, REALM.encode()),
        (t.ATTR_NONCE, nonce),
    ]


async def _closed(stream: _Stream) -> bool:
    try:
        return await asyncio.wait_for(stream.reader.read(), 3) == b""
    except ConnectionResetError:
        return True


def test_header_round_trip_and_refusals():
    now = int(time.time())
    line = t.federation_header(SECRET, PARTNER, SERVICE, now)
    assert t.parse_federation_header(SECRET, line, now) == (PARTNER, SERVICE)
    assert t.parse_federation_header(b"x" * 32, line, now) is None
    assert t.parse_federation_header(SECRET, line, now + 31) is None
    forged = line.replace(SERVICE.encode(), b"ffffffff")
    assert t.parse_federation_header(SECRET, forged, now) is None
    assert t.parse_federation_header(SECRET, b"GET / HTTP/1.1\r\n", now) is None


async def test_a_stream_without_a_valid_header_is_closed(relay):
    server, port, grants = relay
    grants[(PARTNER, SERVICE)] = _grant()
    stream = await _open(port, secret=b"wrong" * 8)
    assert await _closed(stream)
    stream = await _open(port, at=time.time() - 120)
    assert await _closed(stream)
    assert server.stats.refused_auth == 2


async def test_a_partner_without_the_service_is_closed(relay):
    _server, port, _grants = relay
    assert await _closed(await _open(port))


async def test_partner_allocates_on_the_zone_address_and_reaches_only_its_peers(
    relay,
):
    server, port, grants = relay
    loop = asyncio.get_running_loop()
    peer_t, peer = await loop.create_datagram_endpoint(
        _Peer, local_addr=("127.0.0.1", 0)
    )
    peer_port = peer_t.get_extra_info("sockname")[1]
    grants[(PARTNER, SERVICE)] = _grant(peers=("127.0.0.1",))
    stream = await _open(port)
    reply, key, nonce = await _allocate(stream)
    assert reply.cls == t.SUCCESS
    relayed = t.decode_xor_address(reply.get(t.ATTR_XOR_RELAYED_ADDRESS), reply.tid)
    assert relayed[0] == "127.0.0.1"
    alloc = next(iter(server.allocations.values()))
    assert alloc.session_id == f"fed:{PARTNER}:{SERVICE}"

    outside = await stream.ask(
        _req(
            t.CREATE_PERMISSION,
            [
                (t.ATTR_XOR_PEER_ADDRESS, b""),
                *_auth(t.FEDERATION_USERNAME, nonce),
            ],
            key=key,
        )
    )
    assert outside.cls == t.ERROR
    tid = os.urandom(12)
    refused = await stream.ask(
        t.encode_message(
            t.CREATE_PERMISSION,
            t.REQUEST,
            tid,
            [
                (t.ATTR_XOR_PEER_ADDRESS, t.encode_xor_address("8.8.8.8", 9, tid)),
                *_auth(t.FEDERATION_USERNAME, nonce),
            ],
            key=key,
        )
    )
    assert _code(refused) == 403

    tid = os.urandom(12)
    ok = await stream.ask(
        t.encode_message(
            t.CREATE_PERMISSION,
            t.REQUEST,
            tid,
            [
                (
                    t.ATTR_XOR_PEER_ADDRESS,
                    t.encode_xor_address("127.0.0.1", peer_port, tid),
                ),
                *_auth(t.FEDERATION_USERNAME, nonce),
            ],
            key=key,
        )
    )
    assert ok.cls == t.SUCCESS
    tid = os.urandom(12)
    stream.writer.write(
        t.encode_message(
            t.SEND,
            t.INDICATION,
            tid,
            [
                (
                    t.ATTR_XOR_PEER_ADDRESS,
                    t.encode_xor_address("127.0.0.1", peer_port, tid),
                ),
                (t.ATTR_DATA, b"media out"),
            ],
            fingerprint=False,
        )
    )
    data, source = await asyncio.wait_for(peer.got.get(), 3)
    assert data == b"media out" and source[1] == relayed[1]
    peer_t.sendto(b"media back", ("127.0.0.1", relayed[1]))
    indication = await stream.read()
    assert indication.method == t.DATA and indication.get(t.ATTR_DATA) == b"media back"
    peer_t.close()
    stream.writer.close()


async def test_a_browser_credential_does_not_work_on_a_federation_stream(relay):
    _server, port, grants = relay
    grants[(PARTNER, SERVICE)] = _grant()
    stream = await _open(port)
    username = f"{int(time.time()) + 600}:sess1"
    reply, _key_, _nonce = await _allocate(stream, username)
    assert reply.cls == t.ERROR and _code(reply) == 401
    stream.writer.close()


async def test_the_federation_credential_does_not_work_on_the_udp_listener():
    async def secret():
        return SECRET

    async def alive(_sid):
        return True

    server = t.TurnServer(
        realm=REALM,
        secret=secret,
        session_alive=alive,
        peer_allowed=lambda ip: True,
        relay_ip=lambda: "127.0.0.1",
        relay_bind="127.0.0.1",
    )
    sent: list[bytes] = []
    client = t.Client(
        key=("udp", 1), address=("127.0.0.1", 5000), send=sent.append, stream=False
    )
    server.handle(
        client, _req(t.ALLOCATE, [(t.ATTR_REQUESTED_TRANSPORT, b"\x11\0\0\0")])
    )
    await asyncio.sleep(0.05)
    nonce = t.parse_message(sent[-1]).get(t.ATTR_NONCE)
    server.handle(
        client,
        _req(
            t.ALLOCATE,
            [
                (t.ATTR_REQUESTED_TRANSPORT, b"\x11\0\0\0"),
                *_auth(t.FEDERATION_USERNAME, nonce),
            ],
            key=_key(),
        ),
    )
    await asyncio.sleep(0.05)
    reply = t.parse_message(sent[-1])
    assert reply.cls == t.ERROR and _code(reply) == 401
    assert not server.allocations
    await server.close()


async def test_withdrawn_trust_ends_the_partners_allocation(relay):
    server, port, grants = relay
    grants[(PARTNER, SERVICE)] = _grant()
    stream = await _open(port)
    reply, _key_, _nonce = await _allocate(stream)
    assert reply.cls == t.SUCCESS and len(server.allocations) == 1
    await server.sweep()
    assert len(server.allocations) == 1
    grants[(PARTNER, SERVICE)] = None
    await server.sweep()
    assert not server.allocations
    stream.writer.close()


async def test_a_narrowed_peer_list_drops_the_permission(relay):
    server, port, grants = relay
    grants[(PARTNER, SERVICE)] = _grant(peers=("127.0.0.1", "127.0.0.2"))
    stream = await _open(port)
    reply, key, nonce = await _allocate(stream)
    assert reply.cls == t.SUCCESS
    tid = os.urandom(12)
    ok = await stream.ask(
        t.encode_message(
            t.CREATE_PERMISSION,
            t.REQUEST,
            tid,
            [
                (t.ATTR_XOR_PEER_ADDRESS, t.encode_xor_address("127.0.0.2", 9, tid)),
                *_auth(t.FEDERATION_USERNAME, nonce),
            ],
            key=key,
        )
    )
    assert ok.cls == t.SUCCESS
    alloc = next(iter(server.allocations.values()))
    assert "127.0.0.2" in alloc.permissions
    grants[(PARTNER, SERVICE)] = _grant(peers=("127.0.0.1",))
    await server.sweep()
    assert "127.0.0.2" not in alloc.permissions and server.allocations
    grants[(PARTNER, SERVICE)] = _grant(peers=("127.0.0.1",), relay_ip="127.0.0.3")
    await server.sweep()
    assert not server.allocations
    stream.writer.close()


def test_local_address_towards_loopback():
    assert t.local_address_towards("127.0.0.1") == "127.0.0.1"
