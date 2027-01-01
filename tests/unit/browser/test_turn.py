from __future__ import annotations

import asyncio
import hashlib
import hmac
import os
import struct
import time
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from api.browser import turn as t

REALM = "gadnet.lan"
SECRET = b"s" * 32


def _client_creds(session_id: str = "sess1", ttl: int = 600) -> tuple[str, bytes]:
    username = f"{int(time.time()) + ttl}:{session_id}"
    password = t.password_for(SECRET, username)
    return username, t.long_term_key(username, REALM, password)


class _Peer(asyncio.DatagramProtocol):
    def __init__(self) -> None:
        self.got: asyncio.Queue[tuple[bytes, tuple]] = asyncio.Queue()
        self.transport = None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.got.put_nowait((data, addr))


class _UdpClient(asyncio.DatagramProtocol):
    def __init__(self) -> None:
        self.got: asyncio.Queue[bytes] = asyncio.Queue()
        self.transport = None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.got.put_nowait(data)

    async def ask(self, payload: bytes) -> bytes:
        self.transport.sendto(payload)
        return await asyncio.wait_for(self.got.get(), 2)


async def _setup(*, alive=True, peer_ok=True):
    sessions = {"sess1": alive}

    async def secret():
        return SECRET

    async def session_alive(sid):
        return sessions.get(sid)

    server = t.TurnServer(
        realm=REALM,
        secret=secret,
        session_alive=session_alive,
        peer_allowed=lambda ip: peer_ok,
        relay_ip=lambda: "127.0.0.1",
        relay_bind="127.0.0.1",
    )
    await server.serve_udp("127.0.0.1", 0)
    port = server._listeners[0].get_extra_info("sockname")[1]
    loop = asyncio.get_running_loop()
    _, client = await loop.create_datagram_endpoint(
        _UdpClient, remote_addr=("127.0.0.1", port)
    )
    return server, client, sessions


def _req(method, attrs, key=None, tid=None):
    return t.encode_message(method, t.REQUEST, tid or os.urandom(12), attrs, key=key)


def _error_code(msg: t.Message) -> int:
    raw = msg.get(t.ATTR_ERROR_CODE)
    assert raw is not None
    return raw[2] * 100 + raw[3]


async def _allocate(client, *, session_id="sess1", ttl=600):
    first = t.parse_message(
        await client.ask(
            _req(t.ALLOCATE, [(t.ATTR_REQUESTED_TRANSPORT, b"\x11\0\0\0")])
        )
    )
    assert first.cls == t.ERROR and _error_code(first) == 401
    nonce = first.get(t.ATTR_NONCE)
    username, key = _client_creds(session_id, ttl)
    ok = t.parse_message(
        await client.ask(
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
    )
    return ok, key, nonce, username


def _auth(username, nonce):
    return [
        (t.ATTR_USERNAME, username.encode()),
        (t.ATTR_REALM, REALM.encode()),
        (t.ATTR_NONCE, nonce),
    ]


@pytest.mark.asyncio
async def test_media_budget_spans_allocations_and_both_directions(monkeypatch):
    monkeypatch.setattr(t, "media_bytes_per_second", lambda: 256 * 1024)
    server, udp, _ = await _setup()
    try:
        now = 100.0
        monkeypatch.setattr(t, "time", SimpleNamespace(monotonic=lambda: now))
        peer = ("127.0.0.1", 9000)
        for key, session_id in ("one", "sess1"), ("two", "sess1"), ("other", "sess2"):
            client = t.Client((key,), ("127.0.0.1", 5555), Mock(), False)
            server.allocations[client.key] = t.Allocation(
                client=client,
                username=session_id,
                session_id=session_id,
                key=b"",
                transport=Mock(),
                relayed=("127.0.0.1", 1234),
                expires=now + 60,
                created_tid=b"",
                created_response=b"",
                permissions={peer[0]: now + 60},
                channels={0x4000: (peer, now + 60)},
            )
        first, second, unrelated = server.allocations.values()
        payload = b"a" * 32768
        frame = t.channel_data(0x4000, payload, pad=False)
        server._channel_from_client(first.client, frame)
        first.transport.sendto.assert_called_once_with(payload, peer)
        server.from_peer(second, payload, peer)
        second.client.send.assert_not_called()
        tid = b"media-budget"
        indication = t.parse_message(
            t.encode_message(
                t.SEND,
                t.INDICATION,
                tid,
                [
                    (t.ATTR_XOR_PEER_ADDRESS, t.encode_xor_address(*peer, tid)),
                    (t.ATTR_DATA, payload),
                ],
            )
        )
        assert indication is not None
        server._send_indication(second.client, indication)
        second.transport.sendto.assert_not_called()
        server.from_peer(unrelated, payload, peer)
        unrelated.client.send.assert_called_once()
        assert server.stats.dropped_bandwidth == 2
        now += 1
        server.from_peer(second, payload, peer)
        second.client.send.assert_called_once()
        second.expires = now
        server.from_peer(second, b"late", peer)
        second.client.send.assert_called_once()
    finally:
        udp.transport.close()
        await server.close()


@pytest.mark.asyncio
async def test_concurrent_allocations_cannot_exceed_session_quota(monkeypatch):
    monkeypatch.setattr(t, "max_allocations_per_session", lambda: 1)
    server, first, _ = await _setup()
    port = server._listeners[0].get_extra_info("sockname")[1]
    transport, second = await asyncio.get_running_loop().create_datagram_endpoint(
        _UdpClient, remote_addr=("127.0.0.1", port)
    )
    bound = 0
    both_bound = asyncio.Event()
    original_bind = server._bind_relay

    async def synchronized_bind(*, even):
        nonlocal bound
        result = await original_bind(even=even)
        bound += 1
        if bound == 2:
            both_bound.set()
        await asyncio.wait_for(both_bound.wait(), 1)
        return result

    monkeypatch.setattr(server, "_bind_relay", synchronized_bind)
    try:
        replies = [
            reply
            for reply, *_ in await asyncio.gather(_allocate(first), _allocate(second))
        ]
        assert sum(reply.cls == t.SUCCESS for reply in replies) == 1
        assert [_error_code(reply) for reply in replies if reply.cls == t.ERROR] == [
            486
        ]
        assert len(server.allocations) == 1
    finally:
        first.transport.close()
        transport.close()
        await server.close()


def test_type_codec_round_trips():
    for method in (t.BINDING, t.ALLOCATE, t.REFRESH, t.SEND, t.DATA, t.CHANNEL_BIND):
        for cls in (t.REQUEST, t.INDICATION, t.SUCCESS, t.ERROR):
            assert t.decode_type(t.encode_type(method, cls)) == (method, cls)
    assert t.encode_type(t.BINDING, t.SUCCESS) == 0x0101
    assert t.encode_type(t.ALLOCATE, t.ERROR) == 0x0113


def test_xor_address_round_trips_both_families():
    tid = os.urandom(12)
    for ip in ("203.0.113.7", "2001:db8::1"):
        value = t.encode_xor_address(ip, 54321, tid)
        assert t.decode_xor_address(value, tid) == (ip, 54321)


def test_integrity_and_fingerprint_are_checked():
    key = b"k" * 16
    raw = t.encode_message(
        t.REFRESH, t.REQUEST, os.urandom(12), [(t.ATTR_LIFETIME, b"\0\0\0\0")], key=key
    )
    msg = t.parse_message(raw)
    assert t.integrity_ok(msg, key)
    assert not t.integrity_ok(msg, b"x" * 16)
    assert msg.get(t.ATTR_FINGERPRINT) is not None


@pytest.mark.asyncio
async def test_long_term_sha256_negotiation_and_subsequent_refresh():
    server, client, _ = await _setup()
    transport = client.transport
    port = server._listeners[0].get_extra_info("sockname")[1]
    other_transport, other = await asyncio.get_running_loop().create_datagram_endpoint(
        _UdpClient, remote_addr=("127.0.0.1", port)
    )
    try:
        attrs = [(t.ATTR_REQUESTED_TRANSPORT, b"\x11\0\0\0")]
        challenge = t.parse_message(await client.ask(_req(t.ALLOCATE, attrs)))
        assert challenge is not None and _error_code(challenge) == 401
        nonce = challenge.get(t.ATTR_NONCE)
        algorithms = challenge.get(t.ATTR_PASSWORD_ALGORITHMS)
        assert nonce is not None and nonce.startswith(b"obMatJos2gAAA")
        assert algorithms == bytes.fromhex("0002000000010000")
        username, _ = _client_creds()
        password = t.password_for(SECRET, username)
        key = hashlib.sha256(f"{username}:{REALM}:{password}".encode()).digest()
        selected = (t.ATTR_PASSWORD_ALGORITHM, bytes.fromhex("00020000"))
        echo = (t.ATTR_PASSWORD_ALGORITHMS, algorithms)

        def request(method, attrs):
            return t.encode_message(
                method, t.REQUEST, os.urandom(12), attrs, key=key, sha256=True
            )

        unsigned_list = [*attrs, *_auth(username, nonce), selected]
        missing_list = t.parse_message(
            await client.ask(request(t.ALLOCATE, unsigned_list))
        )
        assert missing_list is not None and _error_code(missing_list) == 400
        different_port = t.parse_message(
            await other.ask(request(t.ALLOCATE, [*unsigned_list, echo]))
        )
        assert different_port is not None and _error_code(different_port) == 438
        assert different_port.get(t.ATTR_NONCE) != nonce
        assert different_port.get(t.ATTR_PASSWORD_ALGORITHMS) == algorithms

        response = await client.ask(request(t.ALLOCATE, [*unsigned_list, echo]))
        reply = t.parse_message(response)
        assert reply is not None and reply.cls == t.SUCCESS
        assert reply.get(t.ATTR_MESSAGE_INTEGRITY) is None
        assert response[-44:-40] == bytes.fromhex("001c0020")
        signed = bytearray(response[:-44])
        struct.pack_into("!H", signed, 2, len(response) - 20 - 8)
        assert hmac.digest(key, signed, "sha256") == response[-40:-8]

        refreshed = t.parse_message(
            await client.ask(request(t.REFRESH, [*_auth(username, nonce), selected]))
        )
        assert refreshed is not None and refreshed.cls == t.SUCCESS
        assert t.integrity_ok(refreshed, key)
    finally:
        transport.close()
        other_transport.close()
        await server.close()


def test_parse_refuses_non_stun():
    assert t.parse_message(b"\x40\x00\x00\x04abcd") is None
    assert t.parse_message(b"GET / HTTP/1.1\r\n\r\n") is None
    assert t.parse_message(b"\0" * 19) is None


def test_username_parsing():
    assert t.parse_username("1700000000:abc_DEF-1") == (1700000000, "abc_DEF-1")
    assert t.parse_username("abc:def") is None
    assert t.parse_username("1700000000") is None


@pytest.mark.asyncio
async def test_binding_answers_without_credentials():
    server, client, _ = await _setup()
    try:
        msg = t.parse_message(await client.ask(_req(t.BINDING, [])))
        assert msg.cls == t.SUCCESS
        addr = t.decode_xor_address(msg.get(t.ATTR_XOR_MAPPED_ADDRESS), msg.tid)
        assert addr == client.transport.get_extra_info("sockname")[:2]
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_allocate_relays_both_ways_by_send_and_channel():
    server, client, _ = await _setup()
    loop = asyncio.get_running_loop()
    peer_transport, peer = await loop.create_datagram_endpoint(
        _Peer, local_addr=("127.0.0.1", 0)
    )
    peer_addr = peer_transport.get_extra_info("sockname")[:2]
    try:
        ok, key, nonce, username = await _allocate(client)
        assert ok.cls == t.SUCCESS
        assert t.integrity_ok(ok, key)
        relayed = t.decode_xor_address(ok.get(t.ATTR_XOR_RELAYED_ADDRESS), ok.tid)
        assert relayed[0] == "127.0.0.1"

        tid = os.urandom(12)
        client.transport.sendto(
            t.encode_message(
                t.SEND,
                t.INDICATION,
                tid,
                [
                    (t.ATTR_XOR_PEER_ADDRESS, t.encode_xor_address(*peer_addr, tid)),
                    (t.ATTR_DATA, b"early"),
                ],
            )
        )
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(peer.got.get(), 0.3)

        tid = os.urandom(12)
        perm = t.parse_message(
            await client.ask(
                _req(
                    t.CREATE_PERMISSION,
                    [
                        (
                            t.ATTR_XOR_PEER_ADDRESS,
                            t.encode_xor_address(*peer_addr, tid),
                        ),
                        *_auth(username, nonce),
                    ],
                    key=key,
                    tid=tid,
                )
            )
        )
        assert perm.cls == t.SUCCESS

        tid = os.urandom(12)
        client.transport.sendto(
            t.encode_message(
                t.SEND,
                t.INDICATION,
                tid,
                [
                    (t.ATTR_XOR_PEER_ADDRESS, t.encode_xor_address(*peer_addr, tid)),
                    (t.ATTR_DATA, b"hello peer"),
                ],
            )
        )
        data, src = await asyncio.wait_for(peer.got.get(), 2)
        assert data == b"hello peer" and src[1] == relayed[1]

        peer_transport.sendto(b"hello client", ("127.0.0.1", relayed[1]))
        ind = t.parse_message(await asyncio.wait_for(client.got.get(), 2))
        assert (ind.method, ind.cls) == (t.DATA, t.INDICATION)
        assert ind.get(t.ATTR_DATA) == b"hello client"

        tid = os.urandom(12)
        bound = t.parse_message(
            await client.ask(
                _req(
                    t.CHANNEL_BIND,
                    [
                        (t.ATTR_CHANNEL_NUMBER, struct.pack("!HH", 0x4001, 0)),
                        (
                            t.ATTR_XOR_PEER_ADDRESS,
                            t.encode_xor_address(*peer_addr, tid),
                        ),
                        *_auth(username, nonce),
                    ],
                    key=key,
                    tid=tid,
                )
            )
        )
        assert bound.cls == t.SUCCESS
        client.transport.sendto(t.channel_data(0x4001, b"via channel", pad=False))
        data, _ = await asyncio.wait_for(peer.got.get(), 2)
        assert data == b"via channel"
        peer_transport.sendto(b"back", ("127.0.0.1", relayed[1]))
        frame = await asyncio.wait_for(client.got.get(), 2)
        assert frame == struct.pack("!HH", 0x4001, 4) + b"back"

        gone = t.parse_message(
            await client.ask(
                _req(
                    t.REFRESH,
                    [(t.ATTR_LIFETIME, b"\0\0\0\0"), *_auth(username, nonce)],
                    key=key,
                )
            )
        )
        assert gone.cls == t.SUCCESS
        assert not server.allocations
    finally:
        peer_transport.close()
        await server.close()


@pytest.mark.asyncio
async def test_wrong_password_and_revoked_session_are_refused():
    server, client, sessions = await _setup()
    try:
        first = t.parse_message(
            await client.ask(
                _req(t.ALLOCATE, [(t.ATTR_REQUESTED_TRANSPORT, b"\x11\0\0\0")])
            )
        )
        nonce = first.get(t.ATTR_NONCE)
        username, _ = _client_creds()
        wrong = t.long_term_key(username, REALM, "not-the-password")
        msg = t.parse_message(
            await client.ask(
                _req(
                    t.ALLOCATE,
                    [
                        (t.ATTR_REQUESTED_TRANSPORT, b"\x11\0\0\0"),
                        *_auth(username, nonce),
                    ],
                    key=wrong,
                )
            )
        )
        assert _error_code(msg) == 401
        assert not server.allocations

        sessions["sess1"] = False
        ok, *_ = await _allocate(client)
        assert ok.cls == t.ERROR and _error_code(ok) == 401
        assert not server.allocations
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_expired_credential_allocates_nothing():
    server, client, _ = await _setup()
    try:
        ok, *_ = await _allocate(client, ttl=-10)
        assert ok.cls == t.ERROR and _error_code(ok) == 401
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_forbidden_peer_gets_no_permission():
    server, client, _ = await _setup(peer_ok=False)
    try:
        ok, key, nonce, username = await _allocate(client)
        assert ok.cls == t.SUCCESS
        tid = os.urandom(12)
        msg = t.parse_message(
            await client.ask(
                _req(
                    t.CREATE_PERMISSION,
                    [
                        (
                            t.ATTR_XOR_PEER_ADDRESS,
                            t.encode_xor_address("192.168.1.10", 9, tid),
                        ),
                        *_auth(username, nonce),
                    ],
                    key=key,
                    tid=tid,
                )
            )
        )
        assert _error_code(msg) == 403
        alloc = next(iter(server.allocations.values()))
        assert not alloc.permissions
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_tcp_allocation_and_ipv6_family_are_refused():
    server, client, _ = await _setup()
    try:
        first = t.parse_message(
            await client.ask(
                _req(t.ALLOCATE, [(t.ATTR_REQUESTED_TRANSPORT, b"\x11\0\0\0")])
            )
        )
        nonce = first.get(t.ATTR_NONCE)
        username, key = _client_creds()
        tcp = t.parse_message(
            await client.ask(
                _req(
                    t.ALLOCATE,
                    [
                        (t.ATTR_REQUESTED_TRANSPORT, b"\x06\0\0\0"),
                        *_auth(username, nonce),
                    ],
                    key=key,
                )
            )
        )
        assert _error_code(tcp) == 442
        v6 = t.parse_message(
            await client.ask(
                _req(
                    t.ALLOCATE,
                    [
                        (t.ATTR_REQUESTED_TRANSPORT, b"\x11\0\0\0"),
                        (t.ATTR_REQUESTED_ADDRESS_FAMILY, b"\x02\0\0\0"),
                        *_auth(username, nonce),
                    ],
                    key=key,
                )
            )
        )
        assert _error_code(v6) == 440
        assert not server.allocations
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_per_session_quota(monkeypatch):
    monkeypatch.setattr(t, "max_allocations_per_session", lambda: 1)
    server, client, _ = await _setup()
    loop = asyncio.get_running_loop()
    _, second = await loop.create_datagram_endpoint(
        _UdpClient, remote_addr=client.transport.get_extra_info("peername")
    )
    try:
        ok, *_ = await _allocate(client)
        assert ok.cls == t.SUCCESS
        refused, *_ = await _allocate(second)
        assert _error_code(refused) == 486
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_sweep_drops_revoked_sessions():
    server, client, sessions = await _setup()
    try:
        ok, *_ = await _allocate(client)
        assert ok.cls == t.SUCCESS and server.allocations
        sessions["sess1"] = False
        await server.sweep()
        assert not server.allocations
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_stream_framing_and_session_binding():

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
    handled = asyncio.get_running_loop().create_future()

    async def on_conn(reader, writer):
        try:
            await server.serve_stream(
                reader,
                writer,
                address=("127.0.0.1", 1),
                session_id="sess1",
                idle_seconds=5,
            )
        finally:
            writer.close()
            if not handled.done():
                handled.set_result(True)

    tcp = await asyncio.start_server(on_conn, "127.0.0.1", 0)
    port = tcp.sockets[0].getsockname()[1]
    reader, writer = await asyncio.open_connection("127.0.0.1", port)

    async def ask(payload: bytes) -> t.Message:
        writer.write(payload)
        await writer.drain()
        head = await asyncio.wait_for(reader.readexactly(20), 2)
        length = struct.unpack_from("!H", head, 2)[0]
        return t.parse_message(head + await reader.readexactly(length))

    try:
        first = await ask(
            _req(t.ALLOCATE, [(t.ATTR_REQUESTED_TRANSPORT, b"\x11\0\0\0")])
        )
        nonce = first.get(t.ATTR_NONCE)
        other_user, other_key = _client_creds("someone-else")
        refused = await ask(
            _req(
                t.ALLOCATE,
                [
                    (t.ATTR_REQUESTED_TRANSPORT, b"\x11\0\0\0"),
                    *_auth(other_user, nonce),
                ],
                key=other_key,
            )
        )
        assert _error_code(refused) == 441
        username, key = _client_creds("sess1")
        ok = await ask(
            _req(
                t.ALLOCATE,
                [(t.ATTR_REQUESTED_TRANSPORT, b"\x11\0\0\0"), *_auth(username, nonce)],
                key=key,
            )
        )
        assert ok.cls == t.SUCCESS
        assert len(server.allocations) == 1
        writer.close()
        await asyncio.wait_for(handled, 2)
        assert not server.allocations
    finally:
        tcp.close()
        await server.close()


def test_is_turn_target(monkeypatch):
    monkeypatch.setattr(t, "turn_port", lambda: 3478)
    monkeypatch.setattr(t, "turn_enabled", lambda: True)
    monkeypatch.setattr(t, "turn_host", lambda: "gadnet.lan")
    assert t.is_turn_target("gadnet.lan", 3478)
    assert t.is_turn_target("GADNET.LAN.", 3478)
    assert not t.is_turn_target("gadnet.lan", 443)
    assert not t.is_turn_target("example.com", 3478)
    monkeypatch.setattr(t, "turn_enabled", lambda: False)
    assert not t.is_turn_target("gadnet.lan", 3478)


def test_household_listener_issues_credentials_to_a_paired_browser(monkeypatch):
    from unittest.mock import AsyncMock, patch

    from fastapi.testclient import TestClient

    from api.browser import listener, routes
    from api.browser.listener import create_browser_api_app

    assert "/browser/turn" in listener.CREDENTIAL_PATHS
    monkeypatch.setattr(t, "turn_enabled", lambda: True)
    monkeypatch.setattr(t, "turn_port", lambda: 3478)
    monkeypatch.setattr(t, "turn_host", lambda: "gadnet.lan")
    monkeypatch.setattr(t, "load_secret", AsyncMock(return_value=SECRET))
    monkeypatch.setattr(
        routes.store,
        "get_session",
        AsyncMock(return_value={"session_id": "b", "username": "member"}),
    )
    client = TestClient(
        create_browser_api_app(),
        base_url="https://gadnet:8445",
        client=("192.168.1.20", 50000),
    )
    with patch(
        "api.browser.store.verify_tunnel_token",
        AsyncMock(return_value={"session_id": "b", "username": "member"}),
    ):
        got = client.get("/browser/turn", headers={"Authorization": "Bearer t"})
    assert got.status_code == 200
    body = got.json()
    assert body["urls"] == [
        "turn:gadnet.lan:3478?transport=udp",
        "turn:gadnet.lan:3478?transport=tcp",
    ]
    assert body["username"].endswith(":b")
    assert body["credential"] == t.password_for(SECRET, body["username"])
    assert got.headers["cache-control"] == "no-store"
    with patch("api.browser.store.verify_tunnel_token", AsyncMock(return_value=None)):
        assert client.get("/browser/turn").status_code == 401


async def test_allocation_refused_by_the_internet_policy():
    server, client, _ = await _setup()
    asked = []

    async def no_internet(client_ip, session_id):
        asked.append((client_ip, session_id))
        return False

    server._allocation_policy = no_internet
    try:
        ok, *_ = await _allocate(client)
        assert ok.cls == t.ERROR and _error_code(ok) == 403
        assert asked == [("127.0.0.1", "sess1")]
        assert not server.allocations
        assert server.stats.refused_policy == 1
    finally:
        await server.close()


async def _permission(client, key, nonce, username, ip, port):
    tid = os.urandom(12)
    return t.parse_message(
        await client.ask(
            _req(
                t.CREATE_PERMISSION,
                [
                    (t.ATTR_XOR_PEER_ADDRESS, t.encode_xor_address(ip, port, tid)),
                    *_auth(username, nonce),
                ],
                key=key,
                tid=tid,
            )
        )
    )


async def test_peer_outside_the_allowlist_gets_no_permission_and_sweep_drops():
    server, client, _ = await _setup()
    allowed = {"1.1.1.1"}
    seen = []

    def peer_policy(ip, port, alloc):
        seen.append((ip, port, alloc.session_id))
        return ip in allowed

    server._peer_policy = peer_policy
    try:
        ok, key, nonce, username = await _allocate(client)
        assert ok.cls == t.SUCCESS
        refused = await _permission(client, key, nonce, username, "9.9.9.9", 3478)
        assert _error_code(refused) == 403
        granted = await _permission(client, key, nonce, username, "1.1.1.1", 3478)
        assert granted.cls == t.SUCCESS
        alloc = next(iter(server.allocations.values()))
        assert alloc.permission_ports == {"1.1.1.1": 3478}
        assert ("9.9.9.9", 3478, "sess1") in seen

        allowed.clear()
        await server.sweep()
        assert not alloc.permissions and not alloc.permission_ports

        async def no_internet(client_ip, session_id):
            return False

        server._allocation_policy = no_internet
        await server.sweep()
        assert not server.allocations
        assert server.stats.dropped_policy == 1
    finally:
        await server.close()


def test_bad_or_misplaced_fingerprint_is_not_stun():
    raw = bytearray(
        t.encode_message(t.BINDING, t.REQUEST, os.urandom(12), [], key=b"k" * 16)
    )
    assert t.parse_message(bytes(raw)) is not None
    raw[-1] ^= 0x01
    assert t.parse_message(bytes(raw)) is None
    good = t.encode_message(t.BINDING, t.REQUEST, os.urandom(12), [])
    tail = struct.pack("!HH", t.ATTR_SOFTWARE, 4) + b"abcd"
    bogus = bytearray(good + tail)
    struct.pack_into("!H", bogus, 2, len(bogus) - 20)
    assert t.parse_message(bytes(bogus)) is None


async def _allocate_with(client, extra):
    first = t.parse_message(
        await client.ask(
            _req(t.ALLOCATE, [(t.ATTR_REQUESTED_TRANSPORT, b"\x11\0\0\0")])
        )
    )
    nonce = first.get(t.ATTR_NONCE)
    username, key = _client_creds()
    return t.parse_message(
        await client.ask(
            _req(
                t.ALLOCATE,
                [
                    (t.ATTR_REQUESTED_TRANSPORT, b"\x11\0\0\0"),
                    *extra,
                    *_auth(username, nonce),
                ],
                key=key,
            )
        )
    )


@pytest.mark.asyncio
async def test_even_port_gets_an_even_relayed_port():
    server, client, _ = await _setup()
    try:
        ok = await _allocate_with(client, [(t.ATTR_EVEN_PORT, b"\x00")])
        assert ok.cls == t.SUCCESS
        _, port = t.decode_xor_address(ok.get(t.ATTR_XOR_RELAYED_ADDRESS), ok.tid)
        assert port % 2 == 0
    finally:
        await server.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("extra", "code"),
    [
        ([(t.ATTR_EVEN_PORT, b"\x80")], 508),
        ([(t.ATTR_RESERVATION_TOKEN, b"\x01" * 8)], 508),
        (
            [(t.ATTR_RESERVATION_TOKEN, b"\x01" * 8), (t.ATTR_EVEN_PORT, b"\x00")],
            400,
        ),
        (
            [
                (t.ATTR_RESERVATION_TOKEN, b"\x01" * 8),
                (t.ATTR_REQUESTED_ADDRESS_FAMILY, b"\x01\0\0\0"),
            ],
            400,
        ),
        ([(t.ATTR_EVEN_PORT, b"\x00\x00")], 400),
    ],
)
async def test_even_port_and_reservation_token_follow_rfc8656_7_2(extra, code):
    server, client, _ = await _setup()
    try:
        refused = await _allocate_with(client, extra)
        assert refused.cls == t.ERROR and _error_code(refused) == code
        assert not server.allocations
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_expired_credential_neither_refreshes_nor_permits(monkeypatch):
    server, client, _ = await _setup()
    try:
        ok, key, nonce, username = await _allocate(client, ttl=600)
        assert ok.cls == t.SUCCESS
        real_time = time.time
        monkeypatch.setattr(t.time, "time", lambda: real_time() + 700)

        refresh = t.parse_message(
            await client.ask(
                _req(
                    t.REFRESH,
                    [
                        (t.ATTR_LIFETIME, struct.pack("!I", 600)),
                        *_auth(username, nonce),
                    ],
                    key=key,
                )
            )
        )
        assert _error_code(refresh) == 401
        tid = os.urandom(12)
        perm = t.parse_message(
            await client.ask(
                _req(
                    t.CREATE_PERMISSION,
                    [
                        (
                            t.ATTR_XOR_PEER_ADDRESS,
                            t.encode_xor_address("198.51.100.7", 9, tid),
                        ),
                        *_auth(username, nonce),
                    ],
                    key=key,
                    tid=tid,
                )
            )
        )
        assert _error_code(perm) == 401
        assert server.allocations

        release = t.parse_message(
            await client.ask(
                _req(
                    t.REFRESH,
                    [(t.ATTR_LIFETIME, b"\0\0\0\0"), *_auth(username, nonce)],
                    key=key,
                )
            )
        )
        assert release.cls == t.SUCCESS
        assert not server.allocations
    finally:
        await server.close()
