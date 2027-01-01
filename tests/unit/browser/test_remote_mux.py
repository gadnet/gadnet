from __future__ import annotations

import asyncio
import struct

import pytest

from api.browser import remote_mux
from api.browser.remote_mux import (
    DATA,
    FIN,
    OPEN,
    OPENED,
    REFUSED,
    RESET,
    WINDOW,
    MuxError,
    MuxSession,
    frame,
)

DEVICE = "192.168.20.10"


class Device:

    def __init__(self, fail=False):
        self.fail = fail
        self.dialled: list[tuple[str, int]] = []
        self.links: list[Link] = []

    async def connect(self, address, port):
        self.dialled.append((address, port))
        if self.fail:
            raise ConnectionRefusedError
        link = Link()
        self.links.append(link)
        return link.reader, link


class Link:
    def __init__(self):
        self.reader = asyncio.StreamReader()
        self.written = bytearray()
        self.eof = False
        self.closed = False

    def write(self, data):
        self.written.extend(data)

    async def drain(self):
        return None

    def can_write_eof(self):
        return True

    def write_eof(self):
        self.eof = True

    def close(self):
        self.closed = True


class Wire:
    def __init__(self):
        self.frames: asyncio.Queue[tuple[int, int, bytes]] = asyncio.Queue()

    async def send(self, data: bytes):
        kind, conn_id = remote_mux.HEADER.unpack_from(data)
        await self.frames.put((kind, conn_id, data[remote_mux.HEADER.size :]))

    async def next(self):
        return await asyncio.wait_for(self.frames.get(), 2)


def _session(wire, device, **kw):
    budget = {"held": 0}

    def reserve():
        budget["held"] += 1
        return True

    def release():
        budget["held"] -= 1

    options = {"limit": 4, "window": 65536} | kw
    session = MuxSession(
        wire.send,
        DEVICE,
        [8123, 5001],
        connect=device.connect,
        reserve=reserve,
        release=release,
        **options,
    )
    return session, budget


def _open(conn_id, port):
    return frame(OPEN, conn_id, struct.pack(">H", port))


def test_connection_carries_bytes_both_ways_and_half_closes():
    async def run():
        wire, device = Wire(), Device()
        session, budget = _session(wire, device)
        await session.handle(_open(1, 8123))
        assert await wire.next() == (OPENED, 1, struct.pack(">I", 65536))
        assert device.dialled == [(DEVICE, 8123)]
        link = device.links[0]

        await session.handle(frame(DATA, 1, b"GET / HTTP/1.1\r\n\r\n"))
        assert await wire.next() == (WINDOW, 1, struct.pack(">I", 18))
        assert bytes(link.written) == b"GET / HTTP/1.1\r\n\r\n"

        link.reader.feed_data(b"HTTP/1.1 200 OK\r\n\r\n")
        assert await wire.next() == (DATA, 1, b"HTTP/1.1 200 OK\r\n\r\n")

        await session.handle(frame(FIN, 1))
        link.reader.feed_eof()
        assert await wire.next() == (FIN, 1, b"")
        for _ in range(50):
            if not session.connections:
                break
            await asyncio.sleep(0.01)
        assert session.connections == {} and link.eof and link.closed
        assert budget["held"] == 0

    asyncio.run(run())


def test_only_admitted_ports_are_dialled():
    async def run():
        wire, device = Wire(), Device()
        session, budget = _session(wire, device)
        await session.handle(_open(1, 22))
        assert await wire.next() == (REFUSED, 1, b"port_not_granted")
        assert device.dialled == [] and budget["held"] == 0

    asyncio.run(run())


def test_connection_limit_and_unreachable_device_are_refused():
    async def run():
        wire, device = Wire(), Device()
        session, _ = _session(wire, device, limit=1)
        await session.handle(_open(1, 8123))
        assert (await wire.next())[0] == OPENED
        await session.handle(_open(2, 8123))
        assert await wire.next() == (REFUSED, 2, b"too_many_streams")
        await session.close()

        wire, device = Wire(), Device(fail=True)
        session, budget = _session(wire, device)
        await session.handle(_open(1, 5001))
        assert await wire.next() == (REFUSED, 1, b"unreachable")
        assert budget["held"] == 0

    asyncio.run(run())


@pytest.mark.parametrize(
    "frames, code",
    [
        ([_open(2, 8123), _open(1, 8123)], "bad_open"),
        ([_open(1, 8123), _open(1, 8123)], "bad_open"),
        ([frame(DATA, 9, b"x")], "unknown_connection"),
        ([b"\x04"], "frame_size"),
        ([frame(9, 0)], "unknown_connection"),
        ([_open(1, 8123), frame(DATA, 1, b"x" * 70000)], "frame_size"),
    ],
)
def test_protocol_errors_end_the_stream(frames, code):
    async def run():
        wire, device = Wire(), Device()
        session, _ = _session(wire, device)
        with pytest.raises(MuxError) as caught:
            for data in frames:
                await session.handle(data)
        await session.close()
        return caught.value

    error = asyncio.run(run())
    assert str(error) == code


def test_peer_beyond_its_credit_is_a_protocol_error():
    async def run():
        wire, device = Wire(), Device()
        session, _ = _session(wire, device, window=65536)
        await session.handle(_open(1, 8123))
        await wire.next()
        device.links[0].drain = lambda: asyncio.sleep(3600)
        await session.handle(frame(DATA, 1, b"x" * 60000))
        with pytest.raises(MuxError, match="flow_control"):
            await session.handle(frame(DATA, 1, b"x" * 10000))
        await session.close()

    asyncio.run(run())


def test_router_sends_no_more_than_the_client_allows():
    async def run():
        wire, device = Wire(), Device()
        session, _ = _session(wire, device, window=65536)
        await session.handle(_open(1, 554))
        await wire.next()
        await session.handle(_open(2, 5001))
        await wire.next()
        link = device.links[0]
        link.reader.feed_data(b"v" * 200000)
        received = 0
        while received < 65536:
            kind, _, payload = await wire.next()
            assert kind == DATA
            received += len(payload)
        assert received == 65536
        await asyncio.sleep(0.05)
        assert wire.frames.empty()
        await session.handle(frame(WINDOW, 2, struct.pack(">I", 1000)))
        kind, _, payload = await wire.next()
        assert kind == DATA and len(payload) == 1000
        with pytest.raises(MuxError, match="flow_control"):
            await session.handle(frame(WINDOW, 2, struct.pack(">I", 200000)))
        await session.close()

    asyncio.run(run())


def test_reset_from_the_client_and_close_end_every_connection():
    async def run():
        wire, device = Wire(), Device()
        session, budget = _session(wire, device)
        await session.handle(_open(1, 8123))
        await session.handle(_open(2, 5001))
        assert {(await wire.next())[0], (await wire.next())[0]} == {OPENED}
        await session.handle(frame(RESET, 1))
        assert 1 not in session.connections and device.links[0].closed
        await session.handle(frame(DATA, 1, b"late"))
        await session.close()
        assert session.connections == {} and device.links[1].closed
        assert budget["held"] == 0

    asyncio.run(run())


def test_device_reset_is_reported_as_reset():
    async def run():
        wire, device = Wire(), Device()
        session, budget = _session(wire, device)
        await session.handle(_open(1, 8123))
        await wire.next()
        device.links[0].reader.set_exception(ConnectionResetError())
        assert await wire.next() == (RESET, 1, b"")
        assert session.connections == {} and budget["held"] == 0

    asyncio.run(run())


def test_a_refusal_never_holds_up_the_other_connections():

    async def run():
        wire, device = Wire(), Device()
        gate = asyncio.Event()
        sent: list[bytes] = []

        async def send(data):
            if data[0] == REFUSED:
                await gate.wait()
            sent.append(data)

        session = MuxSession(
            send, DEVICE, [8123], limit=4, window=65536, connect=device.connect
        )
        await session.handle(_open(1, 8123))
        for _ in range(50):
            if sent:
                break
            await asyncio.sleep(0.01)
        assert sent[0][0] == OPENED
        await asyncio.wait_for(session.handle(_open(2, 22)), 0.5)
        conn = session.connections[1]
        conn.credit -= 1000
        await asyncio.wait_for(
            session.handle(frame(WINDOW, 1, struct.pack(">I", 1000))), 0.5
        )
        assert conn.credit == 65536
        gate.set()
        for _ in range(50):
            if any(d[0] == REFUSED for d in sent):
                break
            await asyncio.sleep(0.01)
        assert frame(REFUSED, 2, b"port_not_granted") in sent
        await session.close()

    asyncio.run(run())


def test_a_flood_of_refusals_ends_the_stream():
    async def run():
        gate = asyncio.Event()

        async def send(data):
            await gate.wait()

        session = MuxSession(send, DEVICE, [8123], limit=4, window=65536)
        for conn_id in range(1, remote_mux.MAX_PENDING_REFUSALS + 1):
            await session.handle(_open(conn_id, 22))
        with pytest.raises(MuxError, match="refusal_backlog"):
            await session.handle(_open(remote_mux.MAX_PENDING_REFUSALS + 1, 22))
        await session.close()
        assert not session._refusals

    asyncio.run(run())
