from __future__ import annotations

import asyncio
from typing import Any

from api.federation import datagram as D


class _Recorder(asyncio.DatagramProtocol):
    def __init__(self) -> None:
        self.received: asyncio.Queue[tuple[bytes, Any]] = asyncio.Queue()
        self.transport: Any = None

    def connection_made(self, transport: Any) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, addr: Any) -> None:
        self.received.put_nowait((data, addr))


async def _udp(host: str = "127.0.0.1", port: int = 0) -> tuple[Any, _Recorder, int]:
    loop = asyncio.get_running_loop()
    transport, rec = await loop.create_datagram_endpoint(
        _Recorder, local_addr=(host, port)
    )
    return transport, rec, int(transport.get_extra_info("sockname")[1])


def test_a_full_queue_drops_the_oldest_datagram():
    queue: asyncio.Queue[bytes] = asyncio.Queue(2)
    for item in (b"1", b"2", b"3"):
        D._offer(queue, item)
    assert [queue.get_nowait(), queue.get_nowait()] == [b"2", b"3"]


async def test_the_device_socket_keeps_datagram_boundaries():
    device, rec, port = await _udp()
    target = await D.DatagramTarget.open("127.0.0.1", port)
    try:
        target.write(b"first")
        target.write(b"")
        target.write(b"second")
        first, addr = await asyncio.wait_for(rec.received.get(), 5)
        second, _ = await asyncio.wait_for(rec.received.get(), 5)
        assert (first, second) == (b"first", b"second")
        device.sendto(b"reply one", addr)
        device.sendto(b"reply two", addr)
        assert await asyncio.wait_for(target.read(), 5) == b"reply one"
        assert await asyncio.wait_for(target.read(), 5) == b"reply two"
    finally:
        target.close()
        await asyncio.wait_for(target.wait_closed(), 5)
        device.close()
    assert await asyncio.wait_for(target.read(), 5) == b""


class _Link:

    def __init__(self) -> None:
        self.inbox: asyncio.Queue[bytes | None] = asyncio.Queue()
        self.closed = False

    async def send(self, message: bytes) -> None:
        await self.inbox.put(message.upper())

    def __aiter__(self) -> _Link:
        return self

    async def __anext__(self) -> bytes:
        item = await self.inbox.get()
        if item is None:
            raise StopAsyncIteration
        return item

    async def close(self) -> None:
        self.closed = True
        await self.inbox.put(None)


async def _flow_server(monkeypatch, *, allowed=lambda _peer: True, idle=60, flows=16):
    monkeypatch.setattr(D, "flow_idle_seconds", lambda: idle)
    monkeypatch.setattr(D, "max_flows", lambda: flows)
    links: list[_Link] = []

    async def dial():
        link = _Link()
        links.append(link)
        return link, link.close

    loop = asyncio.get_running_loop()
    transport, server = await loop.create_datagram_endpoint(
        lambda: D.FlowServer(dial, allowed), local_addr=("127.0.0.1", 0)
    )
    return transport, server, int(transport.get_extra_info("sockname")[1]), links


async def test_each_device_flow_gets_its_own_stream_and_its_own_replies(monkeypatch):
    transport, server, port, links = await _flow_server(monkeypatch)
    one, rec_one, _ = await _udp()
    two, rec_two, _ = await _udp()
    try:
        one.sendto(b"from one", ("127.0.0.1", port))
        two.sendto(b"from two", ("127.0.0.1", port))
        one.sendto(b"again one", ("127.0.0.1", port))
        assert (await asyncio.wait_for(rec_one.received.get(), 5))[0] == b"FROM ONE"
        assert (await asyncio.wait_for(rec_one.received.get(), 5))[0] == b"AGAIN ONE"
        assert (await asyncio.wait_for(rec_two.received.get(), 5))[0] == b"FROM TWO"
        assert len(links) == 2 and len(server.flows) == 2
    finally:
        one.close()
        two.close()
        transport.close()
        await asyncio.sleep(0)


async def test_flows_from_other_zones_and_over_the_limit_get_nothing(monkeypatch):
    transport, server, port, links = await _flow_server(
        monkeypatch, allowed=lambda peer: False
    )
    device, rec, _ = await _udp()
    try:
        device.sendto(b"ping", ("127.0.0.1", port))
        await asyncio.sleep(0.2)
        assert links == [] and server.flows == {} and rec.received.empty()
    finally:
        device.close()
        transport.close()

    transport, server, port, links = await _flow_server(monkeypatch, flows=1)
    one, _rec_one, _ = await _udp()
    two, rec_two, _ = await _udp()
    try:
        one.sendto(b"first", ("127.0.0.1", port))
        await asyncio.sleep(0.2)
        two.sendto(b"second", ("127.0.0.1", port))
        await asyncio.sleep(0.2)
        assert len(links) == 1 and rec_two.received.empty()
    finally:
        one.close()
        two.close()
        transport.close()
        await asyncio.sleep(0)


async def test_an_idle_flow_closes_its_stream(monkeypatch):
    transport, server, port, links = await _flow_server(monkeypatch, idle=1)
    device, rec, _ = await _udp()
    try:
        device.sendto(b"ping", ("127.0.0.1", port))
        assert (await asyncio.wait_for(rec.received.get(), 5))[0] == b"PING"
        for _ in range(50):
            if not server.flows:
                break
            await asyncio.sleep(0.1)
        assert server.flows == {} and links[0].closed
    finally:
        device.close()
        transport.close()


async def test_a_failed_dial_frees_the_flow(monkeypatch):
    monkeypatch.setattr(D, "max_flows", lambda: 16)

    async def dial():
        return None

    loop = asyncio.get_running_loop()
    transport, server = await loop.create_datagram_endpoint(
        lambda: D.FlowServer(dial, lambda _peer: True), local_addr=("127.0.0.1", 0)
    )
    device, _rec, _ = await _udp()
    try:
        device.sendto(b"ping", transport.get_extra_info("sockname"))
        await asyncio.sleep(0.2)
        assert server.flows == {}
    finally:
        device.close()
        transport.close()
