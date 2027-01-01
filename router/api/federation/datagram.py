from __future__ import annotations

import asyncio
import contextlib
import time
from collections.abc import AsyncIterable, Awaitable, Callable
from typing import Any, Protocol

from . import service as S

QUEUE_SIZE = 64


def flow_idle_seconds() -> int:
    return S._int_setting("FEDERATION_UDP_FLOW_IDLE_SECONDS", 60, 10, 3600)


def max_flows() -> int:
    return S._int_setting("FEDERATION_UDP_MAX_FLOWS", 16, 1, 256)


def max_datagram() -> int:
    return S._int_setting("FEDERATION_UDP_MAX_DATAGRAM", 65507, 512, 65507)


def _offer(queue: asyncio.Queue[Any], item: Any) -> None:
    while queue.full():
        with contextlib.suppress(asyncio.QueueEmpty):
            queue.get_nowait()
    queue.put_nowait(item)


class _Inbox(asyncio.DatagramProtocol):
    def __init__(self, size: int) -> None:
        self.queue: asyncio.Queue[bytes | None] = asyncio.Queue(size)
        self.closed = asyncio.Event()

    def datagram_received(self, data: bytes, addr: Any) -> None:
        if data:
            _offer(self.queue, data)

    def error_received(self, exc: Exception) -> None:
        return

    def connection_lost(self, exc: Exception | None) -> None:
        self.closed.set()
        _offer(self.queue, None)


class DatagramTarget:

    def __init__(
        self, transport: asyncio.DatagramTransport, inbox: _Inbox, limit: int
    ) -> None:
        self._transport = transport
        self._inbox = inbox
        self._limit = limit

    @classmethod
    async def open(cls, host: str, port: int) -> DatagramTarget:
        loop = asyncio.get_running_loop()
        transport, inbox = await loop.create_datagram_endpoint(
            lambda: _Inbox(QUEUE_SIZE), remote_addr=(host, port)
        )
        return cls(transport, inbox, max_datagram())

    async def read(self, _size: int = -1) -> bytes:
        item = await self._inbox.queue.get()
        return b"" if item is None else item

    def write(self, data: bytes) -> None:
        if data and len(data) <= self._limit and not self._transport.is_closing():
            self._transport.sendto(data)

    async def drain(self) -> None:
        return

    def close(self) -> None:
        self._transport.close()

    async def wait_closed(self) -> None:
        await self._inbox.closed.wait()


class Link(Protocol):

    async def send(self, message: bytes) -> None: ...

    def __aiter__(self) -> Any: ...


Dial = Callable[[], Awaitable[tuple[Link, Callable[[], Awaitable[None]]] | None]]


class _Flow:
    def __init__(self, addr: tuple[str, int]) -> None:
        self.addr = addr
        self.queue: asyncio.Queue[bytes] = asyncio.Queue(QUEUE_SIZE)
        self.last = time.monotonic()
        self.task: asyncio.Task[None] | None = None


class FlowServer(asyncio.DatagramProtocol):

    def __init__(self, dial: Dial, allowed: Callable[[str], bool]) -> None:
        self._dial = dial
        self._allowed = allowed
        self.flows: dict[tuple[str, int], _Flow] = {}
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        assert isinstance(transport, asyncio.DatagramTransport)
        self.transport = transport

    def datagram_received(self, data: bytes, addr: Any) -> None:
        if not data or len(data) > max_datagram():
            return
        key = (str(addr[0]), int(addr[1]))
        flow = self.flows.get(key)
        if flow is None:
            if len(self.flows) >= max_flows() or not self._allowed(key[0]):
                return
            flow = self.flows[key] = _Flow(key)
            flow.task = asyncio.get_running_loop().create_task(self._run(flow))
        flow.last = time.monotonic()
        _offer(flow.queue, data)

    async def _run(self, flow: _Flow) -> None:
        try:
            dialled = await self._dial()
            if dialled is None:
                return
            link, closer = dialled
            try:
                await self._pump(flow, link)
            finally:
                with contextlib.suppress(Exception):
                    await closer()
        finally:
            self.flows.pop(flow.addr, None)

    async def _pump(self, flow: _Flow, link: Link) -> None:
        idle = flow_idle_seconds()
        limit = max_datagram()

        async def up() -> None:
            while True:
                await link.send(await flow.queue.get())

        async def down() -> None:
            messages: AsyncIterable[Any] = link
            async for message in messages:
                if isinstance(message, str):
                    return
                if self.transport is None or self.transport.is_closing():
                    return
                if message and len(message) <= limit:
                    flow.last = time.monotonic()
                    self.transport.sendto(message, flow.addr)

        async def watch() -> None:
            step = max(1.0, min(5.0, idle / 4))
            while time.monotonic() - flow.last <= idle:
                await asyncio.sleep(step)

        tasks = [asyncio.create_task(c) for c in (up(), down(), watch())]
        try:
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    def connection_lost(self, exc: Exception | None) -> None:
        for flow in list(self.flows.values()):
            if flow.task is not None:
                flow.task.cancel()

    def close(self) -> None:
        for flow in list(self.flows.values()):
            if flow.task is not None:
                flow.task.cancel()
        if self.transport is not None:
            self.transport.close()
