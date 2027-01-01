import asyncio
from concurrent.futures import ThreadPoolExecutor
from threading import BoundedSemaphore, Event
from unittest.mock import AsyncMock, Mock

import pytest

from api.infrastructure.system import reverse_dns
from api.network.traffic_accounting import reverse_dns as traffic_dns


@pytest.mark.parametrize("cancel", [False, True])
async def test_callers_leaving_keep_the_running_resolver_slot(monkeypatch, cancel):
    executor = ThreadPoolExecutor(max_workers=1)
    slots = BoundedSemaphore(1)
    done = Event()
    started = asyncio.Event()
    loop = asyncio.get_running_loop()

    def blocking_lookup(ip):
        loop.call_soon_threadsafe(started.set)
        done.wait(timeout=5)
        return "device.lan", [], [ip]

    monkeypatch.setattr(reverse_dns, "_executor", executor)
    monkeypatch.setattr(reverse_dns, "_slots", slots)
    monkeypatch.setattr(reverse_dns.socket, "gethostbyaddr", blocking_lookup)
    lookup = asyncio.create_task(
        reverse_dns.reverse_hostname("192.168.1.2", timeout=5 if cancel else 0.1)
    )
    try:
        await asyncio.wait_for(started.wait(), timeout=2)
        if cancel:
            lookup.cancel()
        with pytest.raises(asyncio.CancelledError if cancel else TimeoutError):
            await lookup
        with pytest.raises(reverse_dns.ReverseDNSBusy):
            await reverse_dns.reverse_hostname("192.168.1.3", timeout=1)
    finally:
        done.set()
        executor.shutdown(wait=True)
        if not lookup.done():
            lookup.cancel()
            await asyncio.gather(lookup, return_exceptions=True)

    assert slots.acquire(blocking=False)
    slots.release()


async def test_traffic_ptr_caches_answers_and_skips_timed_out_lookups(monkeypatch):
    answers = {
        "1.1.1.1": "Device.Example.",
        "8.8.4.4": OSError("no PTR"),
        "8.8.8.8": TimeoutError(),
        "9.9.9.9": reverse_dns.ReverseDNSBusy(),
    }

    async def lookup(ip, *, timeout):
        answer = answers[ip]
        if isinstance(answer, BaseException):
            raise answer
        return answer

    monkeypatch.setattr(traffic_dns, "reverse_hostname", lookup)
    pipe = Mock(execute=AsyncMock())
    client = Mock(mget=AsyncMock(return_value=[None] * len(answers)))
    client.pipeline.return_value = pipe

    result = await traffic_dns.resolve_ptr_batch(client, answers, ttl=30, neg_ttl=5)

    assert result == {"1.1.1.1": "device.example"}
    assert {call.args for call in pipe.setex.call_args_list} == {
        ("dns:ptr:1.1.1.1", 30, "device.example"),
        ("dns:ptr:8.8.4.4", 5, ""),
    }
    pipe.execute.assert_awaited_once()
