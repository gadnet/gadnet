import asyncio
import socket
from concurrent.futures import ThreadPoolExecutor
from threading import BoundedSemaphore

_MAX_IN_FLIGHT = 10
_slots = BoundedSemaphore(_MAX_IN_FLIGHT)
_executor = ThreadPoolExecutor(max_workers=_MAX_IN_FLIGHT, thread_name_prefix="rdns")


class ReverseDNSBusy(TimeoutError):
    pass


async def reverse_hostname(ip: str, *, timeout: float) -> str:
    slots = _slots
    if not slots.acquire(blocking=False):
        raise ReverseDNSBusy("Reverse DNS resolver is busy")
    try:
        lookup = _executor.submit(socket.gethostbyaddr, ip)
    except BaseException:
        slots.release()
        raise
    lookup.add_done_callback(lambda _: slots.release())
    hostname, _, _ = await asyncio.wait_for(asyncio.wrap_future(lookup), timeout)
    return hostname
