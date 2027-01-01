import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.admin.dashboards import panel_runtime


async def test_isolated_panel_cancellation_keeps_other_results():
    async def healthy():
        return {"status": "online"}

    async def cancelled():
        raise asyncio.CancelledError

    results, timings = await panel_runtime.collect_panels(
        {"healthy": healthy(), "cancelled": cancelled()}
    )
    assert results[0] == {"status": "online"}
    assert isinstance(results[1], asyncio.CancelledError)
    assert list(timings) == ["healthy", "cancelled"]
    assert all(elapsed >= 0 for elapsed in timings.values())


async def test_panel_failure_is_returned_for_payload_fallback():
    error = OSError("source unavailable")

    async def failed():
        raise error

    name, value, elapsed = await panel_runtime.timed_panel("failed", failed())
    assert name == "failed"
    assert value is error
    assert elapsed >= 0


async def test_request_cancellation_still_cancels_panel_collection():
    started = asyncio.Event()
    cleaned = asyncio.Event()

    async def panel():
        started.set()
        try:
            await asyncio.Event().wait()
        finally:
            cleaned.set()

    async def collect():
        return await panel_runtime.collect_panels({"panel": panel()})

    request = asyncio.create_task(collect())
    await started.wait()
    request.cancel()
    with pytest.raises(asyncio.CancelledError):
        await request
    assert cleaned.is_set()


@pytest.mark.parametrize(
    ("name", "encrypted"),
    [("traffic_summary", True), ("attention", True), ("dns_summary", False)],
)
async def test_panel_cache_preserves_identity_and_privacy_policy(
    monkeypatch, name, encrypted
):
    cache = SimpleNamespace(get_or_compute=AsyncMock(return_value={"available": True}))
    config = []

    def configured_ttl(key, fallback, cast):
        config.append((key, fallback, cast))
        return 47

    async def compute():
        return {}

    monkeypatch.setattr(panel_runtime, "_get_system_value", configured_ttl)
    result = await panel_runtime.cached_panel(cache, name, "PANEL_TTL", 15, compute)
    assert result == {"available": True}
    assert config == [("PANEL_TTL", 15, int)]
    cache.get_or_compute.assert_awaited_once_with(
        key=f"cache:admin:dashboard:panel:{name}",
        compute_fn=compute,
        ttl=47,
        tags=[f"dashboard:{name}"],
        encrypt=encrypted,
    )
