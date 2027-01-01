from unittest.mock import patch

import pytest

from api.infrastructure.setup import pin_manager as pm_mod
from api.infrastructure.setup.pin_manager import SetupPINManager

pytestmark = pytest.mark.asyncio


async def _run_rotation_with_latency(
    redis_latency: float,
    cycles: int = 4,
    step_at: float | None = None,
    step: float = 0.0,
):
    mgr = SetupPINManager()
    clock = {"t": 1000.0}
    gen_times: list[float] = []

    def fake_monotonic() -> float:
        return clock["t"]

    def fake_wall() -> float:
        stepped = step_at is not None and clock["t"] >= step_at
        return 1_700_000_000.0 + clock["t"] + (step if stepped else 0.0)

    async def fake_generate(setup_id: str) -> str:
        gen_times.append(clock["t"])
        if len(gen_times) >= cycles:
            mgr._is_active = False
        return "123456"

    async def fake_is_active(setup_id: str) -> bool:
        clock["t"] += redis_latency
        return mgr._is_active

    async def fake_sleep(secs: float) -> None:
        clock["t"] += secs

    mgr._generate_new_pin = fake_generate  # type: ignore[method-assign]
    mgr._is_setup_active = fake_is_active  # type: ignore[method-assign]
    mgr._display_pin_header = lambda pin: None  # type: ignore[method-assign,assignment]

    with (
        patch.object(pm_mod.time, "monotonic", fake_monotonic),
        patch.object(pm_mod.time, "time", fake_wall),
        patch.object(pm_mod.asyncio, "sleep", fake_sleep),
    ):
        await mgr.start_pin_rotation("setup-1")

    return gen_times


async def test_regenerates_before_expiry_under_heavy_latency():
    gen_times = await _run_rotation_with_latency(redis_latency=0.2)

    assert len(gen_times) >= 3
    validity = SetupPINManager.PIN_VALIDITY_SECONDS
    for i in range(1, len(gen_times)):
        gap = gen_times[i] - gen_times[i - 1]
        assert (
            gap < validity
        ), f"cycle {i}: regenerated after {gap:.1f}s >= {validity}s validity (gap!)"


async def test_renewal_lands_near_the_buffer():
    gen_times = await _run_rotation_with_latency(redis_latency=0.0)

    validity = SetupPINManager.PIN_VALIDITY_SECONDS
    buffer = SetupPINManager.PIN_RENEWAL_BUFFER
    expected = validity - buffer
    for i in range(1, len(gen_times)):
        gap = gen_times[i] - gen_times[i - 1]
        assert (
            expected - 2 <= gap <= validity
        ), f"cycle {i}: gap {gap:.1f}s outside [{expected - 2}, {validity}]"


@pytest.mark.parametrize("step", [3600.0, -3600.0])
async def test_clock_step_replaces_the_pin_at_once(step):
    gen_times = await _run_rotation_with_latency(
        redis_latency=0.0, cycles=3, step_at=1020.0, step=step
    )

    assert gen_times[1] - 1020.0 <= 2.0
    validity = SetupPINManager.PIN_VALIDITY_SECONDS
    buffer = SetupPINManager.PIN_RENEWAL_BUFFER
    assert gen_times[2] - gen_times[1] >= validity - buffer - 2
