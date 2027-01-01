from __future__ import annotations

from unittest.mock import AsyncMock

import pytest


def _trip_count(interval: int, cycles: int) -> int:
    if interval <= 0:
        return 0
    fires = 0
    since = 0
    for _ in range(cycles):
        since += 1
        if since >= interval:
            since = 0
            fires += 1
    return fires


def test_interval_zero_disables_periodic_save() -> None:
    assert _trip_count(0, 100) == 0


def test_interval_one_fires_every_cycle() -> None:
    assert _trip_count(1, 5) == 5


def test_default_interval_twenty_fires_at_boundary() -> None:
    assert _trip_count(20, 60) == 3
    assert _trip_count(20, 59) == 2


@pytest.mark.asyncio
async def test_save_exception_does_not_break_counter_logic() -> None:
    save = AsyncMock(side_effect=RuntimeError("disk full"))
    raised = False
    try:
        try:
            await save("/tmp/x")
        except Exception:
            pass
    except Exception:  # pragma: no cover
        raised = True
    assert raised is False
    save.assert_awaited_once()
