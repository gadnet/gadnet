from unittest.mock import AsyncMock

import pytest

from api import worker
from api.detection import anomaly_detector
from api.network.zones.manager import zone_manager


class _StopAtDetector(BaseException):
    pass


async def test_worker_mirrors_zones_before_starting_detector(monkeypatch):
    mirror = AsyncMock()

    async def start_detector():
        mirror.assert_awaited_once_with(read_only=True)
        raise _StopAtDetector

    monkeypatch.setattr(zone_manager, "soft_initialize", mirror)
    monkeypatch.setattr(anomaly_detector, "start", start_detector)
    monkeypatch.setattr(worker, "start_metrics_server", lambda *a, **kw: None)
    with pytest.raises(_StopAtDetector):
        await worker._run()


async def test_worker_refuses_to_start_detector_without_zone_membership(monkeypatch):
    monkeypatch.setattr(
        zone_manager,
        "soft_initialize",
        AsyncMock(side_effect=RuntimeError("unavailable")),
    )
    detector = AsyncMock()
    monkeypatch.setattr(anomaly_detector, "start", detector)
    with pytest.raises(RuntimeError, match="unavailable"):
        await worker._run()
    detector.assert_not_awaited()
