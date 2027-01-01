from __future__ import annotations

import importlib
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from api.core.exceptions import HTTPValidationError

anomaly_routes = importlib.import_module("api.admin.dashboards.anomaly")
detector_mod = importlib.import_module("api.detection.anomaly_detector")
tail_mod = importlib.import_module("api.detection.portscan_tail")


def test_allowlist_is_normalized_and_deduplicated():
    raw = " 192.168.1.30, 192.168.1.30 fd00::5\n10.0.0.7 "
    assert (
        anomaly_routes._normalize_portscan_sources(raw)
        == "192.168.1.30,fd00::5,10.0.0.7"
    )
    assert anomaly_routes._normalize_portscan_sources("") == ""


@pytest.mark.parametrize("bad", ["192.168.1.0/24", "nas.local", '1.2.3.4"; rm -rf /'])
def test_allowlist_rejects_anything_but_addresses(bad):
    with pytest.raises(HTTPValidationError):
        anomaly_routes._normalize_portscan_sources(bad)


def test_allowlist_is_bounded():
    many = ",".join(f"10.0.{i // 250}.{i % 250 + 1}" for i in range(65))
    with pytest.raises(HTTPValidationError):
        anomaly_routes._normalize_portscan_sources(many)


@pytest.mark.asyncio
async def test_worker_applies_only_allowlisted_keys_and_reconfigures():
    cfg = SimpleNamespace(
        security=SimpleNamespace(IPS_AUTO_CRITICAL=True),
        monitoring=SimpleNamespace(PORTSCAN_ALLOW_SOURCES=""),
    )
    reconfigure = AsyncMock()
    with patch("api.core.config.get_config", return_value=cfg), patch.object(
        tail_mod.portscan_producer, "reconfigure", reconfigure
    ):
        applied = await detector_mod._apply_config_in_worker(
            {
                "IPS_AUTO_CRITICAL": False,
                "PORTSCAN_ALLOW_SOURCES": "192.168.1.30",
                "JWT_SECRET_KEY": "nope",
            }
        )
    assert sorted(applied) == ["IPS_AUTO_CRITICAL", "PORTSCAN_ALLOW_SOURCES"]
    assert cfg.security.IPS_AUTO_CRITICAL is False
    assert cfg.monitoring.PORTSCAN_ALLOW_SOURCES == "192.168.1.30"
    assert not hasattr(cfg.security, "JWT_SECRET_KEY")
    reconfigure.assert_awaited_once()


@pytest.mark.asyncio
async def test_running_producer_picks_up_a_new_allowlist():
    producer = tail_mod.PortScanProducer()
    producer._task = object()
    producer._detector = tail_mod.PortScanDetector(
        threshold=20, window_seconds=60, cooldown_seconds=600
    )
    cfg = SimpleNamespace(
        network=SimpleNamespace(ROUTER_IP="192.168.1.1"),
        monitoring=SimpleNamespace(
            PORTSCAN_DETECTION_ENABLED=True, PORTSCAN_ALLOW_SOURCES="192.168.1.30"
        ),
    )
    with patch("api.core.config.get_config", return_value=cfg):
        await producer.reconfigure()
    assert "192.168.1.30" in producer._detector.ignore
    assert "192.168.1.1" in producer._detector.ignore
