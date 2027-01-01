from __future__ import annotations

from types import SimpleNamespace

import pytest

from api.detection.anomaly_detector import EnhancedAnomalyDetector
from api.network.traffic_accounting import classify
from api.network.traffic_accounting.collector import _TrafficAccountingCollector

WAN = "192.168.8.200"
LAN_DEVICE = "192.168.1.9"


@pytest.fixture
def own_wan(monkeypatch):
    monkeypatch.setattr(classify, "_own_cache", None)
    monkeypatch.setattr(classify, "_interface_addresses", lambda: {WAN, "127.0.0.1"})
    monkeypatch.setattr(classify, "_config_addresses", lambda: {"192.168.1.1"})
    yield
    classify._own_cache = None


def test_collector_excludes_the_wan_lease(own_wan):
    collector = _TrafficAccountingCollector.__new__(_TrafficAccountingCollector)
    own = collector._router_own_sources()
    assert WAN in own
    assert "192.168.1.1" in own


def test_volumetric_aggregation_drops_the_router_as_source(own_wan):
    from api.detection.volumetric import aggregate_by_source

    collector = _TrafficAccountingCollector.__new__(_TrafficAccountingCollector)
    delta = SimpleNamespace(bytes_in=10, bytes_out=235_000_000, new_conn=3)
    per_source = aggregate_by_source(
        {(WAN, "203.0.113.5"): delta, (LAN_DEVICE, "203.0.113.5"): delta},
        exclude_sources=collector._router_own_sources(),
    )
    assert WAN not in per_source
    assert LAN_DEVICE in per_source


def test_detector_drops_events_about_its_own_addresses(own_wan):
    events = [
        {"event_type": "device_traffic", "source_ip": WAN, "bandwidth": 15.3},
        {"event_type": "device_traffic", "source_ip": LAN_DEVICE, "bandwidth": 1.0},
        {"event_type": "metric", "metric_name": "cpu_usage", "value": 0.2},
    ]
    kept = EnhancedAnomalyDetector._drop_router_own_events(events)
    assert [e.get("source_ip") for e in kept] == [LAN_DEVICE, None]
