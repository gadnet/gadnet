from __future__ import annotations

from datetime import UTC, datetime

from api.detection.volumetric import (
    aggregate_by_source,
    drain_volumetric_events,
    publish_volumetric_events,
    volumetric_events,
)


class _Delta:

    def __init__(self, bytes_in=0, bytes_out=0, new_conn=0):
        self.bytes_in = bytes_in
        self.bytes_out = bytes_out
        self.new_conn = new_conn


_NOW = datetime(2026, 7, 4, 12, 0, tzinfo=UTC)


def test_aggregate_sums_over_destinations_per_source():
    deltas = {
        ("192.168.1.50", "1.1.1.1"): _Delta(bytes_in=10, bytes_out=20, new_conn=100),
        ("192.168.1.50", "8.8.8.8"): _Delta(bytes_in=5, bytes_out=5, new_conn=200),
        ("192.168.1.51", "1.1.1.1"): _Delta(bytes_in=1, bytes_out=1, new_conn=1),
    }
    agg = aggregate_by_source(deltas)
    assert agg["192.168.1.50"] == {"bytes": 40, "bytes_out": 25, "new_conn": 300}
    assert agg["192.168.1.51"] == {"bytes": 2, "bytes_out": 1, "new_conn": 1}


def test_connection_rate_breach_emits_flood_event():
    per_source = {"192.168.1.50": {"bytes": 40, "new_conn": 300}}
    events = volumetric_events(
        per_source,
        interval_seconds=15.0,
        conn_rate_threshold=15.0,
        bytes_rate_threshold=0.0,
        now=_NOW,
    )
    assert len(events) == 1
    ev = events[0]
    assert ev["event_type"] == "volumetric_flood"
    assert ev["source_ip"] == "192.168.1.50"
    assert ev["connections"] == 300
    assert ev["reason"] == "conn_rate"


def test_byte_rate_breach_emits_flood_event():
    per_source = {"10.0.0.9": {"bytes": 1_000_000, "new_conn": 2}}
    events = volumetric_events(
        per_source,
        interval_seconds=10.0,
        conn_rate_threshold=0.0,
        bytes_rate_threshold=50_000.0,
        now=_NOW,
    )
    assert len(events) == 1
    assert events[0]["reason"] == "byte_rate"


def test_below_ceiling_emits_nothing():
    per_source = {"10.0.0.9": {"bytes": 100, "new_conn": 3}}
    events = volumetric_events(
        per_source,
        interval_seconds=15.0,
        conn_rate_threshold=50.0,
        bytes_rate_threshold=52_428_800.0,
        now=_NOW,
    )
    assert events == []


def test_zero_interval_is_safe():
    assert (
        volumetric_events(
            {"x": {"bytes": 999, "new_conn": 999}},
            interval_seconds=0.0,
            conn_rate_threshold=1.0,
            bytes_rate_threshold=1.0,
            now=_NOW,
        )
        == []
    )


def test_tier1_promotes_volumetric_flood_to_critical():
    from api.detection import FastPreFilter

    tier1 = FastPreFilter()
    result = tier1.quick_filter(
        {
            "event_type": "volumetric_flood",
            "source_ip": "192.168.1.50",
            "connections": 300,
            "bytes_per_second": 40000,
        }
    )
    assert result == "critical"


def test_publish_then_drain_round_trips_once():
    drain_volumetric_events()
    publish_volumetric_events(
        [{"event_type": "volumetric_flood", "source_ip": "10.0.0.1"}]
    )
    first = drain_volumetric_events()
    assert len(first) == 1 and first[0]["source_ip"] == "10.0.0.1"
    assert drain_volumetric_events() == []
