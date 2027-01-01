from __future__ import annotations

from datetime import UTC, datetime
from unittest.mock import patch

import pytest

from api.detection.tier1 import FastPreFilter
from api.detection.volumetric import (
    aggregate_by_source,
    device_destination_events,
    device_destination_features,
    device_traffic_events,
    drain_volumetric_events,
)
from api.network.traffic_accounting.collector import _TrafficAccountingCollector
from api.network.traffic_accounting.parser import parse_conntrack_extended


def _counting_collector():
    c = _TrafficAccountingCollector()
    c._primed = True
    return c


CONNTRACK_POLL_1 = """\
ipv4     2 tcp      6 431999 ESTABLISHED src=192.168.1.76 dst=140.82.121.4 \
sport=51000 dport=443 packets=12 bytes=1000 src=140.82.121.4 dst=192.168.1.1 \
sport=443 dport=51000 packets=10 bytes=4000 [ASSURED] mark=0 use=1
ipv4     2 tcp      6 431999 ESTABLISHED src=192.168.1.76 dst=93.184.216.34 \
sport=51001 dport=443 packets=4 bytes=500 src=93.184.216.34 dst=192.168.1.1 \
sport=443 dport=51001 packets=6 bytes=2500 [ASSURED] mark=0 use=1
ipv4     2 udp      17 29 src=192.168.1.90 dst=8.8.8.8 sport=5353 dport=53 \
packets=2 bytes=120 src=8.8.8.8 dst=192.168.1.1 sport=53 dport=5353 \
packets=2 bytes=300 mark=0 use=1
"""

CONNTRACK_POLL_2 = """\
ipv4     2 tcp      6 431999 ESTABLISHED src=192.168.1.76 dst=140.82.121.4 \
sport=51000 dport=443 packets=20 bytes=3000 src=140.82.121.4 dst=192.168.1.1 \
sport=443 dport=51000 packets=18 bytes=9000 [ASSURED] mark=0 use=1
ipv4     2 tcp      6 431999 ESTABLISHED src=192.168.1.76 dst=93.184.216.34 \
sport=51001 dport=443 packets=4 bytes=500 src=93.184.216.34 dst=192.168.1.1 \
sport=443 dport=51001 packets=6 bytes=2500 [ASSURED] mark=0 use=1
ipv4     2 udp      17 29 src=192.168.1.90 dst=8.8.8.8 sport=5353 dport=53 \
packets=2 bytes=120 src=8.8.8.8 dst=192.168.1.1 sport=53 dport=5353 \
packets=2 bytes=300 mark=0 use=1
"""

INTERVAL = 15.0


def _events_from(raw, collector=None, interval=INTERVAL):
    collector = collector or _counting_collector()
    flows = parse_conntrack_extended(raw)
    deltas = collector._compute_deltas(flows)
    return (
        device_traffic_events(
            aggregate_by_source(deltas),
            interval_seconds=interval,
            now=datetime(2026, 9, 7, 12, 0, tzinfo=UTC),
        ),
        collector,
    )


def test_first_poll_emits_one_event_per_active_device():
    events, _ = _events_from(CONNTRACK_POLL_1)
    by_ip = {e["source_ip"]: e for e in events}

    assert set(by_ip) == {"192.168.1.76", "192.168.1.90"}
    assert all(e["event_type"] == "device_traffic" for e in events)


def test_byte_totals_survive_the_whole_chain():
    events, _ = _events_from(CONNTRACK_POLL_1)
    by_ip = {e["source_ip"]: e for e in events}

    assert by_ip["192.168.1.76"]["bytes_total"] == 8000
    assert by_ip["192.168.1.90"]["bytes_total"] == 420
    assert by_ip["192.168.1.76"]["connections"] == 2
    assert by_ip["192.168.1.90"]["connections"] == 1


def test_rates_use_the_poll_interval():
    events, _ = _events_from(CONNTRACK_POLL_1)
    by_ip = {e["source_ip"]: e for e in events}

    assert by_ip["192.168.1.76"]["bytes_per_second"] == pytest.approx(
        8000 / INTERVAL, abs=0.005
    )
    assert by_ip["192.168.1.76"]["connections_per_second"] == pytest.approx(
        2 / INTERVAL, abs=5e-5
    )
    assert by_ip["192.168.1.76"]["interval_seconds"] == INTERVAL


def test_bandwidth_is_mib_per_second_like_the_router_metric():
    events, _ = _events_from(CONNTRACK_POLL_1)
    by_ip = {e["source_ip"]: e for e in events}

    expected = (8000 / INTERVAL) / (1024 * 1024)
    assert by_ip["192.168.1.76"]["bandwidth"] == pytest.approx(expected, abs=5e-7)


def test_only_the_delta_is_reported_on_the_second_poll():
    _, collector = _events_from(CONNTRACK_POLL_1)
    events, _ = _events_from(CONNTRACK_POLL_2, collector=collector)
    by_ip = {e["source_ip"]: e for e in events}

    assert by_ip["192.168.1.76"]["bytes_total"] == 7000
    assert by_ip["192.168.1.76"]["connections"] == 0
    assert "192.168.1.90" not in by_ip


def test_idle_device_produces_no_event():
    events = device_traffic_events(
        {"192.168.1.5": {"bytes": 0, "new_conn": 0}}, interval_seconds=INTERVAL
    )
    assert events == []


def test_zone_is_left_unset_for_enrichment_to_fill():
    events, _ = _events_from(CONNTRACK_POLL_1)
    assert all("zone" not in e for e in events)


def test_bandwidth_and_connections_ride_on_one_event():
    events, _ = _events_from(CONNTRACK_POLL_1)
    for e in events:
        assert "bandwidth" in e
        assert "connections" in e


def test_exfiltration_shape_rule_can_now_fire():
    sent = int(6 * 1024 * 1024 * INTERVAL)
    event = device_traffic_events(
        {"192.168.1.30": {"bytes": sent, "bytes_out": sent, "new_conn": 1}},
        interval_seconds=INTERVAL,
    )[0]

    assert FastPreFilter().classify(event)[0] == "normal"
    event["active_connections"] = 1
    verdict, evidence = FastPreFilter().classify(event)

    assert verdict == "advisory"
    assert evidence.rule == "exfiltration_shape"
    assert evidence.metric == "upload_rate"
    assert evidence.threshold == pytest.approx(4.0)
    assert evidence.detail["connections"] == 1


def test_a_download_on_a_few_open_flows_is_not_exfiltration():
    received = int(1.9 * 1024 * 1024 * INTERVAL)
    event = device_traffic_events(
        {
            "192.168.1.44": {
                "bytes": received + 40_000,
                "bytes_out": 40_000,
                "new_conn": 2,
            }
        },
        interval_seconds=INTERVAL,
    )[0]
    assert event["bandwidth"] > 0.8
    verdict, _ = FastPreFilter().classify(event)
    assert verdict != "critical"


def test_upload_rate_counts_only_what_the_device_sent():
    events, _ = _events_from(CONNTRACK_POLL_1)
    for e in events:
        assert 0 <= e["upload_rate"] <= e["bandwidth"]


def test_the_upload_floor_can_be_tuned_per_zone():
    sent = int(2 * 1024 * 1024 * INTERVAL)
    event = device_traffic_events(
        {"192.168.1.30": {"bytes": sent, "bytes_out": sent, "new_conn": 1}},
        interval_seconds=INTERVAL,
    )[0]
    event["zone"] = "iot"
    event["active_connections"] = 1
    strict = FastPreFilter(zone_thresholds={"iot": {"exfil_upload_floor_mibps": 1.0}})
    assert strict.classify(event)[0] == "advisory"
    assert FastPreFilter().classify(dict(event))[0] != "critical"


def test_ordinary_device_traffic_is_not_critical():
    event = device_traffic_events(
        {"192.168.1.31": {"bytes": 200_000, "new_conn": 12}},
        interval_seconds=INTERVAL,
    )[0]
    verdict, _ = FastPreFilter().classify(event)
    assert verdict != "critical"


def _drain():
    return drain_volumetric_events()


@pytest.mark.asyncio
async def test_collector_stages_device_events_in_per_device_mode():
    _drain()
    collector = _counting_collector()
    flows = parse_conntrack_extended(CONNTRACK_POLL_1)
    deltas = collector._compute_deltas(flows)

    with patch.object(collector, "_poll_interval_seconds", return_value=INTERVAL):
        collector._emit_device_traffic(deltas)

    staged = _drain()
    assert {e["source_ip"] for e in staged} == {"192.168.1.76", "192.168.1.90"}
    assert all(e["event_type"] == "device_traffic" for e in staged)


def test_device_events_knob_defaults_on():
    collector = _counting_collector()
    assert collector._device_events_enabled() is True


CONNTRACK_ROUTER_OWN = """\
ipv4     2 udp      17 29 src=127.0.0.1 dst=127.0.0.1 sport=40000 dport=5353 \
packets=200 bytes=900000 src=127.0.0.1 dst=127.0.0.1 sport=5353 dport=40000 \
packets=200 bytes=1200000 mark=0 use=1
ipv4     2 tcp      6 431999 ESTABLISHED src=192.168.1.1 dst=1.1.1.1 \
sport=52000 dport=853 packets=50 bytes=8000 src=1.1.1.1 dst=192.168.1.1 \
sport=853 dport=52000 packets=60 bytes=70000 [ASSURED] mark=0 use=1
ipv4     2 tcp      6 431999 ESTABLISHED src=192.168.1.76 dst=140.82.121.4 \
sport=51000 dport=443 packets=12 bytes=1000 src=140.82.121.4 dst=192.168.1.1 \
sport=443 dport=51000 packets=10 bytes=4000 [ASSURED] mark=0 use=1
"""


def test_loopback_and_router_sources_never_become_device_events():
    collector = _counting_collector()
    flows = parse_conntrack_extended(CONNTRACK_ROUTER_OWN)
    deltas = collector._compute_deltas(flows)
    per_source = aggregate_by_source(deltas, exclude_sources={"192.168.1.1"})
    assert set(per_source) == {"192.168.1.76"}
    events = device_traffic_events(per_source, interval_seconds=INTERVAL)
    assert [e["source_ip"] for e in events] == ["192.168.1.76"]


def test_router_requests_do_not_inflate_device_behavior():
    from types import SimpleNamespace

    router, laptop, guest = "192.168.1.1", "192.168.1.2", "192.168.1.60"
    routed = SimpleNamespace(bytes_in=1024, bytes_out=512, new_conn=3)
    panel = SimpleNamespace(bytes_in=100_000, bytes_out=30_000, new_conn=150)
    events = device_destination_events(
        {
            (laptop, router): panel,
            (laptop, "192.168.1.55"): routed,
            (laptop, "224.0.0.251"): routed,
            (laptop, "ff02::fb"): routed,
            (laptop, "8.8.8.8"): routed,
            (guest, router): panel,
        },
        router_ips=frozenset({router}),
        interval_seconds=15,
    )
    (event,) = events
    assert event["source_ip"] == laptop
    assert event["new_connections"] == 12
    assert event["traffic_by_destination"]["router"]["new_conn"] == 150
    features = device_destination_features(event)
    assert features["local_connections_per_second"] == 0.6
    assert features["internet_connections_per_second"] == 0.2
    assert features["internet_destinations"] == 1
    assert features["local_destinations"] == 3


def test_loopback_is_excluded_even_without_a_router_ip_list():
    collector = _counting_collector()
    deltas = collector._compute_deltas(parse_conntrack_extended(CONNTRACK_ROUTER_OWN))
    per_source = aggregate_by_source(deltas)
    assert "127.0.0.1" not in per_source
    assert "192.168.1.1" in per_source


@pytest.mark.asyncio
async def test_collector_reads_router_addresses_from_config():
    _drain()
    collector = _counting_collector()
    deltas = collector._compute_deltas(parse_conntrack_extended(CONNTRACK_ROUTER_OWN))
    with (
        patch.object(collector, "_poll_interval_seconds", return_value=INTERVAL),
        patch.object(
            collector, "_router_own_sources", return_value=frozenset({"192.168.1.1"})
        ),
    ):
        collector._emit_device_traffic(deltas)
    assert {e["source_ip"] for e in _drain()} == {"192.168.1.76"}
