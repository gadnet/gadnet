from __future__ import annotations

from datetime import UTC, datetime

import pytest

from api.detection import tier1 as t1
from api.detection.mitre_mapping import lookup_technique


class _Clock:

    def __init__(self, hour):
        self.hour = hour

    def now(self, tz=None):
        return datetime(2026, 1, 5, self.hour, 30, tzinfo=UTC)


def test_threshold_breach_scaled_and_fraction():
    f = t1.FastPreFilter()
    cat, ev = f.classify({"metric_name": "connections", "value": 5000})
    assert cat == "critical" and ev.rule == "threshold_breach"
    assert ev.threshold == 5000.0 and "(10x the limit of 500)" in ev.summary
    cat, ev = f.classify({"metric_name": "cpu_usage", "value": 0.99})
    assert cat == "critical" and ev.detail["multiplier"] == 1
    assert "x the limit" not in ev.summary
    assert f.quick_filter({"metric_name": "cpu_usage", "value": 0.5}) == "normal"


def test_brute_force_fires_at_threshold():
    f = t1.FastPreFilter()
    ev = {"event_type": "failed_login", "source_ip": "10.0.0.5"}
    verdicts = [f.classify(ev)[0] for _ in range(10)]
    assert verdicts[:9] == ["normal"] * 9 and verdicts[9] == "critical"
    _c, evidence = f.classify(ev)
    assert evidence.rule == "brute_force" and evidence.window_seconds == 60
    assert evidence.detail == {"source": "10.0.0.5"}


def test_brute_force_honours_time_override(monkeypatch):
    monkeypatch.setattr(t1, "datetime", _Clock(23))
    f = t1.FastPreFilter(time_thresholds={"22-6": {"failed_logins": 3}})
    ev = {"event_type": "failed_login", "source_ip": "10.0.0.5"}
    assert [f.classify(ev)[0] for _ in range(3)][-1] == "critical"


def test_brute_force_threshold_above_counter_capacity_still_fires():
    f = t1.FastPreFilter(zone_thresholds={"guest": {"failed_logins": 80}})
    ev = {"event_type": "failed_login", "source_ip": "10.0.0.5", "zone": "guest"}
    verdicts = [f.classify(ev)[0] for _ in range(100)]
    assert "critical" in verdicts


def test_port_scan_and_volumetric():
    f = t1.FastPreFilter(unique_ports_threshold=5)
    assert (
        f.classify({"event_type": "port_scan_attempt", "unique_ports": 4})[0]
        == "normal"
    )
    cat, ev = f.classify(
        {"event_type": "port_scan_attempt", "unique_ports": 9, "source_ip": "10.0.0.3"}
    )
    assert cat == "critical" and ev.rule == "port_scan" and ev.observed == 9.0
    cat, ev = f.classify(
        {
            "event_type": "volumetric_flood",
            "source_ip": "10.0.0.4",
            "connections": 900,
            "bytes_per_second": 1e6,
            "reason": "conn_rate",
            "value": 900,
        }
    )
    assert cat == "critical" and ev.rule == "volumetric_flood"
    assert "tripped by conn_rate" in ev.summary and ev.observed == 900.0
    _c, ev = f.classify({"event_type": "volumetric_flood", "value": "n/a"})
    assert ev.observed is None and ev.metric == "volumetric"
    assert "rate ceiling" in ev.summary


def test_exfiltration_shape_router_and_per_device():
    f = t1.FastPreFilter()
    cat, ev = f.classify({"bandwidth_utilization": 0.95, "connection_count": 2})
    assert cat == "advisory" and ev.rule == "exfiltration_shape"
    assert ev.metric == "bandwidth_utilization"
    assert f.classify({"bandwidth_utilization": 0.95, "connections": 50})[0] == "normal"
    assert f.classify({"bandwidth_utilization": 0.95})[0] == "normal"
    f2 = t1.FastPreFilter(
        zone_thresholds={"iot": {"exfil_upload_floor_mibps": 1.0}},
        device_type_thresholds={
            "camera": {
                "exfil_upload_floor_mibps": 10.0,
                "correlation_connections_ceiling": 3,
            }
        },
    )
    cat, ev = f2.classify({"upload_rate": 2.0, "active_connections": 1, "zone": "iot"})
    assert cat == "advisory" and ev.metric == "upload_rate" and ev.threshold == 1.0
    assert (
        f2.classify(
            {
                "upload_rate": 2.0,
                "active_connections": 1,
                "zone": "iot",
                "device_type": "camera",
            }
        )[0]
        == "normal"
    )


def test_threshold_layering_order(monkeypatch):
    monkeypatch.setattr(t1, "datetime", _Clock(3))
    f = t1.FastPreFilter(
        zone_thresholds={"iot": {"connections": 50, "cpu_usage": 0.5}},
        device_type_thresholds={"camera": {"connections": 20}},
        time_thresholds={
            "bad": {"x": 1},
            "30-40": {"x": 1},
            "22-6": {"connections": 5},
            "1-2": {"connections": 1},
        },
    )
    merged = f._thresholds_for({"zone": "iot", "device_type": "camera"})
    assert merged["connections"] == 5
    assert merged["cpu_usage"] == 0.5
    monkeypatch.setattr(t1, "datetime", _Clock(12))
    assert (
        f._thresholds_for({"zone": "iot", "device_type": "camera"})["connections"] == 20
    )
    assert f._thresholds_for({}) is f.thresholds
    monkeypatch.setattr(t1, "datetime", _Clock(1))
    assert f._time_override_for_now() == {"connections": 5}


def test_unreachable_fraction_threshold_is_logged(caplog):
    import logging

    with caplog.at_level(logging.WARNING):
        t1.FastPreFilter(base_thresholds={"cpu_usage": 1.5})
    assert any("unreachable" in r.getMessage() for r in caplog.records)


def test_zscore_per_device_window_and_evidence():
    f = t1.FastPreFilter(zscore_min_samples=10)
    for v in [10, 11, 9] * 6 + [10]:
        assert (
            f.classify(
                {
                    "metric_name": "bytes",
                    "value": v,
                    "event_type": "device_traffic",
                    "source_mac": "aa",
                }
            )[0]
            == "normal"
        )
    cat, ev = f.classify(
        {
            "metric_name": "bytes",
            "value": 100,
            "event_type": "device_traffic",
            "source_mac": "aa",
        }
    )
    assert cat == "suspicious" and ev.rule == "zscore_outlier"
    assert ev.detail["sample_count"] == 19
    assert ev.detail["baseline_includes_sample"] is False
    assert (
        f.classify(
            {
                "metric_name": "bytes",
                "value": 100,
                "event_type": "device_traffic",
                "source_ip": "10.0.0.9",
            }
        )[0]
        == "normal"
    )
    assert "bytes@aa" in f.rolling_windows and "bytes@10.0.0.9" in f.rolling_windows
    g = t1.FastPreFilter()
    for _ in range(12):
        assert g.classify({"metric_name": "flat", "value": 1})[0] == "normal"
    assert g.classify({})[0] == "normal"


def test_stats_reset_and_clear():
    f = t1.FastPreFilter()
    assert f.get_stats()["normal_rate"] == 0
    f.classify({"metric_name": "connections", "value": 5000})
    f.classify({"event_type": "failed_login", "source_ip": "x"})
    s = f.get_stats()
    assert s["total_events"] == 2 and s["critical_rate"] == 0.5
    assert s["sources_tracked"] == 1 and s["memory_estimate_mb"] >= 0
    f.clear()
    assert f.get_stats()["total_events"] == 0 and not f.rate_counters


def test_evidence_as_dict_minimal():
    assert t1.Tier1Evidence(rule="r", summary="s").as_dict() == {
        "rule": "r",
        "summary": "s",
        "comparison": ">=",
    }


@pytest.mark.parametrize(
    ("source", "etype", "expected"),
    [
        ("tier1_critical", "failed_login", ("T1110", "credential-access")),
        ("tier1_critical", "metric", (None, None)),
        ("tier1_critical", "other", (None, None)),
        ("tier2_ml", "x", ("unknown-deviation", "behavioral")),
        ("tier2_drift", "x", ("model-drift", "operational")),
        (
            "c2_beacon_detector",
            "dns_c2_beacon_interval_suspected",
            ("T1071", "command-and-control"),
        ),
        ("c2_beacon_detector", "whatever", ("T1071.004", "command-and-control")),
        (None, None, (None, None)),
    ],
)
def test_mitre_lookup(source, etype, expected):
    assert lookup_technique(source, etype) == expected
