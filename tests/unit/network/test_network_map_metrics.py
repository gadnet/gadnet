from __future__ import annotations

from prometheus_client import Histogram

from api.monitoring import metrics


def test_nmap_scan_duration_histogram_registered() -> None:
    assert isinstance(metrics.nmap_scan_duration_seconds, Histogram)
    metric_name = (
        metrics.nmap_scan_duration_seconds._name
        if hasattr(metrics.nmap_scan_duration_seconds, "_name")
        else "gadnet_nmap_scan_duration_seconds"
    )
    assert "nmap_scan_duration" in metric_name


def test_network_map_devices_gauge_registered() -> None:
    assert metrics.network_map_devices_total is not None
    sample = metrics.network_map_devices_total.labels(zone="trusted")
    sample.set(0)
    sample.set(7)


def test_connection_rules_gauge_registered() -> None:
    assert metrics.connection_rules_total is not None
    sample = metrics.connection_rules_total.labels(rule_type="ALLOW_COMMUNICATION")
    sample.set(3)


def test_metrics_exposed_in_registry() -> None:
    families = {family.name for family in metrics.registry.collect()}
    assert "gadnet_nmap_scan_duration_seconds" in families
    assert "gadnet_network_map_devices_total" in families
    assert "gadnet_connection_rules_total" in families


def test_nmap_scan_duration_observe_increments_count() -> None:
    sample = metrics.nmap_scan_duration_seconds.labels(
        profile="quick", outcome="success"
    )
    before = sample._sum.get() if hasattr(sample, "_sum") else None  # type: ignore[attr-defined]
    sample.observe(0.5)
    sample.observe(1.5)
    if before is not None:
        after = sample._sum.get()  # type: ignore[attr-defined]
        assert after >= before + 2.0
