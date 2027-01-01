from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

from api.detection import AnomalySeverity
from api.detection.admin_access import AdminAccessDrops
from api.detection.anomaly_detector import EnhancedAnomalyDetector
from api.detection.auth_failures import ssh_failure_event
from api.detection.enforcement_gate import _extract_targets
from api.detection.portscan_tail import PortScanDetector
from api.detection.volumetric import drain_volumetric_events, publish_detection_events


def _pscan(dport: int) -> str:
    return (
        "kernel: GADNET_PSCAN:IN=br-lan OUT=br-lan "
        "MAC=00:11:22:33:44:55:de:ad:be:ef:00:01:08:00 SRC=192.168.1.50 "
        f"DST=192.168.1.20 LEN=60 PROTO=TCP SPT=40000 DPT={dport} SYN"
    )


@pytest.mark.asyncio
async def test_scan_and_password_guessing_become_critical_alerts():
    drain_volumetric_events()
    scan = PortScanDetector(threshold=20, window_seconds=60, cooldown_seconds=600)
    events = [e for e in (scan.observe(_pscan(p)) for p in range(1, 30)) if e]
    ssh = "sshd[42]: Failed password for root from 192.168.1.66 port 50022 ssh2"
    events += [ssh_failure_event(ssh) for _ in range(10)]
    publish_detection_events(events)

    detector = EnhancedAnomalyDetector()
    with patch.object(
        detector, "_collect_network_metrics", new=AsyncMock(return_value={})
    ), patch.object(
        detector, "_collect_security_events", new=AsyncMock(return_value=[])
    ):
        collected = await detector._collect_all_events()
        alerts = await detector._process_with_3tier(collected)

    critical = [a for a in alerts if a.severity == AnomalySeverity.CRITICAL]
    rules = {
        a.metadata["tier1"]["rule"]: a for a in critical if a.metadata.get("tier1")
    }
    assert "port_scan" in rules and "brute_force" in rules
    mac, ip, _ = _extract_targets(rules["port_scan"])
    assert (mac, ip) == ("de:ad:be:ef:00:01", "192.168.1.50")
    _, ip, _ = _extract_targets(rules["brute_force"])
    assert ip == "192.168.1.66"


@pytest.mark.asyncio
async def test_firewall_drop_burst_is_a_grouped_report_only_alert():
    now = 0
    drops = AdminAccessDrops("/unused", clock=lambda: now)

    def line(port: int, prefix="GADNET_ADMIN_DROP") -> str:
        return (
            f"gadnet kern.warn kernel: [123.4] {prefix}: IN=br-guest "
            f"SRC=192.168.1.60 DST=192.168.1.1 PROTO=TCP SPT={port} DPT=8443 SYN"
        )

    assert drops.observe([line(4430, "IPT-INPUT-DROP"), line(4431), line(4431)]) == []
    now = 61
    assert drops.observe([line(4432), line(4433), line(4433)]) == []
    events = drops.observe([line(4434), line(4434), line(4435)])
    assert len(events) == 1

    detector = EnhancedAnomalyDetector()
    (alert,) = await detector._process_with_3tier(events)
    assert alert.severity == AnomalySeverity.MEDIUM
    assert alert.metadata["enforcement_advisory"] is True
    assert alert.metadata["tier1"]["observed"] == 3
    assert alert.metadata["admin_alert_id"] == "admin_access_dropped"
    assert detector._incident_key(alert) is not None
