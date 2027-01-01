from __future__ import annotations

from types import SimpleNamespace

import pytest

from api.network.ports import tx_stall


@pytest.fixture(autouse=True)
def _clean_windows():
    tx_stall._windows.clear()
    yield
    tx_stall._windows.clear()


def _obs(counters, now, carrier=True):
    return tx_stall.observe("eth1", counters, carrier, now, 120, 20)


def test_hung_transmit_is_reported_once_then_recovery():
    assert _obs((100, 1000), 0) is None
    assert _obs((100, 1010), 60) is None
    assert _obs((100, 1030), 130) == "stalled"
    assert _obs((100, 1090), 200) is None
    assert _obs((105, 1100), 210) == "recovered"
    assert _obs((110, 1110), 220) is None


def test_quiet_port_is_not_a_stall():
    assert _obs((100, 1000), 0) is None
    assert _obs((100, 1005), 500) is None


def test_sending_port_is_healthy():
    assert _obs((100, 1000), 0) is None
    assert _obs((150, 2000), 130) is None
    assert _obs((150, 2100), 200) is None


def test_link_down_and_counter_reset_restart_the_window():
    assert _obs((100, 1000), 0) is None
    assert _obs((100, 1100), 100, carrier=False) is None
    assert _obs((100, 1200), 150) is None
    assert _obs((100, 1300), 260) is None
    assert _obs((5, 10), 300) is None
    assert _obs((5, 40), 430) == "stalled"


def test_read_counters(tmp_path):
    stats = tmp_path / "eth1" / "statistics"
    stats.mkdir(parents=True)
    (stats / "tx_packets").write_text("12\n")
    (stats / "rx_packets").write_text("34\n")
    assert tx_stall.read_counters("eth1", str(tmp_path)) == (12, 34)
    assert tx_stall.read_counters("eth9", str(tmp_path)) is None


@pytest.mark.asyncio
async def test_check_skips_wan_and_sends_the_alert(monkeypatch):
    counters = {"eth0": (1, 1), "eth1": (100, 1000)}
    monkeypatch.setattr(tx_stall, "read_counters", lambda name: counters[name])
    monkeypatch.setattr(tx_stall, "_setting", lambda key, default, lo, hi: default)
    sent = []

    async def _report(name, event, now, stall_seconds):
        sent.append((name, event))

    monkeypatch.setattr(tx_stall, "_report", _report)
    ports = [
        SimpleNamespace(name="eth0", carrier=True),
        SimpleNamespace(name="eth1", carrier=True),
    ]
    await tx_stall.check(ports, "eth0", 0)
    counters["eth1"] = (100, 1050)
    await tx_stall.check(ports, "eth0", 130)
    assert sent == [("eth1", "stalled")]
    assert "eth0" not in tx_stall._windows


@pytest.mark.asyncio
async def test_zero_seconds_switches_the_check_off(monkeypatch):
    monkeypatch.setattr(tx_stall, "_setting", lambda key, default, lo, hi: 0)
    tx_stall._windows["eth1"] = tx_stall._Window(1, 1, 0)
    await tx_stall.check([SimpleNamespace(name="eth1", carrier=True)], None, 10)
    assert tx_stall._windows == {}


@pytest.mark.asyncio
async def test_report_names_the_port_and_uses_the_catalogue_id(monkeypatch):
    from api.infrastructure.logging import audit_logger as audit_mod
    from api.infrastructure.notifications import dispatch

    pushes = []

    async def _notify(alert_id, **kwargs):
        pushes.append((alert_id, kwargs))
        return 1

    async def _log_event(*args, **kwargs):
        return None

    monkeypatch.setattr(dispatch, "notify_admin_alert", _notify)
    monkeypatch.setattr(audit_mod.audit_logger, "log_event", _log_event)
    await tx_stall._report("eth1", "stalled", 130, 120)
    ((alert_id, kwargs),) = pushes
    assert alert_id == "lan_tx_stall"
    assert "eth1" in kwargs["title"] and "2 min" in kwargs["body"]
    assert kwargs["severity"] == "high"

    from api.infrastructure.notifications.alert_catalog import alert_level

    assert alert_level("lan_tx_stall") is not None


def _brport(root, name, state):
    port = root / name / "brport"
    port.mkdir(parents=True, exist_ok=True)
    (port / "state").write_text(f"{state}\n")


def test_bridge_blocked_reads_the_port_and_its_vlan_uppers(tmp_path):
    (tmp_path / "eth2").mkdir()
    assert tx_stall.bridge_blocked("eth2", str(tmp_path)) is False
    _brport(tmp_path, "eth1", 3)
    assert tx_stall.bridge_blocked("eth1", str(tmp_path)) is False
    _brport(tmp_path, "eth1", 4)
    assert tx_stall.bridge_blocked("eth1", str(tmp_path)) is True
    _brport(tmp_path, "eth1", 3)
    _brport(tmp_path, "eth1.20", 4)
    (tmp_path / "eth1" / "upper_eth1.20").mkdir()
    assert tx_stall.bridge_blocked("eth1", str(tmp_path)) is True


@pytest.mark.asyncio
async def test_check_skips_a_port_held_by_the_loop_guard(monkeypatch):
    reports = []

    async def _report(name, event, now, stall_seconds):
        reports.append((name, event))

    counters = {"rx": 1000}

    def _read(name):
        counters["rx"] += 500
        return (100, counters["rx"])

    monkeypatch.setattr(tx_stall, "read_counters", _read)
    monkeypatch.setattr(tx_stall, "_report", _report)
    monkeypatch.setattr(tx_stall, "bridge_blocked", lambda name: True)
    monkeypatch.setattr(tx_stall, "_setting", lambda key, d, lo, hi: d)
    port = SimpleNamespace(name="eth1", carrier=True)
    for now in (0, 60, 130, 300):
        await tx_stall.check([port], "eth0", now)
    assert reports == []
