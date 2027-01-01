from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_detection_helpers import FakeAudit, FakeZDB

import api.core.database as database_mod
from api.core.config import get_config
from api.detection import auth_failures as af
from api.detection import portscan_tail as ps
from api.detection import spoof_tail as sp
from api.detection import volumetric as vol
from api.infrastructure.logging import audit_logger as audit_mod
from api.infrastructure.logging.audit_logger import (
    AUDIT_INDEX_AUTH,
    AUDIT_INDEX_SECURITY,
)
from api.infrastructure.notifications import dispatch as dispatch_mod


@pytest.fixture(autouse=True)
def _clean_pending():
    vol.drain_volumetric_events()
    yield
    vol.drain_volumetric_events()


def _one_pass_sleep(monkeypatch, module):

    async def _sleep(_s):
        raise asyncio.CancelledError

    monkeypatch.setattr(module.asyncio, "sleep", _sleep)


def test_volumetric_pipeline():
    d = SimpleNamespace
    deltas = {
        ("10.0.0.5", "1.1.1.1"): d(bytes_in=100, bytes_out=900, new_conn=50),
        ("10.0.0.5", "2.2.2.2"): d(bytes_in=0, bytes_out=0, new_conn=60),
        ("127.0.0.1", "x"): d(bytes_in=1, bytes_out=1, new_conn=999),
        ("192.168.1.1", "x"): d(bytes_in=1, bytes_out=1, new_conn=999),
        ("10.0.0.6", "3.3.3.3"): d(bytes_in=10, bytes_out=0, new_conn=0),
        ("10.0.0.7", "3.3.3.3"): d(bytes_in=0, bytes_out=0, new_conn=0),
    }
    per = vol.aggregate_by_source(deltas, exclude_sources={"192.168.1.1"})
    assert per["10.0.0.5"] == {"bytes": 1000, "bytes_out": 900, "new_conn": 110}
    assert "127.0.0.1" not in per and "192.168.1.1" not in per
    assert vol.is_router_local_source("not-an-ip", set()) is False

    now = datetime(2026, 1, 1, tzinfo=UTC)
    assert (
        vol.volumetric_events(
            per, interval_seconds=0, conn_rate_threshold=1, bytes_rate_threshold=1
        )
        == []
    )
    ev = vol.volumetric_events(
        per,
        interval_seconds=10,
        conn_rate_threshold=10,
        bytes_rate_threshold=0,
        now=now,
    )
    assert [e["source_ip"] for e in ev] == ["10.0.0.5"]
    assert ev[0]["reason"] == "conn_rate" and ev[0]["connections_per_second"] == 11.0
    ev = vol.volumetric_events(
        per, interval_seconds=10, conn_rate_threshold=0, bytes_rate_threshold=1
    )
    assert {e["reason"] for e in ev} == {"byte_rate"}

    assert vol.device_traffic_events(per, interval_seconds=0) == []
    tel = vol.device_traffic_events(per, interval_seconds=10, now=now)
    assert {e["source_ip"] for e in tel} == {"10.0.0.5", "10.0.0.6"}
    t5 = next(e for e in tel if e["source_ip"] == "10.0.0.5")
    assert t5["upload_rate"] == pytest.approx(90 / (1024 * 1024), abs=1e-6)
    assert t5["bytes_per_second"] == 100.0

    vol.publish_volumetric_events([])
    vol.publish_detection_events([])
    vol.publish_volumetric_events(ev)
    vol.publish_detection_events(tel)
    drained = vol.drain_volumetric_events()
    assert drained == ev + tel and vol.drain_volumetric_events() == []


def test_ssh_and_audit_row_parsing():
    assert af.ssh_failure_event("kernel: nothing") is None
    assert af.ssh_failure_event("sshd[12]: Accepted password for root") is None
    e = af.ssh_failure_event(
        "sshd[12]: Failed password for root from 10.0.0.9 port 22 ssh2"
    )
    assert e["source_ip"] == "10.0.0.9" and e["channel"] == "ssh"
    assert (
        af.ssh_failure_event(
            "sshd[12]: Failed password for invalid user bob from 10.0.0.9 port 22 ssh2"
        )
        is None
    )
    assert (
        af.ssh_failure_event("sshd[12]: Invalid user bob from 10.0.0.9 port 22")[
            "source_ip"
        ]
        == "10.0.0.9"
    )

    assert af.audit_row_event(AUDIT_INDEX_AUTH, "nope") is None
    assert af.audit_row_event(AUDIT_INDEX_AUTH, {"success": False}) is None
    assert af.audit_row_event(AUDIT_INDEX_AUTH, {"ip_address": "1.1.1.1"}) is None
    e = af.audit_row_event(
        AUDIT_INDEX_AUTH,
        {
            "ip_address": "1.1.1.1",
            "success": False,
            "auth_method": "passkey",
            "username": "u",
        },
    )
    assert e["channel"] == "passkey" and e["username"] == "u"
    assert (
        af.audit_row_event(
            AUDIT_INDEX_SECURITY, {"ip_address": "1.1.1.1", "event_type": "login_ok"}
        )
        is None
    )
    e = af.audit_row_event(
        AUDIT_INDEX_SECURITY,
        {"ip_address": "1.1.1.1", "event_type": "certificate_pin_failed"},
    )
    assert e["channel"] == "certificate_pin_failed" and e["username"] == ""


class _IndexDB(FakeZDB):
    async def zrevrangebyscore(self, key, max_score=None, min_score=None, **kw):
        z = self.zsets.get(key, {})
        return [
            m.encode()
            for m, s in sorted(z.items(), key=lambda kv: -kv[1])
            if min_score <= s <= max_score
        ]


async def test_audit_failure_reader_is_incremental():
    clock = {"t": 10_000_000_000_000}
    reader = af.AuditFailureReader(clock_ns=lambda: clock["t"])
    db = _IndexDB()
    assert await reader.poll(db) == []
    assert await reader.poll(db) == []
    start = clock["t"] - af._INDEX_LAG_NS
    db.zsets[AUDIT_INDEX_AUTH] = {"a1": start + 5, "a2": start + 6, "old": start - 5}
    db.data.update(
        {
            "a1": {"ip_address": "10.0.0.1", "success": False},
            "a2": {"ip_address": "10.0.0.2", "success": False},
            "old": {"ip_address": "10.0.0.3", "success": False},
        }
    )
    clock["t"] += 1_000
    events = await reader.poll(db)
    assert [e["source_ip"] for e in events] == ["10.0.0.1", "10.0.0.2"]
    clock["t"] += 1_000
    assert await reader.poll(db) == []


async def test_brute_force_producer_lifecycle(monkeypatch, tmp_path):
    mon = get_config().monitoring
    monkeypatch.setattr(mon, "BRUTE_FORCE_DETECTION_ENABLED", False)
    p = af.BruteForceProducer()
    assert await p.start() is False
    await p.reconfigure()
    assert p._task is None

    monkeypatch.setattr(mon, "BRUTE_FORCE_DETECTION_ENABLED", True)
    monkeypatch.setattr(mon, "KERNEL_LOG_PATH", str(tmp_path / "messages"))
    blocker = asyncio.Event()

    async def _loop(*args):
        await blocker.wait()

    monkeypatch.setattr(af.BruteForceProducer, "_loop", staticmethod(_loop))
    assert await p.start() is True
    assert await p.start() is True
    await p.reconfigure()
    assert p._task is not None
    monkeypatch.setattr(mon, "BRUTE_FORCE_DETECTION_ENABLED", False)
    await p.reconfigure()
    assert p._task is None
    net = SimpleNamespace(
        ROUTER_IP="192.168.1.1", ADMIN_GATEWAY="10.0.10.1", IOT_GATEWAY=""
    )
    assert af.BruteForceProducer._ignored(net) == {
        "127.0.0.1",
        "::1",
        "192.168.1.1",
        "10.0.10.1",
    }


async def test_brute_force_loop_publishes_filtered_events(monkeypatch):
    monkeypatch.setattr(database_mod, "db", object())
    from api.infrastructure.logging.audit_logger import audit_logger

    audit = AsyncMock()
    monkeypatch.setattr(audit_logger, "log_security_event", audit)

    class _Reader:
        async def poll(self, db):
            return [
                af._event("10.0.0.8", "auth", "x"),
                af._event("127.0.0.1", "auth", None),
            ]

    class _Tailer:
        def read_new_lines(self):
            return [
                "sshd[1]: Invalid user z from 10.0.0.9 port 22",
                "sshd[1]: Failed password for invalid user z from 10.0.0.9 port 22",
                "sshd-session[2]: Failed publickey for admin from 127.0.0.1 port 22",
                "noise",
            ]

    _one_pass_sleep(monkeypatch, af)
    with pytest.raises(asyncio.CancelledError):
        await af.BruteForceProducer._loop(_Reader(), _Tailer(), {"127.0.0.1"}, 1.0)
    assert [e["source_ip"] for e in vol.drain_volumetric_events()] == [
        "10.0.0.8",
        "10.0.0.9",
    ]
    audit.assert_awaited_once_with(
        event_type=af.SSH_FAILURE_BATCH_EVENT,
        details={"count": 2},
        severity="medium",
    )

    class _BadReader:
        async def poll(self, db):
            raise RuntimeError("redis")

    with pytest.raises(asyncio.CancelledError):
        await af.BruteForceProducer._loop(_BadReader(), _Tailer(), set(), 1.0)
    assert vol.drain_volumetric_events() == []


def _pscan(src, dst, port, mac="00:11:22:33:44:55:aa:bb:cc:dd:ee:ff:08:00"):
    return f"kernel: GADNET_PSCAN: IN=br-lan MAC={mac} SRC={src} DST={dst} PROTO=TCP DPT={port}"


def test_port_scan_detector_window_cooldown_and_eviction(monkeypatch):
    clock = {"t": 1000.0}
    det = ps.PortScanDetector(
        threshold=3,
        window_seconds=10,
        cooldown_seconds=60,
        ignore_sources={"10.0.0.1"},
        clock=lambda: clock["t"],
    )
    assert det.observe("unrelated") is None
    assert det.observe("GADNET_PSCAN: SRC=10.0.0.2") is None
    assert det.observe(_pscan("10.0.0.1", "10.0.0.50", 22)) is None
    assert det.observe(_pscan("10.0.0.2", "10.0.0.50", 22)) is None
    clock["t"] += 20
    assert det.observe(_pscan("10.0.0.2", "10.0.0.50", 23)) is None
    assert det.observe(_pscan("10.0.0.2", "10.0.0.50", 24)) is None
    ev = det.observe(_pscan("10.0.0.2", "10.0.0.50", 25))
    assert ev["unique_ports"] == 3 and ev["reason"] == "vertical"
    assert ev["source_mac"] == "aa:bb:cc:dd:ee:ff"
    assert det.observe(_pscan("10.0.0.2", "10.0.0.51", 26)) is None

    det2 = ps.PortScanDetector(
        threshold=2, window_seconds=60, cooldown_seconds=0, clock=lambda: clock["t"]
    )
    det2.observe(_pscan("10.0.0.3", "10.0.0.60", 80, mac="bad"))
    ev = det2.observe(_pscan("10.0.0.3", "10.0.0.61", 80, mac="bad"))
    assert ev["reason"] == "horizontal" and "source_mac" not in ev
    assert ps._source_mac("00:11:22:33:44:55:zz:bb:cc:dd:ee:ff:08:00") is None

    monkeypatch.setattr(ps, "_MAX_SOURCES", 2)
    for i in range(4):
        det2.observe(_pscan(f"10.0.1.{i}", "10.0.0.60", 80))
    assert len(det2._seen) == 2


def test_kernel_log_tailer_follows_rotation(tmp_path):
    log = tmp_path / "messages"
    t = ps.KernelLogTailer(str(tmp_path / "missing"))
    assert t.read_new_lines() == []
    log.write_bytes(b"old line\n")
    t = ps.KernelLogTailer(str(log))
    assert t.read_new_lines() == []
    assert t.read_new_lines() == []
    with open(log, "ab") as fh:
        fh.write(b"one\r\ntwo\npart")
    assert t.read_new_lines() == ["one", "two"]
    with open(log, "ab") as fh:
        fh.write(b"ial\n")
    assert t.read_new_lines() == ["partial"]
    log.write_bytes(b"new\n")
    assert t.read_new_lines() == ["new"]


def test_kernel_log_tailer_falls_back_to_privileged(tmp_path, monkeypatch):
    log = tmp_path / "messages"
    log.write_bytes(b"x\n")
    started = {"ok": True}

    class _Priv:
        def __init__(self, path):
            self.path = path

        def start(self):
            return started["ok"]

        def read_new_lines(self):
            return ["via doas"]

    monkeypatch.setattr(ps, "PrivilegedTail", _Priv)
    t = ps.KernelLogTailer(str(log))
    t.read_new_lines()
    log.write_bytes(b"x\ny\n")

    real_open = open

    def _deny(path, *a, **k):
        if str(path) == str(log):
            raise PermissionError("0640 root:wheel")
        return real_open(path, *a, **k)

    monkeypatch.setattr("builtins.open", _deny)
    assert t.read_new_lines() == []
    assert t.read_new_lines() == ["via doas"]

    started["ok"] = False
    t2 = ps.KernelLogTailer(str(log))
    t2._inode, t2._position = log.stat().st_ino, 0
    assert t2.read_new_lines() == [] and t2._warned is True


async def test_port_scan_producer_lifecycle(monkeypatch, tmp_path):
    cfg = get_config()
    mon = cfg.monitoring
    monkeypatch.setattr(mon, "PORTSCAN_DETECTION_ENABLED", False)
    monkeypatch.setattr(mon, "KERNEL_LOG_PATH", str(tmp_path / "messages"))
    monkeypatch.setattr(mon, "PORTSCAN_ALLOW_SOURCES", "10.0.0.77, ")
    p = ps.PortScanProducer()
    assert await p.start() is False
    blocker = asyncio.Event()

    async def _loop(tailer, detector):
        await blocker.wait()

    monkeypatch.setattr(ps.PortScanProducer, "_loop", staticmethod(_loop))
    monkeypatch.setattr(mon, "PORTSCAN_DETECTION_ENABLED", True)
    await p.reconfigure()
    assert p._task is not None and "10.0.0.77" in p._detector.ignore
    monkeypatch.setattr(mon, "PORTSCAN_ALLOW_SOURCES", "10.0.0.78")
    await p.reconfigure()
    assert "10.0.0.78" in p._detector.ignore and "10.0.0.77" not in p._detector.ignore
    monkeypatch.setattr(mon, "PORTSCAN_DETECTION_ENABLED", False)
    await p.reconfigure()
    assert p._task is None and p._detector is None


async def test_port_scan_loop_publishes(monkeypatch):
    det = ps.PortScanDetector(threshold=2, window_seconds=60, cooldown_seconds=60)

    class _Tailer:
        def read_new_lines(self):
            return [
                _pscan("10.0.0.4", "10.0.0.9", 1),
                _pscan("10.0.0.4", "10.0.0.9", 2),
            ]

    _one_pass_sleep(monkeypatch, ps)
    with pytest.raises(asyncio.CancelledError):
        await ps.PortScanProducer._loop(_Tailer(), det)
    assert [e["event_type"] for e in vol.drain_volumetric_events()] == [
        "port_scan_attempt"
    ]

    class _Broken:
        def read_new_lines(self):
            raise OSError("gone")

    with pytest.raises(asyncio.CancelledError):
        await ps.PortScanProducer._loop(_Broken(), det)


MACF = "00:11:22:33:44:55:aa:bb:cc:dd:ee:ff:08:00"


def test_spoof_parse_line():
    assert sp.parse_line("nothing") is None
    assert sp.parse_line("UNLEASED_SRC: IN=br-lan") is None
    assert sp.parse_line(f"UNLEASED_DNS_SRC: MAC={MACF} SRC=10.0.0.9") == (
        "unleased",
        "10.0.0.9",
        "aa:bb:cc:dd:ee:ff",
        None,
    )
    assert sp.parse_line(f"MAC_SPOOF_IN_trusted: MAC={MACF} SRC=10.0.0.9")[::3] == (
        "mac_mismatch",
        "trusted",
    )
    assert sp.parse_line("IPV6_SPOOF: SRC=fd00::9")[0] == "ipv6_foreign_prefix"


def test_spoof_detector_grace_and_cooldown():
    clock = {"t": 0.0}
    det = sp.SpoofDetector(
        grace_seconds=1, cooldown_seconds=100, clock=lambda: clock["t"]
    )
    assert det.grace == 10.0
    det.observe("noise")
    det.observe(f"UNLEASED_SRC: MAC={MACF} SRC=10.0.0.9")
    clock["t"] = 5
    det.observe(f"MAC_SPOOF_guest: MAC={MACF} SRC=10.0.0.9")
    assert det.due() == []
    clock["t"] = 12
    det.observe(f"UNLEASED_SRC: MAC={MACF} SRC=10.0.0.9")
    det.observe("UNLEASED_SRC: SRC=10.0.0.20")
    ready = det.due()
    assert len(ready) == 1 and ready[0].kind == "mac_mismatch" and ready[0].hits == 3
    det.mark_alerted(ready[0])
    det.observe(f"UNLEASED_SRC: MAC={MACF} SRC=10.0.0.9")
    clock["t"] = 40
    assert det.due() == []
    assert det._pending == {}


def test_spoof_detector_bounds(monkeypatch):
    monkeypatch.setattr(sp, "_MAX_PENDING", 2)
    clock = {"t": 0.0}
    det = sp.SpoofDetector(
        grace_seconds=10, cooldown_seconds=1, clock=lambda: clock["t"]
    )
    for i in range(4):
        det.observe(f"UNLEASED_SRC: SRC=10.0.0.{i}")
    assert len(det._pending) == 2
    for i in range(3):
        det.mark_alerted(sp.SpoofCandidate(f"10.0.9.{i}", None, "unleased", None, 0, 0))
    clock["t"] = 5
    det.mark_alerted(sp.SpoofCandidate("10.0.9.9", None, "unleased", None, 0, 0))
    assert set(det._quiet_until) == {"10.0.9.9"}


def test_spoof_messages():
    for kind, word in (
        ("mac_mismatch", "impersonating"),
        ("ipv6_foreign_prefix", "IPv6"),
        ("unleased", "not given"),
    ):
        title, body = sp._message(
            sp.SpoofCandidate("10.0.0.9", None, kind, None, 0, 0), "Cam"
        )
        assert word in title and body.startswith("Cam")


class _FwSvc:
    def __init__(self, pins=None, err=None):
        self.pins = pins or {}
        self.err = err
        self.rebuilt = 0

    async def _collect_lease_pins(self):
        if self.err:
            raise self.err
        return self.pins

    async def reconcile_mac_ip_pinning(self):
        self.rebuilt += 1
        return True, "ok"


@pytest.fixture
def alert_env(monkeypatch):
    db = FakeZDB()
    audit = FakeAudit()
    pushes = []
    monkeypatch.setattr(database_mod, "db", db)
    monkeypatch.setattr(audit_mod, "audit_logger", audit)

    async def _notify(_db, **kw):
        pushes.append(kw)

    monkeypatch.setattr(dispatch_mod, "notify_admins", _notify)
    return SimpleNamespace(db=db, audit=audit, pushes=pushes)


async def test_spoof_handle_rebuilds_pins_or_alerts(alert_env, monkeypatch):
    prod = sp.SpoofAlertProducer()
    cand = sp.SpoofCandidate(
        "10.0.0.9", "aa:bb:cc:dd:ee:ff", "unleased", None, 0, 30, 4
    )
    svc = _FwSvc(pins={"10.0.0.9": ("AA:BB:CC:DD:EE:FF", "x")})
    monkeypatch.setattr(prod, "_firewall_service", lambda: svc)
    assert await prod.handle(cand) is False
    assert svc.rebuilt == 1 and alert_env.pushes == []

    from api.core.database_keys import DatabaseKeys

    alert_env.db.data[DatabaseKeys.device_info_key("aa:bb:cc:dd:ee:ff")] = {
        "hostname": "cam"
    }
    svc.err = RuntimeError("redis")
    assert await prod.handle(cand) is True
    assert alert_env.pushes[0]["notification_type"] == "ip_spoof"
    assert alert_env.pushes[0]["body"].startswith("cam (aa:bb:cc:dd:ee:ff)")
    details = alert_env.audit.calls[-1][1]["details"]
    assert details == {
        "kind": "unleased",
        "mac": "aa:bb:cc:dd:ee:ff",
        "zone": None,
        "drops_logged": 4,
        "seconds": 30,
    }


async def test_spoof_alert_tolerates_failures(alert_env, monkeypatch):
    async def _boom(_db, **kw):
        raise RuntimeError("push")

    monkeypatch.setattr(dispatch_mod, "notify_admins", _boom)
    alert_env.audit.log_security_event = None
    alert_env.db.fail_on.add("get")
    prod = sp.SpoofAlertProducer()
    monkeypatch.setattr(prod, "_firewall_service", lambda: None)
    assert (
        await prod.handle(
            sp.SpoofCandidate("fd00::9", None, "ipv6_foreign_prefix", None, 0, 0)
        )
        is True
    )
    assert await sp.SpoofAlertProducer._label(None) == "A device"
    assert (
        await sp.SpoofAlertProducer._label("aa:bb:cc:dd:ee:ff")
        == "Device aa:bb:cc:dd:ee:ff"
    )


def test_spoof_firewall_service_lookup(monkeypatch):
    import api.network.zones.manager as zm

    monkeypatch.setattr(zm, "zone_manager", SimpleNamespace(_firewall_svc="svc"))
    assert sp.SpoofAlertProducer._firewall_service() == "svc"
    monkeypatch.delattr(zm, "zone_manager")
    assert sp.SpoofAlertProducer._firewall_service() is None


async def test_spoof_producer_lifecycle_and_loop(monkeypatch, tmp_path):
    mon = get_config().monitoring
    from api.core import admin_state

    monkeypatch.setattr(mon, "SPOOF_ALERT_ENABLED", False)
    p = sp.SpoofAlertProducer()
    assert await p.start() is False
    monkeypatch.setattr(mon, "SPOOF_ALERT_ENABLED", True)
    monkeypatch.setattr(mon, "KERNEL_LOG_PATH", str(tmp_path / "messages"))
    admin = {"v": False}

    async def _is_admin():
        return admin["v"]

    monkeypatch.setattr(admin_state, "is_admin_configured", _is_admin)
    assert await p.start() is False
    admin["v"] = True
    blocker = asyncio.Event()

    async def _loop(self, tailer, detector):
        await blocker.wait()

    monkeypatch.setattr(sp.SpoofAlertProducer, "_loop", _loop)
    assert await p.start() is True
    assert await p.start() is True
    await p.stop()
    assert p._task is None and p._detector is None


async def test_spoof_loop_alerts_due_candidates(monkeypatch):
    p = sp.SpoofAlertProducer()
    handled = []

    async def _handle(c):
        handled.append(c.source_ip)
        return True

    monkeypatch.setattr(p, "handle", _handle)
    det = sp.SpoofDetector(grace_seconds=10, cooldown_seconds=10)
    cand = sp.SpoofCandidate("10.0.0.9", None, "unleased", None, 0, 0)
    monkeypatch.setattr(det, "due", lambda: [cand])

    class _Tailer:
        def read_new_lines(self):
            return ["UNLEASED_SRC: SRC=10.0.0.9"]

    _one_pass_sleep(monkeypatch, sp)
    with pytest.raises(asyncio.CancelledError):
        await p._loop(_Tailer(), det)
    assert handled == ["10.0.0.9"] and "10.0.0.9" in det._quiet_until

    class _Broken:
        def read_new_lines(self):
            raise OSError("x")

    with pytest.raises(asyncio.CancelledError):
        await p._loop(_Broken(), det)
