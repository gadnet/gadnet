from __future__ import annotations

import asyncio
import datetime as dt
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_certificates_helpers import FakeDb, make_ca, make_leaf, pem

from api.certificates import expiration_monitor as em


@pytest.fixture
def fdb(monkeypatch):
    db = FakeDb()
    monkeypatch.setattr(em, "db", db)
    return db


@pytest.fixture
def alerts(monkeypatch):
    from api.security import alerting

    mock = AsyncMock()
    monkeypatch.setattr(alerting.security_alerting, "send_security_alert", mock)
    return mock


@pytest.fixture
def mon(fdb, alerts):
    return em.CertificateExpirationMonitor()


def _cert_file(tmp_path, name, days):
    ca_cert, ca_key = make_ca()
    leaf, _ = make_leaf(ca_cert, ca_key, days=days, not_before_days=min(-1, days - 1))
    p = tmp_path / f"{name}.pem"
    p.write_bytes(pem(leaf))
    return str(p)


def test_init_thresholds_and_overrides(monkeypatch, fdb):
    sec = SimpleNamespace(
        CERT_ALERT_THRESHOLDS_BY_TYPE={"acme": [10]},
        CERT_ALERT_THRESHOLDS=None,
        SERVER_CERT_PATH="s.pem",
        CA_CERT_PATH="ca.pem",
        ROOT_CA_WARNING_DAYS=90,
        INTERMEDIATE_CA_WARNING_DAYS="x",
    )
    monkeypatch.setattr(em, "get_config", lambda: SimpleNamespace(security=sec))
    m = em.CertificateExpirationMonitor()
    names = [c["name"] for c in m.monitored_certificates]
    assert names[:2] == ["Server SSL Certificate", "CA Certificate"]
    assert m._thresholds_for("letsencrypt") == [10]
    assert m._thresholds_for("root_ca") == [90, 60, 30, 14, 7, 3, 1]
    assert m._thresholds_for("intermediate_ca") == [60, 30, 14, 7, 3, 1]
    assert m._thresholds_for(None) == [30, 7, 3, 1]

    sec.CERT_ALERT_THRESHOLDS = [5, 2]
    flat = em.CertificateExpirationMonitor()
    assert flat._thresholds_for("ca") == [5, 2] and flat.alert_thresholds == [5, 2]


def test_init_without_internal_ca(monkeypatch, fdb):
    from api.certificates import internal_ca

    def boom():
        raise RuntimeError("no ca")

    monkeypatch.setattr(internal_ca, "get_internal_ca_manager", boom)
    m = em.CertificateExpirationMonitor()
    assert all(c["type"] not in ("root_ca",) for c in m.monitored_certificates)


async def test_check_certificate_paths(mon, alerts, fdb, tmp_path):
    missing = {"name": "Missing", "path": str(tmp_path / "x"), "type": "server"}
    await mon._check_certificate(missing)
    assert alerts.await_args.kwargs["severity"] == "high"
    assert "not found" in alerts.await_args.kwargs["message"]

    expired = {"name": "Old", "path": _cert_file(tmp_path, "old", -2), "type": "server"}
    await mon._check_certificate(expired)
    assert alerts.await_args.kwargs["severity"] == "critical"
    assert "EXPIRED" in alerts.await_args.kwargs["details"]["message"]

    soon = {"name": "Soon", "path": _cert_file(tmp_path, "soon", 3), "type": "server"}
    await mon._check_certificate(soon)
    assert alerts.await_args.kwargs["alert_id"] == "credential_expiring"
    assert "last_alert:cert_alert:Soon:14" in fdb.store
    n = alerts.await_count
    await mon._check_certificate(soon)
    assert alerts.await_count == n

    fine = {"name": "Fine", "path": _cert_file(tmp_path, "fine", 300), "type": "server"}
    await mon._check_certificate(fine)
    assert alerts.await_count == n

    broken = tmp_path / "broken.pem"
    broken.write_text("junk")
    await mon._check_certificate({"name": "Broken", "path": str(broken)})
    assert alerts.await_args.kwargs["severity"] == "medium"


async def test_should_send_alert(mon, fdb):
    assert await mon._should_send_alert("k") is True
    old = (dt.datetime.now(dt.UTC) - dt.timedelta(days=2)).isoformat()
    fdb.store["last_alert:k"] = old
    assert await mon._should_send_alert("k") is True
    fdb.store["last_alert:k"] = dt.datetime.now(dt.UTC).isoformat()
    assert await mon._should_send_alert("k") is False
    fdb.store["last_alert:k"] = "garbage"
    assert await mon._should_send_alert("k") is True
    await mon._mark_alert_sent("j", 6)
    assert fdb.expires["last_alert:j"] == 86400 * 7


async def test_mark_alert_tolerates_db_error(mon, fdb, monkeypatch):
    async def broken(*a, **k):
        raise RuntimeError("redis")

    monkeypatch.setattr(fdb, "set", broken)
    await mon._mark_alert_sent("x", 1)
    assert "last_alert:x" not in fdb.store


async def test_send_alert_failure_is_swallowed(mon, alerts):
    alerts.side_effect = RuntimeError("smtp")
    await mon._send_alert("c", "low", "m", 5, "plan_renewal")
    assert alerts.await_count == 1


def test_format_and_severity(mon):
    f = mon._format_notification_message
    assert "IMMEDIATE ACTION" in f("c", "m", None, "a_b")
    assert "EXPIRED - CRITICAL" in f("c", "m", -1, "a")
    assert "URGENT" in f("c", "m", 2, "a")
    assert "HIGH PRIORITY" in f("c", "m", 6, "a")
    assert "MODERATE" in f("c", "m", 10, "a")
    text = f("c", "m", 40, "plan_renewal")
    assert "INFORMATIONAL" in text and "Plan Renewal" in text
    assert [mon._get_severity_for_days(d) for d in (-1, 1, 5, 10, 30)] == [
        "critical",
        "critical",
        "high",
        "medium",
        "low",
    ]


async def test_custom_certificates(mon, alerts, fdb):
    now = dt.datetime.now(dt.UTC)
    fdb.store["cert:custom:1"] = json.dumps(
        {
            "expiry_date": (now - dt.timedelta(days=3)).isoformat(),
            "common_name": "old.lan",
            "serial_number": "1",
        }
    )
    fdb.store["cert:custom:2"] = {
        "expiry_date": (now + dt.timedelta(days=2)).isoformat().replace("+00:00", ""),
        "common_name": "soon.lan",
    }
    fdb.store["cert:custom:3"] = b'{"expiry_date": "%s"}' % (
        (now + dt.timedelta(days=200)).isoformat().encode()
    )
    fdb.store["cert:custom:4"] = "not json"
    fdb.store["cert:custom:5"] = None
    sent = await mon.check_custom_certificates()
    assert sent == 2
    actions = {c.kwargs["details"]["certificate_name"] for c in alerts.await_args_list}
    assert actions == {
        "Custom certificate old.lan (#1)",
        "Custom certificate soon.lan (#2)",
    }
    assert await mon.check_custom_certificates() == 0


async def test_custom_certificates_scan_iter_and_failure(mon, fdb, monkeypatch):
    async def scan_iter(pattern):
        for k in ("cert:custom:9",):
            yield k

    monkeypatch.setattr(fdb, "scan_iter", scan_iter, raising=False)
    fdb.store["cert:custom:9"] = {"expiry_date": "2999-01-01T00:00:00+00:00"}
    assert await mon.check_custom_certificates() == 0

    def broken(pattern):
        raise RuntimeError("scan down")

    monkeypatch.setattr(fdb, "scan_iter", broken, raising=False)
    assert await mon.check_custom_certificates() == 0


async def test_run_check_once_and_status(mon, alerts, fdb, tmp_path):
    mon.monitored_certificates = [
        {"name": "A", "path": _cert_file(tmp_path, "a", 100), "type": "server"},
        {"name": "B", "path": _cert_file(tmp_path, "b", -5), "type": "ca"},
        {"name": "C", "path": str(tmp_path / "none"), "type": "server"},
        {"name": "D", "path": str(tmp_path / "bad.pem"), "type": "server"},
    ]
    (tmp_path / "bad.pem").write_text("junk")
    await mon.run_check_once()
    assert alerts.await_count == 3
    status = {s["name"]: s for s in await mon.get_certificate_status()}
    assert status["A"]["status"] == "valid" and status["A"]["severity"] == "low"
    assert status["B"]["status"] == "expired"
    assert status["C"]["status"] == "missing"
    assert status["D"]["status"] == "error"


async def test_check_all_survives_errors(mon, monkeypatch):
    monkeypatch.setattr(
        mon, "_check_certificate", AsyncMock(side_effect=RuntimeError())
    )
    mon.monitored_certificates = [{"name": "x"}, {"name": "y"}]
    await mon._check_all_certificates()
    assert mon._check_certificate.await_count == 2


async def test_start_stop_loop(mon, monkeypatch):
    calls = []

    async def check():
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("first")

    monkeypatch.setattr(mon, "_check_all_certificates", check)
    real_sleep = asyncio.sleep

    async def fast_sleep(delay):
        if len(calls) >= 2:
            mon.is_running = False
        await real_sleep(0)

    monkeypatch.setattr(em.asyncio, "sleep", fast_sleep)
    mon.is_running = True
    await mon._monitoring_loop()
    assert len(calls) == 2
    monkeypatch.setattr(em.asyncio, "sleep", real_sleep)

    mon.check_interval = 3600
    monkeypatch.setattr(mon, "_check_all_certificates", AsyncMock())
    mon.is_running = False
    await mon.start()
    assert mon.is_running and mon.monitoring_task is not None
    await mon.start()
    await real_sleep(0)
    await mon.stop()
    assert mon.is_running is False and mon.monitoring_task.done()
