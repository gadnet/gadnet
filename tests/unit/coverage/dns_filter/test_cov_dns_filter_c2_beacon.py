import builtins
import importlib
from collections import deque
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_dns_filter_helpers import FakeAudit

cb = importlib.import_module("api.network.dns_filter.c2_beacon_detector")


@pytest.fixture
def sinks(monkeypatch):
    audit = FakeAudit()
    al = importlib.import_module("api.infrastructure.logging.audit_logger")
    monkeypatch.setattr(al, "audit_logger", audit)
    dispatch = importlib.import_module("api.infrastructure.notifications.dispatch")
    alert = AsyncMock()
    monkeypatch.setattr(dispatch, "notify_admin_alert", alert)
    monkeypatch.setattr(cb, "_TLDEXTRACT_PROBED", True)
    monkeypatch.setattr(cb, "_TLDEXTRACT", None)
    return SimpleNamespace(audit=audit, alert=alert)


def test_registered_domain_resolution(monkeypatch):
    monkeypatch.setattr(cb, "_TLDEXTRACT", cb._TLDEXTRACT)
    monkeypatch.setattr(cb, "_TLDEXTRACT_PROBED", False)
    real_import = builtins.__import__

    def _no_tld(name, *a, **k):
        if name == "tldextract":
            raise ImportError
        return real_import(name, *a, **k)

    monkeypatch.setattr(builtins, "__import__", _no_tld)
    assert cb._resolve_registered_domain("a.b.Example.COM.") == "example.com"
    assert cb._TLDEXTRACT is None
    assert cb._resolve_registered_domain("single") == ""
    monkeypatch.setattr(builtins, "__import__", real_import)

    def _boom(domain):
        raise RuntimeError("psl")

    monkeypatch.setattr(cb, "_TLDEXTRACT", SimpleNamespace(extract=_boom))
    assert cb._resolve_registered_domain("x.y.example.co.uk") == "example.co.uk"
    assert cb._resolve_registered_domain("co.uk") == "co.uk"
    monkeypatch.setattr(
        cb,
        "_TLDEXTRACT",
        SimpleNamespace(
            extract=lambda d: SimpleNamespace(registered_domain="example.co.uk")
        ),
    )
    assert cb._resolve_registered_domain("x.example.co.uk") == "example.co.uk"


async def test_fanout_signal(sinks, monkeypatch):
    det = cb._C2BeaconDetector()
    await det.observe("10.0.0.5", "a.evil.example")
    assert det.get_stats()["queries_processed"] == 0
    det.configure(True, window_seconds=60, threshold=3, interval_enabled=False)
    assert det.is_enabled()
    await det.observe("10.0.0.5", "evil.example")
    await det.observe("10.0.0.5", "single")
    for sub in ("a", "b", "c"):
        await det.observe("10.0.0.5", f"{sub}.evil.example")
    assert det.get_stats()["suspects_emitted"] == 1
    assert sinks.audit.types() == ["dns_c2_beacon_suspected"]
    assert sinks.alert.await_args.kwargs["body"].endswith(
        "through many random subdomains."
    )
    assert det.list_recent(0)[0]["kind"] == "count"


async def test_interval_signal_and_eviction(sinks, monkeypatch):
    det = cb._C2BeaconDetector()
    det.configure(
        True,
        window_seconds=10_000,
        threshold=1000,
        interval_enabled=True,
        interval_min_samples=4,
        interval_cv_threshold=0.1,
        interval_min_seconds=1,
        interval_max_seconds=100,
    )
    clock = iter([100.0, 110.0, 120.0, 130.0, 140.0])
    monkeypatch.setattr(cb.time, "time", lambda: next(clock))
    for i in range(5):
        await det.observe("10.0.0.7", f"s{i}.beacon.example")
    assert sinks.audit.types() == ["dns_c2_beacon_interval_suspected"]
    assert det.list_recent()[0]["mean_interval_s"] == 10.0

    monkeypatch.setattr(cb, "_MAX_TRACKED_KEYS", 1)
    monkeypatch.setattr(cb.time, "time", lambda: 1.0)
    await det.observe("10.0.0.1", "a.one.example")
    await det.observe("10.0.0.2", "a.two.example")
    assert det.get_stats()["tracked_keys"] == 1


def test_interval_verdict_rejections():
    det = cb._C2BeaconDetector()
    det.configure(
        True, interval_min_samples=3, interval_min_seconds=5, interval_max_seconds=50
    )
    assert det._interval_verdict(deque([1.0])) is None
    assert det._interval_verdict(deque([1.0, 1.0, 1.0])) is None
    assert det._interval_verdict(deque([1.0, 2.0, 3.0])) is None
    assert det._interval_verdict(deque([0.0, 100.0, 200.0])) is None
    assert det._interval_verdict(deque([0.0, 6.0, 40.0])) is None


async def test_observe_and_audit_failures(sinks, monkeypatch):
    det = cb._C2BeaconDetector()
    det.configure(True, threshold=1)

    def _boom(domain):
        raise RuntimeError("bad")

    monkeypatch.setattr(cb, "_resolve_registered_domain", _boom)
    await det.observe("10.0.0.1", "a.b.example")
    assert det.get_stats()["suspects_emitted"] == 0
    sinks.audit.log_security_event = AsyncMock(side_effect=RuntimeError)
    await det._emit_audit(
        {"source_ip": "s", "registered_domain": "d"}, event_type="x", technique_id="T"
    )
    sinks.alert.assert_awaited_once()
