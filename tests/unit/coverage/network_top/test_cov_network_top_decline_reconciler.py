from __future__ import annotations

import asyncio
from datetime import datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from _cov_network_top_helpers import fake_db  # noqa: F401

from api.infrastructure.system.privileged import PrivilegedOperationError
from api.network import pinhole_targets as pt
from api.network.infrastructure import dhcp_decline_reconciler as dr
from api.network.infrastructure import dnsmasq_lock as dl
from api.network.infrastructure import lease_lookup as ll

MAC = "aa:bb:cc:dd:ee:01"
PRIV = "api.infrastructure.system.privileged.priv_read_async"


@pytest.fixture(autouse=True)
def _clean_lease_cache(monkeypatch):
    monkeypatch.setattr(ll, "_read_cache", {})
    monkeypatch.setattr(ll, "_denied_paths", set())


def _old_iso(seconds):
    return (datetime.now() - timedelta(seconds=seconds)).isoformat()


async def test_run_once_without_reservations(fake_db):
    rec = dr.DHCPDeclineReconciler(leases_path="/x")
    assert await rec.run_once() == 0


async def test_run_once_invalidates_contradicted_reservation(fake_db):
    fake_db.store["admin_static_ip:SERIAL1"] = {
        "ip_address": "192.168.1.10",
        "mac_address": MAC.upper(),
        "reserved_at": _old_iso(5000),
    }
    fake_db.store["admin_static_ip:SERIAL2"] = {
        "ip_address": "192.168.1.11",
        "mac_address": "aa:bb:cc:dd:ee:02",
    }
    fake_db.store["admin_static_ip:SERIAL3"] = {"ip_address": "192.168.1.12"}
    fake_db.store["admin_static_ip:SERIAL4"] = "not-a-dict"
    fake_db.store["admin_static_ip:SERIAL5"] = {
        "ip_address": "192.168.1.13",
        "mac_address": "aa:bb:cc:dd:ee:05",
    }
    fake_db.store["static_ip_cert:192.168.1.10"] = "SERIAL1"
    fake_db.store["ip_cert_binding:192.168.1.10"] = "x"
    fake_db.store["decline_nonce:SERIAL1"] = "2"

    rec = dr.DHCPDeclineReconciler(leases_path="/leases")
    index = {
        MAC: [dr._Lease(MAC, "192.168.1.99", None)],
        "aa:bb:cc:dd:ee:02": [dr._Lease("aa:bb:cc:dd:ee:02", "192.168.1.11", None)],
    }
    with patch.object(rec, "_read_lease_file", AsyncMock(return_value=index)):
        assert await rec.run_once() == 1
    assert "admin_static_ip:SERIAL1" not in fake_db.store
    assert "static_ip_cert:192.168.1.10" not in fake_db.store
    assert "ip_cert_binding:192.168.1.10" not in fake_db.store
    assert fake_db.store["decline_nonce:SERIAL1"] == 3
    assert "admin_static_ip:SERIAL2" in fake_db.store


async def test_run_once_respects_grace_and_unreadable_leases(fake_db):
    fake_db.store["admin_static_ip:S"] = {
        "ip_address": "192.168.1.10",
        "mac_address": MAC,
        "reserved_at": "garbage",
        "mac_reconciled_at": _old_iso(10),
    }
    rec = dr.DHCPDeclineReconciler(leases_path="/leases")
    with patch.object(rec, "_read_lease_file", AsyncMock(return_value=None)):
        assert await rec.run_once() == 0
    index = {MAC: [dr._Lease(MAC, "192.168.1.50", None)]}
    with patch.object(rec, "_read_lease_file", AsyncMock(return_value=index)):
        assert await rec.run_once() == 0
    assert "admin_static_ip:S" in fake_db.store


async def test_run_once_counts_failed_invalidation(fake_db):
    fake_db.store["admin_static_ip:S"] = {
        "ip_address": "192.168.1.10",
        "mac_address": MAC,
    }
    rec = dr.DHCPDeclineReconciler(leases_path="/leases")
    index = {MAC: [dr._Lease(MAC, "192.168.1.50", None)]}
    with (
        patch.object(rec, "_read_lease_file", AsyncMock(return_value=index)),
        patch.object(
            rec, "_invalidate_reservation", AsyncMock(side_effect=RuntimeError("x"))
        ),
    ):
        assert await rec.run_once() == 0


def test_grace_seconds_from_conf_and_fallback():
    rec = dr.DHCPDeclineReconciler()
    with patch.object(dr, "_get_system_value", return_value="-5"):
        assert rec._grace_seconds() == 0
    with patch.object(dr, "_get_system_value", return_value="abc"):
        assert rec._grace_seconds() == dr.DHCPDeclineReconciler.DEFAULT_GRACE_SECONDS
    assert dr.DHCPDeclineReconciler._reservation_age_seconds({}) is None


async def test_live_lease_paths_filters_setup_file_post_admin():
    rec = dr.DHCPDeclineReconciler()
    paths = ("/var/lib/dhcp/dhcpd.leases", "/var/lib/dhcp/dhcpd-gadnet-setup.leases")
    with (
        patch.object(ll, "lease_file_candidates", return_value=paths),
        patch("api.core.admin_state.is_admin_configured", AsyncMock(return_value=True)),
    ):
        assert await rec._live_lease_paths() == ("/var/lib/dhcp/dhcpd.leases",)
    with (
        patch.object(ll, "lease_file_candidates", return_value=paths),
        patch(
            "api.core.admin_state.is_admin_configured", AsyncMock(return_value=False)
        ),
    ):
        assert await rec._live_lease_paths() == paths
    with (
        patch.object(ll, "lease_file_candidates", return_value=paths),
        patch(
            "api.core.admin_state.is_admin_configured",
            AsyncMock(side_effect=RuntimeError("redis down")),
        ),
    ):
        assert await rec._live_lease_paths() == paths
    explicit = dr.DHCPDeclineReconciler(leases_path="/only")
    assert await explicit._live_lease_paths() == ("/only",)


async def test_read_lease_file_builds_index():
    rec = dr.DHCPDeclineReconciler()
    entries = [
        ll.LeaseEntry(MAC, "192.168.1.5", "phone", "01:aa"),
        ll.LeaseEntry(MAC, "192.168.1.6", None, None),
    ]
    reader = AsyncMock(side_effect=[None, entries])
    with (
        patch.object(rec, "_live_lease_paths", AsyncMock(return_value=("/a", "/b"))),
        patch.object(ll, "read_lease_file", reader),
        patch("api.core.config.get_config", side_effect=RuntimeError("no cfg")),
    ):
        index = await rec._read_lease_file()
    assert [lease.ip for lease in index[MAC]] == ["192.168.1.5", "192.168.1.6"]
    assert index[MAC][0].client_id == "01:aa"
    reader.assert_awaited_with("/b", max_age=0.0)

    with (
        patch.object(rec, "_live_lease_paths", AsyncMock(return_value=("/a",))),
        patch.object(ll, "read_lease_file", AsyncMock(return_value=None)),
    ):
        assert await rec._read_lease_file() == {}


async def test_invalidate_on_decline(fake_db):
    rec = dr.DHCPDeclineReconciler()
    assert await rec.invalidate_on_decline("", "1.2.3.4") is False
    fake_db.store["admin_static_ip:S"] = {
        "ip_address": "192.168.1.10",
        "mac_address": MAC,
    }
    fake_db.store["decline_nonce:S"] = "junk"
    assert await rec.invalidate_on_decline(MAC, "192.168.1.11") is False
    assert await rec.invalidate_on_decline(MAC.upper(), "192.168.1.10") is True
    assert fake_db.store["decline_nonce:S"] == 1
    assert "admin_static_ip:S" not in fake_db.store

    fake_db.store["admin_static_ip:T"] = {
        "ip_address": "192.168.1.10",
        "mac_address": MAC,
    }
    fake_db.fail.add("delete")
    assert await rec.invalidate_on_decline(MAC, "192.168.1.10") is False


async def test_start_loop_until_cancelled():
    rec = dr.DHCPDeclineReconciler(leases_path="/l", interval_seconds=3)
    run = AsyncMock(side_effect=[RuntimeError("x"), asyncio.CancelledError()])
    sleep = AsyncMock()
    with (
        patch.object(rec, "run_once", run),
        patch.object(dr.asyncio, "sleep", sleep),
        pytest.raises(asyncio.CancelledError),
    ):
        await rec.start()
    sleep.assert_awaited_once_with(3)


def test_lease_file_candidates_config_and_fallback():
    cfg = SimpleNamespace(network=SimpleNamespace(DHCP_LEASE_FILES=["/a", "/b"]))
    with patch("api.core.config.get_config", return_value=cfg):
        assert ll.lease_file_candidates() == ("/a", "/b")
    cfg.network.DHCP_LEASE_FILES = []
    with patch("api.core.config.get_config", return_value=cfg):
        assert ll.lease_file_candidates() == ll._FALLBACK_LEASE_FILES
    with patch("api.core.config.get_config", side_effect=RuntimeError("x")):
        assert ll.lease_file_candidates() == ll._FALLBACK_LEASE_FILES


async def test_read_lease_file_cache_denial_and_errors():
    raw = b"1700000000 AA:BB:CC:DD:EE:01 192.168.1.5 phone 01:aa\nshort line\n"
    read = AsyncMock(return_value=raw)
    with patch(PRIV, read):
        first = await ll.read_lease_file("/l", max_age=60)
        second = await ll.read_lease_file("/l", max_age=60)
    assert first == second == [ll.LeaseEntry(MAC, "192.168.1.5", "phone", "01:aa")]
    assert read.await_count == 1

    with patch(
        PRIV,
        AsyncMock(
            side_effect=PrivilegedOperationError(
                "read",
                1,
                "gadnet-priv: validate_path: '/denied' (canonical '/denied') "
                "not in allowed directories",
            )
        ),
    ):
        assert await ll.read_lease_file("/denied") is None
    with patch(PRIV, AsyncMock(return_value=b"x")) as again:
        assert await ll.read_lease_file("/denied") is None
    again.assert_not_called()

    for transient_error in (
        PrivilegedOperationError("read", -1, "timeout after 10.0s"),
        PrivilegedOperationError("read", 1, "cat: /l: No such file or directory"),
    ):
        with patch(PRIV, AsyncMock(side_effect=[transient_error, raw])) as retry:
            assert await ll.read_lease_file("/l") is None
            assert await ll.read_lease_file("/l") == first
        assert retry.await_count == 2

    with patch(PRIV, AsyncMock(side_effect=FileNotFoundError())):
        assert await ll.read_lease_file("/missing") is None
    with patch(PRIV, AsyncMock(side_effect=RuntimeError("io"))):
        assert await ll.read_lease_file("/broken") is None
    with patch(PRIV, AsyncMock(return_value=object())):
        assert await ll.read_lease_file("/undecodable") is None
    ll.clear_lease_cache()
    assert ll._read_cache == {} and ll._denied_paths == set()


async def test_resolve_mac_and_ips():
    entries = [
        ll.LeaseEntry(MAC, "192.168.1.5", None, None),
        ll.LeaseEntry(MAC, "192.168.1.6", None, None),
    ]
    reader = AsyncMock(side_effect=lambda path, **kw: None if path == "/a" else entries)
    with (
        patch.object(ll, "lease_file_candidates", return_value=("/a", "/b")),
        patch.object(ll, "read_lease_file", reader),
    ):
        assert await ll.resolve_mac_from_ip("unknown") is None
        assert await ll.resolve_mac_from_ip("192.168.1.6") == MAC
        assert await ll.resolve_mac_from_ip("192.168.1.99") is None
        assert await ll.resolve_ips_for_mac(" AA:BB:CC:DD:EE:01 ") == [
            "192.168.1.5",
            "192.168.1.6",
        ]
        assert await ll.resolve_ips_for_mac("  ") == []


def test_dnsmasq_lock_and_restart_freshness(monkeypatch):
    monkeypatch.setattr(dl, "_LOCK", None)
    monkeypatch.setattr(dl, "_LAST_RESTART", None)
    lock = dl.dnsmasq_service_lock()
    assert isinstance(lock, asyncio.Lock)
    assert dl.dnsmasq_service_lock() is lock
    assert dl.dnsmasq_restarted_recently() is False
    dl.note_dnsmasq_restarted()
    assert dl.dnsmasq_restarted_recently() is True
    assert dl.dnsmasq_restarted_recently(within=0.0) is False


class _Plain:
    def __init__(self, mac, ip=None):
        self.device_mac = mac
        self.current_ip = ip


async def test_with_lease_ips_and_tracker():
    fw = SimpleNamespace(lease_ips_by_mac=AsyncMock(return_value={MAC: "192.168.1.5"}))
    assert await pt.with_lease_ips([], fw) == []
    original = _Plain(MAC.upper(), "192.168.1.4")
    other = _Plain("aa:bb:cc:dd:ee:09")
    result = await pt.with_lease_ips(
        [original, other], fw, extra_pins=[("x", "y", None)]
    )
    fw.lease_ips_by_mac.assert_awaited_once_with([("x", "y", None)])
    assert result[0].current_ip == "192.168.1.5"
    assert original.current_ip == "192.168.1.4"
    assert result[1] is other

    model = SimpleNamespace(
        device_mac=MAC,
        current_ip=None,
        model_copy=lambda update: SimpleNamespace(device_mac=MAC, **update),
    )
    assert pt._with_ip(model, "10.0.0.1").current_ip == "10.0.0.1"

    tracker = pt.PinholeTargetTracker()
    tracker.record([result[0], other, SimpleNamespace(device_mac=None)])
    assert tracker.emitted_pins() == [(MAC, "192.168.1.5", None)]
    assert tracker.needs_rebuild(MAC.upper(), "192.168.1.6") is True
    assert tracker.needs_rebuild(MAC, "192.168.1.5") is False
    assert tracker.needs_rebuild("ff:ff:ff:ff:ff:01", "1.1.1.1") is False
