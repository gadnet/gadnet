from __future__ import annotations

import os
import posixpath
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import aiofiles
import pytest
from _cov_network_top_helpers import fake_db  # noqa: F401

from api.core.exceptions import NetworkError
from api.network import monitor as mon
from api.network.monitor import (
    NetworkInterface,
    NetworkMonitor,
    NetworkStats,
    RouterStatus,
    SystemStats,
)

AF_LINK, AF_INET = 17, 2


@pytest.fixture
def nm():
    return NetworkMonitor()


@pytest.fixture
def sysfs(tmp_path, monkeypatch):
    def _map(p):
        return str(tmp_path / str(p).lstrip("/"))

    fake_path = SimpleNamespace(
        exists=lambda p: os.path.exists(_map(p)),
        normpath=posixpath.normpath,
    )
    monkeypatch.setattr(mon, "os", SimpleNamespace(path=fake_path))
    monkeypatch.setattr(
        mon, "aiofiles", SimpleNamespace(open=lambda p, *a: aiofiles.open(_map(p), *a))
    )

    def write(path, content=""):
        target = tmp_path / path.lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)

    return SimpleNamespace(write=write, root=tmp_path)


def _sys_stats(cpu=10.0, mem=10.0, disk=None):
    return SystemStats(
        uptime="1:00:00",
        uptime_seconds=3600,
        cpu_usage=cpu,
        cpu_count=4,
        memory_total=100,
        memory_used=10,
        memory_available=90,
        memory_percent=mem,
        disk_usage=disk or {},
        load_average=[0.1, 0.2, 0.3],
    )


def _net_stats(errors=0):
    return NetworkStats(
        interfaces=[
            NetworkInterface(
                name="eth0",
                type="wan",
                ip_addresses=[],
                mac_address="",
                status="up",
                errors=errors,
            )
        ],
        routing_table=[],
        active_connections=0,
        total_bandwidth_in=0,
        total_bandwidth_out=0,
        dhcp_leases=0,
        firewall_rules=0,
    )


def _status(**kw):
    return RouterStatus(
        hostname="gadnet",
        uptime="1",
        version="v",
        status=kw.pop("status", "healthy"),
        system_stats=_sys_stats(**kw),
        network_stats=_net_stats(),
        last_updated=datetime.now(UTC),
    )


class TestStatus:
    def test_determine_status(self, nm):
        d = nm._determine_system_status
        assert d(_sys_stats(cpu=95), _net_stats()) == "critical"
        assert d(_sys_stats(mem=96), _net_stats()) == "critical"
        assert d(_sys_stats(cpu=85), _net_stats()) == "warning"
        assert d(_sys_stats(mem=90), _net_stats()) == "warning"
        assert d(_sys_stats(disk={"/": {"percent": 99}}), _net_stats()) == "critical"
        assert d(_sys_stats(disk={"/": {"percent": 90}}), _net_stats()) == "warning"
        assert d(_sys_stats(), _net_stats(errors=500)) == "warning"
        assert d(_sys_stats(), _net_stats()) == "healthy"
        assert d(None, None) == "unknown"

    def test_interface_type(self, nm):
        t = nm._get_interface_type
        assert t("br-lan") == "bridge"
        nm.router_interface = "eth1"
        assert t("eth1") == "lan"
        assert t("eth9") == "wan"
        assert t("wlan0") == "wireless"
        assert t("lo") == "loopback"
        assert t("vlan5") == "vlan"
        assert t("tun0") == "unknown"

    def test_route_validators(self, nm):
        assert nm._validate_route_destination("default") is True
        assert nm._validate_route_destination("10.0.0.0/8") is True
        assert nm._validate_route_destination("10.0.0.1") is True
        assert nm._validate_route_destination("nope") is False
        assert nm._validate_metric("100") is True
        assert nm._validate_metric("-1") is False
        assert nm._validate_metric("x") is False

    def test_validate_interface_name(self, nm, sysfs):
        sysfs.write("/sys/class/net/eth0/operstate", "up")
        v = nm.validate_interface_name
        assert v("eth0") is True
        assert v("eth1") is False
        assert v("") is False
        assert v("x" * 20) is False
        assert v("eth 0") is False
        assert v("a..b") is False
        assert v(123) is False


class TestCollectors:
    async def test_interface_status(self, nm, sysfs):
        sysfs.write("/sys/class/net/eth0/operstate", "up\n")
        sysfs.write("/sys/class/net/eth1/operstate", "down\n")
        assert await nm._get_interface_status("eth0") == "up"
        assert await nm._get_interface_status("eth1") == "down"
        assert await nm._get_interface_status("eth2") == "unknown"

    async def test_temperature(self, nm, sysfs):
        assert await nm._get_system_temperature() is None
        sysfs.write("/sys/class/hwmon/hwmon0/temp1_input", "51500")
        assert await nm._get_system_temperature() == 51.5
        sysfs.write("/sys/class/thermal/thermal_zone0/temp", "garbage")
        assert await nm._get_system_temperature() is None

    async def test_network_interfaces(self, nm, sysfs, monkeypatch):
        sysfs.write("/sys/class/net/eth0/operstate", "up")
        sysfs.write("/sys/class/net/eth1.5/address", "aa:bb:cc:00:00:05\n")
        counters = {
            "eth0": SimpleNamespace(
                bytes_recv=10,
                bytes_sent=20,
                packets_recv=1,
                packets_sent=2,
                errin=1,
                errout=1,
                dropin=0,
                dropout=3,
            )
        }
        monkeypatch.setattr(
            mon,
            "psutil",
            SimpleNamespace(net_io_counters=lambda pernic: counters),
        )

        def ifaddresses(name):
            if name == "eth1.5":
                raise ValueError("vlan")
            if name == "bad":
                return None
            return {
                AF_INET: [{"addr": "192.168.1.1"}],
                AF_LINK: [{"addr": "aa:bb:cc:00:00:01"}],
            }

        monkeypatch.setattr(
            mon,
            "netifaces",
            SimpleNamespace(
                AF_INET=AF_INET,
                AF_LINK=AF_LINK,
                interfaces=lambda: ["eth0", "eth1.5", "bad"],
                ifaddresses=ifaddresses,
            ),
        )
        result = await NetworkMonitor._get_network_interfaces.__wrapped__(nm)
        by_name = {i.name: i for i in result}
        assert set(by_name) == {"eth0", "eth1.5"}
        eth0 = by_name["eth0"]
        assert (eth0.ip_addresses, eth0.status, eth0.errors, eth0.drops) == (
            ["192.168.1.1"],
            "up",
            2,
            3,
        )
        assert by_name["eth1.5"].mac_address == "aa:bb:cc:00:00:05"
        assert by_name["eth1.5"].type == "wan"

    async def test_network_interfaces_total_failure(self, nm, monkeypatch):
        monkeypatch.setattr(
            mon,
            "psutil",
            SimpleNamespace(
                net_io_counters=MagicMock(side_effect=RuntimeError("no psutil"))
            ),
        )
        assert await NetworkMonitor._get_network_interfaces.__wrapped__(nm) == []

    async def test_routing_table(self, nm, monkeypatch):
        out = (
            "default via 8.8.8.8 dev eth0 metric 100\n"
            "bogus-dest dev eth0\n"
            "10.0.0.0/8 via 999.1.1.1 dev bad;x metric zz\n"
        )
        monkeypatch.setattr(
            mon,
            "execute_validated_network_command",
            AsyncMock(return_value=(0, out, "")),
        )
        monkeypatch.setattr(nm, "validate_interface_name", lambda n: n == "eth0")
        table = await nm._get_routing_table()
        assert table == [
            {
                "destination": "default",
                "gateway": "8.8.8.8",
                "interface": "eth0",
                "metric": "100",
            },
            {"destination": "10.0.0.0/8", "gateway": "", "interface": "", "metric": ""},
        ]

    async def test_private_gateway_is_kept(self, nm, monkeypatch):
        monkeypatch.setattr(
            mon,
            "execute_validated_network_command",
            AsyncMock(return_value=(0, "default via 192.168.0.1 dev eth0", "")),
        )
        monkeypatch.setattr(nm, "validate_interface_name", lambda n: True)
        table = await nm._get_routing_table()
        assert table[0]["gateway"] == "192.168.0.1"

    async def test_routing_table_empty_failure_error(self, nm, monkeypatch):
        run = AsyncMock(return_value=(0, "  ", ""))
        monkeypatch.setattr(mon, "execute_validated_network_command", run)
        assert await nm._get_routing_table() == []
        run.return_value = (1, "", "denied")
        assert await nm._get_routing_table() == []
        run.side_effect = RuntimeError("x")
        assert await nm._get_routing_table() == []

    async def test_dhcp_lease_count(self, nm, monkeypatch):
        import api.network.infrastructure.lease_lookup as ll

        monkeypatch.setattr(ll, "lease_file_candidates", lambda: ["/a", "/b"])
        monkeypatch.setattr(
            ll,
            "read_lease_file",
            AsyncMock(side_effect=lambda p, max_age: [1, 2] if p == "/a" else None),
        )
        assert await nm._get_dhcp_lease_count() == 2
        monkeypatch.setattr(
            ll, "read_lease_file", AsyncMock(side_effect=RuntimeError("x"))
        )
        assert await nm._get_dhcp_lease_count() == 0

    async def test_firewall_rule_count_nft(self, nm, monkeypatch):
        from api.monitoring import nft_state

        monkeypatch.setattr(nft_state, "read_table", AsyncMock(return_value={"v": 1}))
        monkeypatch.setattr(nft_state, "filter_rule_count", lambda view: 17)
        assert await nm._get_firewall_rule_count() == 17
        nm._fw_rule_count_cache = None
        monkeypatch.setattr(
            nft_state, "read_table", AsyncMock(side_effect=RuntimeError("nft"))
        )
        assert await nm._get_firewall_rule_count() == 0

    async def test_system_stats(self, nm, monkeypatch):
        part = SimpleNamespace(mountpoint="/")
        denied = SimpleNamespace(mountpoint="/root")

        def disk_usage(mp):
            if mp == "/root":
                raise PermissionError
            return SimpleNamespace(total=200, used=50, free=150)

        fake = SimpleNamespace(
            boot_time=lambda: datetime.now(UTC).timestamp() - 7200,
            cpu_percent=lambda interval: 12.5,
            cpu_count=lambda: 4,
            virtual_memory=lambda: SimpleNamespace(
                total=1000, used=400, available=600, percent=40.0
            ),
            disk_partitions=lambda: [part, denied],
            disk_usage=disk_usage,
        )
        monkeypatch.setattr(mon, "psutil", fake)
        monkeypatch.setattr(nm, "_get_system_temperature", AsyncMock(return_value=48.0))
        stats = await nm._get_system_stats()
        assert stats.cpu_usage == 12.5
        assert stats.disk_usage == {
            "/": {"total": 200, "used": 50, "free": 150, "percent": 25.0}
        }
        assert stats.temperature == 48.0
        assert 7100 <= stats.uptime_seconds <= 7300
        fake.boot_time = MagicMock(side_effect=RuntimeError("x"))
        with pytest.raises(RuntimeError):
            await nm._get_system_stats()

    async def test_network_stats_and_router_status(self, nm, monkeypatch):
        iface = NetworkInterface(
            name="eth0",
            type="wan",
            ip_addresses=[],
            mac_address="",
            status="up",
            rx_bytes=5,
            tx_bytes=7,
        )
        monkeypatch.setattr(
            nm, "_get_network_interfaces", AsyncMock(return_value=[iface, iface])
        )
        monkeypatch.setattr(nm, "_get_routing_table", AsyncMock(return_value=[]))
        monkeypatch.setattr(nm, "_get_dhcp_lease_count", AsyncMock(return_value=3))
        monkeypatch.setattr(nm, "_get_firewall_rule_count", AsyncMock(return_value=9))
        monkeypatch.setattr(
            mon, "psutil", SimpleNamespace(net_connections=lambda: [1, 2, 3])
        )
        stats = await nm._get_network_stats()
        assert (stats.total_bandwidth_in, stats.total_bandwidth_out) == (10, 14)
        assert (stats.dhcp_leases, stats.firewall_rules) == (3, 9)
        assert stats.active_connections == 3
        monkeypatch.setattr(
            nm, "_get_system_stats", AsyncMock(return_value=_sys_stats())
        )
        status = await NetworkMonitor.get_router_status.__wrapped__(nm)
        assert status.status == "healthy"
        assert status.network_stats.dhcp_leases == 3
        monkeypatch.setattr(
            nm, "_get_system_stats", AsyncMock(side_effect=RuntimeError("x"))
        )
        with pytest.raises(NetworkError):
            await NetworkMonitor.get_router_status.__wrapped__(nm)
        monkeypatch.setattr(
            nm, "_get_routing_table", AsyncMock(side_effect=RuntimeError("x"))
        )
        with pytest.raises(RuntimeError):
            await nm._get_network_stats()


class TestAlertsAndHistory:
    async def test_alerts_stored_and_pushed(self, nm, fake_db, monkeypatch):
        alert = AsyncMock()
        monkeypatch.setattr(
            "api.infrastructure.notifications.dispatch.notify_admin_alert", alert
        )
        status = _status(status="critical", cpu=95, mem=90, disk={"/": {"percent": 97}})
        await nm._check_alerts(status)
        stored = [v for k, v in fake_db.store.items() if k.startswith("system_alerts:")]
        types = [a["type"] for a in stored[0]["alerts"]]
        assert types == ["system_health", "high_cpu", "high_memory", "high_disk"]
        kwargs = alert.await_args.kwargs
        assert alert.await_args.args == ("disk_space",)
        assert kwargs["severity"] == "high"
        assert kwargs["event_key"] == (
            "high_cpu,high_disk,high_memory,system_health:critical"
        )

    async def test_no_alerts_when_healthy(self, nm, fake_db):
        await nm._check_alerts(_status())
        assert fake_db.store == {}

    async def test_warning_alert(self, nm, fake_db, monkeypatch):
        alert = AsyncMock()
        monkeypatch.setattr(
            "api.infrastructure.notifications.dispatch.notify_admin_alert", alert
        )
        await nm._check_alerts(_status(disk={"/data": {"percent": 88}}))
        assert alert.await_args.kwargs["severity"] == "medium"
        alert.side_effect = RuntimeError("push")
        await nm._check_alerts(_status(disk={"/data": {"percent": 88}}))

    async def test_history(self, nm, fake_db):
        now = int(datetime.now(UTC).timestamp())
        old = int((datetime.now(UTC) - timedelta(hours=50)).timestamp())
        fake_db.store[f"router_history:{now}"] = {"n": 1}
        fake_db.store[f"router_history:{old}"] = {"n": 0}
        fake_db.store[f"router_history:{now + 1}"] = None
        result = await NetworkMonitor.get_historical_stats.__wrapped__(nm, hours=24)
        assert result == [{"n": 1}]
        fake_db.store["router_history:bad"] = {}
        assert await NetworkMonitor.get_historical_stats.__wrapped__(nm) == []


class TestLoop:
    async def test_loop_runs_one_tick(self, nm, fake_db, monkeypatch):
        from api.network.gateway_detector import gateway_detector

        refresh = AsyncMock()
        monkeypatch.setattr(gateway_detector, "refresh_if_changed", refresh)
        monkeypatch.setattr(
            gateway_detector, "get_cached_gateway", AsyncMock(side_effect=RuntimeError)
        )
        status = _status()
        monkeypatch.setattr(nm, "get_router_status", AsyncMock(return_value=status))
        cache_set = AsyncMock()
        monkeypatch.setattr(mon.advanced_cache, "set", cache_set)
        checks = AsyncMock()
        monkeypatch.setattr(nm, "_check_alerts", checks)
        assert nm.last_router_status is None and nm.last_router_status_at is None
        ticks = {"n": 0}

        async def sleep(_s):
            ticks["n"] += 1
            if ticks["n"] >= 2:
                raise mon.asyncio.CancelledError

        monkeypatch.setattr(mon.asyncio, "sleep", sleep)
        with pytest.raises(mon.asyncio.CancelledError):
            await nm._monitoring_loop()
        refresh.assert_awaited_once()
        assert "router_status:current" in fake_db.store
        assert any(k.startswith("router_history:") for k in fake_db.store)
        assert cache_set.await_args.args[0] == "network:router_status:current"
        assert checks.await_count == 2
        assert nm.last_router_status is status
        assert isinstance(nm.last_router_status_at, float)

    async def test_loop_tick_error_is_logged(self, nm, monkeypatch):
        monkeypatch.setattr(
            nm, "get_router_status", AsyncMock(side_effect=RuntimeError("x"))
        )
        monkeypatch.setattr(nm, "_gateway_refresh_interval", lambda: 1e9)
        sleep = AsyncMock(side_effect=mon.asyncio.CancelledError)
        monkeypatch.setattr(mon.asyncio, "sleep", sleep)
        with pytest.raises(mon.asyncio.CancelledError):
            await nm._monitoring_loop()
        sleep.assert_awaited_once()

    async def test_start_stop(self, nm, monkeypatch):
        async def forever():
            await mon.asyncio.Event().wait()

        monkeypatch.setattr(nm, "_monitoring_loop", forever)
        await nm.start_monitoring()
        task = nm._monitoring_task
        await nm.start_monitoring()
        assert nm._monitoring_task is task
        await nm.stop_monitoring()
        assert nm._monitoring_task is None
        assert task.cancelled()

    def test_refresh_interval_fallback(self, nm, monkeypatch):
        monkeypatch.setattr(mon, "get_config", MagicMock(side_effect=RuntimeError()))
        assert nm._gateway_refresh_interval() == 300.0
        fallback = NetworkMonitor()
        assert (fallback.monitoring_interval, fallback.router_ip) == (
            60,
            "192.168.1.1",
        )
        assert fallback.router_interface == "eth0"

    def test_singleton(self, monkeypatch):
        monkeypatch.setattr(mon, "_network_monitor_instance", None)
        first = mon.get_network_monitor()
        assert mon.get_network_monitor() is first
