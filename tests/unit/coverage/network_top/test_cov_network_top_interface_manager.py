from __future__ import annotations

import builtins
import json
import os
import subprocess
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_network_top_helpers import fake_db  # noqa: F401

from api.core.exceptions import NetworkError, ValidationError
from api.network import interface_manager as im
from api.network.interface_manager import (
    InterfaceConfig,
    InterfaceManager,
    InterfaceState,
    InterfaceType,
)

AF_LINK, AF_INET, AF_INET6 = 17, 2, 10


class Sysfs:

    def __init__(self, root):
        self.root = root

    def map(self, path):
        return str(self.root / str(path).lstrip("/"))

    def write(self, path, content=""):
        target = self.root / path.lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)

    def mkdir(self, path):
        (self.root / path.lstrip("/")).mkdir(parents=True, exist_ok=True)


@pytest.fixture
def sysfs(tmp_path, monkeypatch):
    fs = Sysfs(tmp_path)
    fake_os = SimpleNamespace(
        path=SimpleNamespace(exists=lambda p: os.path.exists(fs.map(p))),
        listdir=lambda p: os.listdir(fs.map(p)),
    )
    monkeypatch.setattr(im, "os", fake_os)
    monkeypatch.setattr(
        im, "open", lambda p, mode="r": builtins.open(fs.map(p), mode), raising=False
    )
    return fs


@pytest.fixture
def executor(monkeypatch):
    from api.infrastructure.system.command_executor import CommandExecutor

    run = AsyncMock(return_value=SimpleNamespace(return_code=0, stdout="ok", stderr=""))
    monkeypatch.setattr(CommandExecutor, "execute_validated_command", run)
    return run


def _fake_netifaces(names, addrs=None, gateway=None):
    addrs = addrs or {}
    return SimpleNamespace(
        AF_LINK=AF_LINK,
        AF_INET=AF_INET,
        AF_INET6=AF_INET6,
        interfaces=lambda: list(names),
        ifaddresses=lambda n: addrs.get(n, {}),
        default_gateway=lambda fam: gateway,
    )


@pytest.fixture
def mgr():
    return InterfaceManager()


def _cmds(run):
    return [c.kwargs["cmd"] for c in run.await_args_list]


class TestConfig:
    def test_mtu_bounds(self):
        with pytest.raises(ValidationError):
            InterfaceConfig(name="x", type=InterfaceType.PHYSICAL, mtu=100)

    def test_round_trip(self):
        cfg = InterfaceConfig(name="eth0", type=InterfaceType.VLAN, vlan_id=5)
        data = cfg.to_dict()
        assert data["type"] == "vlan"
        assert data["state"] == "down"
        assert InterfaceConfig.from_dict(data) == cfg


class TestDetection:
    async def test_types(self, mgr, sysfs):
        sysfs.mkdir("/sys/class/net/br-lan/bridge")
        sysfs.mkdir("/sys/class/net/bond0/bonding")
        sysfs.mkdir("/sys/class/net/wlan0/wireless")
        sysfs.mkdir("/sys/class/net/eth0/device")
        d = mgr._detect_interface_type
        assert await d("lo") == InterfaceType.LOOPBACK
        assert await d("br-lan") == InterfaceType.BRIDGE
        assert await d("eth0.10") == InterfaceType.VLAN
        assert await d("bond0") == InterfaceType.BOND
        assert await d("tun0") == InterfaceType.TUNNEL
        assert await d("wlan0") == InterfaceType.WIRELESS
        assert await d("veth1") == InterfaceType.VIRTUAL
        assert await d("eth0") == InterfaceType.PHYSICAL

    async def test_state_and_mtu(self, mgr, sysfs, monkeypatch):
        sysfs.write("/sys/class/net/eth0/operstate", "UP\n")
        sysfs.write("/sys/class/net/eth1/operstate", "weird\n")
        sysfs.write("/sys/class/net/eth0/mtu", "9000\n")
        sysfs.write("/sys/class/net/eth1/mtu", "junk\n")
        assert await mgr._get_interface_state("eth0") == InterfaceState.UP
        assert await mgr._get_interface_state("eth1") == InterfaceState.UNKNOWN
        assert await mgr._get_interface_state("eth9") == InterfaceState.UNKNOWN
        assert await mgr._get_interface_mtu("eth0") == 9000
        assert await mgr._get_interface_mtu("eth1") == 1500
        assert await mgr._get_interface_mtu("eth9") == 1500

    async def test_vlan_info_and_bridge_members(self, mgr, sysfs):
        sysfs.write("/proc/net/vlan/config", "vl7 7 eth0\n")
        assert await mgr._get_vlan_info("vl7") == (7, "eth0")
        assert await mgr._get_vlan_info("eth1.42") == (42, "eth1")
        assert await mgr._get_vlan_info("eth1.x") == (None, None)
        sysfs.mkdir("/sys/class/net/br0/brif/eth1")
        sysfs.mkdir("/sys/class/net/br0/brif/wlan0")
        assert sorted(await mgr._get_bridge_members("br0")) == ["eth1", "wlan0"]
        assert await mgr._get_bridge_members("br9") == []

    async def test_interface_info(self, mgr, sysfs, monkeypatch):
        sysfs.mkdir("/sys/class/net/br0/bridge")
        sysfs.mkdir("/sys/class/net/br0/brif/eth1")
        sysfs.write("/sys/class/net/br0/operstate", "up")
        addrs = {
            "br0": {
                AF_LINK: [{"addr": "aa:bb:cc:00:00:01"}],
                AF_INET: [{"addr": "192.168.1.1", "netmask": "255.255.255.0"}],
                AF_INET6: [{"addr": "fd00::1%br0"}],
            },
            "eth0.5": {AF_INET6: [{"addr": "fe80::1%eth0"}]},
        }
        monkeypatch.setattr(
            im, "netifaces", _fake_netifaces(["br0"], addrs, ("192.168.1.254", "br0"))
        )
        cfg = await mgr._get_interface_info("br0")
        assert cfg.type == InterfaceType.BRIDGE
        assert cfg.mac_address == "aa:bb:cc:00:00:01"
        assert cfg.ipv4_gateway == "192.168.1.254"
        assert cfg.ipv6_address == "fd00::1"
        assert cfg.bridge_members == ["eth1"]
        vlan = await mgr._get_interface_info("eth0.5")
        assert (vlan.vlan_id, vlan.vlan_parent, vlan.ipv6_address) == (5, "eth0", None)

    async def test_interface_info_failure(self, mgr, monkeypatch):
        def boom(_n):
            raise OSError("gone")

        fake = _fake_netifaces([])
        fake.ifaddresses = boom
        monkeypatch.setattr(im, "netifaces", fake)
        assert await mgr._get_interface_info("eth0") is None


class TestDiscover:
    async def test_discovers_wired(self, mgr, sysfs, monkeypatch):
        for n in ("eth0", "eth1", "wlan0"):
            sysfs.mkdir(f"/sys/class/net/{n}/device")
        monkeypatch.setattr(
            im, "netifaces", _fake_netifaces(["eth0", "eth1", "wlan0", "lo"])
        )
        found = await mgr.discover_interfaces()
        assert set(found) == {"eth0", "eth1", "wlan0", "lo"}
        assert mgr.interfaces["eth0"].type == InterfaceType.PHYSICAL

    async def test_retries_then_gives_up(self, mgr, sysfs, monkeypatch):
        monkeypatch.setattr(im, "netifaces", _fake_netifaces(["lo"]))
        sleep = AsyncMock()
        monkeypatch.setattr(im.asyncio, "sleep", sleep)
        found = await mgr.discover_interfaces()
        assert list(found) == ["lo"]
        assert sleep.await_count == 4

    async def test_error_every_attempt(self, mgr, monkeypatch):
        fake = _fake_netifaces([])
        fake.interfaces = lambda: (_ for _ in ()).throw(OSError("x"))
        monkeypatch.setattr(im, "netifaces", fake)
        monkeypatch.setattr(im.asyncio, "sleep", AsyncMock())
        assert await mgr.discover_interfaces() == {}

    async def test_per_interface_error_is_skipped(self, mgr, sysfs, monkeypatch):
        sysfs.mkdir("/sys/class/net/eth0/device")
        monkeypatch.setattr(im, "netifaces", _fake_netifaces(["eth0", "bad"]))
        real = mgr._get_interface_info

        async def info(name):
            if name == "bad":
                raise RuntimeError("boom")
            return await real(name)

        monkeypatch.setattr(mgr, "_get_interface_info", info)
        assert list(await mgr.discover_interfaces()) == ["eth0"]


class TestMutations:
    async def test_create_bridge(self, mgr, sysfs, executor, fake_db):
        sysfs.mkdir("/sys/class/net/br1/bridge")
        mgr.interfaces["br1"] = InterfaceConfig(name="br1", type=InterfaceType.BRIDGE)
        mgr.interfaces["eth1"] = InterfaceConfig(
            name="eth1", type=InterfaceType.PHYSICAL
        )
        cfg = await mgr.create_bridge("br1", ["eth1"], stp=True, zone="trusted")
        assert cfg.bridge_members == ["eth1"]
        assert (sysfs.root / "sys/class/net/br1/bridge/stp_state").read_text() == "1"
        assert (
            sysfs.root / "sys/class/net/br1/bridge/forward_delay"
        ).read_text() == "1500"
        assert (
            sysfs.root / "sys/class/net/br1/bridge/multicast_querier"
        ).read_text() == "1"
        cmds = _cmds(executor)
        assert cmds[0][1:] == ["link", "add", "name", "br1", "type", "bridge"]
        assert [mgr.ip_cmd, "link", "set", "eth1", "master", "br1"] in cmds
        stored = json.loads(fake_db.store["interfaces:br1"])
        assert stored["zone"] == "trusted"

    async def test_create_bridge_failure(self, mgr, sysfs, executor):
        executor.return_value = SimpleNamespace(return_code=2, stdout="", stderr="e")
        with pytest.raises(NetworkError):
            await mgr.create_bridge("br2")

    async def test_create_vlan(self, mgr, executor, fake_db):
        with pytest.raises(NetworkError):
            await mgr.create_vlan("eth0", 5000)
        with pytest.raises(NetworkError):
            await mgr.create_vlan("eth0", 10)
        mgr.interfaces["eth0"] = InterfaceConfig(
            name="eth0", type=InterfaceType.PHYSICAL
        )
        mgr.interfaces["eth0.10"] = InterfaceConfig(
            name="eth0.10", type=InterfaceType.VLAN
        )
        cfg = await mgr.create_vlan("eth0", 10, zone="iot")
        assert cfg.name == "eth0.10"
        assert ["modprobe", "8021q"] in _cmds(executor)
        assert json.loads(fake_db.store["interfaces:eth0.10"])["vlan_id"] == 10

    async def test_set_ip_address(self, mgr, executor, fake_db):
        assert await mgr.set_ip_address("eth9", "10.0.0.1/24") is False
        mgr.interfaces["eth0"] = InterfaceConfig(
            name="eth0", type=InterfaceType.PHYSICAL
        )
        assert await mgr.set_ip_address("eth0", "10.0.0.5/16", gateway="10.0.0.1")
        cfg = mgr.interfaces["eth0"]
        assert (cfg.ipv4_address, cfg.ipv4_netmask) == ("10.0.0.5", "255.255.0.0")
        assert [mgr.ip_cmd, "addr", "add", "10.0.0.5/16", "dev", "eth0"] in _cmds(
            executor
        )
        assert await mgr.set_ip_address("eth0", "10.1.0.5", netmask="255.255.255.128")
        assert mgr.interfaces["eth0"].ipv4_netmask == "255.255.255.128"
        assert await mgr.set_ip_address("eth0", "10.2.0.5")
        assert mgr.interfaces["eth0"].ipv4_netmask == "255.255.255.0"

    async def test_state_and_add_to_bridge(self, mgr, executor, fake_db):
        assert await mgr.set_interface_state("nope", "up") is False
        mgr.interfaces["eth1"] = InterfaceConfig(
            name="eth1", type=InterfaceType.PHYSICAL
        )
        assert await mgr.set_interface_state("eth1", "down") is True
        assert mgr.interfaces["eth1"].state == InterfaceState.DOWN
        mgr.interfaces["br0"] = InterfaceConfig(name="br0", type=InterfaceType.BRIDGE)
        assert await mgr.add_to_bridge("eth1", "br0") is True
        assert mgr.interfaces["br0"].bridge_members == ["eth1"]
        executor.return_value = SimpleNamespace(return_code=1, stdout="", stderr="")
        assert await mgr.add_to_bridge("eth1", "br0") is False

    async def test_execute_command_paths(self, mgr, executor):
        res = await mgr._execute_command(["ip", "link"])
        assert isinstance(res, subprocess.CompletedProcess)
        assert res.returncode == 0
        executor.side_effect = RuntimeError("denied")
        res = await mgr._execute_command(["ip", "link"], check=False)
        assert (res.returncode, res.stderr) == (1, "denied")
        with pytest.raises(RuntimeError):
            await mgr._execute_command(["ip", "link"])


class TestPersistence:
    async def test_load_and_apply(self, mgr, fake_db, monkeypatch):
        configs = [
            InterfaceConfig(
                name="eth0",
                type=InterfaceType.PHYSICAL,
                state=InterfaceState.UP,
                ipv4_address="10.0.0.2",
                ipv4_netmask="255.255.255.0",
            ),
            InterfaceConfig(name="br5", type=InterfaceType.BRIDGE, zone="guest"),
            InterfaceConfig(
                name="eth0.7", type=InterfaceType.VLAN, vlan_parent="eth0", vlan_id=7
            ),
            InterfaceConfig(name="off", type=InterfaceType.PHYSICAL, enabled=False),
        ]
        for c in configs:
            fake_db.store[f"interfaces:{c.name}"] = json.dumps(c.to_dict())
        await mgr.load_configurations()
        assert set(mgr.interfaces) == {"eth0", "br5", "eth0.7", "off"}
        monkeypatch.setattr(im, "netifaces", _fake_netifaces(["eth0"]))
        calls = {}
        for name in (
            "create_bridge",
            "create_vlan",
            "set_ip_address",
            "set_interface_state",
        ):
            calls[name] = AsyncMock()
            monkeypatch.setattr(mgr, name, calls[name])
        await mgr.apply_configurations()
        calls["create_bridge"].assert_awaited_once_with("br5", [], False, "guest")
        calls["create_vlan"].assert_awaited_once_with("eth0", 7, "eth0.7", None)
        calls["set_ip_address"].assert_awaited_once_with(
            "eth0", "10.0.0.2", "255.255.255.0", None
        )
        calls["set_interface_state"].assert_awaited_once_with("eth0", "up")

    async def test_apply_per_interface_error(self, mgr, monkeypatch):
        mgr.interfaces["eth0"] = InterfaceConfig(
            name="eth0", type=InterfaceType.PHYSICAL, ipv4_address="10.0.0.2"
        )
        monkeypatch.setattr(im, "netifaces", _fake_netifaces(["eth0"]))
        setip = AsyncMock(side_effect=RuntimeError("x"))
        monkeypatch.setattr(mgr, "set_ip_address", setip)
        await mgr.apply_configurations()
        setip.assert_awaited_once()

    async def test_load_failure_and_save_failure(self, mgr, fake_db):
        fake_db.store["interfaces:bad"] = "{not json"
        await mgr.load_configurations()
        assert mgr.interfaces == {}
        fake_db.fail.add("set")
        await mgr._save_interface_config(
            InterfaceConfig(name="eth0", type=InterfaceType.PHYSICAL)
        )
        assert "interfaces:eth0" not in fake_db.store


class TestLifecycle:
    async def test_initialize_and_shutdown(self, mgr, monkeypatch):
        for name in ("discover_interfaces", "load_configurations"):
            monkeypatch.setattr(mgr, name, AsyncMock())
        monkeypatch.setattr(mgr, "apply_configurations", AsyncMock())
        await mgr.initialize()
        assert mgr._initialized is True
        assert mgr._monitor_task is not None
        await mgr.shutdown()
        assert mgr._initialized is False
        assert mgr._monitor_task.cancelled()

    async def test_initialize_failure(self, mgr, monkeypatch):
        monkeypatch.setattr(
            mgr, "discover_interfaces", AsyncMock(side_effect=RuntimeError("x"))
        )
        with pytest.raises(NetworkError):
            await mgr.initialize()

    async def test_monitor_loop_tracks_changes(self, mgr, sysfs, monkeypatch):
        sysfs.write("/sys/class/net/eth0/operstate", "up")
        mgr.interfaces["eth0"] = InterfaceConfig(
            name="eth0", type=InterfaceType.PHYSICAL
        )
        mgr.interfaces["gone"] = InterfaceConfig(
            name="gone", type=InterfaceType.PHYSICAL
        )
        monkeypatch.setattr(im, "netifaces", _fake_netifaces(["eth0", "new0"]))
        ticks = {"n": 0}

        async def sleep(_s):
            ticks["n"] += 1
            if ticks["n"] == 2:
                raise RuntimeError("transient")
            if ticks["n"] > 2:
                raise im.asyncio.CancelledError

        monkeypatch.setattr(im.asyncio, "sleep", sleep)
        await mgr._monitor_interfaces()
        assert set(mgr.interfaces) == {"eth0", "new0"}
        assert mgr.interfaces["eth0"].state == InterfaceState.UP

    async def test_statistics(self, mgr, sysfs):
        sysfs.write("/sys/class/net/eth0/statistics/rx_bytes", "100")
        sysfs.write("/sys/class/net/eth0/statistics/tx_bytes", "200")
        sysfs.write("/sys/class/net/eth1/statistics/rx_bytes", "bad")
        sysfs.write("/sys/class/net/eth1/statistics/tx_bytes", "1")
        mgr.interfaces = {
            "eth0": InterfaceConfig(
                name="eth0",
                type=InterfaceType.PHYSICAL,
                state=InterfaceState.UP,
                zone="trusted",
            ),
            "eth1": InterfaceConfig(name="eth1", type=InterfaceType.PHYSICAL),
        }
        stats = await mgr.get_statistics()
        assert stats["interfaces_up"] == 1
        assert stats["interfaces_down"] == 1
        assert stats["by_type"] == {"physical": 2}
        assert stats["by_zone"] == {"trusted": 1}
        assert stats["traffic"] == {"eth0": {"rx_bytes": 100, "tx_bytes": 200}}

    def test_singleton(self, monkeypatch):
        monkeypatch.setattr(im, "_interface_manager_instance", None)
        first = im.get_interface_manager()
        assert im.get_interface_manager() is first
        assert isinstance(first, InterfaceManager)
