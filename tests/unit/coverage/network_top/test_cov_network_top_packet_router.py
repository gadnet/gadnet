from __future__ import annotations

import builtins
import json
import os
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from _cov_network_top_helpers import fake_db  # noqa: F401

from api.core.exceptions import NetworkError
from api.network import packet_router as pr
from api.network.packet_router import PacketRouter, Route, RouteProtocol, RouteType

RUN = "api.infrastructure.system.subprocess_manager.run_command_with_timeout"
PRIV = "/opt/gadnet/scripts/security/gadnet-priv.sh"


class FakeRunner:

    def __init__(self):
        self.calls: list[list[str]] = []
        self.responses: list[tuple[list[str], tuple[int, bytes, bytes]]] = []

    def on(self, prefix, rc=0, out=b"", err=b""):
        self.responses.append((prefix, (rc, out, err)))

    async def __call__(self, cmd, timeout=None):
        self.calls.append(cmd)
        args = cmd[2:] if cmd[1] == PRIV else cmd[1:]
        for prefix, result in self.responses:
            if args[: len(prefix)] == prefix:
                return result
        return 0, b"", b""


@pytest.fixture
def runner(monkeypatch):
    fake = FakeRunner()
    monkeypatch.setattr(RUN, fake)
    return fake


@pytest.fixture
def fsroot(tmp_path, monkeypatch):
    def _map(p):
        return str(tmp_path / str(p).lstrip("/"))

    fake_os = SimpleNamespace(
        path=SimpleNamespace(exists=lambda p: os.path.exists(_map(p)))
    )
    monkeypatch.setattr(pr, "os", fake_os)
    monkeypatch.setattr(
        pr, "open", lambda p, mode="r": builtins.open(_map(p), mode), raising=False
    )
    return tmp_path


@pytest.fixture
def router():
    return PacketRouter()


class TestRouteModel:
    def test_round_trip(self):
        r = Route(
            destination="10.0.0.0/8",
            route_type=RouteType.POLICY,
            protocol=RouteProtocol.DHCP,
        )
        d = r.to_dict()
        assert (d["route_type"], d["protocol"]) == ("policy", "dhcp")
        assert Route.from_dict(d) == r


class TestParse:
    def test_parse_route_line(self, router):
        line = (
            "default via 192.168.0.1 dev eth0 proto dhcp src 192.168.0.9 "
            "metric 100 mtu abc onlink weight"
        )
        route = router._parse_route_line(line)
        assert route == {
            "destination": "default",
            "type": "unicast",
            "gateway": "192.168.0.1",
            "interface": "eth0",
            "proto": "dhcp",
            "source": "192.168.0.9",
            "metric": 100,
            "mtu": "abc",
        }
        assert router._parse_route_line("") is None
        assert router._parse_route_line(None) is None


class TestCommands:
    async def test_execute_prefixes_doas(self, router, runner):
        runner.on(["ip", "route"], out=b" out \n")
        assert await router._execute_command(["ip", "route"]) == "out"
        assert runner.calls == [["doas", PRIV, "ip", "route"]]

    async def test_execute_failure(self, router, runner):
        runner.on(["false"], rc=1, err=b"denied")
        with pytest.raises(Exception, match="returned non-zero"):
            await router._execute_command(["false"])
        assert await router._execute_command(["false"], check=False) == ""

    async def test_default_gateway(self, router, runner):
        runner.on(
            ["ip", "route", "show", "default"],
            out=b"default via 192.168.0.1 dev eth0 metric 5\nother",
        )
        assert await router.get_default_gateway() == {
            "gateway": "192.168.0.1",
            "interface": "eth0",
        }

    async def test_default_gateway_absent_or_error(self, router, runner):
        assert await router.get_default_gateway() is None
        runner.on(["ip", "route", "show", "default"], rc=2, err=b"x")
        assert await router.get_default_gateway() is None

    async def test_sysctl_fallback_to_proc(self, router, runner, fsroot):
        runner.on(["sysctl", "-w"], rc=1, err=b"ro")
        target = fsroot / "proc/sys/net/ipv4/ip_forward"
        target.parent.mkdir(parents=True)
        await router._set_sysctl("net.ipv4.ip_forward", "1")
        assert target.read_text() == "1"
        await router._set_sysctl("net.nope.x", "1")

    async def test_get_sysctl(self, router, runner):
        runner.on(["sysctl", "-n", "net.ipv4.ip_forward"], out=b"1\n")
        assert await router._get_sysctl("net.ipv4.ip_forward") == "1"
        runner.on(["sysctl", "-n"], rc=1)
        assert await router._get_sysctl("net.other") == ""


class TestRoutes:
    async def test_add_route_builds_command_and_persists(self, router, runner, fake_db):
        route = await router.add_route(
            "10.10.0.0/16",
            gateway="192.168.0.2",
            interface="eth1",
            metric=50,
            table="trusted",
            source="192.168.0.9",
            mtu=1400,
        )
        assert runner.calls[-1] == [
            "doas",
            PRIV,
            "ip",
            "route",
            "add",
            "10.10.0.0/16",
            "via",
            "192.168.0.2",
            "dev",
            "eth1",
            "metric",
            "50",
            "table",
            "100",
            "src",
            "192.168.0.9",
            "mtu",
            "1400",
        ]
        assert router.routes["trusted:10.10.0.0/16"] is route
        stored = json.loads(fake_db.store["routes:trusted:10.10.0.0/16"])
        assert stored["gateway"] == "192.168.0.2"

    async def test_add_route_validation(self, router, runner, fake_db):
        with pytest.raises(NetworkError, match="Invalid destination"):
            await router.add_route("not-a-net")
        with pytest.raises(NetworkError, match="Invalid gateway"):
            await router.add_route("10.0.0.0/8", gateway="nope")

    async def test_add_route_command_failure(self, router, runner, fake_db):
        runner.on(["ip", "route", "add"], rc=2, err=b"Network is unreachable")
        with pytest.raises(NetworkError):
            await router.add_route("default", interface="eth0")
        assert router.routes == {}

    async def test_existing_route_is_tolerated(self, router, runner, fake_db):
        runner.on(["ip", "route", "add"], rc=2, err=b"RTNETLINK answers: File exists")
        route = await router.add_route("10.20.0.0/16", interface="eth0")
        assert route.destination == "10.20.0.0/16"

    async def test_load_routes_applies_enabled(self, router, runner, fake_db):
        on = Route(destination="10.1.0.0/16", interface="eth0", table="main")
        off = Route(destination="10.2.0.0/16", enabled=False)
        fake_db.store["routes:main:10.1.0.0/16"] = json.dumps(on.to_dict())
        fake_db.store["routes:main:10.2.0.0/16"] = json.dumps(off.to_dict())
        fake_db.store["routes:empty"] = None
        await router.load_routes()
        assert set(router.routes) == {"main:10.1.0.0/16", "main:10.2.0.0/16"}
        adds = [c for c in runner.calls if c[2:5] == ["ip", "route", "add"]]
        assert adds == [
            [
                "doas",
                PRIV,
                "ip",
                "route",
                "add",
                "10.1.0.0/16",
                "dev",
                "eth0",
                "metric",
                "100",
            ]
        ]

    async def test_load_routes_error_logged(self, router, fake_db):
        fake_db.store["routes:bad"] = "{{"
        await router.load_routes()
        assert router.routes == {}


class TestSetup:
    async def test_policy_tables_appended_once(self, router, fsroot):
        rt = fsroot / "etc/iproute2/rt_tables"
        rt.parent.mkdir(parents=True)
        rt.write_text("# comment\n255\tlocal\n100\ttrusted\n\n")
        await router.setup_policy_routing_tables()
        text = rt.read_text()
        assert "101\tdmz" in text
        assert text.count("trusted") == 1
        await router.setup_policy_routing_tables()
        assert rt.read_text() == text

    async def test_policy_tables_missing_dir_logged(self, router, fsroot):
        await router.setup_policy_routing_tables()
        assert not (fsroot / "etc/iproute2/rt_tables").exists()

    async def test_forwarding_and_optimizations(self, router, monkeypatch):
        calls = []

        async def _set(param, value):
            calls.append((param, value))

        monkeypatch.setattr(router, "_set_sysctl", _set)
        await router.enable_ip_forwarding(ipv6=False)
        assert ("net.ipv4.ip_forward", "1") in calls
        assert not any(p.startswith("net.ipv6") for p, _ in calls)
        calls.clear()
        await router.apply_kernel_optimizations()
        assert not any("congestion_control" in key for key, _ in calls)
        assert ("net.ipv6.conf.eth0.accept_ra", "2") in calls

    async def test_forwarding_failure_raises(self, router, monkeypatch):
        monkeypatch.setattr(
            router, "_set_sysctl", AsyncMock(side_effect=RuntimeError("x"))
        )
        with pytest.raises(NetworkError):
            await router.enable_ip_forwarding()
        await router.apply_kernel_optimizations()

    async def test_wan_accept_ra_failure_tolerated(self, router, monkeypatch):
        import api.core.config as cfg

        monkeypatch.setattr(cfg, "get_config", MagicMock(side_effect=RuntimeError()))
        setter = AsyncMock()
        monkeypatch.setattr(router, "_set_sysctl", setter)
        await router.apply_kernel_optimizations()
        assert setter.await_count == 11

    async def test_default_routes(self, router, monkeypatch):
        monkeypatch.setattr(
            router,
            "get_default_gateway",
            AsyncMock(return_value={"gateway": "192.168.0.1", "interface": "eth0"}),
        )
        add = AsyncMock()
        monkeypatch.setattr(router, "add_route", add)
        await router.setup_default_routes()
        assert add.await_args.kwargs["gateway"] == "192.168.0.1"
        add.side_effect = RuntimeError("x")
        await router.setup_default_routes()

    async def test_initialize(self, router, monkeypatch):
        for name in (
            "enable_ip_forwarding",
            "load_routes",
            "apply_kernel_optimizations",
            "setup_policy_routing_tables",
            "setup_default_routes",
        ):
            monkeypatch.setattr(router, name, AsyncMock())
        await router.initialize()
        assert router._initialized is True
        router.load_routes.side_effect = RuntimeError("db")
        with pytest.raises(NetworkError):
            await router.initialize()


class TestStats:
    async def test_statistics(self, router, monkeypatch):
        values = {"net.ipv4.ip_forward": "1", "net.ipv6.conf.all.forwarding": "0"}
        monkeypatch.setattr(
            router, "_get_sysctl", AsyncMock(side_effect=lambda p: values[p])
        )
        router.routes = {
            "a": Route(destination="10.0.0.0/8"),
            "b": Route(destination="10.1.0.0/16", table="iot"),
            "c": Route(destination="10.2.0.0/16", table="iot"),
        }
        stats = await router.get_statistics()
        assert stats["ip_forwarding"] == {"ipv4": True, "ipv6": False}
        assert stats["routes_by_table"] == {"main": 1, "iot": 2}
        assert stats["total_routes"] == 3

    async def test_statistics_error(self, router, monkeypatch):
        monkeypatch.setattr(
            router, "_get_sysctl", AsyncMock(side_effect=RuntimeError("x"))
        )
        assert await router.get_statistics() == {}

    def test_singleton(self, monkeypatch):
        monkeypatch.setattr(pr, "_packet_router_instance", None)
        first = pr.get_packet_router()
        assert pr.get_packet_router() is first
