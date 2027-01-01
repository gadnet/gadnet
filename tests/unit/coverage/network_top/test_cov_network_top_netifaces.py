from __future__ import annotations

import importlib.util
import socket
import sys
import types
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from api.network import netifaces_compat as nc

_SRC = Path(nc.__file__)


def _load_copy(name: str):
    spec = importlib.util.spec_from_file_location(name, _SRC)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _completed(stdout: str, rc: int = 0):
    return SimpleNamespace(returncode=rc, stdout=stdout)


def test_parse_linux_route_reads_v4_and_v6_defaults():
    outputs = [
        _completed("default via 192.0.2.1 dev eth0 proto dhcp\n"),
        _completed("default via fe80::1 dev eth0 metric 1024\n"),
    ]
    with patch.object(nc.subprocess, "run", side_effect=outputs) as run:
        info = nc._parse_linux_route()
    assert info["default"][nc.AF_INET] == ("192.0.2.1", "eth0")
    assert info["default"][nc.AF_INET6] == ("fe80::1", "eth0")
    assert run.call_args_list[0].args[0] == ["ip", "route", "show", "default"]


def test_parse_linux_route_ignores_incomplete_lines_and_errors():
    outputs = [_completed("default dev ppp0\nblah\n"), OSError("no ip binary")]
    with patch.object(nc.subprocess, "run", side_effect=outputs):
        info = nc._parse_linux_route()
    assert info == {"default": {}}


def test_parse_linux_route_first_call_raises():
    with patch.object(
        nc.subprocess,
        "run",
        side_effect=[OSError("boom"), _completed("", rc=1)],
    ):
        assert nc._parse_linux_route() == {"default": {}}


def test_parse_windows_route_maps_interface_by_ip():
    stdout = (
        "Network Destination  Netmask  Gateway  Interface  Metric\n"
        "0.0.0.0    0.0.0.0    192.0.2.1    192.0.2.50    25\n"
    )
    addrs = {
        "Ethernet": [
            SimpleNamespace(family=socket.AF_INET6, address="fe80::2"),
            SimpleNamespace(family=socket.AF_INET, address="192.0.2.50"),
        ]
    }
    fake_psutil = types.SimpleNamespace(net_if_addrs=lambda: addrs)
    with (
        patch.dict(sys.modules, {"psutil": fake_psutil}),
        patch.object(nc.subprocess, "run", return_value=_completed(stdout)),
    ):
        info = nc._parse_windows_route()
    assert info["default"][nc.AF_INET] == ("192.0.2.1", "Ethernet")


def test_parse_windows_route_swallows_errors():
    fake_psutil = types.SimpleNamespace(net_if_addrs=dict)
    with (
        patch.dict(sys.modules, {"psutil": fake_psutil}),
        patch.object(nc.subprocess, "run", side_effect=OSError("no route")),
    ):
        assert nc._parse_windows_route() == {"default": {}}


@pytest.mark.parametrize("system", ["Windows", "Linux"])
def test_fallback_gateways_dispatches_by_platform(system):
    with (
        patch.object(nc.platform, "system", return_value=system),
        patch.object(nc, "_parse_windows_route", return_value={"w": 1}),
        patch.object(nc, "_parse_linux_route", return_value={"l": 1}),
    ):
        result = nc._fallback_gateways()
    assert result == ({"w": 1} if system == "Windows" else {"l": 1})


def test_fallback_default_gateway_variants():
    gw = {"default": {nc.AF_INET6: ("fe80::1", "eth0")}}
    with patch.object(nc, "_fallback_gateways", return_value=gw):
        assert nc._fallback_default_gateway() == ("fe80::1", "eth0")
        assert nc._fallback_default_gateway(nc.AF_INET) is None
        assert nc._fallback_default_gateway(nc.AF_INET6) == ("fe80::1", "eth0")
    with patch.object(nc, "_fallback_gateways", return_value={}):
        assert nc._fallback_default_gateway() is None
    with patch.object(nc, "_fallback_gateways", return_value={"default": {}}):
        assert nc._fallback_default_gateway() is None


def test_import_without_netifaces_uses_psutil_fallback():
    addrs = {
        "eth0": [
            SimpleNamespace(
                family=socket.AF_INET,
                address="192.0.2.5",
                netmask="255.255.255.0",
                broadcast="192.0.2.255",
            ),
            SimpleNamespace(
                family=socket.AF_INET6, address="fe80::5", netmask=None, broadcast=None
            ),
            SimpleNamespace(
                family=-1, address="aa:bb:cc:dd:ee:ff", netmask=None, broadcast=None
            ),
            SimpleNamespace(family=999, address="x", netmask=None, broadcast=None),
        ]
    }
    fake_psutil = types.SimpleNamespace(net_if_addrs=lambda: addrs, AF_LINK=-1)
    with patch.dict(sys.modules, {"netifaces": None, "psutil": fake_psutil}):
        mod = _load_copy("_cov_netifaces_fallback_copy")
    assert mod._USING_FALLBACK is True
    with patch.dict(sys.modules, {"psutil": fake_psutil}):
        assert mod.interfaces() == ["eth0"]
        result = mod.ifaddresses("eth0")
    assert result[mod.AF_INET] == [
        {"addr": "192.0.2.5", "netmask": "255.255.255.0", "broadcast": "192.0.2.255"}
    ]
    assert result[mod.AF_INET6] == [{"addr": "fe80::5"}]
    assert result[mod.AF_LINK] == [{"addr": "aa:bb:cc:dd:ee:ff"}]
    assert len(result) == 3
    assert mod.gateways is mod._fallback_gateways


def test_import_with_netifaces_lacking_default_gateway():
    gw_table = {"default": {socket.AF_INET: ("192.0.2.1", "eth0")}}
    fake = types.ModuleType("netifaces")
    fake.AF_INET = socket.AF_INET
    fake.AF_INET6 = socket.AF_INET6
    fake.AF_LINK = 17
    fake.interfaces = lambda: ["eth0"]
    fake.ifaddresses = lambda name: {}
    fake.gateways = lambda: gw_table
    with patch.dict(sys.modules, {"netifaces": fake}):
        mod = _load_copy("_cov_netifaces_orig_copy")
    assert mod._GATEWAYS_FALLBACK is False
    assert mod.default_gateway(socket.AF_INET) == ("192.0.2.1", "eth0")
    assert mod.default_gateway() == ("192.0.2.1", "eth0")
    gw_table["default"] = {}
    assert mod.default_gateway(socket.AF_INET6) is None
    fake.gateways = lambda: (_ for _ in ()).throw(RuntimeError("x"))
    assert mod.default_gateway() is None


def test_import_with_broken_native_gateways_falls_back():
    fake = types.ModuleType("netifaces")
    fake.interfaces = list
    fake.ifaddresses = lambda name: {}

    def _broken():
        raise NotImplementedError

    fake.gateways = _broken
    with patch.dict(sys.modules, {"netifaces": fake}):
        mod = _load_copy("_cov_netifaces_broken_copy")
    assert mod._GATEWAYS_FALLBACK is True
    assert mod.gateways is mod._fallback_gateways
    assert mod.default_gateway is mod._fallback_default_gateway
