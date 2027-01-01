import socket
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import psutil
import pytest

from api.monitoring import network_diagnostics as diagnostics


def test_actual_network_evidence_and_counters(monkeypatch):
    monkeypatch.setattr(
        diagnostics,
        "list_wired_ports",
        lambda: [SimpleNamespace(name="eth0", admin_up=True)],
    )

    def read(path):
        if str(path) == "/etc/resolv.conf":
            return (
                "nameserver 192.0.2.53\nnameserver 2001:db8::53\nsearch example.test\n"
            )
        return "Iface Destination Gateway Flags RefCnt Use Metric Mask\neth0 00000000 010200C0 0003 0 0 202 00000000\n"

    monkeypatch.setattr(diagnostics.Path, "read_text", read)
    monkeypatch.setattr(diagnostics, "resolve_wan_interface_optional", lambda: "eth0")
    monkeypatch.setattr(
        psutil,
        "net_if_addrs",
        lambda: {
            "eth0": [
                SimpleNamespace(family=socket.AF_INET, address="192.0.2.10"),
                SimpleNamespace(family=psutil.AF_LINK, address="02:00:00:00:00:01"),
            ]
        },
    )
    monkeypatch.setattr(
        psutil,
        "net_if_stats",
        lambda: {"eth0": SimpleNamespace(isup=True, speed=1000, mtu=1500)},
    )
    monkeypatch.setattr(
        psutil,
        "net_io_counters",
        lambda **kw: {
            "eth0": SimpleNamespace(
                bytes_recv=1024, bytes_sent=512, errin=2, errout=0, dropin=3, dropout=1
            )
        },
    )
    result = diagnostics.collect_network_snapshot()
    assert result["dns_servers"] == ["192.0.2.53", "2001:db8::53"]
    assert result["gateways"] == [
        {"interface": "eth0", "address": "192.0.2.1", "metric": 202}
    ]
    assert result["errors"] == []
    iface = result["interfaces"][0]
    assert iface["wan"] is True
    assert iface["restartable"] is True
    assert iface["bytes_recv"] == 1024
    assert iface["errors_in"] == 2
    assert iface["drops_in"] == 3
    assert iface["speed_mbps"] == 1000
    assert iface["addresses"] == ["192.0.2.10"]


def test_missing_os_evidence_is_not_fabricated(monkeypatch):
    def unavailable(*args, **kwargs):
        raise OSError("unavailable")

    monkeypatch.setattr(diagnostics.Path, "read_text", unavailable)
    monkeypatch.setattr(psutil, "net_if_stats", unavailable)
    result = diagnostics.collect_network_snapshot()
    assert result["interfaces"] == []
    assert result["gateways"] == []
    assert result["dns_servers"] == []
    assert len(result["errors"]) == 3


@pytest.mark.parametrize("change_roles", [False, True])
def test_wan_sample_skips_recreated_device_and_rejects_mixed_roles(
    monkeypatch, change_roles
):
    roles = {"WAN_IFACE": "eth0", "WAN_L3_IFACE": "ppp0"}
    monkeypatch.setattr(
        diagnostics,
        "read_interface_roles",
        Mock(
            side_effect=[
                roles,
                {**roles, "WAN_IFACE": "eth1"} if change_roles else roles,
            ]
        ),
    )
    indexes = iter((1, 2, 1, 3))
    monkeypatch.setattr(diagnostics, "_ifindex", lambda _: next(indexes))
    counters = SimpleNamespace(
        errin=2, errout=4, dropin=6, dropout=8, bytes_recv=10, bytes_sent=12
    )
    reader = Mock(return_value=dict.fromkeys(("eth0", "ppp0", "other"), counters))
    monkeypatch.setattr(psutil, "net_io_counters", reader)

    result = diagnostics.sample_wan_packets()
    reader.assert_called_once_with(pernic=True, nowrap=False)
    if change_roles:
        assert result is None
    else:
        assert result is not None
        assert (result.physical, result.logical) == ("eth0", "ppp0")
        assert result.readings == {
            "eth0": diagnostics.InterfacePackets(
                1,
                {"errors_in": 2, "errors_out": 4, "drops_in": 6, "drops_out": 8},
                10,
                12,
            )
        }


@pytest.mark.asyncio
async def test_endpoint_combines_fresh_probe_with_os_evidence(monkeypatch):
    monkeypatch.setattr(
        diagnostics, "collect_network_snapshot", lambda: {"interfaces": ["test"]}
    )
    monkeypatch.setattr(
        diagnostics,
        "check_internet_connectivity",
        AsyncMock(return_value={"status": "degraded"}),
    )
    result = await diagnostics.get_network_diagnostics()
    assert result == {"interfaces": ["test"], "internet": {"status": "degraded"}}
