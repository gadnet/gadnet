from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from _cov_zones_helpers import FakeCmd, make_zone

from api.core.exceptions import NetworkError, ValidationError
from api.network.zones.services import interface_service as is_mod

IP = is_mod.IP_COMMAND_PATH


@pytest.fixture
def iface(monkeypatch):
    cmd = FakeCmd()
    monkeypatch.setattr(is_mod, "_execute_validated_command", cmd)
    exists: dict[str, bool] = {}

    async def executor(cmd, command_type, ignore_errors=True, timeout_seconds=10):
        if cmd[0] == "modprobe":
            return SimpleNamespace(return_code=0)
        return SimpleNamespace(return_code=0 if exists.get(cmd[-1], True) else 1)

    monkeypatch.setattr(
        is_mod.CommandExecutor,
        "execute_validated_command",
        AsyncMock(side_effect=executor),
    )
    svc = is_mod.InterfaceService()
    svc.base_interface = "br-lan"
    svc.vlan_base_interface = "eth1"
    svc.cmd = cmd
    svc.exists = exists
    return svc


def test_validate_interface_name():
    assert is_mod.validate_interface_name("br-lan") == "br-lan"
    for bad in ("-x", "Upper", "a" * 16, 5, "a b", "eth1\n"):
        with pytest.raises(ValidationError):
            is_mod.validate_interface_name(bad)


async def test_check_interface_exists(iface, monkeypatch):
    iface.exists["br-x"] = False
    assert await iface.check_interface_exists("br-lan") is True
    assert await iface.check_interface_exists("br-x") is False
    monkeypatch.setattr(
        is_mod.CommandExecutor,
        "execute_validated_command",
        AsyncMock(side_effect=OSError("boom")),
    )
    assert await iface.check_interface_exists("br-lan") is False


async def test_ensure_base_interface(iface):
    assert await iface.ensure_base_interface() is True
    iface.exists["br-lan"] = False
    with pytest.raises(NetworkError, match="not found"):
        await iface.ensure_base_interface()


async def test_create_vlan_interface(iface):
    zone = make_zone("iot", interface_name="eth1.30", vlan_id=30)
    iface.cmd.on(IP, "link", "add", rc=2, err="RTNETLINK: File exists")
    await iface.create_vlan_interface(zone)
    assert [IP, "link", "set", "dev", "eth1.30", "up"] in iface.cmd.calls

    iface.cmd.on(IP, "link", "set", rc=1, err="down")
    with pytest.raises(NetworkError, match="bring up"):
        await iface.create_vlan_interface(zone)
    iface.cmd.on(IP, "link", "add", rc=2, err="no 8021q")
    with pytest.raises(NetworkError, match="Failed to create VLAN"):
        await iface.create_vlan_interface(zone)
    iface.exists["eth1"] = False
    with pytest.raises(NetworkError, match="does not exist"):
        await iface.create_vlan_interface(zone)
    with pytest.raises(ValidationError):
        await iface.create_vlan_interface(make_zone("iot", interface_name="Bad!"))


async def test_create_bridge_new(iface):
    zone = make_zone("iot", interface_name="eth1.30", subnet="10.30.0.0/24")
    iface.cmd.on(IP, "link", "show", rc=1)
    iface.cmd.on(IP, "link", "set", "dev", "eth1.30", rc=1, err="busy")
    iface.cmd.on(IP, "addr", "add", rc=1, err="denied")
    await iface.create_bridge(zone)
    assert [IP, "link", "add", "name", "br-iot", "type", "bridge"] in iface.cmd.calls
    assert zone.default_gateway == "10.30.0.1"
    assert [IP, "addr", "add", "10.30.0.1/24", "dev", "br-iot"] in iface.cmd.calls


async def test_create_bridge_existing_with_ip(iface):
    zone = make_zone("iot", interface_name="eth1.30", subnet="10.30.0.0/24")
    iface.cmd.on(IP, "link", "show", out="5: br-iot: <UP>")
    iface.cmd.on(IP, "addr", "show", out="inet 10.30.0.1/24")
    await iface.create_bridge(zone)
    assert not iface.cmd.find(IP, "link", "add")
    assert not iface.cmd.find(IP, "addr", "add")


async def test_create_bridge_failures(iface):
    zone = make_zone("iot", interface_name="eth1.30")
    iface.cmd.on(IP, "link", "show", rc=1)
    iface.cmd.on(IP, "link", "add", rc=1, err="no module")
    with pytest.raises(NetworkError, match="Failed to create bridge"):
        await iface.create_bridge(zone)
    iface.cmd.on(IP, "link", "add", rc=0)
    iface.exists["br-iot"] = False
    with pytest.raises(NetworkError, match="does not exist"):
        await iface.create_bridge(zone)
    iface.exists["br-iot"] = True
    iface.cmd.on(IP, "link", "set", "dev", "br-iot", "up", rc=1, err="x")
    with pytest.raises(NetworkError, match="bring up bridge"):
        await iface.create_bridge(zone)


@pytest.mark.parametrize(
    ("failed_step", "error", "output"),
    [
        (("link", "set", "dev", "eth1.30"), "busy", "inet 10.30.0.1/24"),
        (("addr", "add"), "denied", "inet 10.30.0.10/24"),
        (("addr", "add"), "File exists", "inet 10.30.0.1/25"),
    ],
)
async def test_strict_bridge_rejects_incomplete_configuration(
    iface, failed_step, error, output
):
    zone = make_zone("iot", interface_name="eth1.30", subnet="10.30.0.0/24")
    iface.cmd.on(IP, "link", "show", out="5: br-iot: <UP>")
    iface.cmd.on(IP, "addr", "show", out=output)
    iface.cmd.on(IP, *failed_step, rc=1, err=error)

    with pytest.raises(NetworkError, match=error):
        await iface.create_bridge(zone, strict=True)

    assert not iface.cmd.find(IP, "link", "set", "dev", "br-iot", "up")


async def test_configure_flat_zone(iface):
    zone = make_zone("iot")
    await iface.configure_flat_zone(zone)
    assert zone.bridge_name == zone.interface_name == "br-lan"


async def test_destroy_zone_bridge(iface):
    zone = make_zone("iot", interface_name="eth1.30", bandwidth_limit_mbps=10)
    qos = MagicMock(remove_tc_rules=AsyncMock(side_effect=RuntimeError("tc")))
    await iface.destroy_zone_bridge(zone, qos)
    qos.remove_tc_rules.assert_awaited_once_with("br-iot")
    assert iface.cmd.calls == [
        [IP, "link", "del", "br-iot"],
        [IP, "link", "del", "eth1.30"],
    ]
    with pytest.raises(NetworkError):
        await iface.destroy_zone_bridge(make_zone("iot", bridge_name="BAD"))


@pytest.mark.parametrize("name", ["br-iot", "eth1.30"])
async def test_destroy_zone_bridge_reports_failed_link_deletion(iface, name):
    zone = make_zone("iot", interface_name="eth1.30")
    iface.cmd.on(IP, "link", "del", name, rc=1, err="busy")

    with pytest.raises(NetworkError, match=f"Could not delete interface {name}"):
        await iface.destroy_zone_bridge(zone)


async def test_destroy_zone_bridge_accepts_missing_links(iface):
    zone = make_zone("iot", interface_name="eth1.30")
    iface.cmd.on(IP, "link", "del", rc=1, err="Cannot find device")
    await iface.destroy_zone_bridge(zone)


async def test_destroy_zone_bridge_rejects_shared_vlan_parent(iface):
    zone = make_zone("iot", interface_name=iface.vlan_base_interface)

    with pytest.raises(NetworkError, match="Cannot destroy shared links"):
        await iface.destroy_zone_bridge(zone)

    assert not iface.cmd.calls


async def test_delete_interface(iface):
    assert await iface.delete_interface("br-iot") is True
    iface.cmd.on(IP, "link", "del", rc=1, err="Cannot find device")
    assert await iface.delete_interface("br-iot") is True
    iface.cmd.on(IP, "link", "del", rc=1, err="busy")
    assert await iface.delete_interface("br-iot") is False
    iface.cmd.on(IP, "link", "set", exc=RuntimeError("x"))
    assert await iface.delete_interface("br-iot") is False


async def test_probe_vlan_capability(iface):
    await iface.probe_vlan_capability()
    deleted = [c[-1] for c in iface.cmd.find(IP, "link", "del")]
    assert deleted == ["br-zprobe", "eth1.4094"]

    iface.cmd.on(IP, "link", "set", rc=1, err="no")
    with pytest.raises(NetworkError, match="Cannot attach"):
        await iface.probe_vlan_capability()
    iface.cmd.on(IP, "link", "add", "name", rc=1, err="nope")
    with pytest.raises(NetworkError, match="bridge"):
        await iface.probe_vlan_capability()
    iface.cmd.on(IP, "link", "add", "link", rc=1, err="nope")
    with pytest.raises(NetworkError, match="Cannot create VLAN"):
        await iface.probe_vlan_capability()
    iface.exists["eth1"] = False
    with pytest.raises(NetworkError, match="does not exist"):
        await iface.probe_vlan_capability()


@pytest.mark.parametrize(("create", "deleted"), [("link", []), ("name", ["eth1.4094"])])
async def test_vlan_probe_does_not_remove_existing_links(iface, create, deleted):
    iface.cmd.on(IP, "link", "add", create, rc=2, err="RTNETLINK: File exists")

    with pytest.raises(is_mod.VLANProbeStateError, match="File exists"):
        await iface.probe_vlan_capability()

    assert [cmd[-1] for cmd in iface.cmd.find(IP, "link", "del")] == deleted
    assert not iface.cmd.find(IP, "link", "set")


async def test_vlan_probe_reports_cleanup_failure_and_attempts_both_deletions(iface):
    iface.cmd.on(IP, "link", "del", "br-zprobe", rc=1, err="busy")

    with pytest.raises(is_mod.VLANProbeStateError, match=r"cleanup.*br-zprobe"):
        await iface.probe_vlan_capability()

    assert [cmd[-1] for cmd in iface.cmd.find(IP, "link", "del")] == [
        "br-zprobe",
        "eth1.4094",
    ]


async def test_vlan_probe_supports_long_parent_name(iface):
    iface.vlan_base_interface = "enx001122334455"

    await iface.probe_vlan_capability()

    vlan_add = iface.cmd.find(IP, "link", "add", "link")[0]
    assert vlan_add[4:7] == ["enx001122334455", "name", "enx0011223.4094"]


async def test_vlan_probe_finishes_cleanup_when_cancelled(iface, monkeypatch):
    creating_bridge = asyncio.Event()
    finish = asyncio.Event()

    async def command(argv, ignore_errors=False):
        if argv[:5] == [IP, "link", "add", "name", "br-zprobe"]:
            creating_bridge.set()
            await finish.wait()
        return await iface.cmd(argv, ignore_errors=ignore_errors)

    monkeypatch.setattr(is_mod, "_execute_validated_command", command)
    probe = asyncio.create_task(iface.probe_vlan_capability())
    try:
        await asyncio.wait_for(creating_bridge.wait(), timeout=2)
        probe.cancel()
        await asyncio.sleep(0)
        assert not probe.done()
        finish.set()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(probe, timeout=2)
        assert [cmd[-1] for cmd in iface.cmd.find(IP, "link", "del")] == [
            "br-zprobe",
            "eth1.4094",
        ]
    finally:
        finish.set()
        await asyncio.gather(probe, return_exceptions=True)


async def test_remove_bridge_ip_accepts_confirmed_absence(iface):
    await iface.remove_bridge_ip("br-iot", "10.0.0.1/24")
    assert not iface.cmd.find(IP, "addr", "show")
    iface.cmd.on(IP, "addr", "del", rc=1, err="none")
    iface.cmd.on(IP, "addr", "show", out="inet 10.0.0.10/24")
    await iface.remove_bridge_ip("br-iot", "10.0.0.1/24")


@pytest.mark.parametrize("read_rc", [0, 1])
async def test_remove_bridge_ip_reports_unconfirmed_removal(iface, read_rc):
    iface.cmd.on(IP, "addr", "del", rc=1, err="denied")
    iface.cmd.on(IP, "addr", "show", rc=read_rc, out="inet 10.0.0.1/24")

    with pytest.raises(NetworkError, match="denied"):
        await iface.remove_bridge_ip("br-iot", "10.0.0.1/24")


async def test_add_bridge_ip_skips_only_exact_address(iface):
    iface.cmd.on(IP, "addr", "show", out="inet 10.0.0.1/24")
    await iface.add_bridge_ip("br-iot", "10.0.0.1/24")
    assert not iface.cmd.find(IP, "addr", "add")

    await iface.add_bridge_ip("br-iot", "10.0.0.1/25")
    assert iface.cmd.find(IP, "addr", "add") == [
        [IP, "addr", "add", "10.0.0.1/25", "dev", "br-iot"]
    ]


async def test_add_bridge_ip_rejects_wrong_prefix_after_file_exists(iface):
    iface.cmd.on(IP, "addr", "show", out="inet 10.0.0.1/25")
    iface.cmd.on(IP, "addr", "add", rc=2, err="RTNETLINK: File exists")

    with pytest.raises(NetworkError, match="File exists"):
        await iface.add_bridge_ip("br-iot", "10.0.0.1/24")


async def test_add_bridge_ip_accepts_matching_address_added_concurrently(iface):
    output = iter(["", "inet 10.0.0.1/24"])
    iface.cmd.on(IP, "addr", "show", out=lambda _: next(output))
    iface.cmd.on(IP, "addr", "add", rc=2, err="RTNETLINK: File exists")

    await iface.add_bridge_ip("br-iot", "10.0.0.1/24")
