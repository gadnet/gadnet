from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, patch

import pytest
from _cov_zones_helpers import FakeCmd, make_zone

from api.core.exceptions import NetworkError
from api.network.zones.services import qos_service as qs

IP = qs.IP_COMMAND_PATH


@pytest.fixture
def qos(monkeypatch):
    cmd = FakeCmd()
    monkeypatch.setattr(qs, "_execute_validated_command", cmd)
    svc = qs.QoSService(base_interface="br-lan")
    svc.cmd = cmd
    return svc


def _flat_zone(**kw):
    return make_zone(
        "guest",
        vlan_id=20,
        bridge_name="br-lan",
        subnet="192.168.1.0/24",
        flat_mode_ip_start="192.168.1.51",
        flat_mode_ip_end="192.168.1.100",
        bandwidth_limit_mbps=50,
        **kw,
    )


def test_root_rate_and_names(monkeypatch):
    monkeypatch.setattr(qs, "_get_system_value", lambda *a: "garbage")
    assert qs.QoSService.root_rate_mbps() == 10000
    monkeypatch.setattr(qs, "_get_system_value", lambda *a: -5)
    assert qs.QoSService.root_rate_mbps() == 10000
    assert qs.QoSService.ifb_device_name("br-guest") == "ifb-guest"
    long_name = qs.QoSService.ifb_device_name("br-averylongbridge")
    assert long_name.startswith("ifb-") and len(long_name) == 12


def test_rate_parsing():
    out = "class htb 1:20 rate 50Mbit ceil 1.5Gbit"
    assert qs.QoSService._rate_in_tc_output(out, 50) is True
    assert qs.QoSService._rate_in_tc_output(out, 1500) is True
    assert qs.QoSService._rate_in_tc_output("rate 800bit", 1) is False


async def test_htb_class_and_root_errors(qos):
    qos.cmd.on("tc", "class", "replace", rc=2, err="bad")
    with pytest.raises(NetworkError, match="HTB class"):
        await qos._htb_class("br-x", "1:", "1:20", 10)
    qos.cmd.on("tc", "class", "replace", rc=0)
    qos.cmd.on("tc", "qdisc", "replace", rc=2, err="no fq_codel")
    await qos._htb_class("br-x", "1:", "1:20", 10)

    qos.cmd.on(
        "tc", "qdisc", "show", out="qdisc htb 1: root refcnt 2 r2q 10 default 0x20"
    )
    qos.cmd.calls.clear()
    await qos._htb_root("br-x", "20")
    assert not qos.cmd.find("tc", "qdisc", "del")
    await qos._htb_root("br-x", "9999")
    assert qos.cmd.find("tc", "qdisc", "del", "dev", "br-x", "root")
    assert qos.cmd.find("tc", "qdisc", "add", "dev", "br-x", "root")
    qos.cmd.on("tc", "qdisc", "replace", rc=2, err="denied")
    qos.cmd.on("tc", "qdisc", "show", out="")
    with pytest.raises(NetworkError, match="root HTB"):
        await qos._htb_root("br-x", "20")


@pytest.mark.parametrize(
    ("rc", "stdout", "stderr", "error"),
    [
        (2, "", "Permission denied", "Cannot inspect root"),
        (0, "qdisc htb 1: root", "", "Unrecognized root HTB"),
        (0, "qdisc htb 1: root default faulty", "", "Unrecognized root HTB"),
        (0, "qdisc htb 2: root default 0x20", "", "Unrecognized root HTB"),
    ],
)
async def test_htb_root_preserves_qdisc_when_state_is_uncertain(
    qos, rc, stdout, stderr, error
):
    read = ["tc", "qdisc", "show", "dev", "br-x", "root"]
    qos.cmd.on(*read, rc=rc, out=stdout, err=stderr)
    with pytest.raises(NetworkError, match=error):
        await qos._htb_root("br-x", "20")
    assert qos.cmd.calls == [read]


async def test_htb_root_stops_when_kernel_refuses_removal(qos):
    qos.cmd.on("tc", "qdisc", "show", out="qdisc htb 1: root default 0x9999")
    qos.cmd.on("tc", "qdisc", "del", rc=2, err="Permission denied")
    with pytest.raises(NetworkError, match="Cannot remove old root"):
        await qos._htb_root("br-x", "20")
    assert qos.cmd.find("tc", "qdisc", "add") == []


async def test_redirect_ingress_and_ifb(qos):
    qos.cmd.on("tc", "qdisc", "add", rc=2, err="Exclusivity flag on")
    assert await qos._redirect_ingress("eth0", "ifb-lan") is True
    qos.cmd.on("tc", "filter", "add", rc=2, err="no mirred")
    assert await qos._redirect_ingress("eth0", "ifb-lan") is False
    qos.cmd.on("tc", "qdisc", "add", rc=2, err="weird")
    assert await qos._redirect_ingress("eth0", "ifb-lan") is False

    with patch.object(qs.QoSService, "_bridge_ports", return_value=[]):
        assert await qos._ensure_ifb("br-lan") is None
    with patch.object(qs.QoSService, "_bridge_ports", return_value=["eth0", "wlan0"]):
        qos.cmd.on(IP, "link", "add", rc=2, err="Unknown device type")
        assert await qos._ensure_ifb("br-lan") is None
        qos.cmd.on(IP, "link", "add", rc=2, err="File exists")
        qos.cmd.on(IP, "link", "set", rc=1, err="down")
        assert await qos._ensure_ifb("br-lan") is None
        qos.cmd.on(IP, "link", "set", rc=0)
        qos._redirect_ingress = AsyncMock(side_effect=[True, False])
        assert await qos._ensure_ifb("br-lan") == ("ifb-lan", ["eth0", "wlan0"])
        qos._redirect_ingress.assert_not_awaited()
        await qos._attach_ifb_ports("br-lan", "ifb-lan", ["eth0", "wlan0"])
        assert qos._redirect_ingress.await_count == 2


async def test_redirect_reapplication_requires_confirmed_filter_removal(qos):
    qos.cmd.on("tc", "filter", "del", rc=2, err="Permission denied")
    with pytest.raises(NetworkError, match="Permission denied"):
        await qos._redirect_ingress("eth0", "ifb-lan")
    assert qos.cmd.find("tc", "filter", "add") == []

    qos.cmd.on("tc", "filter", "del", rc=2, err="No such file or directory")
    assert await qos._redirect_ingress("eth0", "ifb-lan") is True
    assert len(qos.cmd.find("tc", "filter", "add")) == 1


async def test_redirect_reapplication_requires_readable_existing_filters(qos):
    qos.cmd.on("tc", "qdisc", "add", rc=2, err="File exists")
    qos.cmd.on("tc", "filter", "show", rc=2, err="Permission denied")
    with pytest.raises(NetworkError, match="Cannot inspect ingress filters"):
        await qos._redirect_ingress("eth0", "ifb-lan")
    assert qos.cmd.find("tc", "filter", "del") == []
    assert qos.cmd.find("tc", "filter", "add") == []


@pytest.mark.parametrize("restore_fails", [False, True])
async def test_failed_retarget_attempts_to_restore_previous_redirect(
    qos, restore_fails
):
    qos.cmd.on("tc", "qdisc", "add", rc=2, err="File exists")
    qos.cmd.on(
        "tc",
        "filter",
        "show",
        out="filter protocol all pref 100 matchall chain 0 handle 0x1\n"
        "action order 1: mirred (Egress Redirect to device ifb-old) stolen\n",
    )
    qos.cmd.on(
        "tc", "filter", "add", rc=2, err="new target refused", contains="ifb-new"
    )
    if restore_fails:
        qos.cmd.on(
            "tc", "filter", "add", rc=2, err="old target refused", contains="ifb-old"
        )

    expected = "Restoring ifb-old also failed" if restore_fails else "Restored ifb-old"
    with pytest.raises(NetworkError, match=expected):
        await qos._redirect_ingress("eth0", "ifb-new")
    assert [call[-1] for call in qos.cmd.find("tc", "filter", "add")] == [
        "ifb-new",
        "ifb-old",
    ]


async def test_uncleared_bridge_ingress_prevents_ifb_setup(qos):
    qos.cmd.on("tc", "qdisc", "del", rc=2, err="Device or resource busy")
    with patch.object(qs.QoSService, "_bridge_ports", return_value=["eth0"]):
        with pytest.raises(NetworkError, match="Cannot clear ingress QoS on br-lan"):
            await qos._ensure_ifb("br-lan")
    assert qos.cmd.find(IP, "link", "add") == []
    assert qos.cmd.find("tc", "filter", "add") == []


def test_bridge_ports(tmp_path, monkeypatch):
    brif = tmp_path / "br-lan" / "brif"
    brif.mkdir(parents=True)
    (brif / "wlan0").write_text("")
    (brif / "eth0").write_text("")
    (brif / "bad name").write_text("")
    monkeypatch.setattr(qs, "_SYSFS_NET", str(tmp_path))
    assert qs.QoSService._bridge_ports("br-lan") == ["eth0", "wlan0"]
    assert qs.QoSService._bridge_ports("br-none") == []


async def test_devices_redirecting_to(qos):
    qos.cmd.on("tc", "qdisc", "show", rc=1)
    with pytest.raises(NetworkError, match="Cannot inspect ingress qdiscs"):
        await qos._devices_redirecting_to("ifb-lan")
    qos.cmd.on(
        "tc",
        "qdisc",
        "show",
        out="qdisc ingress ffff: dev wlan0 parent ffff:fff1\n"
        "qdisc ingress ffff: dev eth0 parent ffff:fff1\n",
    )
    qos.cmd.on(
        "tc",
        "filter",
        "show",
        out=lambda cmd: "(Egress Redirect to device ifb-lan)" if "wlan0" in cmd else "",
    )
    assert await qos._devices_redirecting_to("ifb-lan") == ["wlan0"]


async def test_configure_qos_vlan_and_flat(qos):
    qos._ensure_ifb = AsyncMock(return_value=("ifb-x", ["eth0"]))
    qos.verify_tc_config = AsyncMock()
    vlan = make_zone("iot", vlan_id=30, bandwidth_limit_mbps=20)
    await qos.configure_qos(vlan)
    assert qos.cmd.find("tc", "class", "replace", "dev", "ifb-x")
    assert qos.verify_tc_config.await_count == 2

    await qos.configure_qos(_flat_zone(), flat_mode=True)
    filters = qos.cmd.find("tc", "filter", "add", "dev", "br-lan")
    assert any("192.168.1.64/27" in f for f in filters)
    assert qos.cmd.find("tc", "filter", "add", "dev", "ifb-x")

    qos.cmd.calls.clear()
    await qos.configure_qos(
        make_zone("lab", bridge_name="br-lan", bandwidth_limit_mbps=5)
    )
    await qos.configure_qos(make_zone("lab", bandwidth_limit_mbps=None))
    no_range = _flat_zone()
    no_range.flat_mode_ip_start = None
    await qos.configure_qos(no_range, flat_mode=True)
    assert qos.cmd.calls == []

    qos.cmd.on("tc", "class", "replace", rc=1, err="x")
    await qos.configure_qos(vlan)


async def test_ensure_flat_tree_and_filters_errors(qos):
    qos.cmd.on("tc", "class", "replace", rc=1, err="bad root")
    with pytest.raises(NetworkError, match="root class"):
        await qos._ensure_flat_tree("br-lan")
    qos.cmd.on("tc", "filter", "add", rc=1, err="bad filter")
    await qos._set_zone_filters("br-lan", _flat_zone(), "dst", ["192.168.1.64/27"])
    assert qos.cmd.find("tc", "filter", "add")


async def test_reapply_all(qos):
    qos.remove_tc_rules = AsyncMock()
    qos.configure_qos = AsyncMock()
    zones = [
        make_zone("iot", bandwidth_limit_mbps=10),
        make_zone("lab", bridge_name="br-lan", bandwidth_limit_mbps=10),
        make_zone("guest", bandwidth_limit_mbps=None),
    ]
    assert await qos.reapply_all(zones, flat_mode=False, base_interface="br-lan") == 1
    qos.remove_tc_rules.assert_awaited_once_with("br-lan", strict=True)
    qos.configure_qos.assert_awaited_once_with(zones[0], flat_mode=False, strict=True)


async def test_reapply_all_stops_on_unconfirmed_reset(qos):
    qos.remove_tc_rules = AsyncMock(side_effect=NetworkError("redirect busy"))
    qos.configure_qos = AsyncMock()
    with pytest.raises(NetworkError, match="redirect busy"):
        await qos.reapply_all([_flat_zone()], flat_mode=True, base_interface="br-lan")
    qos.configure_qos.assert_not_awaited()


async def test_reapply_all_reports_partial_failure_after_remaining_zones(qos):
    qos.remove_tc_rules = AsyncMock()
    qos.configure_qos = AsyncMock(side_effect=[NetworkError("filter refused"), None])
    zones = [
        make_zone("iot", bandwidth_limit_mbps=10),
        make_zone("guest", bandwidth_limit_mbps=20),
    ]

    with pytest.raises(NetworkError, match=r"configured 1 zones and failed for iot"):
        await qos.reapply_all(zones, flat_mode=False, base_interface="br-lan")
    assert [call.args[0] for call in qos.configure_qos.await_args_list] == zones


@pytest.mark.parametrize("cancel_during_reset", [True, False])
async def test_reapply_all_finishes_after_caller_cancels(qos, cancel_during_reset):
    blocked = asyncio.Event()
    resume = asyncio.Event()
    zones = [
        make_zone("iot", bandwidth_limit_mbps=10),
        make_zone("guest", bandwidth_limit_mbps=20),
    ]
    operations = []

    async def reset(_bridge, *, strict):
        assert strict
        operations.append("reset")
        if cancel_during_reset:
            blocked.set()
            await resume.wait()

    async def configure(zone, *, flat_mode, strict):
        assert flat_mode and strict
        operations.append(zone.zone_id)
        if not cancel_during_reset and zone is zones[0]:
            blocked.set()
            await resume.wait()

    qos.remove_tc_rules = AsyncMock(side_effect=reset)
    qos.configure_qos = AsyncMock(side_effect=configure)
    task = asyncio.create_task(qos.reapply_all(zones, True, "br-lan"))
    try:
        await asyncio.wait_for(blocked.wait(), timeout=5)
        task.cancel()
        await asyncio.sleep(0)
        assert not task.done()
        task.cancel()
        await asyncio.sleep(0)
        assert not task.done()
    finally:
        resume.set()
        (result,) = await asyncio.wait_for(
            asyncio.gather(task, return_exceptions=True), timeout=5
        )

    assert isinstance(result, asyncio.CancelledError)
    assert operations == ["reset", "iot", "guest"]


async def test_strict_flat_qos_requires_a_classifiable_address(qos):
    zone = _flat_zone()
    zone.flat_mode_ip_start = None
    with pytest.raises(NetworkError, match="No addresses for flat QoS"):
        await qos.configure_qos(zone, flat_mode=True, strict=True)
    assert qos.cmd.calls == []


async def test_remove_tc_rules(qos):
    qos._devices_redirecting_to = AsyncMock(return_value=["wlan0"])
    qos.cmd.on("tc", "qdisc", "del", rc=2, err="Cannot find specified qdisc")
    qos.cmd.on("tc", "qdisc", "del", rc=2, err="weird", contains="wlan0")
    with patch.object(qs.QoSService, "_bridge_ports", return_value=["eth0"]):
        await qos.remove_tc_rules("br-lan")
    devs = sorted(
        c[4] for c in qos.cmd.find("tc", "qdisc", "del") if c[-1] == "ingress"
    )
    assert devs == ["br-lan", "eth0", "wlan0"]
    assert [IP, "link", "del", "ifb-lan"] not in qos.cmd.calls
    qos._devices_redirecting_to = AsyncMock(side_effect=RuntimeError("x"))
    await qos.remove_tc_rules("br-lan")


@pytest.mark.parametrize("strict", [False, True])
async def test_filter_discovery_failure_preserves_ifb_and_qdiscs(qos, strict):
    qos.cmd.on(
        "tc", "qdisc", "show", out="qdisc ingress ffff: dev wlan0 parent ffff:fff1\n"
    )
    qos.cmd.on("tc", "filter", "show", rc=2, err="Permission denied")
    if strict:
        with pytest.raises(NetworkError, match="Permission denied"):
            await qos.remove_tc_rules("br-lan", strict=True)
    else:
        await qos.remove_tc_rules("br-lan")
    assert qos.cmd.find("tc", "qdisc", "del") == []
    assert [IP, "link", "del", "ifb-lan"] not in qos.cmd.calls


async def test_remove_zone_class(qos):
    qos.remove_tc_rules = AsyncMock()
    qos.cmd.on("tc", "class", "del", rc=2, err="busy", contains="ifb-lan")
    qos.cmd.on("tc", "filter", "show", out="")
    await qos.remove_zone_class(_flat_zone())
    qos.remove_tc_rules.assert_awaited_once_with("br-lan", strict=False)

    qos.cmd.on("tc", "filter", "del", exc=RuntimeError("x"))
    qos.cmd.on("tc", "filter", "show", exc=RuntimeError("x"))
    await qos.remove_zone_class(_flat_zone())
    assert qos.remove_tc_rules.await_count == 1


async def test_strict_zone_class_removal_reports_kernel_rejection(qos):
    qos.cmd.on("tc", "filter", "del", rc=2, err="Permission denied", contains="br-lan")
    qos.cmd.on("tc", "class", "del", rc=2, err="No such file or directory")
    qos.remove_tc_rules = AsyncMock()

    with pytest.raises(NetworkError, match="Permission denied"):
        await qos.remove_zone_class(_flat_zone(), strict=True)

    assert len(qos.cmd.find("tc", "class", "del")) == 2
    qos.remove_tc_rules.assert_not_awaited()


async def test_strict_bridge_removal_keeps_ifb_if_redirect_cannot_be_removed(qos):
    qos._devices_redirecting_to = AsyncMock(return_value=["wlan0"])
    qos.cmd.on("tc", "qdisc", "del", rc=2, err="busy", contains="wlan0")
    with pytest.raises(NetworkError, match="busy"):
        await qos.remove_tc_rules("br-lan", strict=True)
    assert [IP, "link", "del", "ifb-lan"] not in qos.cmd.calls


async def test_strict_last_zone_removal_reports_shared_shaper_teardown_failure(qos):
    qos.remove_tc_rules = AsyncMock(side_effect=NetworkError("redirect busy"))
    with pytest.raises(NetworkError, match="redirect busy"):
        await qos.remove_zone_class(_flat_zone(), strict=True)
    qos.remove_tc_rules.assert_awaited_once_with("br-lan", strict=True)


async def test_strict_ipv4_filter_restore_reports_kernel_rejection(qos):
    qos.cmd.on("tc", "filter", "del", rc=2, err="No such file or directory")
    qos.cmd.on("tc", "filter", "add", rc=2, err="Permission denied")
    with pytest.raises(NetworkError, match="IPv4 QoS filter"):
        await qos._set_zone_filters(
            "br-lan", _flat_zone(), "dst", ["192.168.1.51/32"], strict=True
        )


async def test_verify_tc_config(qos):
    qos.cmd.on("tc", "qdisc", "show", out="qdisc fq_codel")
    await qos.verify_tc_config("br-lan", 10)
    qos.cmd.on("tc", "qdisc", "show", out="qdisc htb 1: root")
    qos.cmd.on("tc", "class", "show", rc=1)
    await qos.verify_tc_config("br-lan", 10)
    qos.cmd.on("tc", "class", "show", out="class htb 1:20 rate 5Mbit")
    await qos.verify_tc_config("br-lan", 10)
    qos.cmd.on("tc", "qdisc", "show", exc=RuntimeError("x"))
    await qos.verify_tc_config("br-lan", 10)
    assert len(qos.cmd.find("tc", "class", "show")) == 2


async def test_update_bandwidth_limit(qos):
    qos.remove_zone_class = AsyncMock()
    qos.remove_tc_rules = AsyncMock()
    qos._configure_flat_qos = AsyncMock()
    qos._configure_vlan_qos = AsyncMock()
    zone = make_zone("iot", bandwidth_limit_mbps=None)
    await qos.update_bandwidth_limit(zone, 10, flat_mode=True)
    qos.remove_zone_class.assert_awaited_once_with(zone, strict=True)
    await qos.update_bandwidth_limit(zone, 10, flat_mode=False)
    qos.remove_tc_rules.assert_awaited_once_with("br-iot", strict=True)
    zone.bandwidth_limit_mbps = 20
    await qos.update_bandwidth_limit(zone, 10, flat_mode=True)
    await qos.update_bandwidth_limit(zone, 10, flat_mode=False)
    await qos.update_bandwidth_limit(zone, 20)
    assert qos._configure_flat_qos.await_count == 1
    assert qos._configure_vlan_qos.await_count == 1
    qos._configure_vlan_qos.side_effect = RuntimeError("tc")
    with pytest.raises(NetworkError, match="Bandwidth"):
        await qos.update_bandwidth_limit(zone, 5)
