from __future__ import annotations

import asyncio
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from api.network.ports import link_settings, service, store, watcher
from api.network.ports.inventory import Port

REPO = Path(__file__).resolve().parents[4]


def test_round_trip_and_garbage() -> None:
    raw = "AA:AA:AA:AA:AA:01=mtu:9000 aa:aa:aa:aa:aa:02=link:100-full,mtu:1492 bad=mtu:1 aa:aa:aa:aa:aa:03=mtu:99999"
    parsed = link_settings.parse_all(raw)
    assert set(parsed) == {"aa:aa:aa:aa:aa:01", "aa:aa:aa:aa:aa:02"}
    assert parsed["aa:aa:aa:aa:aa:02"].to_dict() == {"mtu": 1492, "link": "100-full"}
    assert link_settings.parse_all(link_settings.format_all(parsed)) == parsed


def test_validation_bounds() -> None:
    with pytest.raises(ValueError):
        link_settings.validate(575, "auto")
    with pytest.raises(ValueError):
        link_settings.validate(None, "1000-half")
    assert link_settings.validate(576, "auto").mtu == 576


def test_gigabit_keeps_autonegotiation() -> None:
    assert link_settings.LinkSettings(link="1000-full").ethtool_args() == [
        "autoneg",
        "on",
        "speed",
        "1000",
        "duplex",
        "full",
    ]
    assert link_settings.LinkSettings(link="100-full").ethtool_args()[:2] == [
        "autoneg",
        "off",
    ]


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    state: dict[str, Any] = {
        "conf": "",
        "labels": {},
        "ip": [],
        "ethtool": [],
        "admin_port": None,
    }
    port = Port(name="eth1", mac="aa:aa:aa:aa:aa:02", bus="usb", carrier=True, mtu=1500)

    async def snapshot() -> Any:
        return [port], {"WAN_IFACE": "eth0"}, {}

    monkeypatch.setattr(service, "snapshot", snapshot)
    monkeypatch.setattr(service, "port_of_client", lambda *a, **k: state["admin_port"])
    monkeypatch.setattr(service, "bridge_name", lambda: "br-lan")
    monkeypatch.setattr(store, "read_conf", lambda key: state["conf"])

    async def write_conf(key: str, value: str) -> None:
        assert key == store.LINK_KEY
        state["conf"] = value

    async def load_labels() -> dict[str, Any]:
        return dict(state["labels"])

    async def save_labels(labels: dict[str, Any]) -> None:
        state["labels"] = labels

    monkeypatch.setattr(store, "write_conf", write_conf)
    monkeypatch.setattr(store, "load_labels", load_labels)
    monkeypatch.setattr(store, "save_labels", save_labels)

    async def ip(*args: str) -> tuple[int, str]:
        state["ip"].append(args)
        return 0, ""

    async def ethtool(*args: str) -> tuple[int, str]:
        state["ethtool"].append(args)
        return 0, ""

    monkeypatch.setattr(service, "_ip", ip)
    monkeypatch.setattr(service, "_ethtool", ethtool)
    return state


@pytest.mark.asyncio
async def test_name_only_touches_no_hardware(env: dict[str, Any]) -> None:
    await service.update_settings(
        "aa:aa:aa:aa:aa:02", name="  Office   switch ", description=""
    )
    assert env["labels"] == {"aa:aa:aa:aa:aa:02": {"name": "Office switch"}}
    assert env["ip"] == [] and env["ethtool"] == [] and env["conf"] == ""


@pytest.mark.asyncio
async def test_mtu_and_link_are_applied_and_kept(env: dict[str, Any]) -> None:
    await service.update_settings("aa:aa:aa:aa:aa:02", mtu=1492, link="100-full")
    assert env["ethtool"] == [
        ("-s", "eth1", "autoneg", "off", "speed", "100", "duplex", "full")
    ]
    assert env["ip"] == [("link", "set", "eth1", "mtu", "1492")]
    assert env["conf"] == "aa:aa:aa:aa:aa:02=mtu:1492,link:100-full"


@pytest.mark.asyncio
async def test_clearing_returns_to_default(env: dict[str, Any]) -> None:
    env["conf"] = "aa:aa:aa:aa:aa:02=mtu:9000"
    await service.update_settings("aa:aa:aa:aa:aa:02", clear_mtu=True)
    assert env["ip"] == [("link", "set", "eth1", "mtu", "1500")]
    assert env["conf"] == ""


@pytest.mark.asyncio
async def test_clear_mtu_restores_live_drift_without_saved_override(env, monkeypatch):
    port = Port(name="eth1", mac="aa:aa:aa:aa:aa:02", bus="usb", mtu=9000)

    async def snapshot():
        return [port], {"WAN_IFACE": "eth0"}, {}

    monkeypatch.setattr(service, "snapshot", snapshot)
    await service.update_settings(port.mac, clear_mtu=True)
    assert env["ip"] == [("link", "set", "eth1", "mtu", "1500")]


@pytest.mark.asyncio
async def test_link_mode_on_the_admins_own_port_is_refused(env: dict[str, Any]) -> None:
    env["admin_port"] = "eth1"
    with pytest.raises(service.PortRoleError) as err:
        await service.update_settings(
            "aa:aa:aa:aa:aa:02", link="100-full", client_ip="192.0.2.5"
        )
    assert err.value.code == "ports.error.admin_port_link"
    assert env["ethtool"] == []
    with pytest.raises(service.PortRoleError) as err:
        await service.update_settings(
            "aa:aa:aa:aa:aa:02", mtu=1400, client_ip="192.0.2.5"
        )
    assert err.value.code == "ports.error.admin_port_link"
    assert env["ip"] == []
    await service.update_settings(
        "aa:aa:aa:aa:aa:02", name="Desk", client_ip="192.0.2.5"
    )
    await service.update_settings("aa:aa:aa:aa:aa:02", mtu=1500, client_ip="192.0.2.5")
    assert env["ip"] in ([], [("link", "set", "eth1", "mtu", "1500")])


@pytest.mark.asyncio
async def test_bridge_member_mtu_floor_is_1280(env: dict[str, Any]) -> None:
    with pytest.raises(service.PortRoleError) as err:
        await service.update_settings("aa:aa:aa:aa:aa:02", mtu=1000)
    assert err.value.code == "ports.error.mtu_too_small_for_lan"
    assert env["ip"] == [] and env["conf"] == ""
    await service.update_settings("aa:aa:aa:aa:aa:02", mtu=1280)
    assert env["conf"] == "aa:aa:aa:aa:aa:02=mtu:1280"


@pytest.mark.asyncio
async def test_uplink_may_keep_a_small_mtu(env, monkeypatch) -> None:
    port = Port(name="eth0", mac="aa:aa:aa:aa:aa:01", bus="builtin", mtu=1500)

    async def snapshot():
        return [port], {"WAN_IFACE": "eth0"}, {}

    monkeypatch.setattr(service, "snapshot", snapshot)
    await service.update_settings(port.mac, mtu=576)
    assert env["ip"] == [("link", "set", "eth0", "mtu", "576")]


@pytest.mark.asyncio
@pytest.mark.parametrize("mtu", [1279, 1280])
async def test_ipv6_uplink_mtu_floor(env, monkeypatch, mtu):
    port = Port(name="eth0", mac="aa:aa:aa:aa:aa:01", bus="builtin", mtu=1500)

    async def snapshot():
        return [port], {"WAN_IFACE": "eth0"}, {}

    monkeypatch.setattr(service, "snapshot", snapshot)
    monkeypatch.setattr(service.wan_config, "ipv6_enabled", lambda: True)
    if mtu < 1280:
        with pytest.raises(service.PortRoleError, match="at least 1280"):
            await service.update_settings(port.mac, mtu=mtu)
        assert env["ip"] == [] and env["conf"] == ""
    else:
        await service.update_settings(port.mac, mtu=mtu)
        assert env["ip"] == [("link", "set", "eth0", "mtu", "1280")]


@pytest.mark.asyncio
async def test_label_limits(env: dict[str, Any]) -> None:
    with pytest.raises(service.PortRoleError):
        await service.update_settings("aa:aa:aa:aa:aa:02", name="x" * 33)


@pytest.mark.asyncio
async def test_invalid_link_does_not_save_labels(env: dict[str, Any]) -> None:
    with pytest.raises(service.PortRoleError):
        await service.update_settings(
            "aa:aa:aa:aa:aa:02", name="Changed", link="invalid"
        )
    assert env["labels"] == {} and env["ip"] == []


@pytest.mark.asyncio
async def test_mtu_failure_rolls_back_link_and_keeps_saved_values(env, monkeypatch):
    async def refuse_mtu(*args):
        return 1, "driver refused MTU"

    monkeypatch.setattr(service, "_ip", refuse_mtu)
    with pytest.raises(service.PortRoleError) as err:
        await service.update_settings(
            "aa:aa:aa:aa:aa:02", name="Changed", mtu=9000, link="100-full"
        )
    assert err.value.code == "ports.error.mtu_refused"
    assert env["ethtool"][-1] == ("-s", "eth1", "autoneg", "on")
    assert env["conf"] == "" and env["labels"] == {}


@pytest.mark.asyncio
async def test_disk_failure_undoes_hardware(env, monkeypatch):
    async def refuse_write(key, value):
        raise OSError("read-only filesystem")

    monkeypatch.setattr(store, "write_conf", refuse_write)
    with pytest.raises(service.PortRoleError):
        await service.update_settings("aa:aa:aa:aa:aa:02", mtu=9000, link="100-full")
    assert env["ip"][-1] == ("link", "set", "eth1", "mtu", "1500")
    assert env["ethtool"][-1] == ("-s", "eth1", "autoneg", "on")
    assert env["conf"] == ""


@pytest.mark.asyncio
async def test_mtu_restore_failure_still_restores_link_and_saved_settings(
    env, monkeypatch
):
    previous = "aa:aa:aa:aa:aa:02=mtu:1500"
    env["conf"] = previous
    apply_mtu = service._ip

    async def ip(*args):
        if args[-1] == "1500":
            raise TimeoutError("MTU recovery timed out")
        return await apply_mtu(*args)

    async def save_labels(labels):
        assert env["conf"] != previous
        raise OSError("cannot write labels")

    monkeypatch.setattr(service, "_ip", ip)
    monkeypatch.setattr(store, "save_labels", save_labels)

    with pytest.raises(service.PortRoleError, match=r"rollback failed.*MTU recovery"):
        await service.update_settings(
            "aa:aa:aa:aa:aa:02", name="Office", mtu=9000, link="100-full"
        )

    assert env["ethtool"][-1] == ("-s", "eth1", "autoneg", "on")
    assert env["conf"] == previous


@pytest.mark.asyncio
async def test_cancelled_link_update_keeps_lock_until_settings_are_saved(
    env, monkeypatch
):
    applying = asyncio.Event()
    finish = asyncio.Event()
    apply_mtu = service._ip

    async def ip(*args):
        applying.set()
        await finish.wait()
        return await apply_mtu(*args)

    monkeypatch.setattr(service, "_ip", ip)
    change = asyncio.create_task(
        service.update_settings("aa:aa:aa:aa:aa:02", mtu=1492, link="100-full")
    )
    try:
        await asyncio.wait_for(applying.wait(), timeout=2)
        for _ in range(2):
            change.cancel()
            await asyncio.sleep(0)
            assert service._mutation_lock.locked()
            assert not change.done()
        finish.set()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(change, timeout=2)
    finally:
        finish.set()
        await asyncio.gather(change, return_exceptions=True)

    assert env["ip"][-1] == ("link", "set", "eth1", "mtu", "1492")
    assert env["conf"] == "aa:aa:aa:aa:aa:02=mtu:1492,link:100-full"
    assert not service._mutation_lock.locked()


@pytest.mark.asyncio
async def test_replug_same_name_uses_new_ifindex(env, monkeypatch):
    monkeypatch.setattr(watcher, "_link_generations", {})
    env["conf"] = "aa:aa:aa:aa:aa:02=mtu:1492,link:100-full"
    port = Port(name="eth1", mac="aa:aa:aa:aa:aa:02", bus="usb", mtu=1492, ifindex=10)
    await watcher.restore_link_settings([port])
    await watcher.restore_link_settings([port])
    assert len(env["ethtool"]) == 1
    port.ifindex = 11
    await watcher.restore_link_settings([port])
    assert len(env["ethtool"]) == 2


@pytest.mark.asyncio
async def test_refused_setting_is_not_retried_every_pass(env, monkeypatch):
    monkeypatch.setattr(watcher, "_link_generations", {})
    monkeypatch.setattr(watcher, "_link_failures", {})
    env["conf"] = "aa:aa:aa:aa:aa:02=link:100-full"
    calls = []

    async def flaky(*args):
        calls.append(args)
        return (1, "not ready") if len(calls) == 1 else (0, "")

    monkeypatch.setattr(service, "_ethtool", flaky)
    port = Port(name="eth1", mac="aa:aa:aa:aa:aa:02", bus="usb", ifindex=10)
    await watcher.restore_link_settings([port])
    await watcher.restore_link_settings([port])
    assert len(calls) == 1
    port.ifindex = 11
    await watcher.restore_link_settings([port])
    await watcher.restore_link_settings([port])
    assert len(calls) == 2


@pytest.mark.asyncio
async def test_refused_setting_is_retried_after_the_interval(env, monkeypatch):
    monkeypatch.setattr(watcher, "_link_generations", {})
    monkeypatch.setattr(watcher, "_link_failures", {})
    env["conf"] = "aa:aa:aa:aa:aa:02=link:100-full"
    clock = [1000]
    monkeypatch.setattr(store, "now", lambda: clock[0])

    async def refuse(*args):
        env["ethtool"].append(args)
        return 1, "no"

    monkeypatch.setattr(service, "_ethtool", refuse)
    port = Port(name="eth1", mac="aa:aa:aa:aa:aa:02", bus="usb", ifindex=10)
    await watcher.restore_link_settings([port])
    clock[0] += watcher.LINK_RETRY_SECONDS - 1
    await watcher.restore_link_settings([port])
    assert len(env["ethtool"]) == 1
    clock[0] += 1
    await watcher.restore_link_settings([port])
    assert len(env["ethtool"]) == 2


@pytest.mark.asyncio
async def test_one_refusing_port_does_not_stop_the_others(env, monkeypatch):
    monkeypatch.setattr(watcher, "_link_generations", {})
    monkeypatch.setattr(watcher, "_link_failures", {})
    env["conf"] = "aa:aa:aa:aa:aa:02=link:100-full aa:aa:aa:aa:aa:03=link:100-full"

    async def ethtool(*args):
        env["ethtool"].append(args)
        return (1, "refused") if args[1] == "eth1" else (0, "")

    monkeypatch.setattr(service, "_ethtool", ethtool)
    await watcher.restore_link_settings(
        [
            Port(name="eth1", mac="aa:aa:aa:aa:aa:02", bus="usb", ifindex=10),
            Port(name="eth2", mac="aa:aa:aa:aa:aa:03", bus="usb", ifindex=11),
        ]
    )
    assert [a[1] for a in env["ethtool"]] == ["eth1", "eth2"]
    assert "aa:aa:aa:aa:aa:03" in watcher._link_generations
    assert "aa:aa:aa:aa:aa:02" in watcher._link_failures


@pytest.mark.asyncio
async def test_mtu_only_setting_never_calls_ethtool(env, monkeypatch):
    monkeypatch.setattr(watcher, "_link_generations", {})
    monkeypatch.setattr(watcher, "_link_failures", {})
    env["conf"] = "aa:aa:aa:aa:aa:02=mtu:1492"
    port = Port(name="eth1", mac="aa:aa:aa:aa:aa:02", bus="usb", mtu=1500, ifindex=10)
    await watcher.restore_link_settings([port])
    assert env["ip"] == [("link", "set", "eth1", "mtu", "1492")]
    assert env["ethtool"] == []


def _sh() -> str | None:
    if os.name == "nt":
        return None
    return shutil.which("sh") or shutil.which("bash")


@pytest.mark.skipif(_sh() is None, reason="no POSIX shell")
def test_boot_path_fixture(tmp_path: Path) -> None:
    result = subprocess.run(  # noqa: S603
        [
            str(_sh()),
            "tests/shell/port_link_settings_fixtures.sh",
            "scripts/lib",
            str(tmp_path / "pls"),
        ],
        cwd=REPO,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "ALL PORT LINK FIXTURES PASS" in result.stdout


@pytest.mark.skipif(_sh() is None, reason="no POSIX shell")
@pytest.mark.parametrize(
    ("args", "message"),
    [
        (["-E", "eth0"], "not allowed"),
        (["-f", "eth0", "fw.bin"], "not allowed"),
        (["-s", "eth0;id"], "interface name refused"),
        (["--", "eth0"], "not allowed"),
    ],
)
def test_ethtool_wrapper_refuses(args: list[str], message: str) -> None:
    result = subprocess.run(  # noqa: S603
        [str(_sh()), "scripts/security/gadnet-priv.sh", "ethtool", *args],
        cwd=REPO,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode != 0
    assert message in result.stdout + result.stderr


@pytest.mark.skipif(_sh() is None, reason="no POSIX shell")
@pytest.mark.parametrize(
    "args",
    [
        ["link", "set", "dev", "eth0", "xdp", "obj", "/tmp/x.o"],
        ["link", "set", "dev", "eth0", "xdpgeneric", "obj", "/tmp/x.o"],
        ["link", "set", "dev", "eth0", "xdpdrv", "object", "/tmp/x.o"],
        ["link", "set", "dev", "eth0", "xdpoffload", "off"],
        ["route", "add", "10.0.0.0/8", "encap", "bpf", "in", "obj", "/tmp/x.o"],
        ["netns", "exec", "x", "sh"],
    ],
)
def test_ip_wrapper_refuses_bpf_loaders(args: list[str]) -> None:
    result = subprocess.run(  # noqa: S603
        [str(_sh()), "scripts/security/gadnet-priv.sh", "ip", *args],
        cwd=REPO,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode != 0
    assert "is not allowed" in result.stdout + result.stderr


@pytest.mark.skipif(_sh() is None, reason="no POSIX shell")
@pytest.mark.parametrize(
    "args",
    [
        ["link", "set", "dev", "eth1", "addrgenmode", "none"],
        ["link", "set", "dev", "eth1", "addrgenmode", "eui64"],
        ["-6", "addr", "flush", "dev", "eth1"],
        ["-6", "neigh", "show", "fe80::1"],
    ],
)
def test_ip_wrapper_accepts_the_port_shapes(args: list[str]) -> None:
    result = subprocess.run(  # noqa: S603
        [str(_sh()), "scripts/security/gadnet-priv.sh", "ip", *args],
        cwd=REPO,
        capture_output=True,
        text=True,
        timeout=30,
    )
    out = result.stdout + result.stderr
    assert "is not allowed" not in out and "control character" not in out
