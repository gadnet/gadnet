from __future__ import annotations

import struct
from pathlib import Path
from typing import Any

import pytest

from api.network.ports import bridge_fdb, checks, loop_guard

_ENTRY = struct.Struct("<6sBBIBBH")


def _write(path: Path, value: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(value + "\n", encoding="utf-8")


class Sysfs:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.net = root / "class" / "net"

    def bridge(self, name: str, ports: dict[str, int], *, wireless=()) -> None:
        (self.net / name / "bridge").mkdir(parents=True, exist_ok=True)
        _write(self.net / name / "bridge" / "stp_state", "0")
        for port, number in ports.items():
            _write(self.net / name / "brif" / port / "port_no", hex(number))
            _write(self.net / name / "brif" / port / "state", "3")
            _write(self.net / port / "carrier", "1")
            if port in wireless:
                (self.net / port / "wireless").mkdir(parents=True, exist_ok=True)
        self.fdb(name, {})

    def fdb(self, bridge: str, entries: dict[str, str]) -> None:
        numbers = {
            p.name: int((p / "port_no").read_text().strip(), 0)
            for p in (self.net / bridge / "brif").iterdir()
        }
        raw = b"".join(
            _ENTRY.pack(
                bytes.fromhex(mac.replace(":", "")),
                numbers[port] & 0xFF,
                0,
                0,
                numbers[port] >> 8,
                0,
                0,
            )
            for mac, port in entries.items()
        )
        (self.net / bridge / "brforward").write_bytes(raw)

    def state(self, bridge: str, port: str) -> str:
        return (self.net / bridge / "brif" / port / "state").read_text().strip()


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    fs = Sysfs(tmp_path)
    settings: dict[str, str] = {}
    calls: list[tuple[str, str]] = []
    sent: list[tuple[str, str]] = []
    audits: list[tuple[str, dict[str, Any]]] = []
    now = [1000.0]

    def system_value(key: str, default: Any = None) -> Any:
        return settings.get(key, default)

    async def set_state(port: str, state: str) -> tuple[int, str]:
        calls.append((port, state))
        for brif in fs.net.glob(f"*/brif/{port}/state"):
            brif.write_text(state + "\n")
        return 0, ""

    async def notify(event_key: str, title: str, body: str) -> None:
        sent.append((title, body))

    async def audit(event: str, details: dict[str, Any]) -> None:
        audits.append((event, details))

    monkeypatch.setattr(loop_guard, "_get_system_value", system_value)
    monkeypatch.setattr(loop_guard, "_set_state", set_state)
    monkeypatch.setattr(loop_guard, "_notify", notify)
    monkeypatch.setattr(loop_guard, "_audit", audit)
    admin: set[str] = set()

    async def admin_ports() -> set[str]:
        return set(admin)

    monkeypatch.setattr(loop_guard, "_admin_ports", admin_ports)
    guard = loop_guard.LoopGuard(sysfs_root=str(tmp_path), clock=lambda: now[0])
    return {
        "fs": fs,
        "settings": settings,
        "calls": calls,
        "sent": sent,
        "audits": audits,
        "now": now,
        "guard": guard,
        "admin": admin,
    }


MAC = "aa:bb:cc:00:00:01"
MAC2 = "aa:bb:cc:00:00:02"


async def _flap(
    env: dict[str, Any],
    bridge: str,
    a: str,
    b: str,
    times: int,
    macs: tuple[str, ...] = (MAC, MAC2),
    extra: dict[str, str] | None = None,
) -> None:
    for i in range(times + 1):
        port = a if i % 2 == 0 else b
        env["fs"].fdb(bridge, {**dict.fromkeys(macs, port), **(extra or {})})
        await env["guard"].tick()
        env["now"][0] += 2


@pytest.mark.asyncio
async def test_flapping_mac_blocks_the_last_added_port(env) -> None:
    env["fs"].bridge("br-lan", {"eth1": 1, "eth2": 2})
    await _flap(env, "br-lan", "eth1", "eth2", 3)
    assert env["calls"] == [("eth2", loop_guard.BR_STATE_BLOCKING)]
    assert env["fs"].state("br-lan", "eth2") == "4"
    assert [a[0] for a in env["audits"]] == ["network_loop_blocked"]
    assert len(env["sent"]) == 1 and "eth2" in env["sent"][0][0]
    await _flap(env, "br-lan", "eth1", "eth2", 3)
    assert len(env["calls"]) == 1


@pytest.mark.asyncio
async def test_observation_distinguishes_kernel_state_and_guard_ownership(env) -> None:
    fs = env["fs"]
    fs.bridge("br-lan", {"eth1": 1, "eth2": 2, "wlan0": 3}, wireless=("wlan0",))
    fs.bridge("br-guest", {"eth3": 3})
    guard = env["guard"]
    await _flap(env, "br-lan", "eth1", "eth2", 3)
    _write(fs.net / "br-lan/brif/wlan0/state", "4")
    (fs.net / "br-lan/brif/eth1/state").unlink()
    _write(fs.net / "br-guest/brif/eth3/state", "4")
    _write(fs.net / "br-guest/bridge/stp_state", "1")
    current = await guard.observe("br-lan")
    assert current["bridges"] == [
        {
            "bridge": "br-lan",
            "stp": "off",
            "wired_ports": 2,
            "unavailable_port_states": 1,
            "blocking_ports": [
                {"port": "eth2", "tracked_by_guard": True, "release_pending": False}
            ],
            "unconfirmed_guard_blocks": [],
        }
    ]
    assert MAC not in repr(current)
    aggregate = await guard.observe()
    guest = aggregate["bridges"][0]
    assert guest["stp"] == "kernel"
    assert guest["blocking_ports"] == [
        {"port": "eth3", "tracked_by_guard": False, "release_pending": False}
    ]
    assert (await guard.observe("missing"))["bridges"] == []
    _write(fs.net / "br-lan/brif/eth2/state", "3")
    moved = (await guard.observe("br-lan"))["bridges"][0]
    assert moved["blocking_ports"] == []
    assert moved["unconfirmed_guard_blocks"] == ["eth2"]
    assert len(env["calls"]) == 1


@pytest.mark.asyncio
async def test_observation_treats_unreadable_sysfs_as_unavailable(tmp_path) -> None:
    guard = loop_guard.LoopGuard(sysfs_root=str(tmp_path))
    with pytest.raises(OSError):
        await guard.observe()


@pytest.mark.asyncio
async def test_a_device_moved_once_is_not_a_loop(env) -> None:
    env["fs"].bridge("br-lan", {"eth1": 1, "eth2": 2})
    await _flap(env, "br-lan", "eth1", "eth2", 1)
    assert env["calls"] == [] and env["sent"] == []


@pytest.mark.asyncio
async def test_moves_spread_beyond_the_window_are_not_a_loop(env) -> None:
    env["settings"]["LOOP_GUARD_WINDOW_SECONDS"] = "5"
    env["fs"].bridge("br-lan", {"eth1": 1, "eth2": 2})
    for i in range(6):
        env["fs"].fdb(
            "br-lan", dict.fromkeys((MAC, MAC2), "eth1" if i % 2 == 0 else "eth2")
        )
        await env["guard"].tick()
        env["now"][0] += 10
    assert env["calls"] == []


@pytest.mark.asyncio
async def test_wifi_radios_are_left_out(env) -> None:
    env["fs"].bridge("br-lan", {"wlan0": 1, "wlan1": 2}, wireless=("wlan0", "wlan1"))
    await _flap(env, "br-lan", "wlan0", "wlan1", 6)
    assert env["calls"] == [] and env["sent"] == []


@pytest.mark.asyncio
async def test_alert_mode_tells_once_and_blocks_nothing(env) -> None:
    env["settings"]["LOOP_GUARD_MODE"] = "alert"
    env["fs"].bridge("br-lan", {"eth1": 1, "eth2": 2})
    await _flap(env, "br-lan", "eth1", "eth2", 8)
    assert env["calls"] == []
    assert len(env["sent"]) == 1 and env["sent"][0][0] == "Network loop detected"


@pytest.mark.asyncio
async def test_block_is_lifted_after_the_hold_and_doubled_on_repeat(env) -> None:
    env["settings"]["LOOP_GUARD_HOLD_SECONDS"] = "60"
    env["fs"].bridge("br-lan", {"eth1": 1, "eth2": 2})
    await _flap(env, "br-lan", "eth1", "eth2", 3)
    first = env["guard"].blocked[("br-lan", "eth2")]
    env["now"][0] = first
    await env["guard"].tick()
    assert env["calls"][-1] == ("eth2", loop_guard.BR_STATE_FORWARDING)
    assert env["guard"].blocked == {}
    blocked_at = env["now"][0]
    await _flap(env, "br-lan", "eth1", "eth2", 3)
    until = env["guard"].blocked[("br-lan", "eth2")]
    assert until - blocked_at >= 120


@pytest.mark.asyncio
async def test_a_replugged_port_is_released_without_a_command(env) -> None:
    env["fs"].bridge("br-lan", {"eth1": 1, "eth2": 2})
    await _flap(env, "br-lan", "eth1", "eth2", 3)
    _write(env["fs"].net / "br-lan" / "brif" / "eth2" / "state", "3")
    env["now"][0] = env["guard"].blocked[("br-lan", "eth2")]
    await env["guard"].tick()
    assert env["calls"] == [("eth2", loop_guard.BR_STATE_BLOCKING)]
    assert env["guard"].blocked == {}


@pytest.mark.asyncio
async def test_switching_the_guard_off_lifts_its_blocks(env) -> None:
    env["fs"].bridge("br-lan", {"eth1": 1, "eth2": 2})
    await _flap(env, "br-lan", "eth1", "eth2", 3)
    env["settings"]["LOOP_GUARD_MODE"] = "off"
    await env["guard"].tick()
    assert env["calls"][-1] == ("eth2", loop_guard.BR_STATE_FORWARDING)
    assert env["fs"].state("br-lan", "eth2") == "3"


@pytest.mark.asyncio
async def test_failed_release_is_retried_even_if_guard_is_enabled_again(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    env["fs"].bridge("br-lan", {"eth1": 1, "eth2": 2})
    await _flap(env, "br-lan", "eth1", "eth2", 3)
    key = ("br-lan", "eth2")
    set_state = loop_guard._set_state

    async def fail_release(port: str, state: str) -> tuple[int, str]:
        assert (port, state) == ("eth2", loop_guard.BR_STATE_FORWARDING)
        return 1, "temporary failure"

    monkeypatch.setattr(loop_guard, "_set_state", fail_release)
    env["settings"]["LOOP_GUARD_MODE"] = "off"
    await env["guard"].tick()
    assert key in env["guard"].blocked

    monkeypatch.setattr(loop_guard, "_set_state", set_state)
    env["settings"]["LOOP_GUARD_MODE"] = "block"
    await env["guard"].tick()
    assert key not in env["guard"].blocked
    assert env["fs"].state(*key) == loop_guard.BR_STATE_FORWARDING
    assert [
        (details["ok"], details["reason"])
        for event, details in env["audits"]
        if event == "network_loop_released"
    ] == [(False, "guard switched off"), (True, "guard switched off")]


@pytest.mark.asyncio
async def test_unreadable_port_state_defers_release(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    env["fs"].bridge("br-lan", {"eth1": 1, "eth2": 2})
    await _flap(env, "br-lan", "eth1", "eth2", 3)
    key = ("br-lan", "eth2")
    env["now"][0] = env["guard"].blocked[key]

    with monkeypatch.context() as patch:
        patch.setattr(loop_guard, "port_state", lambda *_args: None)
        await env["guard"].tick()
    assert key in env["guard"].blocked
    assert env["calls"] == [("eth2", loop_guard.BR_STATE_BLOCKING)]

    await env["guard"].tick()
    assert key not in env["guard"].blocked
    assert env["fs"].state(*key) == loop_guard.BR_STATE_FORWARDING


@pytest.mark.asyncio
async def test_zone_bridge_loop_blocks_the_access_port_not_the_trunk_vlan(env) -> None:
    env["fs"].bridge("br-trusted", {"pa1b2c3.20": 5, "eth3": 2})
    await _flap(env, "br-trusted", "pa1b2c3.20", "eth3", 3)
    assert env["calls"] == [("eth3", loop_guard.BR_STATE_BLOCKING)]


def test_learned_ports_reads_the_binary_table(env) -> None:
    env["fs"].bridge("br-lan", {"eth1": 1, "eth2": 300})
    env["fs"].fdb("br-lan", {MAC: "eth2", "aa:bb:cc:00:00:02": "eth1"})
    root = str(env["fs"].root)
    assert bridge_fdb.learned_ports("br-lan", root) == {
        MAC: "eth2",
        "aa:bb:cc:00:00:02": "eth1",
    }
    assert bridge_fdb.port_of_mac("br-lan", MAC.upper(), root) == "eth2"
    assert bridge_fdb.learned_ports("br-none", root) is None


def test_checks_flag_a_blocked_port_and_loop_risk_on_zone_bridges(env) -> None:
    fs = env["fs"]
    fs.bridge("br-lan", {"eth1": 1})
    fs.bridge("br-iot", {"eth2": 1, "eth3": 2})
    _write(fs.net / "br-iot" / "brif" / "eth3" / "state", "4")
    found = {
        (c["id"], c["severity"]): c["params"]
        for c in checks.run_checks(
            {"bridge": "br-lan", "wan": None, "ports": []},
            sysfs_root=str(fs.root),
            proc_root=str(fs.root),
        )
    }
    assert found[("loop_blocked", "critical")] == {"port": "eth3", "bridge": "br-iot"}
    assert found[("loop_risk", "info")] == {"count": 2, "bridge": "br-iot"}


def test_loop_risk_ignores_ports_without_a_cable(env) -> None:
    fs = env["fs"]
    fs.bridge("br-lan", {"eth1": 1, "eth2": 2})
    _write(fs.net / "eth2" / "carrier", "0")
    ids = {
        c["id"]
        for c in checks.run_checks(
            {"bridge": "br-lan", "wan": None, "ports": []},
            sysfs_root=str(fs.root),
            proc_root=str(fs.root),
        )
    }
    assert "loop_risk" not in ids


@pytest.mark.asyncio
async def test_a_block_the_kernel_lifted_is_applied_again(env) -> None:
    env["fs"].bridge("br-lan", {"eth1": 1, "eth2": 2})
    await _flap(env, "br-lan", "eth1", "eth2", 3)
    _write(env["fs"].net / "br-lan" / "brif" / "eth2" / "state", "3")
    await env["guard"].tick()
    assert env["calls"][-1] == ("eth2", loop_guard.BR_STATE_BLOCKING)
    assert env["fs"].state("br-lan", "eth2") == "4"
    assert env["guard"].reasserts == 1
    _write(env["fs"].net / "br-lan" / "brif" / "eth2" / "state", "0")
    await env["guard"].tick()
    assert env["guard"].reasserts == 1


@pytest.mark.asyncio
async def test_stop_lifts_the_guards_blocks(env) -> None:
    env["fs"].bridge("br-lan", {"eth1": 1, "eth2": 2})
    await _flap(env, "br-lan", "eth1", "eth2", 3)
    await env["guard"].stop()
    assert env["fs"].state("br-lan", "eth2") == "3"
    assert env["guard"].blocked == {}


@pytest.mark.asyncio
async def test_first_pass_lifts_a_block_left_by_a_previous_process(env) -> None:
    fs = env["fs"]
    fs.bridge("br-lan", {"eth1": 1, "eth2": 2})
    fs.bridge("br-stp", {"eth3": 1})
    _write(fs.net / "br-lan" / "brif" / "eth2" / "state", "4")
    _write(fs.net / "br-stp" / "bridge" / "stp_state", "1")
    _write(fs.net / "br-stp" / "brif" / "eth3" / "state", "4")
    await env["guard"].tick()
    assert env["calls"] == [("eth2", loop_guard.BR_STATE_FORWARDING)]
    assert fs.state("br-stp", "eth3") == "4"
    await env["guard"].tick()
    assert len(env["calls"]) == 1


@pytest.mark.asyncio
async def test_failed_startup_unblock_is_retried(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    key = ("br-lan", "eth2")
    fs = env["fs"]
    fs.bridge("br-lan", {"eth1": 1, "eth2": 2})
    _write(fs.net / "br-lan" / "brif" / "eth2" / "state", "4")

    async def fail_release(port: str, state: str) -> tuple[int, str]:
        assert (port, state) == ("eth2", loop_guard.BR_STATE_FORWARDING)
        return 1, "temporary failure"

    with monkeypatch.context() as patch:
        patch.setattr(loop_guard, "_set_state", fail_release)
        await env["guard"].tick()
    assert fs.state(*key) == loop_guard.BR_STATE_BLOCKING

    await env["guard"].tick()
    assert fs.state(*key) == loop_guard.BR_STATE_FORWARDING


@pytest.mark.asyncio
async def test_one_roaming_mac_between_two_wired_aps_is_not_a_loop(env) -> None:
    env["fs"].bridge("br-lan", {"eth1": 1, "eth2": 2})
    await _flap(env, "br-lan", "eth1", "eth2", 6, macs=(MAC,))
    assert env["calls"] == [] and env["sent"] == []


@pytest.mark.asyncio
async def test_min_macs_counts_per_port_pair(env) -> None:
    env["fs"].bridge("br-lan", {"eth1": 1, "eth2": 2, "eth3": 3, "eth4": 4})
    for i in range(7):
        even = i % 2 == 0
        env["fs"].fdb(
            "br-lan",
            {MAC: "eth1" if even else "eth2", MAC2: "eth3" if even else "eth4"},
        )
        await env["guard"].tick()
        env["now"][0] += 2
    assert env["calls"] == []


@pytest.mark.asyncio
async def test_router_own_address_learnt_on_a_wired_port_confirms_a_loop(
    env,
) -> None:
    fs = env["fs"]
    fs.bridge("br-lan", {"eth1": 1, "eth2": 2})
    _write(fs.net / "br-lan" / "address", "02:00:00:00:00:fe")
    await _flap(
        env,
        "br-lan",
        "eth1",
        "eth2",
        3,
        macs=(MAC,),
        extra={"02:00:00:00:00:fe": "eth1"},
    )
    assert env["calls"] == [("eth2", loop_guard.BR_STATE_BLOCKING)]


@pytest.mark.asyncio
async def test_the_admins_port_is_never_the_one_blocked(env) -> None:
    env["fs"].bridge("br-lan", {"eth1": 1, "eth2": 2})
    env["admin"].add("eth2")
    await _flap(env, "br-lan", "eth1", "eth2", 3)
    assert env["calls"] == [("eth1", loop_guard.BR_STATE_BLOCKING)]


@pytest.mark.asyncio
async def test_the_admin_behind_a_trunk_vlan_protects_its_physical_port(env) -> None:
    fs = env["fs"]
    fs.bridge("br-trusted", {"pa1b2c3.20": 5, "eth3": 2})
    (fs.net / "pa1b2c3.20" / "lower_eth0").mkdir(parents=True)
    env["admin"].add("eth3")
    await _flap(env, "br-trusted", "pa1b2c3.20", "eth3", 3)
    assert env["calls"] == [("pa1b2c3.20", loop_guard.BR_STATE_BLOCKING)]


@pytest.mark.asyncio
async def test_both_ends_the_admins_only_alerts(env) -> None:
    env["fs"].bridge("br-lan", {"eth1": 1, "eth2": 2})
    env["admin"].update({"eth1", "eth2"})
    await _flap(env, "br-lan", "eth1", "eth2", 3)
    assert env["calls"] == []
    assert [t for t, _b in env["sent"]] == ["Network loop detected"]


@pytest.mark.asyncio
async def test_admin_ports_reads_the_admin_range_from_arp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from api.network.ports import service

    arp = tmp_path / "arp"
    arp.write_text(
        "IP address HW type Flags HW address Mask Device\n"
        "192.168.1.5 0x1 0x2 aa:bb:cc:00:00:05 * br-lan\n"
        "192.168.1.150 0x1 0x2 aa:bb:cc:00:00:06 * br-lan\n",
        encoding="utf-8",
    )
    conf = {
        "FLAT_ADMIN_IP_START": "192.168.1.2",
        "FLAT_ADMIN_IP_END": "192.168.1.10",
    }
    monkeypatch.setattr(
        "api.onboarding.hosting._get_system_value",
        lambda key, default=None: conf.get(key, default),
    )
    monkeypatch.setattr(
        loop_guard, "_get_system_value", lambda key, default=None: default
    )
    asked: list[str] = []

    async def port_name(ip: str | None) -> str | None:
        asked.append(str(ip))
        return "eth1"

    monkeypatch.setattr(service, "admin_port_name", port_name)
    assert await loop_guard._admin_ports(str(arp)) == {"eth1"}
    assert asked == ["192.168.1.5"]
    assert await loop_guard._admin_ports(str(tmp_path / "none")) == set()
