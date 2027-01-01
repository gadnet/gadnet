from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from api.network.ports import service, store, wan_config
from api.network.ports.inventory import Port
from api.network.ports.wan_config import WanConfig, WanConfigError

REPO = Path(__file__).resolve().parents[4]


@pytest.mark.parametrize(
    ("cfg", "password"),
    [
        (WanConfig(mode="dhcp"), ""),
        (WanConfig(mode="dhcp", vlan_id=35, mac_clone="02:11:22:33:44:55"), ""),
        (
            WanConfig(
                mode="static",
                static_address="198.51.100.6/29",
                static_gateway="198.51.100.1",
                static_dns=["9.9.9.9"],
            ),
            "",
        ),
        (
            WanConfig(mode="pppoe", pppoe_user="user@isp.pl", vlan_id=35),
            "Zaq1@#$%^&*()",
        ),
    ],
)
def test_valid(cfg: WanConfig, password: str) -> None:
    wan_config.validate(cfg, password=password)


@pytest.mark.parametrize(
    ("cfg", "password"),
    [
        (WanConfig(mode="dhcp", vlan_id=4095), ""),
        (WanConfig(mode="dhcp", mac_clone="01:00:5e:00:00:01"), ""),
        (
            WanConfig(mode="static", static_address="198.51.100.0/29"),
            "",
        ),
        (
            WanConfig(
                mode="static",
                static_address="198.51.100.6/29",
                static_gateway="203.0.113.1",
            ),
            "",
        ),
        (WanConfig(mode="pppoe", pppoe_user="a b"), "x"),
        (WanConfig(mode="pppoe", pppoe_user="u"), 'a"b'),
        (WanConfig(mode="pppoe", pppoe_user="u"), "a\\b"),
        (WanConfig(mode="pppoe", pppoe_user="u", pppoe_mtu=1501), "x"),
        (WanConfig(mode="pppoe", pppoe_user="u", pppoe_mtu=1493), "x"),
        (WanConfig(mode="pppoe", pppoe_user="u", pppoe_mtu=1500), "x"),
    ],
)
def test_invalid(cfg: WanConfig, password: str) -> None:
    with pytest.raises(WanConfigError):
        wan_config.validate(cfg, password=password)


def test_request_lines_carry_only_the_active_mode() -> None:
    lines = wan_config.request_lines(
        WanConfig(mode="dhcp", vlan_id=35, static_address="198.51.100.7/29"),
        port_mac="aa:aa:aa:aa:aa:01",
        password="secret",
    )
    assert "WAN_VLAN_ID=35" in lines
    assert "WAN_STATIC_ADDRESS=" in lines
    assert "WAN_PPPOE_PASSWORD=" in lines
    assert "WAN_PORT_MAC=" in lines


@pytest.mark.parametrize("enabled", [False, True])
@pytest.mark.parametrize("mtu", [576, 1279, 1280, 1492])
def test_pppoe_ipv6_minimum_mtu(monkeypatch, enabled, mtu):
    monkeypatch.setattr(wan_config, "ipv6_enabled", lambda: enabled)
    cfg = WanConfig(mode="pppoe", pppoe_user="audit", pppoe_mtu=mtu)
    if enabled and mtu < 1280:
        with pytest.raises(WanConfigError, match="at least 1280"):
            wan_config.validate(cfg, password="test")
    else:
        wan_config.validate(cfg, password="test")


def test_pppoe_detection(tmp_path: Path) -> None:
    assert wan_config.pppoe_available(str(tmp_path)) is False
    (tmp_path / "usr" / "sbin").mkdir(parents=True)
    (tmp_path / "usr" / "sbin" / "pppd").write_text("", encoding="utf-8")
    (tmp_path / "usr" / "lib" / "pppd" / "2.5.3").mkdir(parents=True)
    (tmp_path / "usr" / "lib" / "pppd" / "2.5.3" / "pppoe.so").write_text(
        "", encoding="utf-8"
    )
    assert wan_config.pppoe_available(str(tmp_path)) is True


@pytest.fixture
def svc(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    state: dict[str, Any] = {"switch": [], "stored": "", "pppoe": True}
    wan = Port(name="eth0", mac="aa:aa:aa:aa:aa:01", bus="builtin", carrier=True)

    async def snapshot() -> Any:
        return [wan], {"WAN_IFACE": state.get("wan", "eth0")}, {}

    async def start(pins: Any, **kw: Any) -> dict[str, Any]:
        state["switch"].append((dict(pins), kw))
        return {"target_name": kw["target_name"], "finished": False}

    async def stored() -> str:
        return state["stored"]

    async def store_password(pw: str) -> None:
        state["stored"] = pw

    monkeypatch.setattr(service, "snapshot", snapshot)
    monkeypatch.setattr(service.wan_switch, "start", start)
    monkeypatch.setattr(service, "household_active", lambda: True)
    monkeypatch.setattr(wan_config, "stored_password", stored)
    monkeypatch.setattr(wan_config, "store_password", store_password)
    monkeypatch.setattr(wan_config, "pppoe_available", lambda root="/": state["pppoe"])
    return state


@pytest.mark.asyncio
async def test_pppoe_goes_through_the_helper_and_keeps_the_password(
    svc: dict[str, Any],
) -> None:
    cfg = WanConfig(mode="pppoe", pppoe_user="user@isp", vlan_id=35)
    await service.set_wan_config(cfg, pppoe_password="Secret1")
    pins, kw = svc["switch"][0]
    assert pins == {"aa:aa:aa:aa:aa:01": "wan"} and kw["auto_confirm"] is False
    assert "WAN_PPPOE_PASSWORD=Secret1" in kw["extra_lines"]
    assert svc["stored"] == "Secret1"
    await service.set_wan_config(WanConfig(mode="pppoe", pppoe_user="user@isp"))
    assert "WAN_PPPOE_PASSWORD=Secret1" in svc["switch"][1][1]["extra_lines"]


@pytest.mark.asyncio
async def test_pppoe_without_the_package_is_refused(svc: dict[str, Any]) -> None:
    svc["pppoe"] = False
    with pytest.raises(service.PortRoleError) as err:
        await service.set_wan_config(
            WanConfig(mode="pppoe", pppoe_user="u"), pppoe_password="p"
        )
    assert err.value.code == "ports.error.pppoe_missing"
    assert svc["switch"] == []


@pytest.mark.asyncio
async def test_no_wan_port(svc: dict[str, Any]) -> None:
    svc["wan"] = ""
    with pytest.raises(service.PortRoleError) as err:
        await service.set_wan_config(WanConfig(mode="dhcp"))
    assert err.value.code == "ports.error.no_wan"


def test_python_resolver_prefers_the_l3_device(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from api.core import config

    conf = tmp_path / "network-interfaces.conf"
    conf.write_text(
        "IFACE_DETECT_STATUS='ok'\nWAN_IFACE='eth0'\nWAN_L3_IFACE='ppp0'\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(config, "_get_system_value", lambda key, default=None, *a: "")
    got = config.resolve_wan_interface(
        interfaces_conf=str(conf), sysfs_root=str(tmp_path / "nosys"), use_cache=False
    )
    assert got == "ppp0"


def test_cloned_mac_keeps_the_port_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from api.core import config
    from api.network.ports import inventory

    net = tmp_path / "class" / "net" / "eth0"
    net.mkdir(parents=True)
    (net / "type").write_text("1\n", encoding="utf-8")
    (net / "address").write_text("02:11:22:33:44:55\n", encoding="utf-8")
    values = {"WAN_MAC_CLONE": "02:11:22:33:44:55", "WAN_PORT_MAC": "aa:aa:aa:aa:aa:01"}
    monkeypatch.setattr(
        config,
        "_get_system_value",
        lambda key, default=None, *a: values.get(key, default),
    )
    assert inventory.read_port("eth0", str(tmp_path)).mac == "aa:aa:aa:aa:aa:01"
    assert store.normalise_mac("AA-AA-AA-AA-AA-01") == "aa:aa:aa:aa:aa:01"


def _sh() -> str | None:
    if os.name == "nt":
        return None
    return shutil.which("sh") or shutil.which("bash")


@pytest.mark.skipif(_sh() is None, reason="no POSIX shell")
def test_stanza_fixtures() -> None:
    result = subprocess.run(  # noqa: S603
        [str(_sh()), "tests/shell/wan_stanza_fixtures.sh", "scripts/lib"],
        cwd=REPO,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "ALL WAN STANZA FIXTURES PASS" in result.stdout


@pytest.mark.skipif(_sh() is None, reason="no POSIX shell")
def test_wan_generation_failure_stops_before_interface_changes(tmp_path):
    source = (REPO / "router/scripts/network/gadnet-wan-switch.sh").read_text()
    function = (
        "apply_layout() {"
        + source.split("apply_layout() {", 1)[1].split(
            "\n# ---------------------------------------------------------------------------",
            1,
        )[0]
    )
    (tmp_path / "common.sh").write_text(
        "gadnet_iface_resolve_roles() { :; }\ngadnet_iface_write_conf() { :; }\n"
    )
    (tmp_path / "network-functions.sh").write_text(
        "configure_network_interfaces() { return 1; }\n"
    )
    (tmp_path / "conf").write_text("WAN_IFACE=eth0\n")
    script = function + "\nip() { echo unexpected-ip; }\napply_layout\n"
    result = subprocess.run(
        [str(_sh()), "-c", script],
        env={
            **os.environ,
            "CONF": str(tmp_path / "conf"),
            "ROLE_FILE": str(tmp_path / "absent"),
            "LIB_DIR": str(tmp_path),
            "LOG": str(tmp_path / "log"),
        },
        capture_output=True,
        text=True,
        timeout=10,
    )  # noqa: S603
    assert result.returncode != 0
    assert "unexpected-ip" not in result.stdout


def _persist_with_rollback(tmp_path, apply_rc: int) -> subprocess.CompletedProcess:
    source = (REPO / "router/scripts/network/gadnet-wan-switch.sh").read_text()
    persist = (
        "persist_layout() {"
        + source.split("persist_layout() {", 1)[1].split('\nif [ "$AUTO_CONFIRM"', 1)[0]
    )
    rollback = (
        "rollback() {"
        + source.split("\nrollback() {", 1)[1].split("\n}\n", 1)[0]
        + "\n}\n"
    )
    commit = tmp_path / "commit"
    commit.write_text("#!/bin/sh\nexit 1\n")
    commit.chmod(0o700)
    script = (
        """log() { :; }
restore_file() { echo restore-file; }
restore_extra() { echo restore-extra; }
mark_switched() { :; }
fail() { echo "$1"; exit 1; }
OLD_HAD_WAN=1
apply_layout() { echo restore-layout; return """
        + str(apply_rc)
        + "; }\n"
        + rollback
        + persist
        + "\npersist_layout\n"
    )
    return subprocess.run(
        [str(_sh()), "-c", script],
        env={
            **os.environ,
            "LBU_COMMIT": str(commit),
            "LOG": str(tmp_path / "log"),
            "WORK": str(tmp_path),
            "CONF": str(tmp_path / "conf"),
            "IFACES": str(tmp_path / "interfaces"),
            "ROLE_FILE": str(tmp_path / "roles"),
        },
        capture_output=True,
        text=True,
        timeout=10,
    )  # noqa: S603


@pytest.mark.skipif(_sh() is None, reason="no POSIX shell")
def test_failed_overlay_save_restores_previous_layout(tmp_path):
    result = _persist_with_rollback(tmp_path, 0)
    assert result.returncode != 0
    assert result.stdout.count("restore-file") == 3
    assert "restore-extra" in result.stdout and "restore-layout" in result.stdout
    assert "previous configuration restored" in result.stdout


@pytest.mark.skipif(_sh() is None, reason="no POSIX shell")
def test_failed_rollback_is_never_reported_as_restored(tmp_path):
    result = _persist_with_rollback(tmp_path, 4)
    assert result.returncode != 0
    assert "rollback_failed" in result.stdout
    assert "previous configuration restored" not in result.stdout


@pytest.mark.parametrize(
    ("stored", "read"), [("1500", 1492), ("1493", 1492), ("1480", 1480), ("", 1492)]
)
def test_stored_pppoe_mtu_reads_back_within_rfc2516(
    monkeypatch: pytest.MonkeyPatch, stored: str, read: int
) -> None:
    values = {"WAN_MODE": "pppoe", "WAN_PPPOE_USER": "u", "WAN_PPPOE_MTU": stored}
    monkeypatch.setattr(
        wan_config, "_get_system_value", lambda k, d="": values.get(k, d)
    )
    cfg = wan_config.read_config()
    assert cfg.pppoe_mtu == read
    wan_config.validate(cfg, password="secret")
