from __future__ import annotations

import os
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest

from api.network.ports import failover, service, store, watcher
from api.network.ports.failover import BackupLink, FailoverError, FailoverSettings
from api.network.ports.inventory import Port

REPO = Path(__file__).resolve().parents[4]


def test_settings_validation() -> None:
    failover.validate_settings(FailoverSettings(enabled=True, check_ips=["1.1.1.1"]))
    failover.validate_settings(FailoverSettings(enabled=True, check_ips=[]))
    with pytest.raises(FailoverError):
        failover.validate_settings(
            FailoverSettings(check_ips=["192.168.1.1"])
        )
    with pytest.raises(FailoverError):
        failover.validate_settings(
            FailoverSettings(check_ips=["1.1.1.1"], hold_seconds=10)
        )


def test_backup_validation() -> None:
    failover.validate_backup(BackupLink(mode="dhcp"))
    failover.validate_backup(
        BackupLink(
            mode="static", static_address="192.0.2.10/24", static_gateway="192.0.2.1"
        )
    )
    with pytest.raises(FailoverError):
        failover.validate_backup(BackupLink(mode="pppoe"))
    with pytest.raises(FailoverError):
        failover.validate_backup(
            BackupLink(
                mode="static",
                static_address="192.0.2.10/24",
                static_gateway="198.51.100.1",
            )
        )


def test_status_and_recent_switch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    status = tmp_path / "wan-failover.status"
    status.write_text(
        f"ON_BACKUP=true\nLAST_SWAP_AT={int(time.time()) - 30}\n", encoding="utf-8"
    )
    monkeypatch.setattr(failover, "status_path", lambda: status)
    assert failover.read_status()["ON_BACKUP"] == "true"
    assert failover.recent_switch(600) is True
    assert failover.recent_switch(10) is False


WAN = Port(name="eth0", mac="aa:aa:aa:aa:aa:01", bus="builtin", carrier=True)
LTE = Port(name="eth1", mac="aa:aa:aa:aa:aa:02", bus="usb", carrier=True)


@pytest.fixture
def svc(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    state: dict[str, Any] = {"pins": {WAN.mac: "wan"}, "switch": [], "primary": ""}

    async def snapshot() -> Any:
        return [WAN, LTE], {"WAN_IFACE": "eth0"}, dict(state["pins"])

    async def start(pins: Any, **kw: Any) -> dict[str, Any]:
        state["switch"].append((dict(pins), kw))
        return {"target_name": kw["target_name"], "finished": False}

    async def nothing(*a: Any, **k: Any) -> Any:
        return None

    monkeypatch.setattr(service, "snapshot", snapshot)
    monkeypatch.setattr(service.wan_switch, "start", start)
    monkeypatch.setattr(service, "admin_port_name", nothing)
    monkeypatch.setattr(service, "household_active", lambda: True)
    monkeypatch.setattr(service, "_drop_trunk_config", nothing)
    monkeypatch.setattr(store, "forget", nothing)
    monkeypatch.setattr(
        service,
        "_get_system_value",
        lambda key, default=None: (
            state["primary"] if key == "WAN_PRIMARY_MAC" else default
        ),
    )

    async def stored() -> str:
        return ""

    monkeypatch.setattr(service.wan_config, "stored_password", stored)
    return state


@pytest.mark.asyncio
async def test_spare_role_records_the_primary_and_needs_no_confirm(
    svc: dict[str, Any],
) -> None:
    await service.set_role(LTE.mac, "wan2")
    pins, kw = svc["switch"][0]
    assert pins == {WAN.mac: "wan", LTE.mac: "wan2"}
    assert kw["auto_confirm"] is True
    assert f"WAN_PRIMARY_MAC={WAN.mac}" in kw["extra_lines"]


@pytest.mark.asyncio
async def test_choosing_the_spare_as_wan_swaps_them(svc: dict[str, Any]) -> None:
    svc["pins"] = {WAN.mac: "wan", LTE.mac: "wan2"}
    svc["primary"] = WAN.mac
    await service.set_role(LTE.mac, "wan")
    pins, kw = svc["switch"][0]
    assert pins == {WAN.mac: "wan2", LTE.mac: "wan"}
    assert not any(
        line.startswith("WAN_PRIMARY_MAC=") for line in kw["extra_lines"] or []
    )


@pytest.mark.asyncio
async def test_removing_the_spare_goes_through_the_helper(svc: dict[str, Any]) -> None:
    svc["pins"] = {WAN.mac: "wan", LTE.mac: "wan2"}
    await service.set_role(LTE.mac, "lan")
    pins, kw = svc["switch"][0]
    assert pins == {WAN.mac: "wan", LTE.mac: "lan"} and kw["auto_confirm"] is True


@pytest.mark.asyncio
async def test_failover_settings_are_written(monkeypatch: pytest.MonkeyPatch) -> None:
    written: dict[str, str] = {}
    monkeypatch.setattr(
        failover, "_set_system_value", lambda k, v: written.__setitem__(k, v)
    )
    await service.set_failover_settings(
        FailoverSettings(enabled=True, check_ips=["9.9.9.9"])
    )
    assert written["WAN_FAILOVER_ENABLED"] == "true"
    assert written["WAN_FAILOVER_CHECK_IPS"] == "9.9.9.9"


class _DB:
    def __init__(self) -> None:
        self.data: dict[str, Any] = {}

    async def get(self, key: str) -> Any:
        return self.data.get(key)

    async def set(self, key: str, value: Any, expire: Any = None) -> bool:
        self.data[key] = value
        return True


@pytest.mark.asyncio
async def test_each_switch_is_announced_once(monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[str] = []

    async def notify(alert_id: str, **kw: Any) -> int:
        sent.append(alert_id)
        return 1

    from api.infrastructure.notifications import dispatch

    monkeypatch.setattr(dispatch, "notify_admin_alert", notify)
    monkeypatch.setattr(store, "db", _DB())
    status = {"LAST_SWAP_AT": "1700000000", "ON_BACKUP": "true", "ACTIVE_IFACE": "eth1"}
    monkeypatch.setattr(failover, "read_status", lambda: status)
    await watcher.announce_failover()
    await watcher.announce_failover()
    assert sent == ["wan_failover"]


@pytest.mark.asyncio
async def test_gateway_change_after_a_switch_is_not_a_spoof_warning(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    from api.network import gateway_detector

    det = gateway_detector.GatewayDetector()
    info = gateway_detector.GatewayInfo
    old = info.model_construct(
        gateway_ip="192.0.2.1", gateway_mac="02:00:00:00:00:01", wan_interface="eth0"
    )
    new = info.model_construct(
        gateway_ip="198.51.100.1", gateway_mac="02:00:00:00:00:02", wan_interface="eth1"
    )
    det._last_info = old

    async def detect() -> Any:
        return new

    monkeypatch.setattr(det, "detect_gateway", detect)
    monkeypatch.setattr(failover, "recent_switch", lambda *a, **k: True)
    monkeypatch.setattr(gateway_detector, "db", _DBWithDelete())
    with caplog.at_level("INFO"):
        await det.refresh_if_changed()
    assert "SECURITY" not in caplog.text
    assert "uplink switch" in caplog.text


class _DBWithDelete(_DB):
    async def delete(self, key: str) -> bool:
        return True

    async def keys(self, pattern: str = "*") -> list[str]:
        return []


def _sh() -> str | None:
    if os.name == "nt":
        return None
    return shutil.which("sh") or shutil.which("bash")


@pytest.mark.skipif(_sh() is None, reason="no POSIX shell")
def test_monitor_fixtures(tmp_path: Path) -> None:
    result = subprocess.run(  # noqa: S603
        [
            str(_sh()),
            "tests/shell/wan_failover_fixtures.sh",
            str(REPO),
            str(tmp_path / "fo"),
        ],
        cwd=REPO,
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "ALL FAILOVER FIXTURES PASS" in result.stdout
