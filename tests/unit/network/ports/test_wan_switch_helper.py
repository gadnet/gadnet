from __future__ import annotations

import asyncio
import os
import shutil
import subprocess
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest

from api.network import gateway_detector
from api.network.ports import failover, wan_switch

REPO = Path(__file__).resolve().parents[4]


def _sh() -> str | None:
    if os.name == "nt":
        return None
    return shutil.which("sh") or shutil.which("bash")


@pytest.mark.skipif(_sh() is None, reason="no POSIX shell")
def test_switch_helper_fixtures(tmp_path: Path) -> None:
    result = subprocess.run(  # noqa: S603
        [
            str(_sh()),
            "tests/shell/wan_switch_fixtures.sh",
            str(REPO),
            str(tmp_path / "sw"),
        ],
        cwd=REPO,
        capture_output=True,
        text=True,
        timeout=600,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "ALL WAN SWITCH FIXTURES PASS" in result.stdout


@pytest.mark.asyncio
async def test_cancelled_wan_start_waits_under_start_lock(monkeypatch):
    started = asyncio.Event()
    finish = asyncio.Event()
    lock = asyncio.Lock()
    completed = False

    async def launch(*args, **kwargs):
        nonlocal completed
        started.set()
        await finish.wait()
        completed = True
        return {"finished": False}

    monkeypatch.setattr(wan_switch, "_start_lock", lock)
    monkeypatch.setattr(wan_switch, "_start_locked", launch)
    request = asyncio.create_task(
        wan_switch.start(
            {"aa:aa:aa:aa:aa:02": "wan"},
            target_name="eth1",
            target_mac="aa:aa:aa:aa:aa:02",
            previous_name="eth0",
            auto_confirm=False,
        )
    )
    try:
        await asyncio.wait_for(started.wait(), timeout=2)
        for _ in range(2):
            request.cancel()
            await asyncio.sleep(0)
            assert lock.locked()
            assert not request.done()
        finish.set()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(request, timeout=2)
    finally:
        finish.set()
        await asyncio.gather(request, return_exceptions=True)

    assert completed
    assert not lock.locked()


@pytest.mark.asyncio
@pytest.mark.skipif(os.name == "nt", reason="The WAN helper runs on Linux")
@pytest.mark.parametrize(
    "outcome", ["denied", "missing_launcher", "timeout", "replaced"]
)
async def test_wan_launch_failure_only_retracts_its_unclaimed_request(
    monkeypatch, tmp_path, outcome
):
    from api.infrastructure.system import subprocess_manager

    loop_thread = threading.get_ident()
    publish = wan_switch._publish_request
    path = tmp_path / "wan-switch.request"
    database = SimpleNamespace(
        get=AsyncMock(return_value=None), set=AsyncMock(return_value=True)
    )

    def publish_in_worker(*args):
        assert threading.get_ident() != loop_thread
        return publish(*args)

    async def launch(*args, **kwargs):
        assert all(
            kwargs[stream] == asyncio.subprocess.DEVNULL
            for stream in ("stdin", "stdout", "stderr")
        )
        if os.name != "nt":
            assert path.stat().st_mode & 0o777 == 0o600
        assert "NONCE=" in path.read_text(encoding="utf-8")
        if outcome == "missing_launcher":
            raise FileNotFoundError("launcher not available")
        if outcome == "timeout":
            raise TimeoutError
        if outcome == "replaced":
            replacement = tmp_path / "replacement"
            replacement.write_text("different request", encoding="utf-8")
            replacement.replace(path)
        return 1, b"", b"denied"

    monkeypatch.setattr(wan_switch, "_run_dir", lambda: str(tmp_path))
    monkeypatch.setattr(wan_switch, "SWITCH_LOCK_PATH", str(tmp_path / "switch.lock"))
    monkeypatch.setattr(wan_switch, "_failover_busy", lambda: None)
    monkeypatch.setattr(wan_switch, "_publish_request", publish_in_worker)
    monkeypatch.setattr(wan_switch, "_start_lock", asyncio.Lock())
    monkeypatch.setattr(wan_switch, "db", database)
    monkeypatch.setattr(wan_switch, "IS_WINDOWS", False)
    monkeypatch.setattr(wan_switch, "IS_DEVELOPMENT", False)
    monkeypatch.setattr(subprocess_manager, "run_command_with_timeout", launch)

    with pytest.raises(wan_switch.WanSwitchError, match="switch helper"):
        await wan_switch.start(
            {"aa:aa:aa:aa:aa:02": "wan"},
            target_name="eth1",
            target_mac="aa:aa:aa:aa:aa:02",
            previous_name="eth0",
            auto_confirm=False,
        )

    assert not list(tmp_path.glob(".wan-switch-*"))
    if outcome in {"timeout", "replaced"}:
        assert path.exists()
        assert database.set.await_count == 1
        if outcome == "replaced":
            assert path.read_text(encoding="utf-8") == "different request"
    else:
        assert not path.exists()
        assert database.set.await_count == 2
        assert database.set.await_args.args[1]["finished"] is True
        assert database.set.await_args.args[1]["result"] == "failed"


@pytest.mark.asyncio
async def test_wan_settlement_preserves_final_result_during_confirmation(monkeypatch):
    stored = {
        "nonce": "a" * 32,
        "deadline": int(time.time()) + 120,
        "confirmed": False,
        "finished": False,
    }
    saving_confirmation = asyncio.Event()
    release_confirmation = asyncio.Event()

    async def set_record(key, value):
        if value["confirmed"] and not value["finished"]:
            saving_confirmation.set()
            await release_confirmation.wait()
        stored.update(value)
        return True

    monkeypatch.setattr(
        wan_switch,
        "db",
        SimpleNamespace(get=AsyncMock(side_effect=lambda key: stored), set=set_record),
    )
    monkeypatch.setattr(wan_switch, "_start_lock", asyncio.Lock())
    monkeypatch.setattr(wan_switch, "IS_DEVELOPMENT", True)
    monkeypatch.setattr(wan_switch, "_helper_deadline", lambda nonce: None)
    monkeypatch.setattr(
        wan_switch, "read_result", lambda: {"NONCE": stored["nonce"], "RESULT": "ok"}
    )

    confirmation = asyncio.create_task(wan_switch.confirm())
    settlement = None
    try:
        await asyncio.wait_for(saving_confirmation.wait(), timeout=2)
        settlement = asyncio.create_task(wan_switch.settle())
        await asyncio.sleep(0)
        assert not settlement.done()
        release_confirmation.set()
        await asyncio.wait_for(confirmation, timeout=2)
        result = await asyncio.wait_for(settlement, timeout=2)
    finally:
        release_confirmation.set()
        await asyncio.gather(
            *(task for task in (confirmation, settlement) if task is not None),
            return_exceptions=True,
        )

    assert result is not None and result["result"] == "ok"
    assert stored["confirmed"] and stored["finished"]
    assert await wan_switch.settle() is None


@pytest.mark.asyncio
@pytest.mark.skipif(os.name == "nt", reason="The WAN helper runs on Linux")
@pytest.mark.parametrize("state", ["owned", "foreign", "helper_running"])
async def test_stale_wan_request_cleanup_checks_nonce_and_helper(
    monkeypatch, tmp_path, state
):
    nonce = "a" * 32
    record = {"nonce": nonce, "deadline": 1, "finished": False}
    database = SimpleNamespace(
        get=AsyncMock(return_value=record), set=AsyncMock(return_value=True)
    )
    path = tmp_path / "wan-switch.request"
    owner = "b" * 32 if state == "foreign" else nonce
    path.write_text(f"NONCE={owner}\n", encoding="utf-8")
    monkeypatch.setattr(wan_switch, "db", database)
    monkeypatch.setattr(wan_switch, "_start_lock", asyncio.Lock())
    monkeypatch.setattr(wan_switch, "_run_dir", lambda: str(tmp_path))
    monkeypatch.setattr(wan_switch, "SWITCH_LOCK_PATH", str(tmp_path / "switch.lock"))
    monkeypatch.setattr(wan_switch, "IS_DEVELOPMENT", False)
    monkeypatch.setattr(wan_switch, "IS_WINDOWS", False)
    monkeypatch.setattr(wan_switch, "_helper_deadline", lambda nonce: None)
    monkeypatch.setattr(wan_switch, "read_result", dict)
    monkeypatch.setattr(
        wan_switch, "_switch_lock_held", lambda: state == "helper_running"
    )

    result = await wan_switch.settle()

    assert path.exists() == (state != "owned")
    if state == "helper_running":
        assert result is None
        database.set.assert_not_awaited()
    else:
        assert result is not None and result["result"] == "failed"
        database.set.assert_awaited_once()
    assert record == {"nonce": nonce, "deadline": 1, "finished": False}


def test_point_to_point_default_route_is_parsed() -> None:
    det = gateway_detector.GatewayDetector
    assert det._parse_point_to_point_default("default dev ppp0 scope link\n") == "ppp0"
    assert det._parse_point_to_point_default("default via 192.0.2.1 dev eth0\n") is None
    assert det._parse_point_to_point_default("") is None
    out = "5: ppp0: <POINTOPOINT>\n    inet 203.0.113.9 peer 203.0.113.1/32 scope global ppp0\n"
    assert det._parse_peer_address(out) == "203.0.113.1"
    assert det._parse_peer_address("    inet 192.0.2.5/24 brd 192.0.2.255\n") is None


@pytest.mark.asyncio
async def test_pppoe_uplink_is_detected_without_arp(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    det = gateway_detector.GatewayDetector()
    calls: list[list[str]] = []

    async def run(cmd: list[str], ignore_errors: bool = False) -> tuple[int, str, str]:
        calls.append(cmd)
        if cmd[:3] == ["ip", "route", "show"]:
            return 0, "default dev ppp0 scope link\n", ""
        if cmd[:3] == ["ip", "-4", "addr"]:
            return 0, "    inet 203.0.113.9 peer 203.0.113.1/32 scope global ppp0\n", ""
        return 0, "", ""

    async def no_arp(ip: str) -> str | None:
        raise AssertionError("no ARP lookup on a point-to-point link")

    async def nothing(*_a: Any) -> tuple[None, None]:
        return None, None

    async def no_bridge() -> None:
        return None

    async def no_cache(info: Any) -> None:
        return None

    async def fallback() -> None:
        raise AssertionError("the netifaces fallback must not run")

    monkeypatch.setattr(gateway_detector.platform, "system", lambda: "Linux")
    monkeypatch.setattr(gateway_detector, "execute_validated_network_command", run)
    monkeypatch.setattr(det, "_resolve_mac_for_ip", no_arp)
    monkeypatch.setattr(det, "_detect_local_interface_info", nothing)
    monkeypatch.setattr(det, "_detect_lan_bridge_interface", no_bridge)
    monkeypatch.setattr(det, "_cache_info", no_cache)
    monkeypatch.setattr(det, "_try_netifaces_fallback", fallback)
    info = await det.detect_gateway()
    assert info is not None
    assert info.wan_interface == "ppp0"
    assert info.gateway_ip == "203.0.113.1"
    assert info.gateway_mac is None
    assert info.detection_method == "ip_route_ptp"


@pytest.mark.asyncio
async def test_pppoe_uplink_without_peer_is_still_an_uplink(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    det = gateway_detector.GatewayDetector()

    async def run(cmd: list[str], ignore_errors: bool = False) -> tuple[int, str, str]:
        if cmd[:3] == ["ip", "route", "show"]:
            return 0, "default dev ppp0 scope link\n", ""
        return 0, "", ""

    async def nothing(*_a: Any) -> tuple[None, None]:
        return None, None

    async def none(*_a: Any) -> None:
        return None

    async def fallback() -> None:
        raise AssertionError("the netifaces fallback must not run")

    monkeypatch.setattr(gateway_detector.platform, "system", lambda: "Linux")
    monkeypatch.setattr(gateway_detector, "execute_validated_network_command", run)
    monkeypatch.setattr(det, "_detect_local_interface_info", nothing)
    monkeypatch.setattr(det, "_detect_lan_bridge_interface", none)
    monkeypatch.setattr(det, "_cache_info", none)
    monkeypatch.setattr(det, "_try_netifaces_fallback", fallback)
    info = await det.detect_gateway()
    assert info is not None
    assert (info.wan_interface, info.gateway_ip) == ("ppp0", "")


def test_manual_switch_marker_counts_as_a_recent_switch(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(failover, "recent_switch", lambda *a, **k: False)
    monkeypatch.setattr(
        wan_switch, "result_path", lambda: tmp_path / "wan-switch.result"
    )
    assert gateway_detector._recent_uplink_switch() is False
    marker = tmp_path / "wan-switch.applied"
    marker.write_text(f"SWITCHED_AT={int(time.time()) - 30}\n", encoding="utf-8")
    assert gateway_detector._recent_uplink_switch() is True
    marker.write_text(f"SWITCHED_AT={int(time.time()) - 3600}\n", encoding="utf-8")
    assert gateway_detector._recent_uplink_switch() is False
    marker.write_text("SWITCHED_AT=junk\n", encoding="utf-8")
    assert gateway_detector._recent_uplink_switch() is False


def test_failover_swap_counts_as_a_recent_switch(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(failover, "recent_switch", lambda *a, **k: True)
    monkeypatch.setattr(wan_switch, "result_path", lambda: tmp_path / "absent.result")
    assert gateway_detector._recent_uplink_switch() is True
