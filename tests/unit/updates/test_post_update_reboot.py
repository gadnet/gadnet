from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from api.updates import post_update_reboot as pur

_ROOT = Path(__file__).resolve().parents[3]
_E2E = _ROOT / "scripts" / "dev" / "release-requirements-e2e.sh"
_LIB = _ROOT / "scripts" / "lib" / "release-requirements.sh"


@pytest.fixture
def world(tmp_path, monkeypatch):
    import api.admin.routes.system_control  # noqa: F401

    flag = tmp_path / "update-reboot-required"
    conf: dict[str, str] = {
        "FIREWALL_BACKEND": "iptables",
        "UPDATE_REBOOT_GRACE_SECONDS": "0",
    }
    state = SimpleNamespace(phase="idle", target_version="0.1.36")
    updates = SimpleNamespace(STAGING_DIR=str(tmp_path), AUTO_REBOOT=True)

    def get_value(key, default=None, *_a):
        if key == "UPDATE_REBOOT_FLAG_PATH":
            return str(flag)
        return conf.get(key, default)

    def set_value(key, value):
        conf[key] = value

    power = {"phase": "powering_off", "reason": None}
    reboot = AsyncMock(side_effect=lambda *_a: None)
    announce = AsyncMock()
    with (
        patch("api.core.config._get_system_value", side_effect=get_value),
        patch("api.core.config._set_system_value", side_effect=set_value),
        patch(
            "api.core.config.get_config", return_value=SimpleNamespace(updates=updates)
        ),
        patch("api.updates.state.load", return_value=state),
        patch("api.admin.routes.system_control._delayed_action", reboot),
        patch.dict("api.admin.routes.system_control._power_state", power),
        patch.object(pur, "_announce", announce),
    ):
        pur._announced.clear()
        pur._pending = None
        yield SimpleNamespace(
            flag=flag,
            conf=conf,
            state=state,
            updates=updates,
            reboot=reboot,
            announce=announce,
            power=power,
        )


def _request(
    world, text="reason=packages,firewall_engine\nfirewall_backend=nftables\n"
):
    world.flag.write_text(text, encoding="ascii")


@pytest.mark.asyncio
async def test_no_request_does_nothing(world):
    assert await pur.run_post_update_reboot() is False
    world.reboot.assert_not_awaited()


@pytest.mark.asyncio
async def test_waits_for_the_commit(world):
    _request(world)
    world.state.phase = "awaiting_commit"
    assert await pur.run_post_update_reboot() is False
    world.reboot.assert_not_awaited()
    assert world.flag.exists()
    assert world.conf["FIREWALL_BACKEND"] == "iptables"


@pytest.mark.asyncio
async def test_committed_update_moves_the_engine_then_reboots(world):
    _request(world)
    assert await pur.run_post_update_reboot() is True
    assert world.conf["FIREWALL_BACKEND"] == "nftables"
    world.reboot.assert_awaited_once_with("reboot", "system:update")
    assert not world.flag.exists()


@pytest.mark.asyncio
async def test_grace_announces_first_and_reboots_when_it_is_due(world):
    from datetime import UTC, datetime, timedelta

    _request(world)
    world.conf["UPDATE_REBOOT_GRACE_SECONDS"] = "120"
    assert await pur.run_post_update_reboot() is False
    world.reboot.assert_not_awaited()
    world.announce.assert_awaited_once()
    pending = pur.pending_reboot()
    assert pending is not None
    due = datetime.fromisoformat(pending["reboot_at"])
    assert timedelta(seconds=100) < due - datetime.now(UTC) <= timedelta(seconds=120)
    assert world.conf["FIREWALL_BACKEND"] == "iptables"

    assert await pur.run_post_update_reboot() is False
    world.reboot.assert_not_awaited()

    pur._pending["reboot_at"] = (datetime.now(UTC) - timedelta(seconds=1)).isoformat()
    assert await pur.run_post_update_reboot() is True
    world.reboot.assert_awaited_once()
    assert world.announce.await_count == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("removed_request", [True, False])
async def test_rechecks_request_and_update_state_after_countdown(
    world, monkeypatch, removed_request
):
    from datetime import UTC, datetime, timedelta

    _request(world)
    world.conf["UPDATE_REBOOT_GRACE_SECONDS"] = "120"
    assert await pur.run_post_update_reboot() is False
    pur._pending["reboot_at"] = (datetime.now(UTC) + timedelta(seconds=2)).isoformat()

    async def change_reboot_precondition(_delay):
        if removed_request:
            world.flag.unlink()
        else:
            world.state.phase = "awaiting_commit"

    monkeypatch.setattr(
        pur, "asyncio", SimpleNamespace(sleep=change_reboot_precondition)
    )
    assert await pur.run_post_update_reboot() is False
    assert world.conf["FIREWALL_BACKEND"] == "iptables"
    assert world.flag.exists() is not removed_request
    world.reboot.assert_not_awaited()


@pytest.mark.asyncio
async def test_countdown_cleared_when_the_request_goes(world):
    _request(world)
    world.conf["UPDATE_REBOOT_GRACE_SECONDS"] = "120"
    await pur.run_post_update_reboot()
    assert pur.pending_reboot() is not None
    world.flag.unlink()
    await pur.run_post_update_reboot()
    assert pur.pending_reboot() is None


@pytest.mark.asyncio
async def test_packages_only_reboot_leaves_the_engine(world):
    _request(world, "reason=packages\n")
    assert await pur.run_post_update_reboot() is True
    assert world.conf["FIREWALL_BACKEND"] == "iptables"
    world.reboot.assert_awaited_once()


@pytest.mark.asyncio
async def test_rolled_back_update_drops_the_request(world):
    _request(world)
    world.state.phase = "rolled_back"
    assert await pur.run_post_update_reboot() is False
    assert not world.flag.exists()
    assert world.conf["FIREWALL_BACKEND"] == "iptables"
    world.reboot.assert_not_awaited()


@pytest.mark.asyncio
async def test_auto_reboot_off_only_tells_the_admins_once(world):
    _request(world)
    world.updates.AUTO_REBOOT = False
    assert await pur.run_post_update_reboot() is False
    assert await pur.run_post_update_reboot() is False
    world.reboot.assert_not_awaited()
    assert world.announce.await_count == 1
    assert world.conf["FIREWALL_BACKEND"] == "iptables"


@pytest.mark.asyncio
async def test_refused_reboot_puts_the_old_engine_back(world):
    _request(world)

    from api.admin.routes import system_control

    async def refuse(*_a):
        system_control._power_state["phase"] = "aborted"
        system_control._power_state["reason"] = "apkovl torn"

    world.reboot.side_effect = refuse
    assert await pur.run_post_update_reboot() is False
    assert world.conf["FIREWALL_BACKEND"] == "iptables"


def test_a_link_is_not_a_request(tmp_path):
    target = tmp_path / "target"
    target.write_text("reason=x\n", encoding="ascii")
    link = tmp_path / "flag"
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("no symlinks here")
    assert pur.read_request(str(link)) is None


def test_unknown_engine_is_never_written(world):
    assert pur._write_engine("pf") is False
    assert world.conf["FIREWALL_BACKEND"] == "iptables"


def test_restart_helper_runs_the_requirements_before_the_firewall():
    text = (_ROOT / "router" / "scripts" / "service" / "gadnet-restart.sh").read_text(
        "utf-8"
    )
    hook = text.index("release_requirements_run")
    assert hook < text.index("PHASE 3.5:")
    assert hook < text.index("PHASE 4: Starting gadnet service")
    assert b"\r" not in _LIB.read_bytes()


def _docker_ready() -> bool:
    if not shutil.which("docker") or not shutil.which("sh"):
        return False
    try:
        return (
            subprocess.run(
                ["docker", "info"], capture_output=True, timeout=20, check=False
            ).returncode
            == 0
        )
    except (OSError, subprocess.SubprocessError):
        return False


@pytest.mark.e2e
@pytest.mark.slow
def test_release_requirements_against_real_apk() -> None:
    if not _docker_ready():
        pytest.skip("docker not available")
    proc = subprocess.run(
        ["sh", str(_E2E)],
        cwd=_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=900,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout[-4000:] + proc.stderr[-2000:]
    assert "FAIL: 0" in proc.stdout
