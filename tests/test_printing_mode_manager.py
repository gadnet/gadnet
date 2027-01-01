from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.network.printing.mode_manager import PrintModeManager


@pytest.fixture
def manager(tmp_path, monkeypatch):
    from api.network.printing import mode_manager as mm

    monkeypatch.setattr(
        mm, "_sentinel_path", lambda: tmp_path / "transition-in-progress"
    )
    monkeypatch.setattr(
        "api.network.printing.mode_manager._printing_overlay_path",
        lambda name: str(tmp_path / name),
    )

    def _resolve():
        p = tmp_path / "print_mode"
        if p.exists():
            return p.read_text().strip()
        return "disabled"

    monkeypatch.setattr(mm, "_resolve_print_mode", _resolve)

    device_service = MagicMock()
    device_service.get_zone_devices = AsyncMock(return_value=[])
    firewall_service = MagicMock()
    zones_dict: dict = {}
    return PrintModeManager(
        device_service=device_service,
        firewall_service=firewall_service,
        zones_dict=zones_dict,
    )


@pytest.mark.asyncio
async def test_stage1_blocks_transition(manager):
    with patch(
        "api.network.printing.mode_manager.is_admin_configured",
        AsyncMock(return_value=False),
    ):
        ok, msg = await manager.apply_mode_transition(
            target="privacy", actor="test", reason="unit"
        )
    assert ok is False
    assert "stage-1" in msg.lower() or "admin" in msg.lower()


@pytest.mark.asyncio
async def test_noop_transition_short_circuits_to_reapply(manager):
    with (
        patch(
            "api.network.printing.mode_manager.is_admin_configured",
            AsyncMock(return_value=True),
        ),
        patch.object(manager, "reapply", AsyncMock(return_value=(True, "ok"))),
    ):
        ok, msg = await manager.apply_mode_transition(
            target="disabled", actor="test", reason="noop"
        )
    assert ok is True
    assert msg == "noop"


@pytest.mark.asyncio
async def test_reapply_in_stage1_is_noop(manager):
    with patch(
        "api.network.printing.mode_manager.is_admin_configured",
        AsyncMock(return_value=False),
    ):
        ok, msg = await manager.reapply(reason="stage1 test")
    assert ok is True
    assert "stage-1" in msg.lower()


async def test_audit_transition_refuses_before_changing_mode(
    manager, tmp_path, monkeypatch
):
    seen = AsyncMock()
    reapply = AsyncMock()
    monkeypatch.setattr(
        "api.network.printing.mode_manager.is_admin_configured",
        AsyncMock(return_value=True),
    )
    monkeypatch.setattr(
        "api.network.printing.mode_manager.audit_logger.log_event", seen
    )
    monkeypatch.setattr(manager, "reapply", reapply)

    ok, message = await manager.apply_mode_transition(
        target="audit", actor="test", reason="unit"
    )

    assert not ok and "verified device identity" in message
    assert manager.current_mode() == "disabled"
    assert not (tmp_path / "print_mode").exists()
    assert not (tmp_path / "transition-in-progress").exists()
    reapply.assert_not_awaited()
    assert seen.await_args.kwargs["details"]["failed_step"] == "audit_intake"


async def test_reconcile_closes_preexisting_audit_runtime(
    manager, tmp_path, monkeypatch
):
    (tmp_path / "print_mode").write_text("audit")
    firewall = AsyncMock(return_value=(False, "read unavailable"))
    avahi = AsyncMock(return_value=(True, "ok"))
    daemon = AsyncMock(return_value=(True, "ok"))
    monkeypatch.setattr(
        "api.network.printing.mode_manager.is_admin_configured",
        AsyncMock(return_value=True),
    )
    monkeypatch.setattr(
        "api.network.printing.mode_manager.audit_logger.log_event", AsyncMock()
    )
    monkeypatch.setattr(manager, "_reapply_firewall", firewall)
    monkeypatch.setattr(manager, "_reapply_avahi", avahi)
    monkeypatch.setattr(manager, "_control_ippeveprinter", daemon)

    ok, message = await manager.reconcile_on_boot()

    assert not ok and "private job receiver" in message
    assert manager.current_mode() == "audit"
    assert not manager.accepting_jobs
    firewall.assert_awaited_once_with("disabled", "boot reconcile", [], [])
    avahi.assert_awaited_once_with("disabled", "boot reconcile", [])
    daemon.assert_awaited_once_with(mode="disabled")


@pytest.mark.asyncio
async def test_failed_rollback_retains_recovery_marker(manager, tmp_path):
    with (
        patch(
            "api.network.printing.mode_manager.is_admin_configured",
            AsyncMock(return_value=True),
        ),
        patch.object(
            manager,
            "reapply",
            AsyncMock(side_effect=[(False, "cannot apply"), (False, "cannot restore")]),
        ),
        patch(
            "api.network.printing.mode_manager.audit_logger.log_event",
            AsyncMock(),
        ) as audit,
    ):
        ok, message = await manager.apply_mode_transition(
            target="privacy", actor="test", reason="unit"
        )

    assert ok is False
    assert "Rollback failed: cannot restore" in message
    assert (tmp_path / "transition-in-progress").exists()
    assert manager.accepting_jobs is False
    assert audit.await_args.args[0] == "printing:mode_transition_failed"
    assert audit.await_args.kwargs["details"]["failed_step"] == "rollback"


@pytest.mark.asyncio
async def test_reconcile_on_boot_rolls_back_with_sentinel(manager, tmp_path):
    (tmp_path / "transition-in-progress").write_text(
        "privacy->audit\n", encoding="utf-8"
    )
    (tmp_path / "print_mode").write_text("audit\n", encoding="utf-8")

    with (
        patch(
            "api.network.printing.mode_manager.is_admin_configured",
            AsyncMock(return_value=True),
        ),
        patch.object(manager, "reapply", AsyncMock(return_value=(True, "ok"))),
    ):
        await manager.reconcile_on_boot()

    assert (tmp_path / "print_mode").read_text().strip() == "disabled"
    assert not (tmp_path / "transition-in-progress").exists()
