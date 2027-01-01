from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.auth.services.ip_reconciler import IPReconciler

_SETUP_START = "192.168.1.11"
_SETUP_END = "192.168.1.199"


def test_setup_pool_lease_released_on_first_pass() -> None:
    should, reason = IPReconciler._classify_force_release(
        "192.168.1.76", 0, _SETUP_START, _SETUP_END
    )
    assert should is True
    assert reason == "stale setup-pool lease"


def test_setup_pool_bounds_are_inclusive() -> None:
    for ip in (_SETUP_START, _SETUP_END):
        should, _ = IPReconciler._classify_force_release(
            ip, 0, _SETUP_START, _SETUP_END
        )
        assert should is True, f"{ip} should be treated as in-pool"


def test_reserved_admin_ip_is_not_in_setup_pool() -> None:
    should, _ = IPReconciler._classify_force_release(
        "192.168.1.7", 0, _SETUP_START, _SETUP_END
    )
    assert should is False


def test_out_of_pool_lease_respects_stuck_gate() -> None:
    below = IPReconciler.FORCE_RELEASE_AFTER_ATTEMPTS - 1
    at = IPReconciler.FORCE_RELEASE_AFTER_ATTEMPTS

    should_below, reason_below = IPReconciler._classify_force_release(
        "192.168.1.200", below, _SETUP_START, _SETUP_END
    )
    assert should_below is False
    assert reason_below == ""

    should_at, reason_at = IPReconciler._classify_force_release(
        "192.168.1.200", at, _SETUP_START, _SETUP_END
    )
    assert should_at is True
    assert "passes" in reason_at


@pytest.mark.asyncio
async def test_admin_phase_skipped_while_pre_admin() -> None:
    rec = IPReconciler()
    mock_db = MagicMock()
    mock_db.keys = AsyncMock(return_value=["cert_ip_binding:device:x"])
    with patch(
        "api.core.admin_state.is_admin_configured",
        new=AsyncMock(return_value=False),
    ), patch("api.auth.services.ip_reconciler.db", new=mock_db):
        await rec._reconcile_admin_devices(is_flat=True, dhcp_svc=MagicMock())
    mock_db.keys.assert_not_called()


@pytest.mark.asyncio
async def test_admin_phase_runs_when_admin_configured() -> None:
    rec = IPReconciler()
    mock_db = MagicMock()
    mock_db.keys = AsyncMock(return_value=[])
    with patch(
        "api.core.admin_state.is_admin_configured",
        new=AsyncMock(return_value=True),
    ), patch("api.auth.services.ip_reconciler.db", new=mock_db):
        await rec._reconcile_admin_devices(is_flat=True, dhcp_svc=MagicMock())
    mock_db.keys.assert_awaited_once()


def test_unreleasable_escalation_threshold_above_release_gate() -> None:
    assert (
        IPReconciler._UNRELEASABLE_ESCALATE_AFTER
        > IPReconciler.FORCE_RELEASE_AFTER_ATTEMPTS
    )
