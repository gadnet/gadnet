from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

from api.network.infrastructure.dhcp_decline_reconciler import (
    DHCPDeclineReconciler,
)


def test_default_interval_tightened_to_compensating_value() -> None:
    assert DHCPDeclineReconciler.DEFAULT_INTERVAL_SECONDS == 15, (
        "Fix #3: reconciler interval must be 15s (compensating for missing "
        "dhcp-script DECLINE signal); longer values leave too large a race window."
    )


@pytest.mark.asyncio
async def test_mismatched_lease_invalidates_reservation(tmp_path) -> None:
    leases = tmp_path / "dnsmasq.leases"
    leases.write_text(
        "1234567890 aa:bb:cc:dd:ee:ff 192.168.5.200 admin-dev 01:aa:bb:cc:dd:ee:ff\n"
    )

    reconciler = DHCPDeclineReconciler(leases_path=str(leases))
    reservations = {
        "CERT-ABC": {
            "ip_address": "192.168.5.100",
            "mac_address": "aa:bb:cc:dd:ee:ff",
        }
    }

    invalidate_mock = AsyncMock()
    with (
        patch.object(
            reconciler,
            "_load_reservations",
            new=AsyncMock(return_value=reservations),
        ),
        patch.object(reconciler, "_invalidate_reservation", new=invalidate_mock),
    ):
        count = await reconciler.run_once()

    assert count == 1
    invalidate_mock.assert_awaited_once_with("CERT-ABC", "192.168.5.100")


@pytest.mark.asyncio
async def test_matching_lease_is_not_invalidated(tmp_path) -> None:
    leases = tmp_path / "dnsmasq.leases"
    leases.write_text(
        "1234567890 aa:bb:cc:dd:ee:ff 192.168.5.100 admin-dev 01:aa:bb:cc:dd:ee:ff\n"
    )

    reconciler = DHCPDeclineReconciler(leases_path=str(leases))
    reservations = {
        "CERT-ABC": {
            "ip_address": "192.168.5.100",
            "mac_address": "aa:bb:cc:dd:ee:ff",
        }
    }

    invalidate_mock = AsyncMock()
    with (
        patch.object(
            reconciler,
            "_load_reservations",
            new=AsyncMock(return_value=reservations),
        ),
        patch.object(reconciler, "_invalidate_reservation", new=invalidate_mock),
    ):
        count = await reconciler.run_once()

    assert count == 0
    invalidate_mock.assert_not_awaited()


def _iso_ago(seconds: float) -> str:
    from datetime import UTC, datetime, timedelta

    return (datetime.now(UTC) - timedelta(seconds=seconds)).isoformat()


async def _run(tmp_path, reservation: dict, grace: int | None = None) -> int:
    leases = tmp_path / "dnsmasq.leases"
    leases.write_text(
        "1234567890 aa:bb:cc:dd:ee:ff 192.168.1.250 Mi-10T 01:aa:bb:cc:dd:ee:ff\n"
    )
    reconciler = DHCPDeclineReconciler(leases_path=str(leases))
    patches = [
        patch.object(
            reconciler,
            "_load_reservations",
            new=AsyncMock(return_value={"CERT-ABC": reservation}),
        ),
        patch.object(reconciler, "_invalidate_reservation", new=AsyncMock()),
    ]
    if grace is not None:
        patches.append(patch.object(reconciler, "_grace_seconds", return_value=grace))
    with patches[0], patches[1]:
        if grace is None:
            return await reconciler.run_once()
        with patches[2]:
            return await reconciler.run_once()


@pytest.mark.asyncio
async def test_lease_predating_a_fresh_reservation_is_not_a_decline(tmp_path):
    count = await _run(
        tmp_path,
        {
            "ip_address": "192.168.1.7",
            "mac_address": "aa:bb:cc:dd:ee:ff",
            "reserved_at": _iso_ago(3600),
            "mac_reconciled_at": _iso_ago(2),
        },
    )
    assert count == 0


@pytest.mark.asyncio
async def test_contradicted_reservation_older_than_the_grace_is_invalidated(tmp_path):
    count = await _run(
        tmp_path,
        {
            "ip_address": "192.168.1.7",
            "mac_address": "aa:bb:cc:dd:ee:ff",
            "reserved_at": _iso_ago(2 * 3600),
        },
    )
    assert count == 1


@pytest.mark.asyncio
async def test_grace_of_zero_restores_the_immediate_verdict(tmp_path):
    count = await _run(
        tmp_path,
        {
            "ip_address": "192.168.1.7",
            "mac_address": "aa:bb:cc:dd:ee:ff",
            "reserved_at": _iso_ago(1),
        },
        grace=0,
    )
    assert count == 1


def test_grace_reads_system_conf():
    with patch(
        "api.network.infrastructure.dhcp_decline_reconciler._get_system_value",
        return_value="300",
    ):
        assert DHCPDeclineReconciler()._grace_seconds() == 300
    assert DHCPDeclineReconciler.DEFAULT_GRACE_SECONDS > 15 * 60
