from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.auth.services.ip_reconciler import IPReconciler


@pytest.mark.asyncio
async def test_pass_aborts_when_budget_exhausted() -> None:
    reconciler = IPReconciler()

    async def _slow_phase_a(*_args, **_kwargs) -> None:
        await asyncio.sleep(0.10)

    phase_a = AsyncMock(side_effect=_slow_phase_a)
    phase_b = AsyncMock()
    phase_c = AsyncMock()
    phase_d = AsyncMock()
    phase_e = AsyncMock()

    with (
        patch.object(reconciler, "_max_pass_seconds", return_value=0.05),
        patch(
            "api.certificates.network.revocation_recovery.recover_revocations",
            new=AsyncMock(),
        ),
        patch(
            "api.auth.services.ip_reconciler._detect_flat_mode",
            new=AsyncMock(return_value=False),
        ),
        patch(
            "api.network.zones.services.dhcp_service.DHCPService",
            new=MagicMock(),
        ),
        patch(
            "api.auth.services.ip_reconciler.db",
            new=MagicMock(expire=AsyncMock()),
        ),
        patch.object(reconciler, "_reconcile_admin_devices", new=phase_a),
        patch.object(reconciler, "_reconcile_zones", new=phase_b),
        patch.object(reconciler, "_reconcile_cert_assignments", new=phase_c),
        patch.object(reconciler, "_resume_pending_migrations", new=phase_d),
        patch.object(reconciler, "_reconcile_ipv6_zones", new=phase_e),
    ):
        await reconciler._reconcile_all()

    phase_a.assert_awaited_once()
    phase_c.assert_not_awaited()
    phase_d.assert_not_awaited()
    phase_e.assert_not_awaited()


@pytest.mark.asyncio
async def test_full_pass_runs_all_phases_within_budget() -> None:
    reconciler = IPReconciler()
    phases = {
        "_reconcile_admin_devices": AsyncMock(),
        "_reconcile_zones": AsyncMock(),
        "_reconcile_cert_assignments": AsyncMock(),
        "_resume_pending_migrations": AsyncMock(),
        "_reconcile_ipv6_zones": AsyncMock(),
    }

    with (
        patch.object(reconciler, "_max_pass_seconds", return_value=60),
        patch(
            "api.certificates.network.revocation_recovery.recover_revocations",
            new=AsyncMock(),
        ) as recover_revocations,
        patch(
            "api.auth.services.ip_reconciler._detect_flat_mode",
            new=AsyncMock(return_value=False),
        ),
        patch(
            "api.network.zones.services.dhcp_service.DHCPService",
            new=MagicMock(),
        ),
        patch(
            "api.auth.services.ip_reconciler.db",
            new=MagicMock(expire=AsyncMock()),
        ),
        patch.object(
            reconciler,
            "_reconcile_admin_devices",
            new=phases["_reconcile_admin_devices"],
        ),
        patch.object(reconciler, "_reconcile_zones", new=phases["_reconcile_zones"]),
        patch.object(
            reconciler,
            "_reconcile_cert_assignments",
            new=phases["_reconcile_cert_assignments"],
        ),
        patch.object(
            reconciler,
            "_resume_pending_migrations",
            new=phases["_resume_pending_migrations"],
        ),
        patch.object(
            reconciler, "_reconcile_ipv6_zones", new=phases["_reconcile_ipv6_zones"]
        ),
    ):
        await reconciler._reconcile_all()

    recover_revocations.assert_awaited_once()
    for name, mock in phases.items():
        mock.assert_awaited_once()


@pytest.mark.asyncio
async def test_unresolvable_admin_ip_conflict_escalates_once() -> None:
    import api.scheduling.scheduler as sched

    conflict_ip = "192.168.1.7"
    conflict_mac = "08:be:ac:11:22:33"

    db_mock = MagicMock()
    db_mock.smembers = AsyncMock(return_value={"CERT1"})
    db_mock.mget = AsyncMock(
        return_value=[{"ip_address": conflict_ip, "mac_address": conflict_mac}]
    )
    db_mock.keys = AsyncMock(return_value=[])

    arping_result = MagicMock()
    arping_result.return_code = 1

    escalate_spy = AsyncMock()

    sched._arp_conflict_state.clear()
    sched._arp_conflict_state[conflict_ip] = {
        "last_logged": __import__("datetime").datetime.now(__import__("datetime").UTC),
        "last_reconciled": None,
        "consecutive_failures": 0,
        "reconcile_attempts": sched._ARP_ESCALATE_AFTER_ATTEMPTS - 1,
        "escalated": False,
        "mac": conflict_mac,
        "cert_key": "admin_static_ip:CERT1",
        "suppressed": False,
    }

    with (
        patch("api.core.database.db", new=db_mock),
        patch(
            "api.infrastructure.system.command_executor.CommandExecutor."
            "execute_validated_command",
            new=AsyncMock(return_value=arping_result),
        ),
        patch.object(sched, "run_ip_reconciler", new=AsyncMock()),
        patch.object(sched, "_escalate_unresolvable_arp_conflict", new=escalate_spy),
    ):
        await sched.run_arp_conflict_scan()
        escalate_spy.assert_awaited_once()
        assert sched._arp_conflict_state[conflict_ip]["escalated"] is True

        sched._arp_conflict_state[conflict_ip]["last_reconciled"] = None
        await sched.run_arp_conflict_scan()
        escalate_spy.assert_awaited_once()

    sched._arp_conflict_state.clear()


def test_max_pass_seconds_default_below_interval() -> None:
    from api.core.config import get_config

    cfg = get_config().network
    assert cfg.IP_RECONCILER_MAX_PASS_SECONDS < cfg.IP_RECONCILER_INTERVAL_MINUTES * 60


def test_arping_responder_mac_parsing() -> None:
    import api.scheduling.scheduler as sched

    out = (
        "ARPING 192.168.1.8 from 0.0.0.0 br-lan\n"
        "Unicast reply from 192.168.1.8 [08:BE:AC:11:22:33]  0.700ms\n"
    )
    assert sched._arping_responder_mac(out) == "08:be:ac:11:22:33"
    assert sched._arping_responder_mac("") is None
    assert sched._arping_responder_mac(None) is None
    assert sched._arping_responder_mac(MagicMock()) is None


@pytest.mark.asyncio
async def test_owner_reply_is_not_a_conflict() -> None:
    import api.scheduling.scheduler as sched

    ip = "192.168.1.8"
    mac = "08:be:ac:11:22:33"

    db_mock = MagicMock()
    db_mock.smembers = AsyncMock(return_value={"CERT1"})
    db_mock.mget = AsyncMock(return_value=[{"ip_address": ip, "mac_address": mac}])
    db_mock.keys = AsyncMock(return_value=[])

    arping_result = MagicMock()
    arping_result.return_code = 1
    arping_result.stdout = f"Unicast reply from {ip} [{mac.upper()}]  0.6ms"

    recon_spy = AsyncMock()
    sched._arp_conflict_state.clear()
    with (
        patch("api.core.database.db", new=db_mock),
        patch(
            "api.infrastructure.system.command_executor.CommandExecutor."
            "execute_validated_command",
            new=AsyncMock(return_value=arping_result),
        ),
        patch.object(sched, "run_ip_reconciler", new=recon_spy),
    ):
        await sched.run_arp_conflict_scan()

    assert ip not in sched._arp_conflict_state
    recon_spy.assert_not_awaited()
    sched._arp_conflict_state.clear()


@pytest.mark.asyncio
async def test_foreign_reply_is_a_conflict() -> None:
    import api.scheduling.scheduler as sched

    ip = "192.168.1.8"
    reserved_mac = "08:be:ac:11:22:33"
    foreign_mac = "de:ad:be:ef:00:99"

    db_mock = MagicMock()
    db_mock.smembers = AsyncMock(return_value={"CERT1"})
    db_mock.mget = AsyncMock(
        return_value=[{"ip_address": ip, "mac_address": reserved_mac}]
    )
    db_mock.keys = AsyncMock(return_value=[])

    arping_result = MagicMock()
    arping_result.return_code = 1
    arping_result.stdout = f"Unicast reply from {ip} [{foreign_mac.upper()}]  0.6ms"

    sched._arp_conflict_state.clear()
    with (
        patch("api.core.database.db", new=db_mock),
        patch(
            "api.infrastructure.system.command_executor.CommandExecutor."
            "execute_validated_command",
            new=AsyncMock(return_value=arping_result),
        ),
        patch.object(sched, "run_ip_reconciler", new=AsyncMock()),
    ):
        await sched.run_arp_conflict_scan()

    assert ip in sched._arp_conflict_state
    sched._arp_conflict_state.clear()


def _phase_b_db(zone_id: str) -> MagicMock:
    fake = MagicMock()
    fake.scan = AsyncMock(return_value=(0, ["zone_assignment:aa:bb:cc:dd:ee:01"]))
    fake.smembers = AsyncMock(return_value={f"network_zone:{zone_id}"})
    fake.set = AsyncMock(return_value=True)
    fake.mget = AsyncMock(
        side_effect=[
            [
                {
                    "zone_id": zone_id,
                    "device_mac": "aa:bb:cc:dd:ee:01",
                    "is_active": True,
                }
            ],
            [{"zone_id": zone_id}],
            [None],
        ]
    )
    return fake


@pytest.mark.asyncio
@pytest.mark.parametrize("changed", [True, False])
async def test_phase_b_reloads_dnsmasq_for_unapplied_hosts(changed: bool) -> None:
    reconciler = IPReconciler()
    dhcp_svc = MagicMock(
        generate_flat_mode_hosts=AsyncMock(return_value=changed),
        reload_dnsmasq=AsyncMock(return_value=True),
    )
    with patch("api.auth.services.ip_reconciler.db", new=_phase_b_db("trusted")):
        await reconciler._reconcile_zones(is_flat=True, dhcp_svc=dhcp_svc)

    dhcp_svc.generate_flat_mode_hosts.assert_awaited_once_with(
        "trusted", raise_on_error=True
    )
    dhcp_svc.reload_dnsmasq.assert_awaited_once()
