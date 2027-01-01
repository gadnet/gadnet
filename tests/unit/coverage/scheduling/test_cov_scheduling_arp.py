from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.core.db_utils.constants import mac_cert_binding_key
from api.scheduling import scheduler as S

pytestmark = pytest.mark.asyncio

OWNER = "aa:bb:cc:dd:ee:01"
FOREIGN = "08:BE:AC:12:34:56"


def _reply(mac: str | None, rc: int = 1):
    line = f"Unicast reply from 192.168.1.8 [{mac}]  0.7ms" if mac else "1 reply"
    return SimpleNamespace(return_code=rc, stdout=line)


@pytest.fixture
def arp(monkeypatch, fake_db, sched_log):
    from api.infrastructure.logging import audit_logger as al_mod
    from api.infrastructure.notifications import notification_system as ns_mod
    from api.infrastructure.system.command_executor import CommandExecutor

    state: dict = {}
    monkeypatch.setattr(S, "_arp_conflict_state", state)

    replies: dict[str, object] = {}
    probed: list[list[str]] = []

    async def fake_exec(cmd, **kwargs):
        probed.append(cmd)
        r = replies.get(cmd[-1], SimpleNamespace(return_code=0, stdout=""))
        if isinstance(r, Exception):
            raise r
        return r

    monkeypatch.setattr(
        CommandExecutor, "execute_validated_command", staticmethod(fake_exec)
    )
    reconcile = AsyncMock()
    monkeypatch.setattr(S, "run_ip_reconciler", reconcile)
    audit = SimpleNamespace(log_security_event=AsyncMock())
    notify = SimpleNamespace(send_admin_security_alert=AsyncMock())
    monkeypatch.setattr(al_mod, "audit_logger", audit)
    monkeypatch.setattr(ns_mod, "notification_system", notify)

    def reserve(serial: str, ip: str, mac: str | None = OWNER, indexed=True):
        rec = {"ip_address": ip}
        if mac:
            rec["mac_address"] = mac
        fake_db.store[f"admin_static_ip:{serial}"] = rec
        if indexed:
            fake_db.sets.setdefault("admin_static_ips:index", set()).add(serial)

    return SimpleNamespace(
        state=state,
        replies=replies,
        probed=probed,
        reconcile=reconcile,
        audit=audit,
        notify=notify,
        db=fake_db,
        log=sched_log,
        reserve=reserve,
    )


def _age(state_entry: dict, field: str, minutes: int) -> None:
    state_entry[field] = datetime.now(UTC) - timedelta(minutes=minutes)


@pytest.mark.parametrize(
    ("stdout", "expected"),
    [
        ("Unicast reply from 1.2.3.4 [08:BE:AC:12:34:56]  0.7ms", "08:be:ac:12:34:56"),
        ("Unicast reply from 1.2.3.4 0.7ms", None),
        ("", None),
        (None, None),
        (b"bytes", None),
    ],
)
def test_arping_responder_mac(stdout, expected):
    assert S._arping_responder_mac(stdout) == expected


async def test_responder_shares_certificate(fake_db):
    fake_db.store[mac_cert_binding_key("08:be:ac:12:34:56")] = {
        "certificate_serial": "S1"
    }
    assert await S._responder_shares_certificate(
        "admin_static_ip:S1", "08:be:ac:12:34:56"
    )
    assert not await S._responder_shares_certificate(
        "admin_static_ip:S2", "08:be:ac:12:34:56"
    )
    assert not await S._responder_shares_certificate(
        "admin_static_ip:", "08:be:ac:12:34:56"
    )
    assert not await S._responder_shares_certificate("noserial", "08:be:ac:12:34:56")
    assert not await S._responder_shares_certificate(
        "admin_static_ip:S1", "11:11:11:11:11:11"
    )
    fake_db.store[mac_cert_binding_key("22:22:22:22:22:22")] = "string-binding"
    assert not await S._responder_shares_certificate(
        "admin_static_ip:S1", "22:22:22:22:22:22"
    )
    fake_db.fail["get"] = ConnectionError("down")
    assert not await S._responder_shares_certificate(
        "admin_static_ip:S1", "08:be:ac:12:34:56"
    )


async def test_escalation_survives_audit_and_notify_failure(arp):
    arp.audit.log_security_event.side_effect = RuntimeError("audit")
    arp.notify.send_admin_security_alert.side_effect = RuntimeError("push")
    await S._escalate_unresolvable_arp_conflict("192.168.1.8", FOREIGN, "k", 3)
    assert arp.log.any("warning", "audit emission failed")
    assert arp.log.any("warning", "admin alert failed")


async def test_no_reservations_probes_nothing(arp):
    await S.run_arp_conflict_scan()
    assert arp.probed == []
    arp.reconcile.assert_not_awaited()


async def test_keys_fallback_when_index_cold_or_broken(arp):
    arp.reserve("S1", "192.168.1.8", indexed=False)
    await S.run_arp_conflict_scan()
    assert arp.probed and arp.probed[0][-1] == "192.168.1.8"
    assert arp.probed[0][:3] == ["arping", "-D", "-c"]
    arp.probed.clear()
    arp.db.fail["smembers"] = ConnectionError("x")
    await S.run_arp_conflict_scan()
    assert len(arp.probed) == 1


async def test_owner_answering_is_not_a_conflict(arp):
    arp.reserve("S1", "192.168.1.8", mac=OWNER.upper())
    arp.replies["192.168.1.8"] = _reply(OWNER)
    await S.run_arp_conflict_scan()
    assert arp.state == {}
    arp.reconcile.assert_not_awaited()


async def test_rotated_mac_with_same_certificate_is_not_a_conflict(arp):
    arp.reserve("S1", "192.168.1.8")
    arp.db.store[mac_cert_binding_key(FOREIGN.lower())] = {"certificate_serial": "S1"}
    arp.replies["192.168.1.8"] = _reply(FOREIGN)
    await S.run_arp_conflict_scan()
    assert arp.state == {}
    arp.reconcile.assert_not_awaited()


async def test_foreign_device_conflict_lifecycle(arp):
    ip = "192.168.1.8"
    arp.reserve("S1", ip)
    arp.replies[ip] = _reply(FOREIGN)

    await S.run_arp_conflict_scan()
    st = arp.state[ip]
    assert st["reconcile_attempts"] == 1 and st["last_reconciled"] is not None
    assert st["cert_key"] == "admin_static_ip:S1"
    assert arp.log.any("warning", "NEW conflict detected")
    assert arp.reconcile.await_count == 1

    await S.run_arp_conflict_scan()
    assert arp.reconcile.await_count == 1

    for _ in range(2):
        _age(st, "last_reconciled", 6)
        _age(st, "last_logged", 11)
        await S.run_arp_conflict_scan()
    assert arp.reconcile.await_count == 3
    assert arp.log.any("warning", "Ongoing conflict")

    assert st["escalated"] is True
    arp.audit.log_security_event.assert_awaited_once()
    assert (
        arp.audit.log_security_event.await_args.kwargs["event_type"]
        == "admin_ip_conflict_unresolved"
    )
    arp.notify.send_admin_security_alert.assert_awaited_once()
    _age(st, "last_reconciled", 6)
    await S.run_arp_conflict_scan()
    arp.audit.log_security_event.assert_awaited_once()

    arp.replies[ip] = SimpleNamespace(return_code=0, stdout="")
    await S.run_arp_conflict_scan()
    assert arp.state == {}
    assert arp.log.any("info", "Conflict resolved")


async def test_reply_without_mac_counts_as_conflict(arp):
    arp.reserve("S1", "192.168.1.9", mac=None)
    arp.replies["192.168.1.9"] = _reply(None)
    await S.run_arp_conflict_scan()
    assert "192.168.1.9" in arp.state


async def test_bad_records_and_probe_errors_are_skipped(arp):
    arp.reserve("S1", "192.168.1.8")
    arp.db.store["admin_static_ip:S2"] = {"mac_address": OWNER}
    arp.db.store["admin_static_ip:S3"] = "corrupt"
    arp.db.sets["admin_static_ips:index"].update({"S2", "S3"})
    arp.replies["192.168.1.8"] = OSError("arping missing")
    await S.run_arp_conflict_scan()
    assert len(arp.probed) == 1
    assert arp.state == {}


async def test_processing_error_is_suppressed_per_result(arp, monkeypatch):
    arp.reserve("S1", "192.168.1.8")
    arp.replies["192.168.1.8"] = SimpleNamespace(return_code=1)
    await S.run_arp_conflict_scan()
    assert arp.state == {}


async def test_reconciler_failures_suppress_after_limit(arp):
    ip = "192.168.1.8"
    arp.reserve("S1", ip)
    arp.replies[ip] = _reply(FOREIGN)
    arp.reconcile.side_effect = RuntimeError("dnsmasq")
    await S.run_arp_conflict_scan()
    st = arp.state[ip]
    assert st["consecutive_failures"] == 1 and st["last_reconciled"] is None
    for _ in range(S._ARP_MAX_CONSECUTIVE_FAILURES - 1):
        await S.run_arp_conflict_scan()
    assert st["suppressed"] is True
    assert arp.log.any("error", "Giving up on conflict")
    calls = arp.reconcile.await_count
    await S.run_arp_conflict_scan()
    assert arp.reconcile.await_count == calls


async def test_scan_wide_failure_is_logged(arp):
    arp.reserve("S1", "192.168.1.8")

    async def broken_mget(_keys):
        raise ConnectionError("mget")

    arp.db.mget = broken_mget
    await S.run_arp_conflict_scan()
    assert arp.log.any("error", "ARP conflict scan failed")


async def test_real_reconciler_failure_counts_as_failure(arp, monkeypatch):
    from api.auth.services import ip_reconciler

    class Broken:
        async def run_once(self):
            raise RuntimeError("dnsmasq reload failed")

    monkeypatch.setattr(ip_reconciler, "IPReconciler", Broken)
    monkeypatch.setattr(S, "run_ip_reconciler", _REAL_RUN_IP_RECONCILER)
    ip = "192.168.1.8"
    arp.reserve("S1", ip)
    arp.replies[ip] = _reply(FOREIGN)
    await S.run_arp_conflict_scan()
    assert arp.state[ip]["consecutive_failures"] == 1


_REAL_RUN_IP_RECONCILER = S.run_ip_reconciler
