from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from pydantic import ValidationError

from api.wp_agent import ingest, service, store, stream
from api.wp_agent.errors import (
    WPAgentConflictError,
    WPAgentForbiddenError,
    WPAgentNotFoundError,
    WPAgentStorageError,
    WPAgentValidationError,
)
from api.wp_agent.models import (
    HeartbeatFrame,
    HostMeta,
    TelemetryBatch,
    WPAgentRecord,
)

AGENT = "550e8400-e29b-41d4-a716-446655440555"
BOOT = "boot-aaaa"


class SlowDB:

    def __init__(self) -> None:
        self.data: dict[str, object] = {}
        self.fail = False
        self.durable_writes = 0

    async def get(self, key):
        await asyncio.sleep(0)
        return self.data.get(key)

    async def set(self, key, value, expire=None, durable=True):
        await asyncio.sleep(0)
        if self.fail:
            return False
        self.durable_writes += durable
        self.data[key] = value
        return True

    async def set_nx(self, key, value, expire=None):
        if key in self.data:
            return False
        self.data[key] = value
        return True

    async def delete(self, key):
        return self.data.pop(key, None) is not None


@pytest.fixture
def audit(monkeypatch):
    mock = AsyncMock()
    monkeypatch.setattr(ingest.audit_logger, "log_security_event", mock)
    return mock


@pytest.fixture
async def db(monkeypatch, audit):
    fake = SlowDB()
    monkeypatch.setattr(store, "db", fake)
    monkeypatch.setattr(service, "db", fake)
    monkeypatch.setattr(ingest, "db", fake)
    monkeypatch.setattr(ingest, "_push_admin_alert", AsyncMock())
    monkeypatch.setattr(store, "_last_durable", {})
    monkeypatch.setattr(store, "_agent_locks", {})
    monkeypatch.setattr(
        "api.core.config._get_system_value",
        lambda k, d=None, t=None: True if k == "WP_AGENT_ENABLED" else d,
    )
    await store.save_agent(
        WPAgentRecord(
            agent_id=AGENT,
            label="blog",
            status="online",
            cert_serial="1",
            created_by="admin",
            created_at=datetime.now(UTC).isoformat(),
        )
    )
    return fake


def _fim(n: int, **extra) -> dict:
    return {
        "event_id": f"fim_{n}",
        "severity": "critical",
        "zone": "uploads",
        "path": f"wp-content/uploads/{n}.php",
        "reason": "executable_in_uploads",
        **extra,
    }


def _payload(seq: int, boot: str = BOOT, **extra) -> dict:
    return {
        "type": "telemetry_batch",
        "seq": seq,
        "boot_id": boot,
        "timestamp": datetime.now(UTC).isoformat(),
        "host": {"hostname": "h"},
        **extra,
    }


async def _send(seq: int, boot: str = BOOT, **extra) -> int:
    batch, rejected = ingest.parse_telemetry(_payload(seq, boot, **extra))
    return await ingest.ingest_telemetry_batch(AGENT, batch, rejected)


async def _beat(seq: int, boot: str = BOOT, **extra) -> None:
    await ingest.ingest_heartbeat(AGENT, HeartbeatFrame(seq=seq, boot_id=boot, **extra))


async def _reasons() -> list[str | None]:
    return [a.reason for a in (await store.list_alerts(AGENT))[1]]


@pytest.mark.asyncio
async def test_concurrent_writers_do_not_undo_each_other(db) -> None:
    await _send(1, fim_alerts=[_fim(0)])
    await asyncio.gather(
        *(_send(n + 2, fim_alerts=[_fim(n + 1)]) for n in range(6)),
        service.acknowledge_alert(AGENT, "fim_0", "admin"),
        _beat(20, agent_version="9.9.9"),
    )
    total, alerts = await store.list_alerts(AGENT)
    record = await store.get_agent(AGENT)
    assert total == 7
    assert [a.event_id for a in alerts if a.acknowledged] == ["fim_0"]
    assert (record.open_alert_count, record.agent_version) == (6, "9.9.9")
    assert record.last_seq == 20


@pytest.mark.asyncio
async def test_revoked_and_deleted_agents_do_not_come_back(db, monkeypatch) -> None:
    ca = SimpleNamespace(revoke_certificate=AsyncMock(return_value={"success": True}))
    monkeypatch.setattr(service, "get_internal_ca_manager", lambda: ca)
    await _send(1, fim_alerts=[_fim(0)])
    results = await asyncio.gather(
        service.revoke_agent(AGENT, "admin"),
        *(_send(n, fim_alerts=[_fim(n)]) for n in range(2, 5)),
        return_exceptions=True,
    )
    assert any(isinstance(r, WPAgentForbiddenError) for r in results)
    await service.acknowledge_alert(AGENT, "fim_0", "admin")
    assert (await store.get_agent(AGENT)).status == "revoked"

    await service.delete_agent(AGENT, "admin")
    with pytest.raises(WPAgentNotFoundError):
        await service.acknowledge_alert(AGENT, "fim_0", "admin")
    assert await store.list_agents() == []


@pytest.mark.asyncio
async def test_failed_ca_revocation_is_visible_and_can_be_repeated(
    db, monkeypatch
) -> None:
    revoke = AsyncMock(return_value={"success": False, "error": "disk"})
    monkeypatch.setattr(
        service,
        "get_internal_ca_manager",
        lambda: SimpleNamespace(revoke_certificate=revoke),
    )
    record = await service.revoke_agent(AGENT, "admin")
    assert (record.status, record.ca_revocation_failed) == ("revoked", True)
    revoke.return_value = {"success": True}
    record = await service.revoke_agent(AGENT, "admin")
    assert (record.status, record.ca_revocation_failed) == ("revoked", False)


@pytest.mark.asyncio
async def test_a_lost_write_is_not_acknowledged(db) -> None:
    db.fail = True
    ws = SimpleNamespace(send_json=AsyncMock())
    handle = stream.AgentStreamHandle(ws=ws)
    frame = json.dumps(_payload(1, fim_alerts=[_fim(1)]))
    with pytest.raises(WPAgentStorageError):
        await stream._handle_stream_message(handle, AGENT, frame, 32768)
    ws.send_json.assert_not_awaited()

    db.fail = False
    await stream._handle_stream_message(handle, AGENT, frame, 32768)
    ws.send_json.assert_awaited_once_with(
        {"type": "ack", "seq": 1, "accepted_alerts": 1}
    )


@pytest.mark.asyncio
async def test_only_a_real_rollback_is_reported(db) -> None:
    await _send(100)
    await _send(100)
    await _send(70)
    assert await _reasons() == []
    await _send(20)
    assert await _reasons() == ["seq_rollback"]


@pytest.mark.asyncio
async def test_wiped_agent_state_is_one_alert(db) -> None:
    await _send(500)
    for seq in range(1, 6):
        await _beat(seq, boot="boot-bbbb")
    assert await _reasons() == ["agent_state_recreated"]
    assert (await store.get_agent(AGENT)).last_seq == 5


@pytest.mark.asyncio
async def test_one_bad_item_costs_only_itself(db, audit) -> None:
    accepted = await _send(
        1,
        fim_alerts=[_fim(1), _fim(2, path="x" * 600), _fim(3)],
        release_verification={"wp_core_ok": "maybe"},
    )
    assert accepted == 3
    alert = next(
        a for a in (await store.list_alerts(AGENT))[1] if a.category == "health"
    )
    assert "fim_alerts.path: string_too_long" in alert.diff_summary
    assert "xxx" not in alert.diff_summary
    assert await _send(2, fim_alerts=[_fim(4, path="x" * 600)]) == 1
    assert await _send(3, fim_alerts=[_fim(5, path="x" * 600)]) == 0


@pytest.mark.asyncio
async def test_too_many_items_are_reported_not_refused(db) -> None:
    assert await _send(1, fim_alerts=[_fim(n) for n in range(70)]) == 65


@pytest.mark.asyncio
async def test_unreadable_frame_leaves_a_trace(db, audit) -> None:
    ws = SimpleNamespace(send_json=AsyncMock())
    handle = stream.AgentStreamHandle(ws=ws)
    frame = json.dumps({"type": "heartbeat", "seq": 0, "boot_id": BOOT})
    await stream._handle_stream_message(handle, AGENT, frame, 32768)
    ws.send_json.assert_awaited_once_with(
        {"type": "error", "error": "schema_validation_failed"}
    )
    assert audit.await_args.kwargs["event_type"] == "wp_agent_frame_refused"


@pytest.mark.asyncio
async def test_a_failed_sensor_is_one_alert_and_degrades_the_host(db) -> None:
    broken = [{"name": "database", "site_id": "wp1", "state": "error", "detail": "x"}]
    fine = [{"name": "database", "site_id": "wp1", "state": "limited"}]
    await _beat(1, sensors=broken)
    await _beat(2, sensors=broken)
    assert await _reasons() == ["sensor_error"]
    assert (await store.get_agent(AGENT)).status == "degraded"
    await _beat(3, sensors=fine)
    assert (await store.get_agent(AGENT)).status == "online"
    await _beat(4, sensors=broken)
    assert await _reasons() == ["sensor_error", "sensor_error"]
    await _beat(5)
    assert (await store.get_agent(AGENT)).sensors[0].state == "error"


@pytest.mark.asyncio
async def test_lost_reports_are_counted(db) -> None:
    await _beat(1, lost_frames=0)
    await _beat(2, lost_frames=4)
    await _beat(3, lost_frames=4)
    assert await _reasons() == ["reports_lost"]


@pytest.mark.asyncio
async def test_heartbeats_spare_the_sd_card(db) -> None:
    await _beat(1)
    before = db.durable_writes
    for seq in range(2, 12):
        await _beat(seq)
    assert db.durable_writes == before
    assert (await store.get_agent(AGENT)).last_seq == 11


@pytest.mark.asyncio
async def test_alerts_age_one_by_one(db) -> None:
    await _send(1, fim_alerts=[_fim(1), _fim(2)])
    key = f"wp_agent:alerts:{AGENT}"
    stored = json.loads(db.data[key])
    stored[1]["received_at"] = (datetime.now(UTC) - timedelta(days=31)).isoformat()
    db.data[key] = json.dumps(stored)
    await _send(2, fim_alerts=[_fim(3)])
    assert [a.event_id for a in (await store.list_alerts(AGENT))[1]] == [
        "fim_3",
        "fim_1",
    ]


def test_full_history_gives_up_acknowledged_alerts_first() -> None:
    alerts = [{"id": n, "acknowledged": n in (1, 3)} for n in range(5)]
    assert [a["id"] for a in store._trim_history(alerts, 4)] == [0, 1, 2, 4]
    assert [a["id"] for a in store._trim_history(alerts, 2)] == [0, 2]


@pytest.mark.asyncio
async def test_only_the_baseline_the_admin_saw_is_approved(db) -> None:
    def baseline(char: str) -> dict:
        return {"wp_core_ok": True, "baseline_hash": char * 64}

    await _send(1, release_verification=baseline("a"))
    await service.approve_agent_baseline(AGENT, "a" * 64, "admin")
    await _send(2, release_verification=baseline("b"))
    await _send(3, release_verification=baseline("c"))
    with pytest.raises(WPAgentConflictError):
        await service.approve_agent_baseline(AGENT, "b" * 64, "admin")
    assert (await store.get_agent(AGENT)).pinned_baseline_hash == "a" * 64
    await service.approve_agent_baseline(AGENT, "c" * 64, "admin")
    assert (await store.get_agent(AGENT)).pinned_baseline_hash == "c" * 64


@pytest.mark.asyncio
async def test_core_failure_shows_while_a_baseline_waits(db) -> None:
    ok = {"wp_core_ok": True, "baseline_hash": "a" * 64}
    await _send(1, release_verification=ok)
    bad = {"wp_core_ok": False, "baseline_hash": "b" * 64, "reason": "s:modified:x"}
    await _send(2, release_verification=bad)
    assert sorted(await _reasons()) == ["baseline_hash_changed", "s:modified:x"]


@pytest.mark.asyncio
async def test_old_certificate_works_until_the_new_one_is_used(db, monkeypatch) -> None:
    signed = iter(("2", "3"))
    monkeypatch.setattr(service, "_validate_csr", lambda *_a: object())

    async def sign(agent_id, _csr, _cfg):
        return service.EnrollResponse(
            agent_id=agent_id,
            cert_pem="c",
            ca_chain_pem="c",
            cert_serial=next(signed),
            cert_not_after="2027-01-30T00:00:00+00:00",
        )

    monkeypatch.setattr(service, "_sign_agent_csr", sign)
    await service.reenroll_agent_csr(AGENT, "1", "csr")
    await service.reenroll_agent_csr(AGENT, "1", "csr")
    record = await store.get_agent(AGENT)
    assert (record.cert_serial, record.pending_cert_serial) == ("1", "3")

    await service.promote_agent_cert(AGENT, "3")
    record = await store.get_agent(AGENT)
    assert (record.cert_serial, record.pending_cert_serial) == ("3", None)
    with pytest.raises(WPAgentForbiddenError):
        await service.reenroll_agent_csr(AGENT, "1", "csr")


@pytest.mark.asyncio
async def test_audit_log_holds_no_wordpress_login(db, audit) -> None:
    await _send(
        1,
        db_anomalies=[
            {
                "event_id": "db_1",
                "severity": "critical",
                "type": "new_admin_user",
                "user_login": "jan.kowalski",
                "email_sha256_16": "a1b2c3d4e5f60718",
                "observed_at": "2026-12-27T00:00:00Z",
            }
        ],
    )
    assert (await store.list_alerts(AGENT))[1][0].user_login == "jan.kowalski"
    logged = json.dumps([c.kwargs for c in audit.await_args_list])
    assert "jan.kowalski" not in logged
    assert "a1b2c3d4e5f60718" not in logged


@pytest.mark.asyncio
async def test_closed_streams_free_their_slot(monkeypatch) -> None:
    handle = stream.AgentStreamHandle(ws=SimpleNamespace(close=AsyncMock()))
    monkeypatch.setattr(stream, "_ACTIVE_STREAMS", {AGENT: handle})
    await stream.close_all_agent_streams("disabled")
    handle.ws.close.assert_awaited_once()
    assert stream._ACTIVE_STREAMS == {}
    assert not hasattr(stream, "_OPEN_COUNT")


def test_envelope_errors_still_refuse_the_frame(monkeypatch) -> None:
    with pytest.raises(ValidationError):
        ingest.parse_telemetry({"type": "telemetry_batch", "seq": 1})
    batch, rejected = ingest.parse_telemetry(_payload(1))
    assert isinstance(batch, TelemetryBatch) and not rejected
    assert batch.host == HostMeta(hostname="h")


def test_small_alerts_do_not_push_out_an_open_critical_one() -> None:
    flood = [{"id": n, "severity": "low"} for n in range(5)]
    alerts = [*flood, {"id": "old", "severity": "critical"}]
    assert [a["id"] for a in store._trim_history(alerts, 3)] == [0, 1, "old"]


@pytest.mark.asyncio
async def test_a_damaged_alert_does_not_hide_the_others(db) -> None:
    await _send(1, fim_alerts=[_fim(1), _fim(2)])
    key = f"wp_agent:alerts:{AGENT}"
    stored = json.loads(db.data[key])
    stored[0]["severity"] = "unheard_of"
    db.data[key] = json.dumps(stored)
    total, alerts = await store.list_alerts(AGENT)
    assert total == 2
    assert len(alerts) == 1


@pytest.mark.asyncio
async def test_rejected_reports_are_announced_again_after_a_good_batch(db) -> None:
    bad = {"fim_alerts": [{**_fim(1), "severity": "unheard_of"}]}

    async def count() -> int:
        return (await _reasons()).count("reports_rejected")

    await _send(1, **bad)
    await _send(2, **bad)
    assert await count() == 1
    await _send(3)
    await _send(4, **bad)
    assert await count() == 1
    await _send(5)
    db.data.pop(f"wp_agent:event_cd:{AGENT}:reports_rejected")
    await _send(6, **bad)
    assert await count() == 2


@pytest.mark.asyncio
async def test_the_verdict_carries_the_time_of_the_check(db) -> None:
    await _send(1)
    assert (await store.get_agent(AGENT)).release_checked_at is None
    batch, rejected = ingest.parse_telemetry(
        _payload(2, release_verification={"wp_core_ok": True})
    )
    await ingest.ingest_telemetry_batch(AGENT, batch, rejected)
    await _send(3)
    assert (await store.get_agent(AGENT)).release_checked_at == batch.timestamp


@pytest.mark.asyncio
async def test_agent_is_deleted_only_when_its_certificate_is_revoked(db) -> None:
    with pytest.raises(WPAgentValidationError, match="revoke_agent"):
        await service.delete_agent(AGENT, "admin")
    async with store.edit_agent(AGENT) as edit:
        edit.record.status = "revoked"
        edit.record.ca_revocation_failed = True
    with pytest.raises(WPAgentValidationError, match="repeat_revocation"):
        await service.delete_agent(AGENT, "admin")
    async with store.edit_agent(AGENT, allow_revoked=True) as edit:
        edit.record.ca_revocation_failed = False
    await service.delete_agent(AGENT, "admin")
    assert await store.list_agents() == []
    assert not [k for k in db.data if AGENT in k and "event_cd" not in k]


@pytest.mark.asyncio
async def test_a_failed_delete_keeps_the_agent_on_the_page(db, monkeypatch) -> None:
    async with store.edit_agent(AGENT) as edit:
        edit.record.status = "revoked"
    with monkeypatch.context() as broken:
        broken.setattr(db, "delete", AsyncMock(return_value=False))
        with pytest.raises(WPAgentStorageError):
            await service.delete_agent(AGENT, "admin")
    assert [a.agent_id for a in await store.list_agents()] == [AGENT]
    await service.delete_agent(AGENT, "admin")


@pytest.mark.asyncio
async def test_an_interrupted_save_leaves_no_hidden_record(db, monkeypatch) -> None:
    record = (await store.get_agent(AGENT)).model_copy(update={"agent_id": "b" * 32})
    real_set = db.set

    async def fail_on_index(key, value, **kw):
        return False if key == "wp_agent:registry" else await real_set(key, value, **kw)

    monkeypatch.setattr(db, "set", fail_on_index)
    with pytest.raises(WPAgentStorageError):
        await store.save_agent(record)
    assert f"wp_agent:record:{record.agent_id}" not in db.data


@pytest.mark.asyncio
async def test_many_alerts_are_reviewed_at_once_but_no_unseen_one(db) -> None:
    await _send(1, fim_alerts=[_fim(n) for n in range(40)])
    seen = {a.event_id for a in (await store.list_alerts(AGENT))[1]}
    await _send(2, fim_alerts=[_fim(99)])
    assert await service.acknowledge_alerts(AGENT, seen | {"gone"}, "admin") == 40
    left = [
        a.event_id for a in (await store.list_alerts(AGENT))[1] if not a.acknowledged
    ]
    assert left == ["fim_99"]
    assert (await store.get_agent(AGENT)).open_alert_count == 1
    with pytest.raises(WPAgentNotFoundError):
        await service.acknowledge_alerts(AGENT, {"gone"}, "admin")
