from __future__ import annotations

import fnmatch
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.infrastructure.notifications.dispatch import (
    COOLDOWN_PREFIX,
    PUSH_QUEUE_KEY,
    notify_threat,
)

_MAC = "aa:bb:cc:dd:ee:ff"
_SUB_KEY = "push_subscription:admin-uuid:abc"


class _FakeDB:
    def __init__(self, store: dict[str, Any] | None = None):
        self.store: dict[str, Any] = dict(store or {})
        self.queue: list[Any] = []
        self.counters: dict[str, int] = {}
        self.deleted: list[str] = []

    async def scan(self, cursor=0, match="*", count=100):
        return 0, [k for k in list(self.store) if fnmatch.fnmatch(k, match)]

    async def mget(self, keys):
        return [self.store.get(k) for k in keys]

    async def get(self, key):
        return self.store.get(key)

    async def set(self, key, value, expire=None, **_kw):
        self.store[key] = value
        return True

    async def set_nx(self, key, value, expire=None):
        if key in self.store:
            return False
        self.store[key] = value
        return True

    async def delete(self, key):
        self.deleted.append(key)
        self.store.pop(key, None)
        return True

    async def incr(self, key, amount=1):
        self.counters[key] = self.counters.get(key, 0) + amount
        return self.counters[key]

    async def expire(self, key, seconds):
        return True

    async def rpush(self, key, *values):
        assert key == PUSH_QUEUE_KEY
        self.queue.extend(values)
        return len(self.queue)

    async def zadd(self, key, member, score):
        return 1


def _db_with_subscription() -> _FakeDB:
    return _FakeDB(
        {
            "users:admin-uuid": {
                "uuid": "admin-uuid",
                "roles": ["admin"],
                "is_active": True,
            },
            _SUB_KEY: {"user_uuid": "admin-uuid", "endpoint": "https://x/y"},
        }
    )


def _audit():
    a = MagicMock()
    a.log_security_event = AsyncMock()
    return a


@pytest.mark.asyncio
async def test_a_threat_reaches_the_push_queue():
    db = _db_with_subscription()
    sent = await notify_threat(
        db,
        event_key="tlsfp:192.0.2.5",
        notification_type="security",
        title="t",
        body="b",
        severity="high",
    )
    assert sent == 1
    assert len(db.queue) == 1
    assert db.queue[0]["tag"] == "tlsfp:192.0.2.5"
    assert db.queue[0]["severity"] == "high"


@pytest.mark.asyncio
async def test_a_repeat_inside_the_cooldown_is_suppressed():
    db = _db_with_subscription()
    first = await notify_threat(
        db,
        event_key="tlsfp:192.0.2.5",
        notification_type="security",
        title="t",
        body="b",
        severity="high",
        cooldown_seconds=3600,
    )
    second = await notify_threat(
        db,
        event_key="tlsfp:192.0.2.5",
        notification_type="security",
        title="t",
        body="b",
        severity="high",
        cooldown_seconds=3600,
    )
    assert (first, second) == (1, 0)
    assert len(db.queue) == 1
    assert f"{COOLDOWN_PREFIX}tlsfp:192.0.2.5" in db.store


@pytest.mark.asyncio
async def test_the_cooldown_is_per_event_not_global():
    db = _db_with_subscription()
    await notify_threat(
        db,
        event_key="tlsfp:192.0.2.5",
        notification_type="security",
        title="t",
        body="b",
        cooldown_seconds=3600,
    )
    other = await notify_threat(
        db,
        event_key="tlsfp:198.51.100.7",
        notification_type="security",
        title="t",
        body="b",
        cooldown_seconds=3600,
    )
    assert other == 1
    assert len(db.queue) == 2


@pytest.mark.asyncio
async def test_critical_is_never_suppressed_by_a_cooldown():
    db = _db_with_subscription()
    for _ in range(3):
        await notify_threat(
            db,
            event_key="ips:same-alert",
            notification_type="security",
            title="t",
            body="b",
            severity="critical",
            cooldown_seconds=3600,
        )
    assert len(db.queue) == 3


@pytest.mark.asyncio
async def test_the_hourly_ceiling_suppresses_and_audits():
    db = _db_with_subscription()
    audit = AsyncMock()

    with (
        patch(
            "api.infrastructure.notifications.dispatch._notify_limits",
            return_value=(2, 0),
        ),
        patch(
            "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
            audit,
        ),
    ):
        results = [
            await notify_threat(
                db,
                event_key=f"ips:alert-{i}",
                notification_type="security",
                title="t",
                body="b",
                severity="high",
            )
            for i in range(4)
        ]

    assert results[:2] == [1, 1]
    assert results[2:] == [0, 0]
    assert len(db.queue) == 2
    events = [c.kwargs.get("event_type") for c in audit.await_args_list]
    assert "notification_rate_limited" in events


@pytest.mark.asyncio
async def test_critical_is_exempt_from_the_hourly_ceiling():
    db = _db_with_subscription()
    with patch(
        "api.infrastructure.notifications.dispatch._notify_limits",
        return_value=(1, 0),
    ):
        await notify_threat(
            db,
            event_key="a",
            notification_type="security",
            title="t",
            body="b",
            severity="high",
        )
        critical = await notify_threat(
            db,
            event_key="b",
            notification_type="security",
            title="t",
            body="b",
            severity="critical",
        )
    assert critical == 1


@pytest.mark.asyncio
async def test_a_cooldown_backend_failure_still_notifies():
    db = _db_with_subscription()
    db.set_nx = AsyncMock(side_effect=RuntimeError("redis down"))  # type: ignore[method-assign]

    sent = await notify_threat(
        db,
        event_key="tlsfp:192.0.2.5",
        notification_type="security",
        title="t",
        body="b",
        cooldown_seconds=3600,
    )
    assert sent == 1


@dataclass
class _FakeSecurityCfg:
    IPS_ENFORCEMENT_MODE: str = "dry_run"
    IPS_AUTO_TYPES: str = ""
    IPS_AUTO_CRITICAL: bool = True
    IPS_AUTO_EXPIRE_HOURS: int = 1
    IPS_REQUIRE_TIER_AGREEMENT: bool = True
    IPS_RELEASE_FALLBACK_ZONE: str = "guest"


def _patch_ips_cfg(**overrides: Any):
    fake = _FakeSecurityCfg(**overrides)
    app = MagicMock()
    app.security = fake
    return patch("api.detection.enforcement_gate.get_config", return_value=app)


def _alert(severity):
    from api.detection.anomaly_detector import AnomalyAlert, AnomalyType

    return AnomalyAlert(
        id="alert-1",
        type=AnomalyType.SECURITY_THREAT,
        severity=severity,
        confidence=0.9,
        description="test",
        detected_at=datetime.now(UTC),
        source="tier1",
        metadata={"source_mac": _MAC},
    )


def _zone_manager():
    zm = MagicMock()
    zm.get_device_zone = AsyncMock(return_value="iot")
    zm.move_device_to_zone = AsyncMock(return_value={"ok": True})
    zm.get_zone_devices = AsyncMock(return_value=[])
    return zm


@pytest.mark.asyncio
async def test_a_dry_run_would_block_still_notifies():
    from api.detection.anomaly_detector import AnomalySeverity
    from api.detection.enforcement_gate import enforce_alert, should_auto_enforce

    db = _db_with_subscription()
    alert = _alert(AnomalySeverity.HIGH)

    with (
        _patch_ips_cfg(IPS_ENFORCEMENT_MODE="dry_run", IPS_AUTO_CRITICAL=True),
        patch("api.core.database.db", db),
        patch("api.network.zones.zone_manager", _zone_manager()),
        patch("api.detection.enforcement_gate.audit_logger", _audit()),
    ):
        decision = should_auto_enforce(alert)
        result = await enforce_alert(alert, decision)

    assert result["applied"] is False
    assert len(db.queue) == 1
    body = db.queue[0]["body"].lower()
    assert "dry-run" in body and "nothing was blocked" in body, (
        "the copy must not let an operator read 'blocked' into a device that "
        "still has full network access"
    )


@pytest.mark.asyncio
async def test_repeated_finding_with_new_alert_id_uses_the_configured_cooldown():
    from api.detection.anomaly_detector import AnomalySeverity
    from api.detection.enforcement_gate import enforce_alert, should_auto_enforce

    db = _db_with_subscription()
    first, second = _alert(AnomalySeverity.HIGH), _alert(AnomalySeverity.HIGH)
    second.id = "alert-2"
    with (
        _patch_ips_cfg(IPS_ENFORCEMENT_MODE="dry_run"),
        patch("api.core.database.db", db),
        patch("api.detection.enforcement_gate.audit_logger", _audit()),
    ):
        await enforce_alert(first, should_auto_enforce(first))
        await enforce_alert(second, should_auto_enforce(second))
    assert len(db.queue) == 1
    assert db.queue[0]["url"] == "/admin/anomaly"
    assert db.queue[0]["tag"].startswith("ips:finding:")


@pytest.mark.asyncio
async def test_an_applied_isolation_notifies_with_its_end_time():
    from api.detection.anomaly_detector import AnomalySeverity
    from api.detection.enforcement_gate import enforce_alert, should_auto_enforce

    db = _db_with_subscription()
    fw = MagicMock()
    fw.add_device_rule = AsyncMock(return_value="rule-1")
    alert = _alert(AnomalySeverity.CRITICAL)

    with (
        _patch_ips_cfg(IPS_AUTO_CRITICAL=True),
        patch("api.core.database.db", db),
        patch("api.network.zones.zone_manager", _zone_manager()),
        patch("api.network.firewall.firewall_manager", fw),
        patch("api.detection.enforcement_gate.audit_logger", _audit()),
    ):
        result = await enforce_alert(alert, should_auto_enforce(alert))

    assert result["applied"] is True
    assert len(db.queue) == 1
    assert "isolated" in db.queue[0]["title"].lower()
    assert "until" in db.queue[0]["body"].lower()


@pytest.mark.asyncio
async def test_a_release_notifies_too():
    from api.detection.enforcement_gate import release_isolation

    db = _db_with_subscription()
    zm = _zone_manager()
    fw = MagicMock()
    fw.remove_device_rule = AsyncMock(return_value=True)

    with (
        _patch_ips_cfg(),
        patch("api.core.database.db", db),
        patch("api.network.zones.zone_manager", zm),
        patch("api.network.firewall.firewall_manager", fw),
        patch("api.detection.enforcement_gate.audit_logger", _audit()),
    ):
        await release_isolation(_MAC, reason="expired")

    assert len(db.queue) == 1
    assert "released" in db.queue[0]["title"].lower()


def _tls_enforcer():
    from api.network.tls_fingerprint.enforcer import TLSEnforcer

    enf = TLSEnforcer()
    enf._chain_initialized = True
    enf._exec_iptables = AsyncMock(return_value=True)  # type: ignore[method-assign]
    return enf


@pytest.mark.asyncio
async def test_a_ja3_block_notifies():
    from api.detection.enforcement_gate import EnforcementMode
    from api.network.tls_fingerprint import enforcer as enf_mod

    db = _db_with_subscription()
    enf = _tls_enforcer()

    with (
        patch.object(enf_mod, "IS_WINDOWS", False),
        patch(
            "api.detection.enforcement_gate.policy_for_type",
            return_value=EnforcementMode.AUTO,
        ),
        patch("api.core.database.db", db),
    ):
        ok = await enf.block_ip("192.0.2.5", reason="ja3 feed hit", duration=300)

    assert ok is True
    assert len(db.queue) == 1
    assert "blocked" in db.queue[0]["title"].lower()
    assert "192.0.2.5" in db.queue[0]["body"]


@pytest.mark.asyncio
async def test_a_ja3_match_in_dry_run_notifies_without_blocking():
    from api.detection.enforcement_gate import EnforcementMode
    from api.network.tls_fingerprint import enforcer as enf_mod

    db = _db_with_subscription()
    enf = _tls_enforcer()

    with (
        patch.object(enf_mod, "IS_WINDOWS", False),
        patch(
            "api.detection.enforcement_gate.policy_for_type",
            return_value=EnforcementMode.DRY_RUN,
        ),
        patch("api.core.database.db", db),
        patch(
            "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
            AsyncMock(),
        ),
    ):
        ok = await enf.block_ip("192.0.2.5", reason="ja3 feed hit", duration=300)

    assert ok is False, "dry-run must not block"
    assert len(db.queue) == 1
    assert "not blocked" in db.queue[0]["title"].lower()


@pytest.mark.asyncio
@pytest.mark.parametrize("admin_configured", [False, True])
async def test_a_new_device_lease_notifies_and_is_stage_2_gated(
    monkeypatch, admin_configured
):
    from api.network.infrastructure import dhcp_events

    db = _db_with_subscription()
    monkeypatch.setattr(dhcp_events, "db", db)
    monkeypatch.setattr(db, "sadd", AsyncMock(return_value=1), raising=False)
    monkeypatch.setattr(
        "api.core.admin_state.pre_admin_access_confirmed",
        AsyncMock(return_value=not admin_configured),
    )
    handler = dhcp_events.DHCPEventHandler()
    for name in (
        "_apply_mac_ip_pinning",
        "_match_isolation_fingerprint",
        "_withdraw_reused_address_scope",
        "_sync_assignment_address",
        "_process_zone_transitions",
        "_handle_uncertified_lease",
    ):
        monkeypatch.setattr(handler, name, AsyncMock())
    monkeypatch.setattr(
        handler, "_find_certificate_for_mac", AsyncMock(return_value=None)
    )
    monkeypatch.setattr(
        handler,
        "_classify_new_device",
        AsyncMock(return_value=("phone", "Acme", "Acme")),
    )
    monkeypatch.setattr(handler, "_request_lease_topology_redetect", MagicMock())
    monkeypatch.setattr(dhcp_events, "_invalidate_device_caches", MagicMock())
    monkeypatch.setattr("api.admin.routes.websocket.notify_device_change", AsyncMock())

    def swallow(coro, name):
        coro.close()
        return MagicMock()

    monkeypatch.setattr(dhcp_events, "_spawn_bg", swallow)
    await handler._handle_lease(_MAC, "192.0.2.20", "New phone")
    assert len(db.queue) == int(admin_configured)
    if admin_configured:
        assert db.queue[0]["title"] == "New device on the network"
        assert "New phone" in db.queue[0]["body"]


@pytest.mark.asyncio
async def test_an_account_lockout_notifies(monkeypatch):
    from api.security.manager import SecurityManager

    fake_db = _db_with_subscription()
    monkeypatch.setattr("api.core.database.db", fake_db)
    manager = SecurityManager()
    monkeypatch.setattr(manager, "log_security_event", AsyncMock())
    with patch("api.core.config.get_config") as config:
        config.return_value.security.MAX_FAILED_ATTEMPTS = 3
        for _ in range(2):
            await manager.record_failed_attempt("192.0.2.20", "pin")
        assert fake_db.queue == []

        await manager.record_failed_attempt("192.0.2.20", "pin")

    assert len(fake_db.queue) == 1
    assert fake_db.queue[0]["title"] == "Repeated failed sign-ins"
    assert "3 failed sign-ins" in fake_db.queue[0]["body"]


def test_the_ml_detector_is_deliberately_not_wired():
    import importlib
    import inspect

    anomaly_detector = importlib.import_module("api.detection.anomaly_detector")

    src = inspect.getsource(anomaly_detector)
    assert "notify_threat" not in src
