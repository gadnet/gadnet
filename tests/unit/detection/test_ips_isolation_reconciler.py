from __future__ import annotations

import fnmatch
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.detection.anomaly_detector import AnomalyAlert, AnomalySeverity, AnomalyType
from api.detection.enforcement_gate import (
    IPS_ISOLATION_PREFIX,
    EnforcementMode,
    enforce_alert,
    reconcile_ips_enforcement,
    release_isolation,
    should_auto_enforce,
)

_MAC = "aa:bb:cc:dd:ee:ff"


class _FakeDB:

    def __init__(self, initial: dict[str, Any] | None = None):
        self.store: dict[str, Any] = dict(initial or {})
        self.writes: list[tuple[str, Any, int | None]] = []
        self.deleted: list[str] = []

    async def get(self, key):
        return self.store.get(key)

    async def set(self, key, value, expire=None, **_kw):
        self.store[key] = value
        self.writes.append((key, value, expire))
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

    async def mget(self, keys):
        return [self.store.get(k) for k in keys]

    async def scan(self, cursor=0, match="*", count=100):
        return 0, [k for k in list(self.store) if fnmatch.fnmatch(k, match)]


@dataclass
class _FakeSecurityCfg:

    IPS_ENFORCEMENT_MODE: str = "dry_run"
    IPS_AUTO_TYPES: str = ""
    IPS_AUTO_CRITICAL: bool = True
    IPS_AUTO_EXPIRE_HOURS: int = 1
    IPS_REQUIRE_TIER_AGREEMENT: bool = True
    IPS_RECONCILE_INTERVAL_SEC: int = 60
    IPS_RELEASE_FALLBACK_ZONE: str = "guest"


def _patch_cfg(**overrides: Any):
    fake = _FakeSecurityCfg(**overrides)
    fake_app = MagicMock()
    fake_app.security = fake
    return patch("api.detection.enforcement_gate.get_config", return_value=fake_app)


def _make_alert(
    *,
    severity: AnomalySeverity = AnomalySeverity.CRITICAL,
    atype: AnomalyType = AnomalyType.SECURITY_THREAT,
    metadata: dict[str, Any] | None = None,
) -> AnomalyAlert:
    return AnomalyAlert(
        id="alert_ips_1",
        type=atype,
        severity=severity,
        confidence=0.9,
        description="test",
        detected_at=datetime.now(UTC),
        source="tier1",
        metadata=metadata or {"source_mac": _MAC},
    )


def _zone_manager(*, prior_zone: str | None = "iot", isolation_devices=None):
    zm = MagicMock()
    zm.get_device_zone = AsyncMock(return_value=prior_zone)
    zm.move_device_to_zone = AsyncMock(return_value={"ok": True})
    zm.assign_device_to_zone = AsyncMock(return_value=True)

    async def _zone_devices(zone_id):
        if zone_id == "isolation":
            return list(isolation_devices or [])
        return []

    zm.get_zone_devices = AsyncMock(side_effect=_zone_devices)
    return zm


def _assignment(mac: str, *, assigned_by: str, device_name: str = "laptop"):
    a = MagicMock()
    a.device_mac = mac
    a.assigned_by = assigned_by
    a.device_name = device_name
    return a


def _audit():
    a = MagicMock()
    a.log_security_event = AsyncMock()
    return a


@pytest.mark.asyncio
async def test_enforce_alert_persists_prior_zone_and_expiry():
    db = _FakeDB()
    zm = _zone_manager(prior_zone="iot")
    fw = MagicMock()
    fw.add_device_rule = AsyncMock(return_value="rule_abc")

    alert = _make_alert()
    with (
        _patch_cfg(IPS_AUTO_CRITICAL=True, IPS_AUTO_EXPIRE_HOURS=1),
        patch("api.core.database.db", db),
        patch("api.network.zones.zone_manager", zm),
        patch("api.network.firewall.firewall_manager", fw),
        patch("api.detection.enforcement_gate.audit_logger", _audit()),
    ):
        decision = should_auto_enforce(alert)
        assert decision.mode is EnforcementMode.AUTO
        result = await enforce_alert(alert, decision)

    key = f"{IPS_ISOLATION_PREFIX}{_MAC}"
    written = [w for w in db.writes if w[0] == key]
    assert written, "no isolation row was persisted"

    _, row, expire = written[0]
    assert row["prior_zone"] == "iot"
    assert row["mac"] == _MAC
    assert row["alert_id"] == "alert_ips_1"
    assert expire == 3900

    due = datetime.fromisoformat(row["expires_at"])
    assert timedelta(minutes=55) < (due - datetime.now(UTC)) < timedelta(minutes=65)
    assert result["applied"] is True


@pytest.mark.asyncio
async def test_rollback_removes_the_isolation_row():
    db = _FakeDB()
    zm = _zone_manager(prior_zone="iot")
    fw = MagicMock()
    fw.add_device_rule = AsyncMock(return_value="error:iptables refused")

    alert = _make_alert()
    with (
        _patch_cfg(IPS_AUTO_CRITICAL=True),
        patch("api.core.database.db", db),
        patch("api.network.zones.zone_manager", zm),
        patch("api.network.firewall.firewall_manager", fw),
        patch("api.detection.enforcement_gate.audit_logger", _audit()),
    ):
        result = await enforce_alert(alert, should_auto_enforce(alert))

    assert result["actions"]["rollback"] == "ok"
    assert f"{IPS_ISOLATION_PREFIX}{_MAC}" in db.deleted


def _row(*, minutes: float, prior_zone: str | None = "iot") -> dict[str, Any]:
    now = datetime.now(UTC)
    return {
        "mac": _MAC,
        "prior_zone": prior_zone,
        "expires_at": (now + timedelta(minutes=minutes)).isoformat(),
        "applied_at": (now - timedelta(hours=2)).isoformat(),
        "alert_id": "alert_ips_1",
        "duration_hours": 1,
    }


@pytest.mark.asyncio
async def test_reconciler_releases_a_row_past_its_expiry_to_its_prior_zone():
    db = _FakeDB({f"{IPS_ISOLATION_PREFIX}{_MAC}": _row(minutes=-5, prior_zone="iot")})
    zm = _zone_manager(prior_zone="isolation")
    fw = MagicMock()
    fw.remove_device_rule = AsyncMock(return_value=True)

    with (
        _patch_cfg(),
        patch("api.core.database.db", db),
        patch("api.network.zones.zone_manager", zm),
        patch("api.network.firewall.firewall_manager", fw),
        patch("api.detection.enforcement_gate.audit_logger", _audit()),
    ):
        stats = await reconcile_ips_enforcement()

    assert stats["expired"] == 1
    fw.remove_device_rule.assert_awaited_once()
    kwargs = zm.move_device_to_zone.await_args.kwargs
    assert kwargs["device_id"] == _MAC
    assert kwargs["target_zone_id"] == "iot", "must restore the zone it came from"
    assert f"{IPS_ISOLATION_PREFIX}{_MAC}" in db.deleted


@pytest.mark.asyncio
async def test_reconciler_leaves_a_live_isolation_alone():
    db = _FakeDB({f"{IPS_ISOLATION_PREFIX}{_MAC}": _row(minutes=30)})
    zm = _zone_manager()
    fw = MagicMock()
    fw.remove_device_rule = AsyncMock(return_value=True)

    with (
        _patch_cfg(),
        patch("api.core.database.db", db),
        patch("api.network.zones.zone_manager", zm),
        patch("api.network.firewall.firewall_manager", fw),
        patch("api.detection.enforcement_gate.audit_logger", _audit()),
    ):
        stats = await reconcile_ips_enforcement()

    assert stats == {"expired": 0, "orphans_released": 0, "failures": 0}
    zm.move_device_to_zone.assert_not_awaited()


@pytest.mark.asyncio
async def test_corrupt_expiry_is_released_rather_than_pinning_the_device():
    bad = _row(minutes=-5)
    bad["expires_at"] = "not-a-timestamp"
    db = _FakeDB({f"{IPS_ISOLATION_PREFIX}{_MAC}": bad})
    zm = _zone_manager()
    fw = MagicMock()
    fw.remove_device_rule = AsyncMock(return_value=True)

    with (
        _patch_cfg(),
        patch("api.core.database.db", db),
        patch("api.network.zones.zone_manager", zm),
        patch("api.network.firewall.firewall_manager", fw),
        patch("api.detection.enforcement_gate.audit_logger", _audit()),
    ):
        stats = await reconcile_ips_enforcement()

    assert stats["expired"] == 1


@pytest.mark.asyncio
async def test_reconciler_reaps_an_isolation_whose_row_is_gone():
    db = _FakeDB()
    zm = _zone_manager(
        isolation_devices=[_assignment(_MAC, assigned_by="ips_enforcer")],
    )
    fw = MagicMock()
    fw.remove_device_rule = AsyncMock(return_value=True)

    with (
        _patch_cfg(IPS_RELEASE_FALLBACK_ZONE="guest"),
        patch("api.core.database.db", db),
        patch("api.network.zones.zone_manager", zm),
        patch("api.network.firewall.firewall_manager", fw),
        patch("api.detection.enforcement_gate.audit_logger", _audit()),
    ):
        stats = await reconcile_ips_enforcement()

    assert stats["orphans_released"] == 1
    assert zm.move_device_to_zone.await_args.kwargs["target_zone_id"] == "guest"


@pytest.mark.asyncio
async def test_reconciler_never_touches_an_admin_made_isolation():
    db = _FakeDB()
    zm = _zone_manager(
        isolation_devices=[_assignment(_MAC, assigned_by="admin")],
    )
    fw = MagicMock()
    fw.remove_device_rule = AsyncMock(return_value=True)

    with (
        _patch_cfg(),
        patch("api.core.database.db", db),
        patch("api.network.zones.zone_manager", zm),
        patch("api.network.firewall.firewall_manager", fw),
        patch("api.detection.enforcement_gate.audit_logger", _audit()),
    ):
        stats = await reconcile_ips_enforcement()

    assert stats["orphans_released"] == 0
    zm.move_device_to_zone.assert_not_awaited()


@pytest.mark.asyncio
async def test_orphan_pass_is_skipped_where_the_zone_manager_is_not_initialised():
    db = _FakeDB()
    zm = _zone_manager(
        isolation_devices=[_assignment(_MAC, assigned_by="ips_enforcer")],
    )
    zm.is_initialized = False
    fw = MagicMock()
    fw.remove_device_rule = AsyncMock(return_value=True)

    with (
        _patch_cfg(),
        patch("api.core.database.db", db),
        patch("api.network.zones.zone_manager", zm),
        patch("api.network.firewall.firewall_manager", fw),
        patch("api.detection.enforcement_gate.audit_logger", _audit()),
    ):
        stats = await reconcile_ips_enforcement()

    zm.get_zone_devices.assert_not_awaited()
    assert stats["orphans_released"] == 0
    assert stats["failures"] == 0


@pytest.mark.asyncio
async def test_orphan_pass_recognises_legacy_assignment_without_actor():
    db = _FakeDB()
    zm = _zone_manager(
        isolation_devices=[
            _assignment(_MAC, assigned_by="", device_name=f"ips-{_MAC}")
        ],
    )
    fw = MagicMock()
    fw.remove_device_rule = AsyncMock(return_value=True)

    with (
        _patch_cfg(),
        patch("api.core.database.db", db),
        patch("api.network.zones.zone_manager", zm),
        patch("api.network.firewall.firewall_manager", fw),
        patch("api.detection.enforcement_gate.audit_logger", _audit()),
    ):
        stats = await reconcile_ips_enforcement()

    assert stats["orphans_released"] == 1


@pytest.mark.asyncio
async def test_release_without_a_row_uses_guest_not_trusted():
    db = _FakeDB()
    zm = _zone_manager()
    fw = MagicMock()
    fw.remove_device_rule = AsyncMock(return_value=True)

    with (
        _patch_cfg(IPS_RELEASE_FALLBACK_ZONE="guest"),
        patch("api.core.database.db", db),
        patch("api.network.zones.zone_manager", zm),
        patch("api.network.firewall.firewall_manager", fw),
        patch("api.detection.enforcement_gate.audit_logger", _audit()),
    ):
        outcome = await release_isolation(_MAC, reason="unit-test")

    assert outcome["used_fallback_zone"] is True
    assert outcome["target_zone"] == "guest"
    assert zm.move_device_to_zone.await_args.kwargs["target_zone_id"] == "guest"


@pytest.mark.asyncio
async def test_release_reports_a_partial_outcome_instead_of_raising():
    db = _FakeDB({f"{IPS_ISOLATION_PREFIX}{_MAC}": _row(minutes=-1)})
    zm = _zone_manager(prior_zone="isolation")
    zm.move_device_to_zone = AsyncMock(side_effect=RuntimeError("zone manager down"))
    fw = MagicMock()
    fw.remove_device_rule = AsyncMock(return_value=True)

    with (
        _patch_cfg(),
        patch("api.core.database.db", db),
        patch("api.network.zones.zone_manager", zm),
        patch("api.network.firewall.firewall_manager", fw),
        patch("api.detection.enforcement_gate.audit_logger", _audit()),
    ):
        outcome = await release_isolation(_MAC, reason="unit-test")

    assert outcome["released"] is False
    assert outcome["actions"]["remove_drop_rule"] == "ok"
    assert outcome["actions"]["move_to_zone"].startswith("error:")


@pytest.mark.asyncio
async def test_release_is_idempotent_for_an_unknown_mac():
    db = _FakeDB()
    zm = _zone_manager()
    fw = MagicMock()
    fw.remove_device_rule = AsyncMock(return_value=False)

    with (
        _patch_cfg(),
        patch("api.core.database.db", db),
        patch("api.network.zones.zone_manager", zm),
        patch("api.network.firewall.firewall_manager", fw),
        patch("api.detection.enforcement_gate.audit_logger", _audit()),
    ):
        outcome = await release_isolation("", reason="unit-test")

    assert outcome["released"] is False
    assert outcome["reason"] == "no_mac"


def test_critical_alert_auto_enforces_on_shipped_defaults():
    alert = _make_alert(severity=AnomalySeverity.CRITICAL)
    with _patch_cfg(IPS_ENFORCEMENT_MODE="dry_run", IPS_AUTO_CRITICAL=True):
        assert should_auto_enforce(alert).mode is EnforcementMode.AUTO


def test_reconciler_is_registered_with_an_immediate_first_pass():
    import inspect

    from api.scheduling import scheduler as sched_mod

    src = inspect.getsource(sched_mod._register_firewall_maintenance_jobs)
    assert "reconcile_ips_isolation" in src
    block = src[src.index("reconcile_ips_isolation") :]
    assert (
        "next_run_time" in block[:900]
    ), "the sweep must run once at registration, not one interval later"
