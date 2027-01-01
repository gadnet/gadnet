from __future__ import annotations

import asyncio
import sys
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_detection_helpers import FakeAudit, FakeZDB

import api.core.database as database_mod
import api.network.firewall as fw_mod
import api.network.zones as zones_mod
from api.core.config import get_config
from api.core.exceptions import ValidationError
from api.detection import enforcement_gate as eg
from api.devices import identity as identity_mod
from api.infrastructure.notifications import dispatch as dispatch_mod

ad = sys.modules["api.detection.anomaly_detector"]
MAC = "aa:bb:cc:dd:ee:ff"


class GateDB(FakeZDB):
    async def set_nx(self, key, value, expire=None):
        if "set_nx" in self.fail_on:
            raise RuntimeError("lock backend down")
        if key in self.data:
            return False
        self.data[key] = value
        return True


class FakeZones:
    def __init__(self, prior="trusted", admin_macs=(), isolation=()):
        self.prior = prior
        self.admin_macs = list(admin_macs)
        self.isolation = list(isolation)
        self.moves: list[tuple[str, str, str]] = []
        self.assigned: list[dict] = []
        self.move_errors: list[Exception] = []
        self.assign_error: Exception | None = None
        self.is_initialized = True
        self.list_error: Exception | None = None

    async def get_zone_devices(self, zone):
        if self.list_error:
            raise self.list_error
        if zone == "admin":
            return [SimpleNamespace(device_mac=m) for m in self.admin_macs]
        return self.isolation

    async def get_device_zone(self, mac):
        if isinstance(self.prior, Exception):
            raise self.prior
        return self.prior

    async def move_device_to_zone(self, device_id, target_zone_id, admin_username):
        if self.move_errors:
            raise self.move_errors.pop(0)
        self.moves.append((device_id, target_zone_id, admin_username))
        return {"moved": True}

    async def assign_device_to_zone(self, **kw):
        if self.assign_error:
            raise self.assign_error
        self.assigned.append(kw)


class FakeFirewall:
    def __init__(self, result="rule-1"):
        self.result = result
        self.added: list[dict] = []
        self.removed: list[str] = []
        self.remove_result = True

    async def add_device_rule(self, **kw):
        self.added.append(kw)
        if isinstance(self.result, Exception):
            raise self.result
        return self.result

    async def remove_device_rule(self, mac, zone=None):
        if isinstance(self.remove_result, Exception):
            raise self.remove_result
        self.removed.append(mac)
        return self.remove_result


@pytest.fixture
def gate(monkeypatch):
    db = GateDB()
    audit = FakeAudit()
    zones = FakeZones()
    fw = FakeFirewall()
    pushes: list[dict] = []
    monkeypatch.setattr(database_mod, "db", db)
    monkeypatch.setattr(eg, "audit_logger", audit)
    monkeypatch.setattr(zones_mod, "zone_manager", zones)
    monkeypatch.setattr(fw_mod, "firewall_manager", fw)

    async def _notify_threat(_db, **kw):
        pushes.append(kw)
        return 2

    monkeypatch.setattr(dispatch_mod, "notify_threat", _notify_threat)

    async def _no_identity(*_a):
        return None

    monkeypatch.setattr(identity_mod, "resolve_identity", _no_identity)
    monkeypatch.setattr(identity_mod, "resolve_identity_by_ip", _no_identity)
    sec = get_config().security
    for k in (
        "IPS_ENFORCEMENT_MODE",
        "IPS_AUTO_TYPES",
        "IPS_AUTO_CRITICAL",
        "IPS_AUTO_EXPIRE_HOURS",
        "IPS_REQUIRE_TIER_AGREEMENT",
    ):
        monkeypatch.setattr(sec, k, getattr(sec, k))
    sec.IPS_ENFORCEMENT_MODE = "dry_run"
    sec.IPS_AUTO_TYPES = ""
    sec.IPS_AUTO_CRITICAL = True
    sec.IPS_AUTO_EXPIRE_HOURS = 2
    sec.IPS_REQUIRE_TIER_AGREEMENT = True
    return SimpleNamespace(
        db=db, audit=audit, zones=zones, fw=fw, pushes=pushes, sec=sec
    )


def _alert(sev="high", md=None, source="tier1_critical", type_="network_anomaly"):
    return ad.AnomalyAlert(
        id="al-1",
        type=ad.AnomalyType(type_),
        severity=ad.AnomalySeverity(sev),
        confidence=0.9,
        description="desc",
        detected_at=datetime.now(UTC),
        source=source,
        metadata=md if md is not None else {"source_mac": MAC},
    )


def test_should_auto_enforce_decision_table(gate):
    sec = gate.sec
    sec.IPS_ENFORCEMENT_MODE = "bogus"
    d = eg.should_auto_enforce(_alert())
    assert d.mode is eg.EnforcementMode.DRY_RUN and d.target_mac == MAC

    sec.IPS_ENFORCEMENT_MODE = "off"
    assert eg.should_auto_enforce(_alert("critical")).mode is eg.EnforcementMode.OFF

    sec.IPS_ENFORCEMENT_MODE = "dry_run"
    assert eg.should_auto_enforce(_alert("critical")).mode is eg.EnforcementMode.AUTO

    sec.IPS_AUTO_TYPES = "network_anomaly, security_threat"
    d = eg.should_auto_enforce(_alert())
    assert d.mode is eg.EnforcementMode.DRY_RUN
    assert d.reason == "no_corroboration+type_opt_in=network_anomaly"
    d = eg.should_auto_enforce(
        _alert(md={"source_mac": MAC, "tier1_confirmation": True})
    )
    assert d.mode is eg.EnforcementMode.AUTO
    sec.IPS_REQUIRE_TIER_AGREEMENT = False
    assert eg.should_auto_enforce(_alert()).reason == "type_opt_in=network_anomaly"

    sec.IPS_AUTO_TYPES = ""
    sec.IPS_ENFORCEMENT_MODE = "auto"
    d = eg.should_auto_enforce(
        _alert(md={"event": {"ip_address": "10.0.0.2", "domain": "evil.example"}})
    )
    assert d.reason == "default_mode=auto"
    assert (d.target_ip, d.target_domain) == ("10.0.0.2", "evil.example")


def test_policy_for_type(gate):
    sec = gate.sec
    sec.IPS_ENFORCEMENT_MODE = "off"
    assert eg.policy_for_type("x", "critical") is eg.EnforcementMode.OFF
    sec.IPS_ENFORCEMENT_MODE = "nonsense"
    assert eg.policy_for_type("x", "CRITICAL") is eg.EnforcementMode.AUTO
    assert eg.policy_for_type("x") is eg.EnforcementMode.DRY_RUN
    sec.IPS_AUTO_TYPES = "tls_fingerprint_blocked"
    assert eg.policy_for_type("tls_fingerprint_blocked") is eg.EnforcementMode.AUTO
    sec.IPS_ENFORCEMENT_MODE = "auto"
    assert eg.policy_for_type("y") is eg.EnforcementMode.AUTO


async def test_process_returns_none_when_off(gate):
    gate.sec.IPS_ENFORCEMENT_MODE = "off"
    assert await eg.process(_alert("critical")) is None


async def test_dry_run_records_and_notifies_without_touching_network(gate):
    res = await eg.process(_alert(md={"source_mac": MAC}))
    assert res["mode"] == "dry_run" and res["applied"] is False
    assert res["would_block"]["mac"] == MAC and res["duration_hours"] == 2
    assert gate.audit.events() == ["threat_enforcement_dryrun"]
    assert gate.fw.added == [] and gate.zones.moves == []
    assert "dry-run" in gate.pushes[0]["body"]
    assert gate.pushes[0]["title"] == "Threat detected (not blocked)"


async def test_dry_run_no_corroboration_wording(gate):
    gate.sec.IPS_AUTO_TYPES = "network_anomaly"
    res = await eg.process(_alert(md={"source_ip": "10.0.0.9"}, source="tier2_ml"))
    assert res["reason"].startswith("no_corroboration")
    assert gate.audit.events() == ["threat_enforcement_skipped_no_corroboration"]
    assert gate.pushes[0]["title"] == "Unusual network activity (not blocked)"
    assert "independent rule confirmation" in gate.pushes[0]["body"]


async def test_no_target_paths(gate):
    gate.sec.IPS_ENFORCEMENT_MODE = "auto"
    res = await eg.process(_alert(md={"event": {"event_type": "metric"}}))
    assert res == {"applied": False, "mode": "auto", "reason": "no_actionable_target"}
    assert gate.audit.events() == []
    res = await eg.process(_alert(md={"event": {"event_type": "failed_login"}}))
    assert res["reason"] == "no_actionable_target"
    assert gate.audit.events() == ["threat_enforcement_no_target"]
    off = await eg.enforce_alert(
        _alert(), eg.EnforcementDecision(eg.EnforcementMode.OFF, "global=off")
    )
    assert off["mode"] == "off"


async def test_admin_device_is_never_blocked(gate):
    gate.zones.admin_macs = ["AA:BB:CC:DD:EE:FF"]
    res = await eg.process(_alert("critical"))
    assert res["reason"] == "admin_device_protected" and res["applied"] is False
    assert gate.audit.events() == ["threat_enforcement_admin_skipped"]
    assert "admin-device protection" in gate.pushes[0]["body"]
    assert gate.pushes[0]["severity"] == "critical"
    assert gate.fw.added == []


async def test_admin_lookup_failure_fails_closed(gate):
    gate.zones.list_error = RuntimeError("zones down")
    res = await eg.process(_alert("critical"))
    assert res["reason"] == "admin_device_protected"
    assert await eg._is_admin_device(None) is False


async def test_admin_grace_window_skips_enforcement(gate):
    gate.db.data[f"{eg.IPS_ADMIN_GRACE_PREFIX}{MAC}"] = {"zone": "trusted"}
    res = await eg.process(_alert("critical", md={"source_mac": "AA-BB-CC-DD-EE-FF"}))
    assert res["reason"] == "admin_authorized_recently"
    assert gate.audit.events() == ["threat_enforcement_admin_grace_skipped"]
    assert "approved this device recently" in gate.pushes[0]["body"]
    assert await eg._admin_placed_recently(None) is False
    gate.db.fail_on.add("get")
    assert await eg._admin_placed_recently(MAC) is False


async def test_unresolvable_ip_and_domain_targets_skip(gate):
    res = await eg.process(_alert("critical", md={"source_ip": "10.0.0.50"}))
    assert res == {
        "applied": False,
        "mode": "auto",
        "reason": "unsupported_target_kind=ip",
        "would_block": {"kind": "ip", "mac": None, "ip": "10.0.0.50", "domain": None},
    }
    res = await eg.process(_alert("critical", md={"source_domain": "evil.example"}))
    assert res["reason"] == "unsupported_target_kind=domain"
    assert gate.audit.events() == ["threat_enforcement_skipped"] * 2


async def test_ip_resolution(gate):
    assert await eg._resolve_mac_for_ip(None) is None
    gate.db.data["dhcp_lease_by_ip:10.0.0.1"] = {"mac_address": None}
    assert await eg._resolve_mac_for_ip("10.0.0.1") is None
    gate.db.fail_on.add("get")
    assert await eg._resolve_mac_for_ip("10.0.0.1") is None


async def test_auto_isolates_via_ip_lease_and_notifies(gate):
    gate.db.data["dhcp_lease_by_ip:10.0.0.7"] = {"mac_address": "AA:BB:CC:DD:EE:FF"}
    alert = _alert("critical", md={"source_ip": "10.0.0.7", "technique_id": "T1046"})
    res = await eg.process(alert)
    assert res["applied"] is True and res["target_mac"] == MAC
    assert res["prior_zone"] == "trusted"
    assert gate.zones.moves == [(MAC, "isolation", "ips_enforcer")]
    assert gate.fw.added[0]["duration_hours"] == 2
    row = gate.db.data[f"{eg.IPS_ISOLATION_PREFIX}{MAC}"]
    assert row["prior_zone"] == "trusted" and row["alert_id"] == "al-1"
    assert gate.db.ttls[f"{eg.IPS_ISOLATION_PREFIX}{MAC}"] == 2 * 3600 + 300
    applied = [
        kw
        for n, kw in gate.audit.calls
        if kw["event_type"] == "threat_enforcement_applied"
    ]
    assert applied[0]["details"]["technique_id"] == "T1046"
    assert gate.pushes[-1]["alert_id"] == "ips_isolated"
    assert "Isolated until" in gate.pushes[-1]["body"]


async def test_auto_already_isolated_skips_move(gate):
    gate.zones.prior = "isolation"
    res = await eg.process(_alert("critical"))
    assert res["actions"]["move_to_isolation"] == "ok:already_isolated"
    assert gate.zones.moves == []


async def test_auto_unassigned_device_falls_back_to_direct_assign(gate):
    gate.zones.prior = RuntimeError("lookup")
    gate.zones.move_errors = [ValidationError("no assignment")]
    res = await eg.process(_alert("critical"))
    assert res["actions"]["move_to_isolation"] == "ok:assigned"
    assert gate.zones.assigned[0]["zone_id"] == "isolation"
    assert res["prior_zone"] is None


async def test_auto_assign_fallback_failure_and_drop_only(gate):
    gate.zones.move_errors = [ValidationError("no assignment")]
    gate.zones.assign_error = RuntimeError("zone db")
    res = await eg.process(_alert("critical"))
    assert res["actions"]["move_to_isolation"].startswith("error:RuntimeError")
    assert f"{eg.IPS_ISOLATION_PREFIX}{MAC}" not in gate.db.data
    assert "threat_enforcement_partial_rollback" in gate.audit.events()
    assert gate.pushes[-1]["body"].endswith("Isolated until unknown (2h).")


async def test_auto_generic_move_error_and_row_write_failure(gate):
    gate.zones.move_errors = [RuntimeError("bridge")]
    res = await eg.process(_alert("critical"))
    assert res["actions"]["move_to_isolation"].startswith("error:RuntimeError")

    gate.db.fail_on.add("set")
    res = await eg.process(_alert("critical"))
    assert res["actions"]["isolation_row"].startswith("error:")


async def test_auto_failed_drop_rolls_back_zone_and_row(gate):
    gate.fw.result = "error:iptables"
    res = await eg.process(_alert("critical"))
    assert res["actions"]["rollback"] == "ok"
    assert gate.zones.moves[-1] == (MAC, "trusted", "ips_enforcer_rollback")
    assert f"{eg.IPS_ISOLATION_PREFIX}{MAC}" not in gate.db.data
    partial = [
        kw
        for n, kw in gate.audit.calls
        if kw["event_type"] == "threat_enforcement_partial_rollback"
    ]
    assert partial[0]["details"]["rolled_back"] is True


async def test_auto_rollback_failures_are_reported(gate):
    gate.fw.result = RuntimeError("netfilter")
    gate.zones.move_errors = []
    original_move = gate.zones.move_device_to_zone
    calls = {"n": 0}

    async def _move(**kw):
        calls["n"] += 1
        if calls["n"] == 2:
            raise RuntimeError("rollback move")
        return await original_move(**kw)

    gate.zones.move_device_to_zone = _move
    res = await eg.process(_alert("critical"))
    assert res["actions"]["drop_rule"].startswith("error:RuntimeError")
    assert res["actions"]["rollback"].startswith("error:RuntimeError")

    gate.zones.move_device_to_zone = original_move
    gate.db.fail_on.add("delete")
    res = await eg.process(_alert("critical"))
    assert res["actions"]["rollback"] == "ok"


async def test_notify_failure_never_changes_outcome(gate, monkeypatch):
    async def _boom(_db, **kw):
        raise RuntimeError("push down")

    monkeypatch.setattr(dispatch_mod, "notify_threat", _boom)
    res = await eg.process(_alert("critical"))
    assert res["applied"] is True


async def test_note_admin_zone_decision(gate):
    assert await eg.note_admin_zone_decision("", "trusted", "admin") == {}
    assert await eg.note_admin_zone_decision(MAC, "isolation", "admin") == {}
    gate.db.data[f"{eg.IPS_ISOLATION_PREFIX}{MAC}"] = {"alert_id": "a9"}
    actions = await eg.note_admin_zone_decision("AA-BB-CC-DD-EE-FF", "trusted", "admin")
    assert actions["complete"] is True
    assert actions["remove_drop_rule"] == "ok"
    assert actions["isolation_row"] == "deleted"
    assert actions["grace_seconds"] > 0
    assert gate.db.data[f"{eg.IPS_ADMIN_GRACE_PREFIX}{MAC}"] == {
        "zone": "trusted",
        "actor": "admin",
    }
    released = [
        kw for n, kw in gate.audit.calls if kw["event_type"] == "ips_device_released"
    ]
    assert released[0]["details"]["alert_id"] == "a9"

    gate.fw.remove_result = RuntimeError("fw")
    gate.db.data[f"{eg.IPS_ISOLATION_PREFIX}{MAC}"] = "legacy-string-row"
    actions = await eg.note_admin_zone_decision(MAC, "guest", "admin")
    assert actions["remove_drop_rule"].startswith("error:RuntimeError")

    gate.db.fail_on.add("get")
    actions = await eg.note_admin_zone_decision(MAC, "guest", "admin")
    assert actions["error"].startswith("RuntimeError")


def test_admin_grace_seconds_bad_value(gate, monkeypatch):
    monkeypatch.setattr(
        gate.sec, "IPS_ADMIN_AUTHORIZE_GRACE_MINUTES", "abc", raising=False
    )
    assert eg._admin_grace_seconds() == 3600
    monkeypatch.setattr(
        gate.sec, "IPS_ADMIN_AUTHORIZE_GRACE_MINUTES", -5, raising=False
    )
    assert eg._admin_grace_seconds() == 0


async def test_release_isolation_paths(gate):
    assert (await eg.release_isolation("", reason="x"))["reason"] == "no_mac"
    gate.db.data[f"{eg.IPS_ISOLATION_PREFIX}{MAC}"] = {
        "prior_zone": "iot",
        "alert_id": "a",
    }
    res = await eg.release_isolation("AA-BB-CC-DD-EE-FF", reason="admin")
    assert res["target_zone"] == "iot" and res["used_fallback_zone"] is False
    assert gate.zones.moves[-1] == (MAC, "iot", "ips_enforcer")
    assert gate.audit.calls[-1][1]["details"]["notified_subscriptions"] == 2

    gate.db.fail_on.update({"get", "delete"})
    gate.fw.remove_result = RuntimeError("fw")
    gate.zones.move_errors = [RuntimeError("zones")]
    gate.audit.log_security_event = None
    res = await eg.release_isolation(MAC, reason="expired")
    assert res["used_fallback_zone"] is True
    assert res["actions"]["remove_drop_rule"].startswith("error:")
    assert res["actions"]["move_to_zone"].startswith("error:")
    assert res["actions"]["isolation_row"] == "retained:release_incomplete"
    assert res["released"] is False


async def test_reconcile_lock_and_edge_rows(gate):
    gate.db.data[eg._IPS_RECONCILE_LOCK_KEY] = "1"
    assert await eg.reconcile_ips_enforcement() == {
        "expired": 0,
        "orphans_released": 0,
        "failures": 0,
    }
    del gate.db.data[eg._IPS_RECONCILE_LOCK_KEY]

    past = (datetime.now(UTC) - timedelta(hours=1)).replace(tzinfo=None).isoformat()
    gate.db.data[f"{eg.IPS_ISOLATION_PREFIX}11:11:11:11:11:11"] = {"expires_at": past}
    gate.db.data[f"{eg.IPS_ISOLATION_PREFIX}22:22:22:22:22:22"] = {
        "expires_at": "garbage"
    }
    gate.db.data[f"{eg.IPS_ISOLATION_PREFIX}33:33:33:33:33:33"] = {"prior_zone": "x"}
    gate.db.data[f"{eg.IPS_ISOLATION_PREFIX}44:44:44:44:44:44"] = "not-a-dict"
    gate.db.fail_on.add("set_nx")
    gate.zones.is_initialized = False
    stats = await eg.reconcile_ips_enforcement()
    assert stats["expired"] == 2
    assert stats["orphans_released"] == 0


async def test_reconcile_orphans_and_failures(gate, monkeypatch):
    gate.zones.isolation = [
        SimpleNamespace(device_mac="55:55:55:55:55:55", assigned_by="ips_enforcer"),
        SimpleNamespace(
            device_mac="66:66:66:66:66:66",
            assigned_by="",
            device_name="ips-66:66:66:66:66:66",
        ),
        SimpleNamespace(device_mac="77:77:77:77:77:77", assigned_by="admin"),
        SimpleNamespace(device_mac=None),
    ]
    stats = await eg.reconcile_ips_enforcement()
    assert stats["orphans_released"] == 2

    async def _boom(mac, **kw):
        raise RuntimeError("release")

    monkeypatch.setattr(eg, "release_isolation", _boom)
    past = (datetime.now(UTC) - timedelta(hours=1)).isoformat()
    gate.db.data[f"{eg.IPS_ISOLATION_PREFIX}88:88:88:88:88:88"] = {"expires_at": past}
    stats = await eg.reconcile_ips_enforcement()
    assert stats["failures"] == 3

    gate.zones.list_error = RuntimeError("list")
    gate.db.data.pop(f"{eg.IPS_ISOLATION_PREFIX}88:88:88:88:88:88")
    assert (await eg.reconcile_ips_enforcement())["failures"] == 0

    gate.db.fail_on.add("scan")
    assert (await eg.reconcile_ips_enforcement())["failures"] == 1


async def test_release_failure_retains_prior_zone_and_reports_retry(gate):
    key = f"{eg.IPS_ISOLATION_PREFIX}{MAC}"
    gate.db.data[key] = {
        "mac": MAC,
        "prior_zone": "iot",
        "expires_at": "2000-01-01T00:00:00+00:00",
    }
    gate.zones.move_errors = [RuntimeError("zone unavailable")]
    result = await eg.release_isolation(MAC, reason="expired")
    assert key in gate.db.data
    assert result["released"] is False
    assert result["retry_pending"] is True
    assert gate.pushes == []


async def test_reconcile_counts_unconfirmed_release_as_failure(gate, monkeypatch):
    key = f"{eg.IPS_ISOLATION_PREFIX}{MAC}"
    gate.db.data[key] = {
        "mac": MAC,
        "prior_zone": "iot",
        "expires_at": "2000-01-01T00:00:00+00:00",
    }
    monkeypatch.setattr(
        eg,
        "release_isolation",
        AsyncMock(return_value={"released": False, "retry_pending": True}),
    )
    stats = await eg.reconcile_ips_enforcement()
    assert stats == {"expired": 0, "orphans_released": 0, "failures": 1}


async def test_release_retries_with_the_recorded_prior_zone(gate):
    key = f"{eg.IPS_ISOLATION_PREFIX}{MAC}"
    gate.db.data[key] = {"prior_zone": "iot"}
    gate.zones.move_errors = [RuntimeError("temporary zone failure")]
    first = await eg.release_isolation(MAC, reason="expired")
    assert first["released"] is False and first["retry_pending"] is True
    assert gate.db.data[key]["prior_zone"] == "iot"
    second = await eg.release_isolation(MAC, reason="expired")
    assert second["released"] is True and second["retry_pending"] is False
    assert key not in gate.db.data
    assert gate.zones.moves[-1] == (MAC, "iot", "ips_enforcer")
    assert len(gate.pushes) == 1


@pytest.mark.parametrize("failure", [False, RuntimeError("firewall unavailable")])
async def test_release_firewall_failure_keeps_retry_data(gate, failure):
    key = f"{eg.IPS_ISOLATION_PREFIX}{MAC}"
    gate.db.data[key] = {"prior_zone": "iot"}
    gate.fw.remove_result = failure
    result = await eg.release_isolation(MAC, reason="expired")
    assert result["released"] is False and result["retry_pending"] is True
    assert key in gate.db.data
    assert gate.pushes == []


async def test_release_retry_accepts_an_already_restored_zone(gate):
    key = f"{eg.IPS_ISOLATION_PREFIX}{MAC}"
    gate.db.data[key] = {"prior_zone": "iot"}
    gate.zones.prior = "iot"
    gate.zones.move_errors = [ValidationError("already in zone")]
    gate.fw.remove_result = False
    assert (await eg.release_isolation(MAC, reason="expired"))["retry_pending"] is True
    gate.fw.remove_result = True
    result = await eg.release_isolation(MAC, reason="expired")
    assert result["released"] is True and result["retry_pending"] is False
    assert gate.zones.moves == []
    assert key not in gate.db.data


async def test_release_keeps_retry_pending_when_delete_is_unconfirmed(
    gate, monkeypatch
):
    key = f"{eg.IPS_ISOLATION_PREFIX}{MAC}"
    gate.db.data[key] = {"prior_zone": "iot"}
    monkeypatch.setattr(gate.db, "delete", AsyncMock(return_value=False))
    result = await eg.release_isolation(MAC, reason="expired")
    assert result["released"] is True and result["retry_pending"] is True
    assert key in gate.db.data
    assert result["actions"]["isolation_row"].startswith("error:")


async def test_release_does_not_retire_an_unreadable_record(gate):
    key = f"{eg.IPS_ISOLATION_PREFIX}{MAC}"
    gate.db.data[key] = {"prior_zone": "iot"}
    gate.db.fail_on.add("get")
    result = await eg.release_isolation(MAC, reason="expired")
    assert result["retry_pending"] is True
    assert gate.db.data[key]["prior_zone"] == "iot"


async def test_orphan_sweep_counts_unconfirmed_release_as_failure(gate, monkeypatch):
    gate.zones.isolation = [SimpleNamespace(device_mac=MAC, assigned_by="ips_enforcer")]
    monkeypatch.setattr(
        eg,
        "release_isolation",
        AsyncMock(return_value={"released": False, "retry_pending": True}),
    )
    assert await eg.reconcile_ips_enforcement() == {
        "expired": 0,
        "orphans_released": 0,
        "failures": 1,
    }


async def test_release_retries_after_real_firewall_batch_refuses_rule(
    gate, monkeypatch
):
    monkeypatch.setattr(fw_mod, "db", gate.db)
    monkeypatch.setattr(fw_mod.FirewallManager, "enabled", property(lambda self: True))
    manager = fw_mod.FirewallManager()
    monkeypatch.setattr(fw_mod, "firewall_manager", manager)
    remove = AsyncMock(return_value=False)
    monkeypatch.setattr(manager, "_remove_rule_locked", remove)
    monkeypatch.setattr(
        gate.db,
        "keys",
        AsyncMock(
            side_effect=lambda *args, **kwargs: [
                k for k in gate.db.data if k.startswith("firewall_rule:")
            ]
        ),
    )
    rule = fw_mod.FirewallRule(
        rule_id="ips-drop",
        chain=fw_mod.FirewallChain.FORWARD,
        action=fw_mod.FirewallAction.DROP,
        source_mac=MAC,
        created_at=datetime.now(UTC),
        created_by="ips_enforcer",
    )
    rule_key = "firewall_rule:ips-drop"
    isolation_key = f"{eg.IPS_ISOLATION_PREFIX}{MAC}"
    gate.db.data[rule_key] = rule.model_dump()
    gate.db.data[isolation_key] = {"prior_zone": "iot"}
    first = await eg.release_isolation(MAC, reason="expired")
    assert first["released"] is False and first["retry_pending"] is True
    assert rule_key in gate.db.data and isolation_key in gate.db.data
    assert gate.pushes == []
    remove.return_value = True
    second = await eg.release_isolation(MAC, reason="expired")
    assert second["released"] is True and second["retry_pending"] is False
    assert rule_key not in gate.db.data and isolation_key not in gate.db.data
    assert len(gate.pushes) == 1


@pytest.mark.parametrize("competitor", ["sweep", "release"])
async def test_apply_serializes_with_competing_release_or_sweep(
    gate, monkeypatch, competitor
):
    from api.auth.security_lock import security_lock as real_lock

    moved = asyncio.Event()
    resume = asyncio.Event()
    restored = asyncio.Event()
    sweep_requested_lock = asyncio.Event()

    @asynccontextmanager
    async def observed_lock(key):
        if asyncio.current_task().get_name() == "ips-competitor-test":
            sweep_requested_lock.set()
        async with real_lock(key):
            yield

    monkeypatch.setattr(eg, "security_lock", observed_lock, raising=False)

    async def move(device_id, target_zone_id, admin_username):
        gate.zones.prior = target_zone_id
        if target_zone_id == "isolation":
            gate.zones.isolation = [
                SimpleNamespace(device_mac=MAC, assigned_by="ips_enforcer")
            ]
            moved.set()
            await resume.wait()
        else:
            restored.set()
        return {"moved": True}

    monkeypatch.setattr(gate.zones, "move_device_to_zone", move)
    alert = _alert("critical")
    apply = asyncio.create_task(eg.enforce_alert(alert, eg.should_auto_enforce(alert)))
    await asyncio.wait_for(moved.wait(), 2)
    operation = (
        eg.reconcile_ips_enforcement()
        if competitor == "sweep"
        else eg.release_isolation(MAC, reason="admin_release")
    )
    sweep = asyncio.create_task(operation, name="ips-competitor-test")
    observers = [
        asyncio.create_task(event.wait()) for event in (sweep_requested_lock, restored)
    ]
    try:
        done, _ = await asyncio.wait(
            observers, timeout=2, return_when=asyncio.FIRST_COMPLETED
        )
        assert done, "the competing operation did not reach the observed boundary"
        assert not restored.is_set(), "a fresh isolation was misclassified as an orphan"
    finally:
        resume.set()
        outcomes = await asyncio.wait_for(asyncio.gather(apply, sweep), 2)
        for observer in observers:
            observer.cancel()
        await asyncio.gather(*observers, return_exceptions=True)
    assert outcomes[0]["applied"] is True
    if competitor == "sweep":
        assert outcomes[1] == {"expired": 0, "orphans_released": 0, "failures": 0}
        assert gate.zones.prior == "isolation"
        assert (
            gate.db.data[f"{eg.IPS_ISOLATION_PREFIX}{MAC}"]["prior_zone"] == "trusted"
        )
        assert gate.fw.removed == []
    else:
        assert outcomes[1]["released"] is True
        assert gate.zones.prior == "trusted"
        assert f"{eg.IPS_ISOLATION_PREFIX}{MAC}" not in gate.db.data
        assert len(gate.pushes) == 2


@pytest.mark.parametrize(
    "error", [PermissionError("unsafe lock directory"), TimeoutError("busy")]
)
async def test_ips_lock_acquisition_failure_never_mutates(gate, monkeypatch, error):
    @asynccontextmanager
    async def unavailable(key):
        raise error
        yield

    monkeypatch.setattr(eg, "security_lock", unavailable)
    key = f"{eg.IPS_ISOLATION_PREFIX}{MAC}"
    gate.db.data[key] = {"prior_zone": "iot"}
    original = dict(gate.db.data)
    alert = _alert("critical")
    result = await eg.enforce_alert(alert, eg.should_auto_enforce(alert))
    assert (
        result["applied"] is False and result["reason"] == "isolation_lock_unavailable"
    )
    released = await eg.release_isolation(MAC, reason="expired")
    assert released["released"] is False and released["retry_pending"] is True
    assert await eg.reconcile_ips_enforcement() == {
        "expired": 0,
        "orphans_released": 0,
        "failures": 1,
    }
    assert gate.db.data == original
    assert gate.zones.moves == []
    assert gate.fw.added == [] and gate.fw.removed == []
    assert gate.pushes == []


async def test_cancelling_an_apply_releases_the_ips_lock(gate, monkeypatch):
    entered = asyncio.Event()
    original_move = gate.zones.move_device_to_zone

    async def move(device_id, target_zone_id, admin_username):
        if target_zone_id == "isolation":
            gate.zones.prior = "isolation"
            entered.set()
            await asyncio.Event().wait()
        return await original_move(device_id, target_zone_id, admin_username)

    monkeypatch.setattr(gate.zones, "move_device_to_zone", move)
    alert = _alert("critical")
    task = asyncio.create_task(eg.enforce_alert(alert, eg.should_auto_enforce(alert)))
    await asyncio.wait_for(entered.wait(), 2)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    result = await asyncio.wait_for(
        eg.release_isolation(MAC, reason="cancelled_apply"), 2
    )
    assert result["released"] is True


async def test_dry_run_does_not_acquire_the_mutation_lock(gate, monkeypatch):
    def forbidden(key):
        raise AssertionError("observe-only mode must not acquire mutation authority")

    monkeypatch.setattr(eg, "security_lock", forbidden)
    alert = _alert("high")
    decision = eg.should_auto_enforce(alert)
    assert decision.mode is eg.EnforcementMode.DRY_RUN
    assert (await eg.enforce_alert(alert, decision))["mode"] == "dry_run"


async def test_ips_guard_does_not_convert_body_errors_to_lock_denial(gate, monkeypatch):
    async def broken(*args, **kwargs):
        raise OSError("operation failed after acquisition")

    monkeypatch.setattr(eg, "_enforce_alert_locked", broken)
    alert = _alert("critical")
    with pytest.raises(OSError, match="operation failed after acquisition"):
        await eg.enforce_alert(alert, eg.should_auto_enforce(alert))


async def test_reapplying_isolation_preserves_the_original_return_zone(gate):
    key = f"{eg.IPS_ISOLATION_PREFIX}{MAC}"
    gate.db.data[key] = {"mac": MAC, "prior_zone": "iot"}
    gate.zones.prior = "isolation"
    alert = _alert("critical")
    result = await eg.enforce_alert(alert, eg.should_auto_enforce(alert))
    assert result["actions"]["move_to_isolation"] == "ok:already_isolated"
    assert gate.zones.moves == []
    assert gate.db.data[key]["prior_zone"] == "iot"


async def test_failed_repeat_drop_does_not_undo_an_existing_isolation(gate):
    key = f"{eg.IPS_ISOLATION_PREFIX}{MAC}"
    gate.db.data[key] = {"mac": MAC, "prior_zone": "iot"}
    gate.zones.prior = "isolation"
    gate.fw.result = "error:backend unavailable"
    alert = _alert("critical")
    await eg.enforce_alert(alert, eg.should_auto_enforce(alert))
    assert gate.zones.moves == []
    assert gate.db.data[key]["prior_zone"] == "iot"


@pytest.mark.parametrize(
    "unavailable",
    [RuntimeError("record unavailable"), {"prior_zone": []}, "corrupt record"],
)
async def test_repeat_isolation_does_not_overwrite_unreadable_prior_state(
    gate, monkeypatch, unavailable
):
    key = f"{eg.IPS_ISOLATION_PREFIX}{MAC}"
    gate.db.data[key] = {"prior_zone": "iot"}
    gate.zones.prior = "isolation"
    original_get = gate.db.get

    async def read(k, *args, **kwargs):
        if k == key:
            if isinstance(unavailable, Exception):
                raise unavailable
            return unavailable
        return await original_get(k, *args, **kwargs)

    monkeypatch.setattr(gate.db, "get", read)
    alert = _alert("critical")
    result = await eg.enforce_alert(alert, eg.should_auto_enforce(alert))
    assert (
        result["applied"] is False and result["reason"] == "isolation_state_unavailable"
    )
    assert gate.db.data[key]["prior_zone"] == "iot"
    assert gate.fw.added == [] and gate.zones.moves == []


@pytest.mark.parametrize(
    "result", [False, None, "removed", RuntimeError("firewall unavailable")]
)
async def test_admin_decision_retains_retry_record_when_drop_cleanup_fails(
    gate, result
):
    key = f"{eg.IPS_ISOLATION_PREFIX}{MAC}"
    row = {"alert_id": "retry-admin", "prior_zone": "trusted"}
    gate.db.data[key] = row.copy()
    gate.fw.remove_result = result

    actions = await eg.note_admin_zone_decision(MAC, "guest", "admin")

    assert gate.db.data.get(key) == row
    assert "isolation_row" not in actions
    assert f"{eg.IPS_ADMIN_GRACE_PREFIX}{MAC}" not in gate.db.data
    assert not any(
        kw["event_type"] == "ips_device_released" for _, kw in gate.audit.calls
    )


async def test_admin_decision_retains_retry_record_when_delete_unconfirmed(
    gate, monkeypatch
):
    key = f"{eg.IPS_ISOLATION_PREFIX}{MAC}"
    gate.db.data[key] = {"alert_id": "retry-delete"}
    monkeypatch.setattr(gate.db, "delete", AsyncMock(return_value=False))

    actions = await eg.note_admin_zone_decision(MAC, "guest", "admin")

    assert "isolation_row" not in actions
    assert "error" in actions
    assert not any(
        kw["event_type"] == "ips_device_released" for _, kw in gate.audit.calls
    )


async def test_admin_decision_skips_mutations_when_lock_unavailable(gate, monkeypatch):
    @asynccontextmanager
    async def unavailable():
        yield False

    key = f"{eg.IPS_ISOLATION_PREFIX}{MAC}"
    gate.db.data[key] = {"alert_id": "locked"}
    monkeypatch.setattr(eg, "_isolation_mutation_guard", unavailable)
    actions = await eg.note_admin_zone_decision(MAC, "guest", "admin")
    assert actions == {"error": "isolation_lock_unavailable"}
    assert gate.db.data[key] == {"alert_id": "locked"}
    assert not gate.fw.removed
    assert not gate.audit.calls


@pytest.mark.parametrize("result", [False, None, "written"])
async def test_admin_decision_retains_record_when_grace_write_unconfirmed(
    gate, monkeypatch, result
):
    key = f"{eg.IPS_ISOLATION_PREFIX}{MAC}"
    gate.db.data[key] = {"alert_id": "grace-retry"}
    monkeypatch.setattr(gate.db, "set", AsyncMock(return_value=result))
    actions = await eg.note_admin_zone_decision(MAC, "trusted", "admin")
    assert gate.db.data[key] == {"alert_id": "grace-retry"}
    assert actions.get("complete") is not True
    assert "error" in actions
    assert not any(
        kw["event_type"] == "ips_device_released" for _, kw in gate.audit.calls
    )


@pytest.mark.parametrize("actor", ["admin", "household-owner", "someone_else"])
async def test_orphan_sweep_respects_explicit_owner_even_with_ips_device_name(
    gate, actor
):
    gate.zones.isolation = [
        SimpleNamespace(device_mac=MAC, assigned_by=actor, device_name=f"ips-{MAC}")
    ]
    stats = await eg.reconcile_ips_enforcement()
    assert stats == {"expired": 0, "orphans_released": 0, "failures": 0}
    assert gate.zones.moves == []
    assert gate.fw.removed == []
    assert gate.pushes == []


@pytest.mark.parametrize("actor", [None, "", "missing"])
async def test_orphan_sweep_keeps_legacy_name_fallback_without_owner(gate, actor):
    assignment = SimpleNamespace(device_mac=MAC, device_name=f"ips-{MAC}")
    if actor != "missing":
        assignment.assigned_by = actor
    gate.zones.isolation = [assignment]
    stats = await eg.reconcile_ips_enforcement()
    assert stats["orphans_released"] == 1


@pytest.mark.parametrize("actor", ["admin", "someone_else"])
@pytest.mark.parametrize("record_mac", [MAC, MAC.upper()])
async def test_expired_ips_row_cannot_undo_explicit_isolation_ownership(
    gate, actor, record_mac
):
    key = f"{eg.IPS_ISOLATION_PREFIX}{MAC}"
    row = {
        "mac": record_mac,
        "prior_zone": "trusted",
        "expires_at": (datetime.now(UTC) - timedelta(hours=1)).isoformat(),
    }
    gate.db.data[key] = row.copy()
    gate.db.data[f"zone_assignment:{MAC.replace(':', '')}_isolation"] = {
        "zone_id": "isolation",
        "assigned_by": actor,
        "device_mac": MAC,
    }
    stats = await eg.reconcile_ips_enforcement()
    assert stats == {"expired": 0, "orphans_released": 0, "failures": 0}
    assert gate.db.data[key] == row
    assert gate.zones.moves == []
    assert gate.fw.removed == []
    assert gate.pushes == []


@pytest.mark.parametrize("actor", [None, "", "ips_enforcer"])
async def test_expired_ips_row_still_releases_without_explicit_other_owner(gate, actor):
    key = f"{eg.IPS_ISOLATION_PREFIX}{MAC}"
    gate.db.data[key] = {
        "mac": MAC,
        "prior_zone": "trusted",
        "expires_at": (datetime.now(UTC) - timedelta(hours=1)).isoformat(),
    }
    gate.db.data[f"zone_assignment:{MAC.replace(':', '')}_isolation"] = {
        "zone_id": "isolation",
        "assigned_by": actor,
    }
    stats = await eg.reconcile_ips_enforcement()
    assert stats["expired"] == 1
    assert key not in gate.db.data


@pytest.mark.parametrize(
    "unreadable",
    [
        RuntimeError("ownership unavailable"),
        "corrupt",
        {"zone_id": "trusted"},
        {"zone_id": "isolation", "assigned_by": []},
    ],
)
async def test_expired_ips_row_retries_when_canonical_owner_unreadable(
    gate, monkeypatch, unreadable
):
    key = f"{eg.IPS_ISOLATION_PREFIX}{MAC}"
    gate.db.data[key] = {
        "mac": MAC,
        "prior_zone": "trusted",
        "expires_at": (datetime.now(UTC) - timedelta(hours=1)).isoformat(),
    }
    canonical_key = f"zone_assignment:{MAC.replace(':', '')}_isolation"
    original_get = gate.db.get

    async def get(key, *args, **kwargs):
        if key == canonical_key:
            if isinstance(unreadable, Exception):
                raise unreadable
            return unreadable
        return await original_get(key, *args, **kwargs)

    monkeypatch.setattr(gate.db, "get", get)
    stats = await eg.reconcile_ips_enforcement()
    assert stats == {"expired": 0, "orphans_released": 0, "failures": 1}
    assert key in gate.db.data
    assert gate.zones.moves == []
    assert gate.fw.removed == []
