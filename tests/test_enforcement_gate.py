from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.detection.anomaly_detector import AnomalyAlert, AnomalySeverity, AnomalyType
from api.detection.enforcement_gate import (
    EnforcementDecision,
    EnforcementMode,
    enforce_alert,
    process,
    should_auto_enforce,
)


def _make_alert(
    *,
    severity: AnomalySeverity = AnomalySeverity.HIGH,
    atype: AnomalyType = AnomalyType.SECURITY_THREAT,
    metadata: dict[str, Any] | None = None,
) -> AnomalyAlert:
    return AnomalyAlert(
        id="test_alert_1",
        type=atype,
        severity=severity,
        confidence=0.9,
        description="test",
        detected_at=datetime.now(UTC),
        source="tier1",
        metadata=metadata or {},
    )


@dataclass
class _FakeSecurityCfg:
    IPS_ENFORCEMENT_ZONES: str = "*"
    IPS_ENFORCEMENT_MODE: str = "dry_run"
    IPS_AUTO_TYPES: str = ""
    IPS_AUTO_CRITICAL: bool = True
    IPS_AUTO_EXPIRE_HOURS: int = 1
    IPS_REQUIRE_TIER_AGREEMENT: bool = True


def _patch_cfg(**overrides: Any):
    fake = _FakeSecurityCfg(**overrides)
    fake_app = MagicMock()
    fake_app.security = fake
    return patch("api.detection.enforcement_gate.get_config", return_value=fake_app)


def test_dry_run_default_yields_dry_run_decision_for_high_alert() -> None:
    alert = _make_alert(metadata={"source_mac": "aa:bb:cc:dd:ee:ff"})
    with _patch_cfg():
        decision = should_auto_enforce(alert)
    assert decision.mode is EnforcementMode.DRY_RUN
    assert decision.target_mac == "aa:bb:cc:dd:ee:ff"


def test_critical_escalates_to_auto_when_auto_critical_true() -> None:
    alert = _make_alert(
        severity=AnomalySeverity.CRITICAL,
        metadata={"source_mac": "aa:bb:cc:dd:ee:ff"},
    )
    with _patch_cfg(IPS_AUTO_CRITICAL=True):
        decision = should_auto_enforce(alert)
    assert decision.mode is EnforcementMode.AUTO
    assert "critical" in decision.reason


def test_critical_stays_dry_run_when_auto_critical_disabled() -> None:
    alert = _make_alert(severity=AnomalySeverity.CRITICAL, metadata={})
    with _patch_cfg(IPS_AUTO_CRITICAL=False):
        decision = should_auto_enforce(alert)
    assert decision.mode is EnforcementMode.DRY_RUN


def test_per_type_opt_in_promotes_to_auto() -> None:
    alert = _make_alert(
        atype=AnomalyType.TLS_FINGERPRINT_BLOCKED,
        metadata={
            "source_mac": "aa:bb:cc:dd:ee:ff",
            "tier1_confirmation": True,
        },
    )
    with _patch_cfg(IPS_AUTO_TYPES="tls_fingerprint_blocked,security_threat"):
        decision = should_auto_enforce(alert)
    assert decision.mode is EnforcementMode.AUTO
    assert "tls_fingerprint_blocked" in decision.reason


def test_global_off_returns_off_decision() -> None:
    alert = _make_alert(
        severity=AnomalySeverity.CRITICAL,
        metadata={"source_mac": "aa:bb:cc:dd:ee:ff"},
    )
    with _patch_cfg(IPS_ENFORCEMENT_MODE="off"):
        decision = should_auto_enforce(alert)
    assert decision.mode is EnforcementMode.OFF


@pytest.mark.asyncio
async def test_dry_run_never_touches_firewall_or_zone_manager() -> None:
    alert = _make_alert(metadata={"source_mac": "aa:bb:cc:dd:ee:ff"})
    decision = EnforcementDecision(
        mode=EnforcementMode.DRY_RUN,
        reason="default_mode=dry_run",
        target_mac="aa:bb:cc:dd:ee:ff",
    )
    fake_fw = MagicMock()
    fake_fw.add_device_rule = AsyncMock()
    fake_zm = MagicMock()
    fake_zm.move_device_to_zone = AsyncMock()
    fake_audit = MagicMock()
    fake_audit.log_security_event = AsyncMock()
    with (
        _patch_cfg(),
        patch("api.network.firewall.firewall_manager", fake_fw),
        patch("api.network.zones.zone_manager", fake_zm),
        patch("api.detection.enforcement_gate.audit_logger", fake_audit),
    ):
        result = await enforce_alert(alert, decision)
    fake_fw.add_device_rule.assert_not_called()
    fake_zm.move_device_to_zone.assert_not_called()
    fake_audit.log_security_event.assert_awaited()
    assert result["applied"] is False
    assert result["mode"] == "dry_run"
    assert result["would_block"]["mac"] == "aa:bb:cc:dd:ee:ff"


@pytest.mark.asyncio
@pytest.mark.parametrize("scope", ["*", "iot"])
async def test_auto_with_mac_calls_zone_move_and_drop_rule(scope) -> None:
    alert = _make_alert(
        severity=AnomalySeverity.CRITICAL,
        metadata={"source_mac": "aa:bb:cc:dd:ee:ff"},
    )
    fake_fw = MagicMock()
    fake_fw.add_device_rule = AsyncMock(return_value="rule_abc")
    fake_zm = MagicMock()
    fake_zm.move_device_to_zone = AsyncMock(return_value={"ok": True})
    fake_zm.get_device_zone = AsyncMock(return_value="iot")
    fake_zm.get_zone_devices = AsyncMock(return_value=[])
    fake_audit = MagicMock()
    fake_audit.log_security_event = AsyncMock()
    with (
        _patch_cfg(
            IPS_AUTO_CRITICAL=True, IPS_AUTO_EXPIRE_HOURS=2, IPS_ENFORCEMENT_ZONES=scope
        ),
        patch("api.network.firewall.firewall_manager", fake_fw),
        patch("api.network.zones.zone_manager", fake_zm),
        patch("api.detection.enforcement_gate.audit_logger", fake_audit),
    ):
        result = await process(alert)
    fake_zm.move_device_to_zone.assert_awaited_once()
    move_kwargs = fake_zm.move_device_to_zone.await_args.kwargs
    assert move_kwargs["device_id"] == "aa:bb:cc:dd:ee:ff"
    assert move_kwargs["target_zone_id"] == "isolation"
    fake_fw.add_device_rule.assert_awaited_once()
    fw_kwargs = fake_fw.add_device_rule.await_args.kwargs
    assert fw_kwargs["mac_address"] == "aa:bb:cc:dd:ee:ff"
    assert fw_kwargs["zone"] == "isolation"
    assert fw_kwargs["duration_hours"] == 2
    assert result is not None
    assert result["applied"] is True
    assert result["actions"]["drop_rule"] == "rule_abc"


@pytest.mark.asyncio
async def test_auto_with_ip_only_target_is_honestly_skipped() -> None:
    alert = _make_alert(
        severity=AnomalySeverity.CRITICAL,
        metadata={"source_ip": "192.168.50.123"},
    )
    fake_fw = MagicMock()
    fake_fw.add_device_rule = AsyncMock()
    fake_zm = MagicMock()
    fake_zm.move_device_to_zone = AsyncMock()
    fake_audit = MagicMock()
    fake_audit.log_security_event = AsyncMock()
    with (
        _patch_cfg(IPS_AUTO_CRITICAL=True),
        patch("api.network.firewall.firewall_manager", fake_fw),
        patch("api.network.zones.zone_manager", fake_zm),
        patch("api.detection.enforcement_gate.audit_logger", fake_audit),
    ):
        result = await process(alert)
    fake_fw.add_device_rule.assert_not_called()
    fake_zm.move_device_to_zone.assert_not_called()
    assert result is not None
    assert result["applied"] is False
    assert "unsupported_target_kind=ip" in result["reason"]


@pytest.mark.asyncio
async def test_resolve_mac_for_ip_reads_dhcp_lease() -> None:
    from api.detection.enforcement_gate import _resolve_mac_for_ip

    fake_db = MagicMock()
    fake_db.get = AsyncMock(return_value={"mac_address": "aa:bb:cc:dd:ee:01"})
    with patch("api.core.database.db", fake_db):
        assert await _resolve_mac_for_ip("192.168.1.9") == "aa:bb:cc:dd:ee:01"
    fake_db.get = AsyncMock(return_value=None)
    with patch("api.core.database.db", fake_db):
        assert await _resolve_mac_for_ip("192.168.1.9") is None
    fake_db.get = AsyncMock(side_effect=RuntimeError)
    with patch("api.core.database.db", fake_db):
        assert await _resolve_mac_for_ip("192.168.1.9") is None
    assert await _resolve_mac_for_ip(None) is None


@pytest.mark.asyncio
async def test_ip_only_target_resolved_to_mac_isolates_device() -> None:
    alert = _make_alert(
        severity=AnomalySeverity.CRITICAL,
        metadata={"source_ip": "192.168.50.123"},
    )
    fake_fw = MagicMock()
    fake_fw.add_device_rule = AsyncMock(return_value="device_x_isolation_1")
    fake_zm = MagicMock()
    fake_zm.move_device_to_zone = AsyncMock()
    fake_zm.get_device_zone = AsyncMock(return_value="trusted")
    fake_audit = MagicMock()
    fake_audit.log_security_event = AsyncMock()
    with (
        _patch_cfg(IPS_AUTO_CRITICAL=True),
        patch(
            "api.detection.enforcement_gate._resolve_mac_for_ip",
            AsyncMock(return_value="aa:bb:cc:dd:ee:99"),
        ),
        patch(
            "api.detection.enforcement_gate._is_admin_device",
            AsyncMock(return_value=False),
        ),
        patch("api.network.firewall.firewall_manager", fake_fw),
        patch("api.network.zones.zone_manager", fake_zm),
        patch("api.detection.enforcement_gate.audit_logger", fake_audit),
    ):
        result = await process(alert)
    assert result is not None
    fake_zm.move_device_to_zone.assert_awaited_once()
    _, kwargs = fake_zm.move_device_to_zone.call_args
    assert kwargs.get("target_zone_id") == "isolation"
    assert kwargs.get("device_id") == "aa:bb:cc:dd:ee:99"
    assert result.get("applied") is True


@pytest.mark.asyncio
async def test_ip_resolved_to_admin_mac_still_protected() -> None:
    alert = _make_alert(
        severity=AnomalySeverity.CRITICAL,
        metadata={"source_ip": "192.168.50.5"},
    )
    fake_fw = MagicMock()
    fake_fw.add_device_rule = AsyncMock()
    fake_zm = MagicMock()
    fake_zm.move_device_to_zone = AsyncMock()
    fake_audit = MagicMock()
    fake_audit.log_security_event = AsyncMock()
    with (
        _patch_cfg(IPS_AUTO_CRITICAL=True),
        patch(
            "api.detection.enforcement_gate._resolve_mac_for_ip",
            AsyncMock(return_value="ad:m1:n0:00:00:01"),
        ),
        patch(
            "api.detection.enforcement_gate._is_admin_device",
            AsyncMock(return_value=True),
        ),
        patch("api.network.firewall.firewall_manager", fake_fw),
        patch("api.network.zones.zone_manager", fake_zm),
        patch("api.detection.enforcement_gate.audit_logger", fake_audit),
    ):
        result = await process(alert)
    assert result is not None
    assert result["reason"] == "admin_device_protected"
    fake_zm.move_device_to_zone.assert_not_called()
    fake_fw.add_device_rule.assert_not_called()


@pytest.mark.asyncio
async def test_ip_that_does_not_resolve_fails_closed() -> None:
    alert = _make_alert(
        severity=AnomalySeverity.CRITICAL,
        metadata={"source_ip": "192.168.50.200"},
    )
    fake_audit = MagicMock()
    fake_audit.log_security_event = AsyncMock()
    with (
        _patch_cfg(IPS_AUTO_CRITICAL=True),
        patch(
            "api.detection.enforcement_gate._resolve_mac_for_ip",
            AsyncMock(return_value=None),
        ),
        patch("api.detection.enforcement_gate.audit_logger", fake_audit),
    ):
        result = await process(alert)
    assert result is not None
    assert result["applied"] is False
    assert "unsupported_target_kind=ip" in result["reason"]


@pytest.mark.asyncio
async def test_global_off_makes_process_return_none() -> None:
    alert = _make_alert(metadata={"source_mac": "aa:bb:cc:dd:ee:ff"})
    with _patch_cfg(IPS_ENFORCEMENT_MODE="off"):
        result = await process(alert)
    assert result is None


def test_decision_is_serialisable() -> None:
    decision = EnforcementDecision(
        mode=EnforcementMode.DRY_RUN,
        reason="default_mode=dry_run",
        target_mac="aa:bb:cc:dd:ee:ff",
    )
    payload = asdict(decision)
    assert payload["target_mac"] == "aa:bb:cc:dd:ee:ff"


def test_opt_in_without_corroboration_stays_dry_run() -> None:
    alert = _make_alert(
        atype=AnomalyType.SECURITY_THREAT,
        metadata={"source_mac": "aa:bb:cc:dd:ee:ff"},
    )
    with _patch_cfg(
        IPS_AUTO_TYPES="security_threat",
        IPS_REQUIRE_TIER_AGREEMENT=True,
    ):
        decision = should_auto_enforce(alert)
    assert decision.mode is EnforcementMode.DRY_RUN
    assert decision.reason.startswith("no_corroboration")
    assert "security_threat" in decision.reason


def test_opt_in_with_corroboration_promotes_to_auto() -> None:
    alert = _make_alert(
        atype=AnomalyType.SECURITY_THREAT,
        metadata={
            "source_mac": "aa:bb:cc:dd:ee:ff",
            "tier1_confirmation": True,
        },
    )
    with _patch_cfg(
        IPS_AUTO_TYPES="security_threat",
        IPS_REQUIRE_TIER_AGREEMENT=True,
    ):
        decision = should_auto_enforce(alert)
    assert decision.mode is EnforcementMode.AUTO
    assert decision.reason == "type_opt_in=security_threat"


def test_opt_in_corroboration_disabled_falls_back_to_legacy_behavior() -> None:
    alert = _make_alert(
        atype=AnomalyType.SECURITY_THREAT,
        metadata={"source_mac": "aa:bb:cc:dd:ee:ff"},
    )
    with _patch_cfg(
        IPS_AUTO_TYPES="security_threat",
        IPS_REQUIRE_TIER_AGREEMENT=False,
    ):
        decision = should_auto_enforce(alert)
    assert decision.mode is EnforcementMode.AUTO


def test_critical_severity_bypasses_corroboration_gate() -> None:
    alert = _make_alert(
        severity=AnomalySeverity.CRITICAL,
        atype=AnomalyType.SECURITY_THREAT,
        metadata={"source_mac": "aa:bb:cc:dd:ee:ff"},
    )
    with _patch_cfg(
        IPS_AUTO_CRITICAL=True,
        IPS_REQUIRE_TIER_AGREEMENT=True,
    ):
        decision = should_auto_enforce(alert)
    assert decision.mode is EnforcementMode.AUTO
    assert "critical" in decision.reason


@pytest.mark.asyncio
async def test_dry_run_no_corroboration_audits_distinct_event_type() -> None:
    alert = _make_alert(
        atype=AnomalyType.SECURITY_THREAT,
        metadata={"source_mac": "aa:bb:cc:dd:ee:ff"},
    )
    decision = EnforcementDecision(
        mode=EnforcementMode.DRY_RUN,
        reason="no_corroboration+type_opt_in=security_threat",
        target_mac="aa:bb:cc:dd:ee:ff",
    )
    fake_audit = MagicMock()
    fake_audit.log_security_event = AsyncMock()
    with (
        _patch_cfg(),
        patch("api.detection.enforcement_gate.audit_logger", fake_audit),
    ):
        result = await enforce_alert(alert, decision)
    assert result["applied"] is False
    assert result["reason"].startswith("no_corroboration")
    fake_audit.log_security_event.assert_awaited_once()
    kwargs = fake_audit.log_security_event.await_args.kwargs
    assert kwargs["event_type"] == "threat_enforcement_skipped_no_corroboration"


@pytest.mark.asyncio
async def test_auto_against_admin_mac_is_downgraded_to_dryrun() -> None:
    admin_mac = "aa:bb:cc:dd:ee:ff"
    alert = _make_alert(
        severity=AnomalySeverity.CRITICAL,
        metadata={"source_mac": admin_mac},
    )
    fake_fw = MagicMock()
    fake_fw.add_device_rule = AsyncMock()
    fake_zm = MagicMock()
    fake_zm.move_device_to_zone = AsyncMock()
    fake_zm.get_zone_devices = AsyncMock(return_value=[MagicMock(device_mac=admin_mac)])
    fake_audit = MagicMock()
    fake_audit.log_security_event = AsyncMock()
    with (
        _patch_cfg(IPS_AUTO_CRITICAL=True),
        patch("api.network.firewall.firewall_manager", fake_fw),
        patch("api.network.zones.zone_manager", fake_zm),
        patch("api.detection.enforcement_gate.audit_logger", fake_audit),
    ):
        result = await process(alert)
    assert result is not None
    assert result["applied"] is False
    assert result["reason"] == "admin_device_protected"
    fake_fw.add_device_rule.assert_not_called()
    fake_zm.move_device_to_zone.assert_not_called()
    fake_audit.log_security_event.assert_awaited_once()
    audit_kwargs = fake_audit.log_security_event.await_args.kwargs
    assert audit_kwargs["event_type"] == "threat_enforcement_admin_skipped"


@pytest.mark.asyncio
async def test_auto_against_non_admin_mac_proceeds() -> None:
    target_mac = "11:22:33:44:55:66"
    alert = _make_alert(
        severity=AnomalySeverity.CRITICAL,
        metadata={"source_mac": target_mac},
    )
    fake_fw = MagicMock()
    fake_fw.add_device_rule = AsyncMock(return_value="rule_x")
    fake_zm = MagicMock()
    fake_zm.move_device_to_zone = AsyncMock(return_value={"ok": True})
    fake_zm.get_zone_devices = AsyncMock(
        return_value=[MagicMock(device_mac="aa:bb:cc:dd:ee:ff")]
    )
    fake_audit = MagicMock()
    fake_audit.log_security_event = AsyncMock()
    with (
        _patch_cfg(IPS_AUTO_CRITICAL=True),
        patch("api.network.firewall.firewall_manager", fake_fw),
        patch("api.network.zones.zone_manager", fake_zm),
        patch("api.detection.enforcement_gate.audit_logger", fake_audit),
    ):
        result = await process(alert)
    assert result is not None
    assert result["applied"] is True
    fake_zm.move_device_to_zone.assert_awaited_once()
    fake_fw.add_device_rule.assert_awaited_once()


@pytest.mark.asyncio
async def test_admin_zone_lookup_failure_fails_closed() -> None:
    alert = _make_alert(
        severity=AnomalySeverity.CRITICAL,
        metadata={"source_mac": "aa:bb:cc:dd:ee:ff"},
    )
    fake_fw = MagicMock()
    fake_fw.add_device_rule = AsyncMock()
    fake_zm = MagicMock()
    fake_zm.move_device_to_zone = AsyncMock()
    fake_zm.get_zone_devices = AsyncMock(side_effect=RuntimeError("redis down"))
    fake_audit = MagicMock()
    fake_audit.log_security_event = AsyncMock()
    with (
        _patch_cfg(IPS_AUTO_CRITICAL=True),
        patch("api.network.firewall.firewall_manager", fake_fw),
        patch("api.network.zones.zone_manager", fake_zm),
        patch("api.detection.enforcement_gate.audit_logger", fake_audit),
    ):
        result = await process(alert)
    assert result is not None
    assert result["applied"] is False
    assert result["reason"] == "admin_device_protected"
    fake_fw.add_device_rule.assert_not_called()
    fake_zm.move_device_to_zone.assert_not_called()


@pytest.mark.asyncio
async def test_atomicity_drop_rule_failure_rolls_back_zone_move() -> None:
    target_mac = "11:22:33:44:55:66"
    alert = _make_alert(
        severity=AnomalySeverity.CRITICAL,
        metadata={"source_mac": target_mac},
    )
    fake_fw = MagicMock()
    fake_fw.add_device_rule = AsyncMock(side_effect=RuntimeError("iptables busy"))
    fake_zm = MagicMock()
    fake_zm.move_device_to_zone = AsyncMock(return_value={"ok": True})
    fake_zm.get_zone_devices = AsyncMock(return_value=[])
    fake_zm.get_device_zone = AsyncMock(return_value="trusted")
    fake_audit = MagicMock()
    fake_audit.log_security_event = AsyncMock()
    with (
        _patch_cfg(IPS_AUTO_CRITICAL=True),
        patch("api.network.firewall.firewall_manager", fake_fw),
        patch("api.network.zones.zone_manager", fake_zm),
        patch("api.detection.enforcement_gate.audit_logger", fake_audit),
    ):
        result = await process(alert)
    assert result is not None
    assert fake_zm.move_device_to_zone.await_count == 2
    forward = fake_zm.move_device_to_zone.await_args_list[0].kwargs
    rollback = fake_zm.move_device_to_zone.await_args_list[1].kwargs
    assert forward["target_zone_id"] == "isolation"
    assert rollback["target_zone_id"] == "trusted"
    assert rollback["admin_username"] == "ips_enforcer_rollback"
    assert result["actions"]["rollback"] == "ok"
    assert result["prior_zone"] == "trusted"
    event_types = {
        call.kwargs["event_type"]
        for call in fake_audit.log_security_event.await_args_list
    }
    assert "threat_enforcement_partial_rollback" in event_types
    assert "threat_enforcement_applied" in event_types


@pytest.mark.asyncio
async def test_atomicity_zone_move_failure_skips_drop_rule_audit_only() -> None:
    target_mac = "11:22:33:44:55:66"
    alert = _make_alert(
        severity=AnomalySeverity.CRITICAL,
        metadata={"source_mac": target_mac},
    )
    fake_fw = MagicMock()
    fake_fw.add_device_rule = AsyncMock(return_value="rule_z")
    fake_zm = MagicMock()
    fake_zm.move_device_to_zone = AsyncMock(side_effect=RuntimeError("redis down"))
    fake_zm.get_zone_devices = AsyncMock(return_value=[])
    fake_zm.get_device_zone = AsyncMock(return_value="trusted")
    fake_audit = MagicMock()
    fake_audit.log_security_event = AsyncMock()
    with (
        _patch_cfg(IPS_AUTO_CRITICAL=True),
        patch("api.network.firewall.firewall_manager", fake_fw),
        patch("api.network.zones.zone_manager", fake_zm),
        patch("api.detection.enforcement_gate.audit_logger", fake_audit),
    ):
        result = await process(alert)
    assert result is not None
    assert fake_zm.move_device_to_zone.await_count == 1
    fake_fw.add_device_rule.assert_awaited_once()
    assert result["actions"]["drop_rule"] == "rule_z"
    assert result["actions"]["move_to_isolation"].startswith("error:")
    event_types = {
        call.kwargs["event_type"]
        for call in fake_audit.log_security_event.await_args_list
    }
    assert "threat_enforcement_partial_rollback" in event_types


@pytest.mark.asyncio
async def test_applied_audit_carries_mitre_technique_tag() -> None:
    alert = _make_alert(
        severity=AnomalySeverity.CRITICAL,
        metadata={
            "source_mac": "aa:bb:cc:dd:ee:ff",
            "technique_id": "T1110",
            "tactic": "credential-access",
        },
    )
    fake_fw = MagicMock()
    fake_fw.add_device_rule = AsyncMock(return_value="rule_y")
    fake_zm = MagicMock()
    fake_zm.move_device_to_zone = AsyncMock(return_value={"ok": True})
    fake_zm.get_zone_devices = AsyncMock(return_value=[])
    fake_zm.get_device_zone = AsyncMock(return_value="trusted")
    fake_audit = MagicMock()
    fake_audit.log_security_event = AsyncMock()
    with (
        _patch_cfg(IPS_AUTO_CRITICAL=True),
        patch("api.network.firewall.firewall_manager", fake_fw),
        patch("api.network.zones.zone_manager", fake_zm),
        patch("api.detection.enforcement_gate.audit_logger", fake_audit),
    ):
        await process(alert)
    applied_calls = [
        call
        for call in fake_audit.log_security_event.await_args_list
        if call.kwargs.get("event_type") == "threat_enforcement_applied"
    ]
    assert len(applied_calls) == 1
    details = applied_calls[0].kwargs["details"]
    assert details["technique_id"] == "T1110"
    assert details["tactic"] == "credential-access"


class _GraceDB:
    def __init__(self, rows: dict[str, Any] | None = None) -> None:
        self.rows = dict(rows or {})
        self.expiry: dict[str, int | None] = {}

    async def get(self, key: str) -> Any:
        return self.rows.get(key)

    async def set(self, key: str, value: Any, expire: int | None = None) -> bool:
        self.rows[key] = value
        self.expiry[key] = expire
        return True

    async def delete(self, key: str) -> bool:
        return self.rows.pop(key, None) is not None


@pytest.mark.asyncio
async def test_a_device_the_admin_just_approved_is_not_auto_isolated() -> None:
    target_mac = "38:fc:98:00:53:1a"
    alert = _make_alert(
        severity=AnomalySeverity.CRITICAL, metadata={"source_mac": target_mac}
    )
    fake_fw = MagicMock()
    fake_fw.add_device_rule = AsyncMock()
    fake_zm = MagicMock()
    fake_zm.move_device_to_zone = AsyncMock()
    fake_zm.get_zone_devices = AsyncMock(return_value=[])
    fake_audit = MagicMock()
    fake_audit.log_security_event = AsyncMock()
    db = _GraceDB({f"ips_admin_grace:{target_mac}": {"zone": "trusted"}})
    with (
        _patch_cfg(IPS_AUTO_CRITICAL=True),
        patch("api.network.firewall.firewall_manager", fake_fw),
        patch("api.network.zones.zone_manager", fake_zm),
        patch("api.detection.enforcement_gate.audit_logger", fake_audit),
        patch("api.core.database.db", db),
    ):
        result = await process(alert)
    assert result is not None
    assert result["applied"] is False
    assert result["reason"] == "admin_authorized_recently"
    fake_zm.move_device_to_zone.assert_not_called()
    fake_fw.add_device_rule.assert_not_called()
    kwargs = fake_audit.log_security_event.await_args.kwargs
    assert kwargs["event_type"] == "threat_enforcement_admin_grace_skipped"


@pytest.mark.asyncio
async def test_admin_zone_decision_clears_the_ips_isolation_and_starts_the_grace() -> (
    None
):
    from api.detection.enforcement_gate import note_admin_zone_decision

    mac = "38:fc:98:00:53:1a"
    db = _GraceDB({f"ips_isolation:{mac}": {"mac": mac, "prior_zone": "trusted"}})
    fake_fw = MagicMock()
    fake_fw.remove_device_rule = AsyncMock(return_value=True)
    fake_audit = MagicMock()
    fake_audit.log_security_event = AsyncMock()
    with (
        _patch_cfg(),
        patch("api.network.firewall.firewall_manager", fake_fw),
        patch("api.detection.enforcement_gate.audit_logger", fake_audit),
        patch("api.core.database.db", db),
    ):
        actions = await note_admin_zone_decision(mac.upper(), "trusted", "admin")
    assert f"ips_isolation:{mac}" not in db.rows
    fake_fw.remove_device_rule.assert_awaited_once_with(mac, zone=None)
    assert db.expiry[f"ips_admin_grace:{mac}"] == 3600
    assert actions["isolation_row"] == "deleted"
    assert (
        fake_audit.log_security_event.await_args.kwargs["event_type"]
        == "ips_device_released"
    )


@pytest.mark.asyncio
async def test_isolating_a_device_by_hand_grants_no_grace() -> None:
    from api.detection.enforcement_gate import note_admin_zone_decision

    db = _GraceDB()
    with _patch_cfg(), patch("api.core.database.db", db):
        assert (
            await note_admin_zone_decision("aa:bb:cc:dd:ee:01", "isolation", "a") == {}
        )
    assert db.rows == {}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "scope,current_zone", [("iot", "trusted"), ("iot", None), ("", "iot")]
)
async def test_selected_zones_limit_even_critical_auto_block(scope, current_zone):
    alert = _make_alert(
        severity=AnomalySeverity.CRITICAL,
        metadata={"source_mac": "aa:bb:cc:dd:ee:ff", "subject": {"zone": "iot"}},
    )
    zm = MagicMock(
        get_device_zone=AsyncMock(return_value=current_zone),
        move_device_to_zone=AsyncMock(),
    )
    fw = MagicMock(add_device_rule=AsyncMock())
    with _patch_cfg(IPS_ENFORCEMENT_ZONES=scope), patch(
        "api.network.zones.zone_manager", zm
    ), patch("api.network.firewall.firewall_manager", fw):
        result = await process(alert)
    assert result["applied"] is False
    zm.move_device_to_zone.assert_not_awaited()
    fw.add_device_rule.assert_not_awaited()


@pytest.mark.asyncio
async def test_zone_lookup_failure_never_blocks_a_device():
    alert = _make_alert(
        severity=AnomalySeverity.CRITICAL, metadata={"source_mac": "aa:bb:cc:dd:ee:ff"}
    )
    zm = MagicMock(
        get_device_zone=AsyncMock(side_effect=RuntimeError("unavailable")),
        move_device_to_zone=AsyncMock(),
    )
    with _patch_cfg(IPS_ENFORCEMENT_ZONES="iot"), patch(
        "api.network.zones.zone_manager", zm
    ):
        result = await process(alert)
    assert result["applied"] is False
    assert result["reason"] == "zone_scope_unresolved"
    zm.move_device_to_zone.assert_not_awaited()
