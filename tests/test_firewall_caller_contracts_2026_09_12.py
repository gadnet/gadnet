from __future__ import annotations

import fnmatch
from dataclasses import dataclass
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock, PropertyMock, patch

import pytest

from api.core.exceptions import ValidationError
from api.detection.anomaly_detector import AnomalyAlert, AnomalySeverity, AnomalyType
from api.detection.enforcement_gate import process
from api.devices.manager import DeviceInfo, DeviceManager
from api.network.firewall import (
    FirewallAction,
    FirewallChain,
    FirewallManager,
    FirewallRule,
)

class _FakeDB:

    def __init__(self, store: dict[str, Any] | None = None) -> None:
        self.store: dict[str, Any] = dict(store or {})
        self.deleted: list[str] = []

    async def get(self, key: str) -> Any:
        return self.store.get(key)

    async def set(self, key: str, value: Any, **_: Any) -> None:
        self.store[key] = value

    async def delete(self, key: str) -> None:
        self.deleted.append(key)
        self.store.pop(key, None)

    async def scan(self, cursor: int = 0, match: str = "*", count: int = 100):
        return 0, [k for k in self.store if fnmatch.fnmatch(k, match)]


def _make_alert(mac: str) -> AnomalyAlert:
    return AnomalyAlert(
        id="nm_alert_1",
        type=AnomalyType.SECURITY_THREAT,
        severity=AnomalySeverity.CRITICAL,
        confidence=0.9,
        description="test",
        detected_at=datetime.now(UTC),
        source="tier1",
        metadata={"source_mac": mac},
    )


@dataclass
class _FakeSecurityCfg:
    IPS_ENFORCEMENT_MODE: str = "dry_run"
    IPS_AUTO_TYPES: str = ""
    IPS_AUTO_CRITICAL: bool = True
    IPS_AUTO_EXPIRE_HOURS: int = 1
    IPS_REQUIRE_TIER_AGREEMENT: bool = True


def _patch_cfg():
    fake_app = MagicMock()
    fake_app.security = _FakeSecurityCfg()
    return patch("api.detection.enforcement_gate.get_config", return_value=fake_app)


def _fake_zone_manager(prior_zone: str | None = "trusted") -> MagicMock:
    zm = MagicMock()
    zm.move_device_to_zone = AsyncMock(return_value={"ok": True})
    zm.assign_device_to_zone = AsyncMock(return_value=SimpleNamespace())
    zm.get_zone_devices = AsyncMock(return_value=[])
    zm.get_device_zone = AsyncMock(return_value=prior_zone)
    return zm


def _firewall_enabled():
    return patch.object(
        FirewallManager, "enabled", new_callable=PropertyMock, return_value=True
    )


def _fake_audit() -> MagicMock:
    audit = MagicMock()
    audit.log_security_event = AsyncMock()
    audit.enqueue_security_event = AsyncMock()
    return audit


def _rule(
    rule_id: str,
    chain: FirewallChain,
    source_ip: str,
    **extra: Any,
) -> dict[str, Any]:
    return FirewallRule(
        rule_id=rule_id,
        chain=chain,
        action=FirewallAction.ACCEPT,
        source_ip=source_ip,
        created_at=datetime.now(UTC),
        created_by="certificate_auth",
        temporary=True,
        **extra,
    ).model_dump()


@pytest.mark.parametrize(
    "result,ok",
    [
        ("device_aabbccddeeff_isolation_1757000000", True),
        ("cert_ABCDEF_trusted_1", True),
        ("error:Failed to apply firewall rule", False),
        ("error:system:iptables: No chain", False),
        ("disabled", False),
        ("", False),
        (None, False),
        (True, False),
        (1, False),
    ],
)
def test_nm08_rule_result_ok_truth_table(result, ok):
    assert FirewallManager.rule_result_ok(result) is ok


@pytest.mark.asyncio
@pytest.mark.parametrize("sentinel", ["error:iptables refused", "disabled"])
async def test_nm08_gate_treats_sentinel_as_failed_drop_and_rolls_back(sentinel):
    mac = "11:22:33:44:55:66"
    fake_fw = MagicMock()
    fake_fw.add_device_rule = AsyncMock(return_value=sentinel)
    fake_zm = _fake_zone_manager(prior_zone="trusted")
    fake_audit = _fake_audit()
    with (
        _patch_cfg(),
        patch("api.network.firewall.firewall_manager", fake_fw),
        patch("api.network.zones.zone_manager", fake_zm),
        patch("api.detection.enforcement_gate.audit_logger", fake_audit),
    ):
        result = await process(_make_alert(mac))

    assert result is not None
    assert result["actions"]["drop_rule"] == sentinel
    assert fake_zm.move_device_to_zone.await_count == 2
    rollback = fake_zm.move_device_to_zone.await_args_list[1].kwargs
    assert rollback["target_zone_id"] == "trusted"
    assert rollback["admin_username"] == "ips_enforcer_rollback"
    assert result["actions"]["rollback"] == "ok"
    event_types = {
        c.kwargs["event_type"] for c in fake_audit.log_security_event.await_args_list
    }
    assert "threat_enforcement_partial_rollback" in event_types


@pytest.mark.asyncio
async def test_nm08_gate_real_rule_id_still_counts_as_applied():
    mac = "11:22:33:44:55:66"
    fake_fw = MagicMock()
    fake_fw.add_device_rule = AsyncMock(return_value="device_x_isolation_1")
    fake_zm = _fake_zone_manager(prior_zone="trusted")
    fake_audit = _fake_audit()
    with (
        _patch_cfg(),
        patch("api.network.firewall.firewall_manager", fake_fw),
        patch("api.network.zones.zone_manager", fake_zm),
        patch("api.detection.enforcement_gate.audit_logger", fake_audit),
    ):
        result = await process(_make_alert(mac))
    assert result is not None
    assert fake_zm.move_device_to_zone.await_count == 1
    assert "rollback" not in result["actions"]
    event_types = {
        c.kwargs["event_type"] for c in fake_audit.log_security_event.await_args_list
    }
    assert "threat_enforcement_partial_rollback" not in event_types


@pytest.mark.asyncio
async def test_nm22_unassigned_device_is_assigned_to_isolation_with_normalized_mac():
    raw_mac = "AA-BB-CC-DD-EE-02"
    fake_fw = MagicMock()
    fake_fw.add_device_rule = AsyncMock(return_value="device_x_isolation_1")
    fake_zm = _fake_zone_manager(prior_zone=None)
    fake_zm.move_device_to_zone = AsyncMock(
        side_effect=ValidationError("Device assignment 'aa:bb:cc:dd:ee:02' not found")
    )
    fake_audit = _fake_audit()
    with (
        _patch_cfg(),
        patch("api.network.firewall.firewall_manager", fake_fw),
        patch("api.network.zones.zone_manager", fake_zm),
        patch("api.detection.enforcement_gate.audit_logger", fake_audit),
    ):
        result = await process(_make_alert(raw_mac))

    assert result is not None
    move_kwargs = fake_zm.move_device_to_zone.await_args_list[0].kwargs
    assert move_kwargs["device_id"] == "aa:bb:cc:dd:ee:02"
    fake_zm.assign_device_to_zone.assert_awaited_once()
    assign_kwargs = fake_zm.assign_device_to_zone.await_args.kwargs
    assert assign_kwargs["device_mac"] == "aa:bb:cc:dd:ee:02"
    assert assign_kwargs["zone_id"] == "isolation"
    assert assign_kwargs["assigned_by"] == "ips_enforcer"
    assert result["actions"]["move_to_isolation"] == "ok:assigned"
    assert fake_fw.add_device_rule.await_args.kwargs["mac_address"] == (
        "aa:bb:cc:dd:ee:02"
    )
    assert result["target_mac"] == "aa:bb:cc:dd:ee:02"
    event_types = {
        c.kwargs["event_type"] for c in fake_audit.log_security_event.await_args_list
    }
    assert "threat_enforcement_applied" in event_types
    assert "threat_enforcement_partial_rollback" not in event_types


@pytest.mark.asyncio
async def test_nm22_non_validation_move_error_does_not_trigger_assign():
    fake_fw = MagicMock()
    fake_fw.add_device_rule = AsyncMock(return_value="device_x_isolation_1")
    fake_zm = _fake_zone_manager(prior_zone="trusted")
    fake_zm.move_device_to_zone = AsyncMock(side_effect=RuntimeError("redis down"))
    fake_audit = _fake_audit()
    with (
        _patch_cfg(),
        patch("api.network.firewall.firewall_manager", fake_fw),
        patch("api.network.zones.zone_manager", fake_zm),
        patch("api.detection.enforcement_gate.audit_logger", fake_audit),
    ):
        result = await process(_make_alert("11:22:33:44:55:66"))
    assert result is not None
    fake_zm.assign_device_to_zone.assert_not_awaited()
    assert result["actions"]["move_to_isolation"].startswith("error:")


def _manager_self() -> SimpleNamespace:
    return SimpleNamespace(
        _AUTO_ISOLATION_MARKER_TTL=DeviceManager._AUTO_ISOLATION_MARKER_TTL,
        _auto_isolation_retry_ttl=lambda: 300,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "sentinel", ["error:Failed to apply firewall rule", "disabled"]
)
async def test_nm08_auto_isolation_failure_is_not_recorded_as_isolated(sentinel):
    device = DeviceInfo(mac_address="aa:bb:cc:dd:ee:03", ip_address="192.168.1.50")
    fake_db = _FakeDB()
    fake_fw = MagicMock()
    fake_fw.add_device_rule = AsyncMock(return_value=sentinel)
    fake_audit = _fake_audit()
    with (
        patch("api.devices.manager.db", fake_db),
        patch("api.network.firewall.firewall_manager", fake_fw),
        patch("api.infrastructure.logging.audit_logger.audit_logger", fake_audit),
    ):
        ok = await DeviceManager._auto_isolate_new_device(_manager_self(), device)

    assert ok is False
    marker = fake_db.store["device_discovered:aa:bb:cc:dd:ee:03"]
    assert marker["isolated"] is False
    assert marker["isolation_error"] == sentinel
    event_types = [
        c.kwargs["event_type"]
        for c in fake_audit.enqueue_security_event.await_args_list
    ]
    assert event_types == ["device_auto_isolation_failed"]
    failed = fake_audit.enqueue_security_event.await_args.kwargs
    assert failed["details"]["firewall_disabled"] is (sentinel == "disabled")


@pytest.mark.asyncio
async def test_nm08_auto_isolation_success_records_isolated_true():
    device = DeviceInfo(mac_address="aa:bb:cc:dd:ee:04", ip_address="192.168.1.51")
    fake_db = _FakeDB()
    fake_fw = MagicMock()
    fake_fw.add_device_rule = AsyncMock(return_value="device_aabbccddee04_isolation_1")
    fake_audit = _fake_audit()
    with (
        patch("api.devices.manager.db", fake_db),
        patch("api.network.firewall.firewall_manager", fake_fw),
        patch("api.infrastructure.logging.audit_logger.audit_logger", fake_audit),
    ):
        ok = await DeviceManager._auto_isolate_new_device(_manager_self(), device)
    assert ok is True
    assert fake_db.store["device_discovered:aa:bb:cc:dd:ee:04"]["isolated"] is True
    event_types = [
        c.kwargs["event_type"]
        for c in fake_audit.enqueue_security_event.await_args_list
    ]
    assert event_types == ["device_auto_isolated"]


_SERIAL = "ABCDEF0123456789FFFF"
_S16 = _SERIAL[:16]


@pytest.mark.asyncio
async def test_nm13_update_ip_rule_moves_and_supersedes_input_grant():
    fm = FirewallManager()
    fm._remove_rule = AsyncMock(return_value=True)
    fm._apply_rule = AsyncMock(return_value=True)
    fwd_id = f"cert_{_S16}_trusted_100"
    old_in = f"cert_admin_{_S16}_100"
    fake_db = _FakeDB(
        {
            f"firewall_rule:{fwd_id}": _rule(
                fwd_id,
                FirewallChain.FORWARD,
                "192.168.1.5",
                comment=f"Cert auth {_S16} zone-trusted",
            ),
            "firewall_ip_rule:192.168.1.5": {
                "rule_id": fwd_id,
                "certificate_serial": _SERIAL,
            },
            f"firewall_ref:cert_admin_input_{_S16}": [old_in],
            f"firewall_rule:{old_in}": _rule(
                old_in,
                FirewallChain.INPUT,
                "192.168.1.5",
                protocol="tcp",
                dest_port="8443",
                comment=f"Admin access {_S16}",
            ),
            f"firewall_cert_rules:{_SERIAL}": [fwd_id, old_in],
        }
    )
    with patch("api.network.firewall.db", fake_db), _firewall_enabled():
        assert await fm.update_ip_rule(fwd_id, "192.168.1.5", "192.168.1.9")

    ref = fake_db.store[f"firewall_ref:cert_admin_input_{_S16}"]
    assert len(ref) == 1 and ref[0] != old_in
    new_in = ref[0]
    assert new_in.startswith(f"cert_admin_{_S16}_")
    assert fake_db.store[f"firewall_rule:{new_in}"]["source_ip"] == "192.168.1.9"
    assert f"firewall_rule:{old_in}" not in fake_db.store
    applied = [c.args[0] for c in fm._apply_rule.await_args_list]
    assert any(
        r.chain == FirewallChain.INPUT
        and r.source_ip == "192.168.1.9"
        and r.dest_port == "8443"
        for r in applied
    )
    cert_rules = fake_db.store[f"firewall_cert_rules:{_SERIAL}"]
    assert old_in not in cert_rules and new_in in cert_rules and fwd_id in cert_rules
    assert fake_db.store["firewall_ip_rule:192.168.1.9"]["certificate_serial"] == (
        _SERIAL
    )


@pytest.mark.asyncio
async def test_nm13_update_ip_rule_without_input_grant_is_a_no_op_for_input():
    fm = FirewallManager()
    fm._remove_rule = AsyncMock(return_value=True)
    fm._apply_rule = AsyncMock(return_value=True)
    fwd_id = f"cert_{_S16}_trusted_100"
    fake_db = _FakeDB(
        {
            f"firewall_rule:{fwd_id}": _rule(fwd_id, FirewallChain.FORWARD, "10.0.0.5"),
        }
    )
    with patch("api.network.firewall.db", fake_db), _firewall_enabled():
        assert await fm.update_ip_rule(fwd_id, "10.0.0.5", "10.0.0.6")
    applied = [c.args[0] for c in fm._apply_rule.await_args_list]
    assert [r.chain for r in applied] == [FirewallChain.FORWARD]
    assert not [k for k in fake_db.store if k.startswith("firewall_ref:")]


@pytest.mark.asyncio
async def test_nm13_supersede_keeps_id_when_removal_returns_false():
    fm = FirewallManager()

    async def fake_remove(rid: str) -> bool:
        return rid != "stuck"

    fm.remove_rule_by_id = AsyncMock(side_effect=fake_remove)
    fake_db = _FakeDB({"firewall_ref:cert_admin_input_X": ["stuck", "gone"]})
    with patch("api.network.firewall.db", fake_db):
        await fm._supersede_by_reference("cert_admin_input_X", "new")
    assert fake_db.store["firewall_ref:cert_admin_input_X"] == ["stuck", "new"]


@pytest.mark.asyncio
async def test_nm13_supersede_keeps_id_when_removal_raises():
    fm = FirewallManager()
    fm.remove_rule_by_id = AsyncMock(side_effect=RuntimeError("iptables busy"))
    fake_db = _FakeDB({"firewall_ref:r": ["old"]})
    with patch("api.network.firewall.db", fake_db):
        await fm._supersede_by_reference("r", "new")
    assert fake_db.store["firewall_ref:r"] == ["old", "new"]


@pytest.mark.asyncio
async def test_nm13_replay_registers_untracked_cert_input_grant():
    fm = FirewallManager()
    fm._apply_rule = AsyncMock(return_value=True)
    grant_id = f"cert_admin_{_S16}_100"
    fake_db = _FakeDB(
        {
            f"firewall_rule:{grant_id}": _rule(
                grant_id, FirewallChain.INPUT, "192.168.1.5", protocol="tcp"
            ),
            "firewall_rule:device_aabb_trusted_1": _rule(
                "device_aabb_trusted_1", FirewallChain.FORWARD, "192.168.1.6"
            ),
            f"firewall_rule:cert_admin_{_S16}_50": _rule(
                f"cert_admin_{_S16}_50", FirewallChain.INPUT, "192.168.1.4"
            ),
            f"firewall_ref:cert_admin_input_{_S16}": [f"cert_admin_{_S16}_50"],
        }
    )
    fake_audit = _fake_audit()
    with (
        patch("api.network.firewall.db", fake_db),
        patch("api.network.firewall.audit_logger", fake_audit),
    ):
        replayed = await fm._replay_persisted_rules()
    assert replayed == 3
    assert sorted(fake_db.store[f"firewall_ref:cert_admin_input_{_S16}"]) == sorted(
        [f"cert_admin_{_S16}_50", grant_id]
    )
    assert [k for k in fake_db.store if k.startswith("firewall_ref:")] == [
        f"firewall_ref:cert_admin_input_{_S16}"
    ]


def test_nm13_cert_input_reference_parsing():
    assert FirewallManager._cert_input_reference(f"cert_admin_{_S16}_100") == (
        f"cert_admin_input_{_S16}"
    )
    assert FirewallManager._cert_input_reference(f"cert_{_S16}_trusted_100") is None
    assert FirewallManager._cert_input_reference("device_aabb_trusted_1") is None
