from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from api.detection.alert_message import device_label, evidence_summary, notification_key
from api.detection.enforcement_gate import (
    EnforcementDecision,
    EnforcementMode,
    _notify_detection,
)
from api.devices.identity import build_identity

MAC = "aa:bb:cc:dd:ee:01"
IP = "192.168.1.42"


def alert(**changes):
    values = {
        "id": "random-1",
        "type": "network_anomaly",
        "severity": "high",
        "source": "tier2_ml",
        "description": "network anomaly",
        "metadata": {
            "event": {
                "source_mac": MAC,
                "source_ip": IP,
                "event_type": "device_traffic",
            },
            "feature_evidence": [
                {"feature": "connections", "observed": 412, "baseline_mean": 6.2}
            ],
        },
    }
    values.update(changes)
    return SimpleNamespace(**values)


@pytest.mark.asyncio
async def test_custom_name_hostname_and_event_ip_are_shown():
    identity = build_identity(
        MAC, {"hostname": "Mi-10T", "ip_address": "192.168.1.55"}, {"name": "My phone"}
    )
    with patch(
        "api.devices.identity.resolve_identity", AsyncMock(return_value=identity)
    ):
        label = await device_label(alert(), MAC, IP)
    assert "My phone" in label and "Mi-10T" in label
    assert IP in label and MAC in label
    assert "192.168.1.55" not in label


@pytest.mark.asyncio
async def test_missing_identity_keeps_notification_with_explicit_unknowns():
    with patch(
        "api.devices.identity.resolve_identity",
        AsyncMock(side_effect=RuntimeError("offline")),
    ):
        label = await device_label(alert(metadata={}), MAC, None)
    assert "IP unavailable" in label and MAC in label


def test_measured_values_replace_generic_anomaly_token():
    text = evidence_summary(alert())
    assert "connections: 412" in text and "usual average 6.2" in text


def test_rule_threshold_is_shown_and_invalid_numbers_are_skipped():
    a = alert(
        metadata={
            "feature_evidence": [
                {"feature": "connections", "observed": float("nan"), "baseline_mean": 3}
            ],
            "tier1": {"metric": "unique_ports", "observed": 25, "threshold": 20},
        }
    )
    assert evidence_summary(a) == "unique ports: 25; threshold 20"


def test_legacy_alert_uses_event_measurements_without_inventing_a_threshold():
    a = alert(metadata={"event": {"connections": 180, "unique_ports": 25}})
    assert (
        evidence_summary(a) == "Observed activity — connections: 180; unique ports: 25"
    )


@pytest.mark.asyncio
async def test_critical_admin_warning_keeps_critical_severity():
    push = AsyncMock()
    with patch("api.detection.enforcement_gate._notify", push), patch(
        "api.devices.identity.resolve_identity", AsyncMock(return_value=None)
    ):
        await _notify_detection(
            alert(severity="critical"),
            EnforcementDecision(EnforcementMode.AUTO, "severity=critical", MAC, IP),
            reason="admin_device_protected",
            severity="high",
        )
    assert push.await_args.kwargs["severity"] == "critical"


def test_repeats_ignore_random_id_and_value_fluctuations_but_not_escalation():
    first, second = alert(), alert(id="random-2")
    assert notification_key(first, "global=dry_run", MAC, IP) == notification_key(
        second, "global=dry_run", MAC, IP
    )
    second.metadata["feature_evidence"][0]["observed"] = 420
    assert notification_key(first, "global=dry_run", MAC, IP) == notification_key(
        second, "global=dry_run", MAC, IP
    )
    second.severity = "critical"
    assert notification_key(first, "global=dry_run", MAC, IP) != notification_key(
        second, "global=dry_run", MAC, IP
    )
    assert notification_key(first, "global=dry_run", MAC, IP) != notification_key(
        first, "admin_authorized_recently", MAC, IP
    )
    assert notification_key(first, "global=dry_run", MAC, IP) != notification_key(
        first, "global=dry_run", "aa:bb:cc:dd:ee:02", IP
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "reason,copy",
    [
        (
            "no_corroboration+type_opt_in=network_anomaly",
            "no independent rule confirmation",
        ),
        ("admin_device_protected", "prevents locking you out"),
        ("admin_authorized_recently", "approval grace period"),
        ("default_mode=dry_run", "nothing was blocked"),
    ],
)
async def test_notification_explains_the_actual_reason_for_no_block(reason, copy):
    push = AsyncMock()
    with patch("api.detection.enforcement_gate._notify", push), patch(
        "api.devices.identity.resolve_identity", AsyncMock(return_value=None)
    ):
        await _notify_detection(
            alert(), EnforcementDecision(EnforcementMode.DRY_RUN, reason, MAC, IP)
        )
    sent = push.await_args.kwargs
    assert sent["title"] == "Unusual network activity (not blocked)"
    assert copy in sent["body"] and IP in sent["body"] and "412" in sent["body"]
    assert sent["cooldown_seconds"] is None
    if reason.startswith("no_corroboration"):
        assert "Enforcement is in dry-run" not in sent["body"]
