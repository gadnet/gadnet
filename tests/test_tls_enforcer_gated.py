from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.detection.enforcement_gate import EnforcementMode
from api.network.netfilter import nft
from api.network.tls_fingerprint.enforcer import BlockRule, TLSEnforcer


@pytest.mark.asyncio
async def test_block_skipped_when_gate_off() -> None:
    enf = TLSEnforcer()
    fake_exec = AsyncMock()
    with (
        patch.object(nft, "add_elements", fake_exec),
        patch(
            "api.detection.enforcement_gate.policy_for_type",
            return_value=EnforcementMode.OFF,
        ),
        patch("api.network.tls_fingerprint.enforcer.IS_WINDOWS", False),
    ):
        result = await enf.block_ip("203.0.113.10", reason="ja3_match")
    assert result is False
    fake_exec.assert_not_called()
    assert "203.0.113.10" not in enf._active_rules


@pytest.mark.asyncio
async def test_dry_run_emits_audit_event_and_skips_the_block() -> None:
    enf = TLSEnforcer()
    fake_exec = AsyncMock()
    fake_audit = MagicMock()
    fake_audit.log_security_event = AsyncMock()
    with (
        patch.object(nft, "add_elements", fake_exec),
        patch(
            "api.detection.enforcement_gate.policy_for_type",
            return_value=EnforcementMode.DRY_RUN,
        ),
        patch(
            "api.infrastructure.logging.audit_logger.audit_logger",
            fake_audit,
        ),
        patch("api.network.tls_fingerprint.enforcer.IS_WINDOWS", False),
    ):
        result = await enf.block_ip("203.0.113.20", reason="ja4_match")
    assert result is False
    fake_exec.assert_not_called()
    fake_audit.log_security_event.assert_awaited_once()
    call = fake_audit.log_security_event.await_args
    assert call.kwargs["event_type"] == "threat_enforcement_dryrun"
    assert call.kwargs["details"]["would_block"]["ip"] == "203.0.113.20"
    assert call.kwargs["details"]["would_block"]["kind"] == "ip"


@pytest.mark.asyncio
async def test_auto_preserves_legacy_block_behaviour() -> None:
    enf = TLSEnforcer()
    enf._chain_initialized = True
    fake_exec = AsyncMock()
    with (
        patch.object(nft, "add_elements", fake_exec),
        patch(
            "api.detection.enforcement_gate.policy_for_type",
            return_value=EnforcementMode.AUTO,
        ),
        patch("api.network.tls_fingerprint.enforcer.IS_WINDOWS", False),
    ):
        result = await enf.block_ip("203.0.113.30", reason="ja3_match")
    assert result is True
    fake_exec.assert_awaited_once()
    assert fake_exec.await_args.args == ("G_TLSFP_V4", ["203.0.113.30"])
    assert fake_exec.await_args.kwargs["timeout"] > 0
    assert "203.0.113.30" in enf._active_rules


@pytest.mark.asyncio
async def test_gate_fault_falls_through_to_legacy_block() -> None:
    enf = TLSEnforcer()
    enf._chain_initialized = True
    fake_exec = AsyncMock()
    with (
        patch.object(nft, "add_elements", fake_exec),
        patch(
            "api.detection.enforcement_gate.policy_for_type",
            side_effect=RuntimeError("config corrupt"),
        ),
        patch("api.network.tls_fingerprint.enforcer.IS_WINDOWS", False),
    ):
        result = await enf.block_ip("203.0.113.40", reason="ja3_match")
    assert result is True
    fake_exec.assert_awaited_once()
    assert "203.0.113.40" in enf._active_rules


def test_policy_for_type_off_short_circuits() -> None:
    from types import SimpleNamespace

    from api.detection import enforcement_gate

    fake_app = MagicMock()
    fake_app.security = SimpleNamespace(
        IPS_ENFORCEMENT_MODE="off",
        IPS_AUTO_TYPES="",
        IPS_AUTO_CRITICAL=True,
    )
    with patch.object(enforcement_gate, "get_config", return_value=fake_app):
        mode = enforcement_gate.policy_for_type(
            "tls_fingerprint_blocked", severity="critical"
        )
    assert mode is EnforcementMode.OFF


def test_policy_for_type_critical_promotes_when_auto_critical_enabled() -> None:
    from types import SimpleNamespace

    from api.detection import enforcement_gate

    fake_app = MagicMock()
    fake_app.security = SimpleNamespace(
        IPS_ENFORCEMENT_MODE="dry_run",
        IPS_AUTO_TYPES="",
        IPS_AUTO_CRITICAL=True,
    )
    with patch.object(enforcement_gate, "get_config", return_value=fake_app):
        mode = enforcement_gate.policy_for_type(
            "tls_fingerprint_blocked", severity="critical"
        )
    assert mode is EnforcementMode.AUTO


def test_policy_for_type_per_type_opt_in() -> None:
    from types import SimpleNamespace

    from api.detection import enforcement_gate

    fake_app = MagicMock()
    fake_app.security = SimpleNamespace(
        IPS_ENFORCEMENT_MODE="dry_run",
        IPS_AUTO_TYPES="tls_fingerprint_blocked , security_threat",
        IPS_AUTO_CRITICAL=False,
    )
    with patch.object(enforcement_gate, "get_config", return_value=fake_app):
        mode = enforcement_gate.policy_for_type(
            "tls_fingerprint_blocked", severity="high"
        )
    assert mode is EnforcementMode.AUTO


@pytest.mark.asyncio
async def test_block_refused_when_chain_was_never_created() -> None:
    enf = TLSEnforcer()
    assert enf._chain_initialized is False
    fake_exec = AsyncMock()
    with (
        patch.object(nft, "add_elements", fake_exec),
        patch(
            "api.detection.enforcement_gate.policy_for_type",
            return_value=EnforcementMode.AUTO,
        ),
        patch("api.network.tls_fingerprint.enforcer.IS_WINDOWS", False),
    ):
        result = await enf.block_ip("203.0.113.50", reason="ja3_match")
    assert result is False
    fake_exec.assert_not_called()
    assert "203.0.113.50" not in enf._active_rules


@pytest.mark.asyncio
async def test_block_reports_failure_when_nft_refuses() -> None:
    enf = TLSEnforcer()
    enf._chain_initialized = True
    fake_exec = AsyncMock(side_effect=nft.NftError("refused"))
    with (
        patch.object(nft, "add_elements", fake_exec),
        patch(
            "api.detection.enforcement_gate.policy_for_type",
            return_value=EnforcementMode.AUTO,
        ),
        patch("api.network.tls_fingerprint.enforcer.IS_WINDOWS", False),
    ):
        result = await enf.block_ip("203.0.113.60", reason="ja3_match")
    assert result is False
    fake_exec.assert_awaited_once()
    assert "203.0.113.60" not in enf._active_rules


@pytest.mark.asyncio
async def test_initialize_reports_false_when_chain_cannot_be_created() -> None:
    enf = TLSEnforcer()
    fake_exec = AsyncMock(side_effect=nft.NftError("refused"))
    with (
        patch.object(nft, "replace_chain", fake_exec),
        patch("api.network.tls_fingerprint.enforcer.IS_WINDOWS", False),
    ):
        assert await enf.initialize() is False
    assert enf._chain_initialized is False


@pytest.mark.asyncio
async def test_unblock_keeps_record_when_delete_fails() -> None:
    enf = TLSEnforcer()
    enf._chain_initialized = True
    enf._active_rules["203.0.113.80"] = BlockRule(
        source_ip="203.0.113.80", reason="ja3_match", expires_at=0.0
    )
    with (
        patch.object(
            nft, "destroy_elements", AsyncMock(side_effect=nft.NftError("refused"))
        ),
        patch("api.network.tls_fingerprint.enforcer.IS_WINDOWS", False),
    ):
        assert await enf.unblock_ip("203.0.113.80") is False
    assert "203.0.113.80" in enf._active_rules


@pytest.mark.asyncio
async def test_sni_pipeline_initializes_the_enforcer_chain_before_capture() -> None:
    from types import SimpleNamespace

    from api.startup import lifespan as lifespan_mod

    order: list[str] = []

    fake_capture = MagicMock()
    fake_capture.is_running = False

    async def _start():
        order.append("capture.start")
        return True

    fake_capture.start = _start

    fake_enf = MagicMock()

    async def _init():
        order.append("enforcer.initialize")
        return True

    fake_enf.initialize = _init

    ctx = SimpleNamespace(sni_verifier_task=None, sni_capture_active=False)
    cfg = MagicMock()
    cfg.security = SimpleNamespace(
        SNI_MODE="monitor", FRAUD_SNI_DETECTION_ENABLED=False
    )

    with (
        patch.object(lifespan_mod, "IS_WINDOWS", False),
        patch.object(lifespan_mod, "get_config", return_value=cfg),
        patch(
            "api.network.tls_fingerprint.capture.tls_capture_backend",
            fake_capture,
        ),
        patch("api.network.tls_fingerprint.enforcer.tls_enforcer", fake_enf),
    ):
        await lifespan_mod._start_sni_pipeline(ctx)

    assert order == ["enforcer.initialize", "capture.start"]
    assert ctx.sni_capture_active is True


@pytest.mark.asyncio
async def test_admin_zone_device_is_never_blocked() -> None:
    enf = TLSEnforcer()
    enf._chain_initialized = True
    fake_exec = AsyncMock()
    fake_audit = MagicMock()
    fake_audit.log_security_event = AsyncMock()
    with (
        patch.object(nft, "replace_chain", fake_exec),
        patch.object(enf, "_notify_match", AsyncMock()),
        patch(
            "api.detection.enforcement_gate.policy_for_type",
            return_value=EnforcementMode.AUTO,
        ),
        patch(
            "api.network.infrastructure.lease_lookup.resolve_mac_from_ip",
            AsyncMock(return_value="aa:bb:cc:dd:ee:01"),
        ),
        patch(
            "api.detection.enforcement_gate._is_admin_device",
            AsyncMock(return_value=True),
        ),
        patch("api.infrastructure.logging.audit_logger.audit_logger", fake_audit),
        patch("api.network.tls_fingerprint.enforcer.IS_WINDOWS", False),
    ):
        result = await enf.block_ip("192.168.1.5", reason="ja3_match")
    assert result is False
    fake_exec.assert_not_called()
    assert fake_audit.log_security_event.await_args.kwargs["event_type"] == (
        "threat_enforcement_admin_skipped"
    )
