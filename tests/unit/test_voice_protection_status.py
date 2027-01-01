from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest

from api.admin.routes import escrow, pqc_status
from api.admin.voice import protection_status, retention_evidence
from api.admin.voice.intent import simple_read_request
from api.admin.voice.status_reads import read_status
from api.certificates import ssl_manager
from api.core import config as core_config
from api.core.db_utils.constants import TTL_SECURITY_EVENT


@pytest.mark.parametrize(
    "prompt",
    [
        "Rzeczywista retencja danych",
        "Kiedy wygasają logi audytu?",
        "When will the audit records expire?",
    ],
)
def test_actual_retention_intent_is_distinct_from_the_configured_policy(prompt):
    command = simple_read_request(prompt)
    assert command is not None and command.operation == "get_retention_evidence"


def _mock_retention_backend(monkeypatch, *index_pages, metadata):
    ttl = AsyncMock(side_effect=metadata)
    index = AsyncMock(side_effect=index_pages)
    monkeypatch.setattr(
        retention_evidence,
        "get_db",
        lambda: SimpleNamespace(
            redis_backend=SimpleNamespace(
                type_and_pttl_many=ttl, client=SimpleNamespace(zrevrange=index)
            )
        ),
    )
    monitoring = SimpleNamespace(
        TRAFFIC_ACCT_BUCKET_SECONDS=300, effective_aggregate_ttl_seconds=lambda: 3600
    )
    monkeypatch.setattr(
        retention_evidence, "get_config", lambda: SimpleNamespace(monitoring=monitoring)
    )
    return ttl, index


async def test_live_retention_reads_only_bounded_metadata_and_reports_exceptions(
    monkeypatch,
):
    audit_no_ttl = "security_event:00000000-0000-4000-8000-000000000001"
    audit_above = "security_event:00000000-0000-4000-8000-000000000002"
    auth_old = "auth_attempt:00000000-0000-4000-8000-000000000003"
    auth_new = "auth_attempt:00000000-0000-4000-8000-000000000004"
    wrong_namespace = "sensitive:unrelated"

    def metadata(keys):
        if keys[0].startswith("traffic:"):
            return dict.fromkeys(keys, ("hash", 3900000))
        return {
            audit_no_ttl: ("string", -1),
            audit_above: ("string", TTL_SECURITY_EVENT * 1000 + 1),
            auth_old: ("none", -2),
            auth_new: ("string", 0),
        }

    ttl, index = _mock_retention_backend(
        monkeypatch,
        [audit_no_ttl.encode(), audit_above, wrong_namespace],
        [auth_old, auth_new],
        metadata=metadata,
    )
    command = simple_read_request("Kiedy wygasną rekordy w Redisie?")
    assert command is not None and command.operation == "get_retention_evidence"

    result = await read_status(command.operation, "pl")

    assert result.success
    samples = result.details["samples"]
    assert samples["security_audit"]["above_current_limit"] == 1
    assert samples["security_audit"]["without_expiry"] == 1
    assert samples["security_audit"]["unknown"] == 1
    assert samples["sign_in"]["missing"] == 1
    assert samples["sign_in"]["with_expiry"] == 1
    assert samples["router_traffic"]["with_expiry"] == 8
    assert samples["router_traffic"]["above_current_limit"] == 0
    assert len(ttl.await_args_list[0].args[0]) == 8
    assert ttl.await_args_list[1].args[0] == [
        audit_no_ttl,
        audit_above,
        auth_old,
        auth_new,
    ]
    assert all(call.args[1:] == (0, 7) for call in index.await_args_list)
    assert wrong_namespace not in result.model_dump_json()
    assert audit_no_ttl not in result.model_dump_json()


async def test_empty_index_and_unavailable_expiry_are_distinct(monkeypatch):
    _mock_retention_backend(
        monkeypatch, [], OSError("private storage failure"), metadata=lambda _: {}
    )

    result = await read_status("get_retention_evidence", "en")

    assert result.success
    assert "Security audit — no records found" in result.message
    assert "Sign-in attempts — read unavailable" in result.message
    assert "Router traffic summaries — read unavailable" in result.message
    assert "private storage failure" not in result.message


async def test_retention_uses_resolved_policy_and_scopes_forensic_values(monkeypatch):
    monitoring = SimpleNamespace(
        TRAFFIC_ACCT_MODE="per-device",
        effective_retention_hours=Mock(return_value=6),
        effective_flow_ttl_seconds=Mock(return_value=176400),
        flow_enabled=True,
    )
    monkeypatch.setattr(
        protection_status, "get_config", lambda: SimpleNamespace(monitoring=monitoring)
    )
    result = await read_status("get_retention_status", "en")
    assert result.details == {
        "audit_days": TTL_SECURITY_EVENT // 86400,
        "traffic_mode": "per-device",
        "traffic_retention_hours": 6,
        "forensic_flow_ttl_seconds": 176400,
    }
    assert "2 days and 1 h" in result.message

    monitoring.TRAFFIC_ACCT_MODE = "off"
    monitoring.flow_enabled = False
    result = await read_status("get_retention_status", "en")
    assert result.details["traffic_retention_hours"] is None
    assert result.details["forensic_flow_ttl_seconds"] is None
    monitoring.effective_retention_hours.assert_called_once()
    monitoring.effective_flow_ttl_seconds.assert_called_once()


async def test_pqc_reports_hybrid_telemetry_even_if_separate_listener_is_disabled(
    monkeypatch,
):
    monkeypatch.setattr(
        protection_status, "_resolve_pq_listener_enabled", lambda: False
    )
    monkeypatch.setattr(ssl_manager, "get_pq_ssl_context", lambda: None)
    monkeypatch.setattr(ssl_manager, "get_pq_ssl_build_error", lambda: None)
    read = AsyncMock(
        return_value=SimpleNamespace(
            total=12, hybrid_pqc_count=7, window_hours=24, truncated=True
        )
    )
    monkeypatch.setattr(pqc_status, "_aggregate_handshakes_24h", read)
    result = await read_status("get_pqc_status", "en")
    assert result.details["pq_listener_configured"] is False
    assert result.details["pq_context_loaded"] is False
    assert result.details["hybrid_handshakes"] == 7
    assert result.details["handshakes"] == 12
    assert "sample" in result.message
    read.assert_awaited_once()


async def test_pqc_does_not_expose_build_error_or_treat_missing_samples_as_classical(
    monkeypatch,
):
    monkeypatch.setattr(protection_status, "_resolve_pq_listener_enabled", lambda: True)
    monkeypatch.setattr(ssl_manager, "get_pq_ssl_context", lambda: None)
    monkeypatch.setattr(
        ssl_manager, "get_pq_ssl_build_error", lambda: "private details"
    )
    monkeypatch.setattr(
        pqc_status, "_aggregate_handshakes_24h", AsyncMock(return_value=None)
    )
    result = await read_status("get_pqc_status", "en")
    assert result.details["pq_context_build_failed"] is True
    assert "handshakes" not in result.details
    assert "No handshake measurements" in result.message
    assert "private" not in result.model_dump_json()


@pytest.mark.parametrize(
    ("text", "would_confirm"),
    [
        ("2026-01-01T10:00:00Z", True),
        (None, False),
        ("private payload", None),
        ("", None),
        ("9999-12-01T10:00:00Z", None),
    ],
)
async def test_recovery_reports_confirmation_only_from_a_valid_timestamp(
    monkeypatch, tmp_path, text, would_confirm
):
    flag = tmp_path / "confirmation"
    if text is not None:
        flag.write_text(text, encoding="utf-8")
    monkeypatch.setattr(escrow, "_ESCROW_FLAG", flag)
    result = await read_status("get_recovery_status", "en")
    assert result.details.get("confirmed") is would_confirm
    assert "private payload" not in result.model_dump_json()
    if would_confirm:
        assert result.details["confirmed_at"] == "2026-01-01T10:00:00+00:00"
        assert "operator" in result.message


async def test_unreadable_confirmation_is_distinct_from_absent(monkeypatch):
    flag = Mock()
    flag.read_text.side_effect = PermissionError("private path")
    monkeypatch.setattr(escrow, "_ESCROW_FLAG", flag)
    result = await read_status("get_recovery_status", "en")
    assert not result.success
    assert "unavailable" in result.message
    assert "private path" not in result.model_dump_json()


@pytest.mark.parametrize(
    "prompt",
    [
        "Czy mogę utworzyć pakiet odzyskiwania?",
        "Can I generate a recovery bundle?",
    ],
)
def test_recovery_generation_question_checks_tools(prompt):
    command = simple_read_request(prompt)
    assert command is not None and command.operation == "get_recovery_generation_status"


@pytest.mark.parametrize("language", ["pl", "en"])
async def test_recovery_generation_tools_are_checked_on_demand(monkeypatch, language):
    monkeypatch.setattr(core_config, "IS_DEVELOPMENT", False)
    monkeypatch.setattr(core_config, "IS_WINDOWS", False)
    installed = {"doas", "tar", "sha256sum", escrow._ESCROW_SCRIPT}
    monkeypatch.setattr(
        protection_status.shutil,
        "which",
        lambda executable: (
            f"/fixture/{executable}" if executable in installed else None
        ),
    )
    result = await read_status("get_recovery_generation_status", language)
    assert result.success
    assert result.details == {"required_tools_present": False, "missing_tools": ["gpg"]}
    assert "gpg" in result.message
    assert "/fixture" not in result.model_dump_json()

    installed.add("gpg")
    result = await read_status("get_recovery_generation_status", language)
    assert result.success
    assert result.details == {"required_tools_present": True, "missing_tools": []}


async def test_recovery_generation_tool_observation_can_be_unavailable(monkeypatch):
    monkeypatch.setattr(core_config, "IS_DEVELOPMENT", False)
    monkeypatch.setattr(core_config, "IS_WINDOWS", False)
    monkeypatch.setattr(
        protection_status, "_missing_recovery_tools", Mock(side_effect=PermissionError)
    )
    result = await read_status("get_recovery_generation_status", "en")
    assert not result.success and result.details == {}
