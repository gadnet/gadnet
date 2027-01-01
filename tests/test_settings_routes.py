from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi import HTTPException

from api.admin.routes import settings as settings_routes
from api.admin.routes.settings import (
    SettingsUpdateRequest,
    get_section,
    list_sections,
    update_section,
)
from api.admin.routes.settings_schema import (
    SECTION_ORDER,
    SETTINGS_FIELDS,
    _make_enum_validator,
    _make_int_validator,
    _validate_bool,
    _validate_rate,
    fields_for_section,
    get_field,
)
from api.core.exceptions import HTTPValidationError
from api.i18n import init_i18n


@pytest.fixture(autouse=True, scope="module")
def _init_i18n_for_module():
    init_i18n()


def _user(name: str = "alice") -> SimpleNamespace:
    return SimpleNamespace(username=name, role="admin")


class TestBoolValidator:
    def test_accepts_true_string(self):
        assert _validate_bool("true") == "true"

    def test_accepts_python_bool(self):
        assert _validate_bool(True) == "true"
        assert _validate_bool(False) == "false"

    def test_normalises_aliases(self):
        assert _validate_bool("yes") == "true"
        assert _validate_bool("0") == "false"

    def test_rejects_nonsense(self):
        with pytest.raises(ValueError):
            _validate_bool("maybe")


class TestIntValidator:
    def test_bounds_inclusive(self):
        v = _make_int_validator(1, 10)
        assert v(1) == "1"
        assert v(10) == "10"

    def test_under_lower_bound(self):
        v = _make_int_validator(5, 10)
        with pytest.raises(ValueError):
            v(4)

    def test_over_upper_bound(self):
        v = _make_int_validator(5, 10)
        with pytest.raises(ValueError):
            v(11)

    def test_non_integer(self):
        v = _make_int_validator(0, 100)
        with pytest.raises(ValueError):
            v("not-a-number")


class TestRateValidator:
    def test_canonicalises_window_alias(self):
        assert _validate_rate("10/min") == "10/minute"
        assert _validate_rate("5/sec") == "5/second"
        assert _validate_rate("20/hr") == "20/hour"

    def test_passes_canonical_form(self):
        assert _validate_rate("100/minute") == "100/minute"

    def test_rejects_non_string(self):
        with pytest.raises(ValueError):
            _validate_rate(42)

    def test_rejects_garbage(self):
        with pytest.raises(ValueError):
            _validate_rate("ten per minute")


class TestEnumValidator:
    def test_canonical_form_returned(self):
        v = _make_enum_validator(("off", "monitor", "hide"))
        assert v("OFF") == "off"
        assert v("Monitor") == "monitor"

    def test_rejects_unknown(self):
        v = _make_enum_validator(("a", "b"))
        with pytest.raises(ValueError):
            v("c")


class TestSchemaIntegrity:
    def test_every_field_has_a_section(self):
        valid_sections = set(SECTION_ORDER)
        for key, field in SETTINGS_FIELDS.items():
            assert field.section in valid_sections, key

    def test_fields_for_section_returns_only_matching(self):
        sec = "security_rate_limits"
        for field in fields_for_section(sec):
            assert field.section == sec

    def test_get_field_returns_none_for_unknown_key(self):
        assert get_field("NOT_A_REAL_KEY") is None

    def test_session_limit_admin_in_sessions_section(self):
        f = get_field("SESSION_LIMIT_ADMIN")
        assert f is not None
        assert f.section == "security_sessions"
        assert f.hot_reload_channel is not None


@pytest.mark.asyncio
async def test_list_sections_returns_canonical_order():
    with patch.object(settings_routes, "_get_system_value", return_value=None):
        with patch.object(
            settings_routes,
            "get_config",
            return_value=MagicMock(
                network=MagicMock(ROUTER_IP="192.168.1.1"),
                pwa=MagicMock(APP_VERSION="2.0.0"),
            ),
        ):
            payload = await list_sections(_current_user=_user())
    section_ids = [s["id"] for s in payload["sections"]]
    assert section_ids == list(SECTION_ORDER)


@pytest.mark.asyncio
async def test_get_section_unknown_rejected():
    with pytest.raises(HTTPValidationError):
        await get_section("not-a-section", _current_user=_user())


@pytest.mark.asyncio
async def test_get_section_returns_fields_for_security_rate_limits():
    with patch.object(settings_routes, "_get_system_value", return_value=None):
        section = await get_section("security_rate_limits", _current_user=_user())
    keys = {f["key"] for f in section["fields"]}
    assert {"RATE_LIMIT_LOGIN", "RATE_LIMIT_API", "RATE_LIMIT_WIFI_CONFIG"} <= keys


@pytest.mark.asyncio
async def test_system_info_section_is_read_only():
    with patch.object(settings_routes, "_get_system_value", return_value=None):
        with patch.object(
            settings_routes,
            "get_config",
            return_value=MagicMock(
                network=MagicMock(ROUTER_IP="192.168.1.1"),
                pwa=MagicMock(APP_VERSION="2.0.0"),
            ),
        ):
            section = await get_section("system_info", _current_user=_user())
    assert section["read_only"] is True


@pytest.mark.asyncio
async def test_update_unknown_section_rejected():
    with pytest.raises(HTTPValidationError):
        await update_section(
            "nope",
            SettingsUpdateRequest(values={"X": "y"}),
            current_user=_user(),
        )


@pytest.mark.asyncio
async def test_update_read_only_section_rejected():
    with pytest.raises(HTTPValidationError):
        await update_section(
            "system_info",
            SettingsUpdateRequest(values={"GADNET_HOSTNAME": "x"}),
            current_user=_user(),
        )


@pytest.mark.asyncio
async def test_update_empty_payload_is_noop():
    resp = await update_section(
        "security_rate_limits",
        SettingsUpdateRequest(values={}),
        current_user=_user(),
    )
    assert resp == {
        "section": "security_rate_limits",
        "changed": [],
        "unchanged": [],
        "restart_required": False,
        "hot_reloaded": [],
    }


@pytest.mark.asyncio
async def test_update_rejects_unknown_key():
    with pytest.raises(HTTPValidationError) as exc:
        await update_section(
            "security_rate_limits",
            SettingsUpdateRequest(values={"NOT_A_REAL_KEY": "10/minute"}),
            current_user=_user(),
        )
    assert "Unknown" in str(exc.value.detail) or "NOT_A_REAL_KEY" in str(
        exc.value.detail
    )


@pytest.mark.asyncio
async def test_update_rejects_out_of_section_key():
    with pytest.raises(HTTPValidationError):
        await update_section(
            "security_rate_limits",
            SettingsUpdateRequest(values={"SNI_MODE": "off"}),
            current_user=_user(),
        )


@pytest.mark.asyncio
async def test_update_validator_failure_returns_field_errors():
    with pytest.raises(HTTPException) as exc:
        await update_section(
            "security_rate_limits",
            SettingsUpdateRequest(
                values={
                    "RATE_LIMIT_LOGIN": "ten per minute",
                    "RATE_LIMIT_API": "not-a-rate",
                },
            ),
            current_user=_user(),
        )
    assert exc.value.status_code == 422
    detail = exc.value.detail
    assert isinstance(detail, dict)
    fe = detail.get("field_errors")
    assert isinstance(fe, dict)
    assert "RATE_LIMIT_LOGIN" in fe
    assert "RATE_LIMIT_API" in fe


@pytest.mark.asyncio
async def test_update_happy_path_writes_value_and_emits_audit():
    fake_audit = AsyncMock()
    fake_redis = AsyncMock()
    fake_db = MagicMock()
    fake_db.redis_backend = MagicMock(client=fake_redis)
    fake_db._should_attempt_redis = AsyncMock(return_value=True)
    fake_db.redis_backend.client.publish = AsyncMock(return_value=1)

    with (
        patch.object(settings_routes, "_set_system_values") as set_mock,
        patch.object(settings_routes, "_get_system_value", return_value="10/minute"),
        patch.object(settings_routes, "schedule_lbu_commit_debounced") as lbu_mock,
        patch.object(settings_routes, "audit_logger", fake_audit),
        patch.object(settings_routes, "db", fake_db),
    ):
        resp = await update_section(
            "security_rate_limits",
            SettingsUpdateRequest(values={"RATE_LIMIT_LOGIN": "20/minute"}),
            current_user=_user("alice"),
        )

    set_mock.assert_called_once_with({"RATE_LIMIT_LOGIN": "20/minute"})
    lbu_mock.assert_called_once()
    fake_db.redis_backend.client.publish.assert_awaited_once()
    channel = fake_db.redis_backend.client.publish.await_args.args[0]
    assert channel == "config:changed:RATE_LIMIT_LOGIN"
    fake_audit.log_security_event.assert_awaited_once()
    audit_call = fake_audit.log_security_event.await_args
    assert audit_call.kwargs["event_type"] == "system_config:update"
    assert audit_call.kwargs["username"] == "alice"
    assert audit_call.kwargs["severity"] == "high"
    assert "RATE_LIMIT_LOGIN" in audit_call.kwargs["details"]["changed_keys"]
    assert resp["changed"] == ["RATE_LIMIT_LOGIN"]
    assert resp["restart_required"] is False
    assert "RATE_LIMIT_LOGIN" in resp["hot_reloaded"]


@pytest.mark.asyncio
@pytest.mark.parametrize("delivery", ["no_subscriber", "error", "unavailable"])
async def test_unconfirmed_live_update_requires_restart_after_save(delivery):
    redis_ready = delivery != "unavailable"
    first_reply = RuntimeError("Redis connection lost") if delivery == "error" else 0
    publish = AsyncMock(side_effect=[first_reply, 2])
    should_attempt = AsyncMock(return_value=redis_ready)
    db = SimpleNamespace(
        redis_backend=SimpleNamespace(client=SimpleNamespace(publish=publish)),
        _should_attempt_redis=should_attempt,
    )
    values = {"RATE_LIMIT_LOGIN": "20/minute", "RATE_LIMIT_REFRESH": "120/minute"}
    with (
        patch.object(settings_routes, "_set_system_values") as persist,
        patch.object(
            settings_routes, "_get_system_value", side_effect=lambda _k, d, _t: d
        ),
        patch.object(settings_routes, "schedule_lbu_commit_debounced") as commit,
        patch.object(settings_routes, "audit_logger", AsyncMock()) as audit,
        patch.object(settings_routes, "db", db),
    ):
        result = await update_section(
            "security_rate_limits",
            SettingsUpdateRequest(values=values),
            current_user=_user(),
        )

    persist.assert_called_once_with(values)
    should_attempt.assert_awaited_once()
    assert publish.await_count == (2 if redis_ready else 0)
    commit.assert_called_once()
    assert result["changed"] == list(values)
    assert result["hot_reloaded"] == (["RATE_LIMIT_REFRESH"] if redis_ready else [])
    assert result["restart_required"] is True
    details = audit.log_security_event.await_args.kwargs["details"]
    assert details["hot_reloaded"] == result["hot_reloaded"]
    assert details["restart_required"] is True


@pytest.mark.asyncio
async def test_stale_edit_returns_conflict_without_announcing_success():
    from api.core.config import SystemConfigConflictError

    audit = AsyncMock()
    with (
        patch.object(settings_routes, "_get_system_value", return_value="10/minute"),
        patch.object(
            settings_routes,
            "_set_system_values",
            side_effect=SystemConfigConflictError(["RATE_LIMIT_LOGIN"]),
        ) as persist,
        patch.object(settings_routes, "audit_logger", audit),
        patch.object(settings_routes, "schedule_lbu_commit_debounced") as commit,
    ):
        with pytest.raises(HTTPException) as exc:
            await update_section(
                "security_rate_limits",
                SettingsUpdateRequest(
                    values={"RATE_LIMIT_LOGIN": "30/minute"},
                    expected_values={"RATE_LIMIT_LOGIN": "10/minute"},
                ),
                current_user=_user(),
            )
    assert exc.value.status_code == 409
    assert exc.value.detail["conflicting_keys"] == ["RATE_LIMIT_LOGIN"]
    persist.assert_called_once_with(
        {"RATE_LIMIT_LOGIN": "30/minute"},
        expected_values={"RATE_LIMIT_LOGIN": "10/minute"},
        default_values={
            "RATE_LIMIT_LOGIN": SETTINGS_FIELDS["RATE_LIMIT_LOGIN"].default
        },
        normalize_value=settings_routes._normalize_persisted_value,
    )
    audit.log_security_event.assert_not_called()
    commit.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize("new_api_limit", ["2000/minute", "3000/minute"])
async def test_stale_unchanged_field_rejects_whole_batch(
    tmp_path, monkeypatch, new_api_limit
):
    from api.core import config as cfg

    path = tmp_path / "system.conf"
    original = 'RATE_LIMIT_LOGIN="20/minute"\nRATE_LIMIT_API="2000/minute"\n'
    path.write_text(original, encoding="utf-8")
    monkeypatch.setattr(cfg, "_find_system_conf_path", lambda: str(path))
    with (
        patch.object(cfg, "_write_system_conf_atomic") as write,
        patch.object(settings_routes, "schedule_lbu_commit_debounced") as commit,
        patch.object(settings_routes, "audit_logger", AsyncMock()) as audit,
        pytest.raises(HTTPException) as error,
    ):
        await update_section(
            "security_rate_limits",
            SettingsUpdateRequest(
                values={
                    "RATE_LIMIT_LOGIN": "10/minute",
                    "RATE_LIMIT_API": new_api_limit,
                },
                expected_values={
                    "RATE_LIMIT_LOGIN": "10/minute",
                    "RATE_LIMIT_API": "2000/minute",
                },
            ),
            current_user=_user(),
        )
    assert error.value.status_code == 409
    assert error.value.detail["conflicting_keys"] == ["RATE_LIMIT_LOGIN"]
    assert path.read_text(encoding="utf-8") == original
    write.assert_not_called()
    commit.assert_not_called()
    audit.log_security_event.assert_not_awaited()


@pytest.mark.asyncio
async def test_current_unchanged_expectation_checks_disk_without_rewrite(
    tmp_path, monkeypatch
):
    from api.core import config as cfg

    path = tmp_path / "system.conf"
    path.write_text('RATE_LIMIT_LOGIN="10/min"\n', encoding="utf-8")
    monkeypatch.setattr(cfg, "_find_system_conf_path", lambda: str(path))
    with patch.object(cfg, "_write_system_conf_atomic") as write:
        result = await update_section(
            "security_rate_limits",
            SettingsUpdateRequest(
                values={"RATE_LIMIT_LOGIN": "10/minute"},
                expected_values={"RATE_LIMIT_LOGIN": "10/minute"},
            ),
            current_user=_user(),
        )
    assert result["changed"] == []
    assert result["unchanged"] == ["RATE_LIMIT_LOGIN"]
    write.assert_not_called()


@pytest.mark.asyncio
async def test_forensic_transition_requires_proof_when_cache_already_has_new_value():
    with (
        patch.object(settings_routes, "_get_system_value", return_value="forensic"),
        patch.object(settings_routes, "_set_system_values") as persist,
        pytest.raises(HTTPException) as error,
    ):
        await update_section(
            "privacy",
            SettingsUpdateRequest(
                values={"TRAFFIC_ACCT_PRESET": "forensic"},
                expected_values={"TRAFFIC_ACCT_PRESET": "standard"},
            ),
            current_user=_user(),
        )
    assert error.value.status_code == 401
    persist.assert_not_called()


@pytest.mark.asyncio
async def test_expected_values_must_cover_exactly_the_submitted_keys():
    with pytest.raises(HTTPValidationError):
        await update_section(
            "security_rate_limits",
            SettingsUpdateRequest(
                values={"RATE_LIMIT_LOGIN": "30/minute"}, expected_values={}
            ),
            current_user=_user(),
        )


@pytest.mark.asyncio
async def test_disk_comparison_uses_canonical_rate_and_not_stale_process_cache(
    tmp_path, monkeypatch
):
    from api.core import config as cfg
    from api.infrastructure.system import lbu_debounce

    path = tmp_path / "system.conf"
    path.write_text('RATE_LIMIT_LOGIN="10/min"\n', encoding="utf-8")
    monkeypatch.setattr(cfg, "_find_system_conf_path", lambda: str(path))
    monkeypatch.setattr(cfg, "IS_DEVELOPMENT", True)
    monkeypatch.setattr(cfg, "SYSTEM_CONFIG", dict(cfg.SYSTEM_CONFIG))
    monkeypatch.setattr(
        lbu_debounce, "schedule_lbu_commit_debounced", lambda reason: None
    )
    with (
        patch.object(settings_routes, "_get_system_value", return_value="30/minute"),
        patch.object(settings_routes, "audit_logger", AsyncMock()),
        patch.object(settings_routes, "schedule_lbu_commit_debounced"),
        patch.object(
            settings_routes, "db", MagicMock(redis_backend=SimpleNamespace(client=None))
        ),
    ):
        result = await update_section(
            "security_rate_limits",
            SettingsUpdateRequest(
                values={"RATE_LIMIT_LOGIN": "30/minute"},
                expected_values={"RATE_LIMIT_LOGIN": "10/minute"},
            ),
            current_user=_user(),
        )
    assert result["changed"] == ["RATE_LIMIT_LOGIN"]
    assert path.read_text(encoding="utf-8") == 'RATE_LIMIT_LOGIN="30/minute"\n'


def test_legacy_alert_boolean_matches_the_level_displayed_by_the_editor():
    key = fields_for_section("alerts")[0].key
    from api.infrastructure.notifications.alert_catalog import ALERTS_BY_SETTING_KEY

    assert (
        settings_routes._normalize_persisted_value(key, "true")
        == ALERTS_BY_SETTING_KEY[key].default_level
    )
    assert settings_routes._normalize_persisted_value(key, "false") == "off"


@pytest.mark.asyncio
async def test_central_sni_save_updates_the_runtime_seen_by_the_dedicated_page():
    from api.admin.routes import sni_mode

    cfg = SimpleNamespace(
        security=SimpleNamespace(
            SNI_MODE="hide",
            SNI_MONITOR_RETENTION_HOURS=24,
            SNI_MONITOR_THROTTLE_PER_HOUR=100,
            SNI_HIDE_VERIFY_INTERVAL_HOURS=1,
            SNI_HIDE_VERIFY_PROBE_HOSTNAME="example.com",
        )
    )
    db = MagicMock(redis_backend=SimpleNamespace(client=None))
    with (
        patch.object(settings_routes, "_get_system_value", return_value="hide"),
        patch.object(settings_routes, "_set_system_values"),
        patch.object(settings_routes, "get_config", return_value=cfg),
        patch.object(settings_routes, "db", db),
        patch.object(settings_routes, "audit_logger", AsyncMock()),
        patch.object(settings_routes, "schedule_lbu_commit_debounced"),
        patch.object(sni_mode, "get_config", return_value=cfg),
    ):
        result = await update_section(
            "privacy",
            SettingsUpdateRequest(values={"SNI_MODE": "off"}),
            current_user=_user(),
        )
        status = await sni_mode.get_sni_mode_status(current_user=_user())
        assert status["mode"] == "off"
        assert result["changed"] == ["SNI_MODE"]


@pytest.mark.asyncio
async def test_family_dns_setting_is_visible_and_saves_without_restart():
    with (
        patch.object(settings_routes, "_get_system_value", return_value=False),
        patch.object(settings_routes, "_set_system_values") as save,
        patch.object(settings_routes, "schedule_lbu_commit_debounced") as persist,
        patch.object(settings_routes, "audit_logger", AsyncMock()),
    ):
        section = await get_section("family_dns", _current_user=_user())
        result = await update_section(
            "family_dns",
            SettingsUpdateRequest(values={"FAMILY_DNS_ENABLED": True}),
            current_user=_user(),
        )

    assert section["tab"] == "security"
    assert section["fields"][0]["key"] == "FAMILY_DNS_ENABLED"
    assert section["fields"][0]["field_type"] == "bool"
    assert section["fields"][0]["current_value"] is False
    save.assert_called_once_with({"FAMILY_DNS_ENABLED": "true"})
    persist.assert_called_once()
    assert result["changed"] == ["FAMILY_DNS_ENABLED"]
    assert result["restart_required"] is False


@pytest.mark.asyncio
async def test_update_requires_restart_propagates():
    fake_audit = AsyncMock()
    fake_db = MagicMock()
    fake_db.redis_backend = MagicMock(client=None)
    fake_db._should_attempt_redis = AsyncMock(return_value=False)

    with (
        patch.object(settings_routes, "_set_system_values"),
        patch.object(settings_routes, "_get_system_value", return_value=12),
        patch.object(settings_routes, "schedule_lbu_commit_debounced"),
        patch.object(settings_routes, "audit_logger", fake_audit),
        patch.object(settings_routes, "db", fake_db),
    ):
        resp = await update_section(
            "security_password",
            SettingsUpdateRequest(values={"MIN_PASSWORD_LENGTH": 16}),
            current_user=_user(),
        )
    assert resp["changed"] == ["MIN_PASSWORD_LENGTH"]
    assert resp["restart_required"] is True
    assert resp["hot_reloaded"] == []


@pytest.mark.asyncio
async def test_update_no_change_returns_unchanged_list():
    fake_audit = AsyncMock()

    with (
        patch.object(settings_routes, "_set_system_values") as set_mock,
        patch.object(settings_routes, "_get_system_value", return_value="10/minute"),
        patch.object(settings_routes, "schedule_lbu_commit_debounced") as lbu_mock,
        patch.object(settings_routes, "audit_logger", fake_audit),
    ):
        resp = await update_section(
            "security_rate_limits",
            SettingsUpdateRequest(values={"RATE_LIMIT_LOGIN": "10/minute"}),
            current_user=_user(),
        )

    set_mock.assert_not_called()
    lbu_mock.assert_not_called()
    fake_audit.log_security_event.assert_not_called()
    assert resp["changed"] == []
    assert "RATE_LIMIT_LOGIN" in resp["unchanged"]


@pytest.mark.asyncio
async def test_traffic_mode_change_busts_cache_and_kicks_poll():
    import api.scheduling.scheduler as sched_mod

    fake_audit = AsyncMock()
    fake_db = MagicMock()
    fake_db.redis_backend = MagicMock(client=None)
    fake_db._should_attempt_redis = AsyncMock(return_value=False)
    fake_db.delete_pattern = AsyncMock(return_value=3)
    fake_sched = MagicMock()

    with (
        patch.object(settings_routes, "_set_system_values"),
        patch.object(settings_routes, "_get_system_value", return_value="off"),
        patch.object(settings_routes, "schedule_lbu_commit_debounced"),
        patch.object(settings_routes, "audit_logger", fake_audit),
        patch.object(settings_routes, "db", fake_db),
        patch.object(sched_mod, "get_scheduler", return_value=fake_sched),
    ):
        resp = await update_section(
            "privacy",
            SettingsUpdateRequest(values={"TRAFFIC_ACCT_MODE": "aggregate"}),
            current_user=_user(),
        )

    assert resp["changed"] == ["TRAFFIC_ACCT_MODE"]
    fake_db.delete_pattern.assert_awaited_once_with("traffic_dashboard_cache:*")
    fake_sched.modify_job.assert_called_once()
    args, kwargs = fake_sched.modify_job.call_args
    assert args[0] == "traffic_accounting_poll"
    assert "next_run_time" in kwargs


@pytest.mark.asyncio
async def test_unrelated_change_does_not_touch_traffic_poll():
    import api.scheduling.scheduler as sched_mod

    fake_audit = AsyncMock()
    fake_db = MagicMock()
    fake_db.redis_backend = MagicMock(client=None)
    fake_db._should_attempt_redis = AsyncMock(return_value=False)
    fake_db.delete_pattern = AsyncMock()
    fake_sched = MagicMock()

    with (
        patch.object(settings_routes, "_set_system_values"),
        patch.object(settings_routes, "_get_system_value", return_value=12),
        patch.object(settings_routes, "schedule_lbu_commit_debounced"),
        patch.object(settings_routes, "audit_logger", fake_audit),
        patch.object(settings_routes, "db", fake_db),
        patch.object(sched_mod, "get_scheduler", return_value=fake_sched),
    ):
        await update_section(
            "security_password",
            SettingsUpdateRequest(values={"MIN_PASSWORD_LENGTH": 16}),
            current_user=_user(),
        )

    fake_db.delete_pattern.assert_not_called()
    fake_sched.modify_job.assert_not_called()


class TestSectionTabs:
    def test_every_section_has_exactly_one_known_tab(self):
        from api.admin.routes.settings_schema import SECTION_TABS, TAB_ORDER

        assert set(SECTION_TABS) == set(SECTION_ORDER)
        assert set(SECTION_TABS.values()) <= set(TAB_ORDER)

    def test_template_has_a_button_and_host_for_every_tab(self):
        import re
        from pathlib import Path

        from api.admin.routes.settings_schema import TAB_ORDER

        html = (
            Path(__file__).resolve().parents[1]
            / "router/api"
            / "templates"
            / "admin_settings.html"
        ).read_text(encoding="utf-8")
        buttons = re.findall(r'data-settings-tab="([a-z_]+)"', html)
        hosts = re.findall(r'data-settings-tab-host="([a-z_]+)"', html)
        panels = re.findall(r'id="settings-tab-([a-z_]+)"', html)
        assert buttons == list(TAB_ORDER)
        assert hosts == list(TAB_ORDER)
        assert panels == list(TAB_ORDER)
        for tab in TAB_ORDER:
            assert f'aria-controls="settings-tab-{tab}"' in html
        for card in (
            "settings-system-power",
            "settings-system-updates",
            "settings-geoblock",
        ):
            assert f'id="{card}"' in html
        assert 'id="settings-sections-host"' in html

    def test_geoblocking_is_outside_connection_diagnostics(self):
        from pathlib import Path

        html = (
            Path(__file__).resolve().parents[1]
            / "router/api/templates/admin_settings.html"
        ).read_text(encoding="utf-8")
        network = html.split('id="settings-tab-network"', 1)[1].split(
            'id="settings-tab-geoblock"', 1
        )[0]
        geoblock = html.split('id="settings-tab-geoblock"', 1)[1].split(
            'id="settings-tab-privacy"', 1
        )[0]
        assert 'id="settings-network-diagnostics"' in network
        assert 'id="settings-geoblock"' not in network
        assert 'id="settings-geoblock"' in geoblock


@pytest.mark.asyncio
async def test_list_sections_carries_each_sections_tab():
    from api.admin.routes.settings_schema import SECTION_TABS

    with patch.object(settings_routes, "_get_system_value", return_value=None):
        with patch.object(
            settings_routes,
            "get_config",
            return_value=MagicMock(
                network=MagicMock(ROUTER_IP="192.168.1.1"),
                pwa=MagicMock(APP_VERSION="2.0.0"),
            ),
        ):
            payload = await list_sections(_current_user=_user())
    for section in payload["sections"]:
        assert section["tab"] == SECTION_TABS[section["id"]]


@pytest.mark.asyncio
async def test_interface_language_can_be_saved():
    fake_db = MagicMock()
    fake_db.redis_backend = MagicMock(client=AsyncMock())
    fake_db._should_attempt_redis = AsyncMock(return_value=True)
    with (
        patch.object(settings_routes, "_set_system_values") as set_mock,
        patch.object(settings_routes, "_get_system_value", return_value="en"),
        patch.object(settings_routes, "schedule_lbu_commit_debounced"),
        patch.object(settings_routes, "audit_logger", AsyncMock()),
        patch.object(settings_routes, "db", fake_db),
    ):
        resp = await update_section(
            "interface",
            SettingsUpdateRequest(values={"UI_LANGUAGE": "pl"}),
            current_user=_user(),
        )
    set_mock.assert_called_once_with({"UI_LANGUAGE": "pl"})
    assert resp["changed"] == ["UI_LANGUAGE"]


@pytest.mark.asyncio
async def test_system_info_still_cannot_be_saved():
    with pytest.raises(HTTPValidationError):
        await update_section(
            "system_info",
            SettingsUpdateRequest(values={"X": "y"}),
            current_user=_user(),
        )
