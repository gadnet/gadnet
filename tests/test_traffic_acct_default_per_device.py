from __future__ import annotations

from unittest.mock import patch

from api.core.config import MonitoringConfig


def _default_mode(system_values: dict[str, object]) -> str:

    def fake_get(key, default=None, cast=None):
        return system_values.get(key, default)

    with patch("api.core.config._get_system_value", side_effect=fake_get):
        return MonitoringConfig.model_fields["TRAFFIC_ACCT_MODE"].default_factory()


def test_unset_config_defaults_to_per_device():
    assert _default_mode({}) == "per-device"


def test_explicit_mode_wins_over_everything():
    assert _default_mode({"TRAFFIC_ACCT_MODE": "aggregate"}) == "aggregate"
    assert (
        _default_mode({"TRAFFIC_ACCT_MODE": "off", "TRAFFIC_ACCT_ENABLED": True})
        == "off"
    )


def test_legacy_explicit_opt_out_is_honoured():
    assert _default_mode({"TRAFFIC_ACCT_ENABLED": False}) == "aggregate"


def test_settings_ui_default_matches_runtime_default():
    from api.admin.routes.settings_schema import SETTINGS_FIELDS

    field = SETTINGS_FIELDS["TRAFFIC_ACCT_MODE"]
    assert field.default == "per-device"
    assert field.choices == ("off", "aggregate", "per-device")
