from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest

from api.admin.routes import pqc_status as mod
from api.core import config as config_mod


@pytest.fixture
def tmp_override(tmp_path: Path) -> Path:
    return tmp_path / "pq_listener_enabled"


def _patch_override(path: Path):
    return patch.object(
        config_mod, "_get_pq_listener_override_path", return_value=str(path)
    )


def _patch_sysconf(value: str):
    return patch.object(config_mod, "_get_system_value", return_value=value)


def test_override_true_wins_over_sysconf_false(tmp_override):
    tmp_override.write_text("1")
    with _patch_override(tmp_override), _patch_sysconf("false"):
        assert config_mod._resolve_pq_listener_enabled() is True


def test_override_false_wins_over_sysconf_true(tmp_override):
    tmp_override.write_text("0")
    with _patch_override(tmp_override), _patch_sysconf("true"):
        assert config_mod._resolve_pq_listener_enabled() is False


def test_override_missing_falls_back_to_sysconf_true(tmp_override):
    with _patch_override(tmp_override), _patch_sysconf("true"):
        assert config_mod._resolve_pq_listener_enabled() is True


def test_override_missing_falls_back_to_sysconf_false(tmp_override):
    with _patch_override(tmp_override), _patch_sysconf("false"):
        assert config_mod._resolve_pq_listener_enabled() is False


@pytest.mark.parametrize("value", ["1", "true", "TRUE", "yes", "on"])
def test_override_truthy_variants(tmp_override, value):
    tmp_override.write_text(value)
    with _patch_override(tmp_override), _patch_sysconf("false"):
        assert config_mod._resolve_pq_listener_enabled() is True


@pytest.mark.parametrize("value", ["0", "false", "FALSE", "no", "off", ""])
def test_override_falsy_variants(tmp_override, value):
    tmp_override.write_text(value)
    with _patch_override(tmp_override), _patch_sysconf("true"):
        assert config_mod._resolve_pq_listener_enabled() is False


def test_override_unreadable_falls_back_to_sysconf(tmp_path, monkeypatch):
    bogus = tmp_path / "is_a_directory"
    bogus.mkdir()
    with _patch_override(bogus), _patch_sysconf("true"):
        assert config_mod._resolve_pq_listener_enabled() is True


def _patch_route_helpers(tmp_override: Path, sysconf_value):
    sysconf_mock = patch.object(
        config_mod, "_get_system_value", return_value=sysconf_value
    )
    override_mock = patch.object(
        config_mod, "_get_pq_listener_override_path", return_value=str(tmp_override)
    )
    return sysconf_mock, override_mock


def test_source_override_when_file_present(tmp_override):
    tmp_override.write_text("1")
    sysconf_mock, override_mock = _patch_route_helpers(tmp_override, "false")
    with sysconf_mock, override_mock:
        result = mod._resolve_listener_status_with_source()
    assert result["source"] == "override"
    assert result["enabled"] is True
    assert "hostname" in result
    assert "leaf_cert_present" in result


def test_source_sysconf_when_no_override(tmp_override):
    sysconf_mock, override_mock = _patch_route_helpers(tmp_override, "true")
    with sysconf_mock, override_mock:
        result = mod._resolve_listener_status_with_source()
    assert result["source"] == "system.conf"
    assert result["enabled"] is True


def test_source_default_when_no_override_and_no_sysconf(tmp_override):
    sysconf_mock, override_mock = _patch_route_helpers(tmp_override, None)
    with sysconf_mock, override_mock:
        result = mod._resolve_listener_status_with_source()
    assert result["source"] == "default"
    assert result["enabled"] is False


def test_leaf_cert_present_reflects_disk(tmp_path):
    leaf = tmp_path / "leaf.crt"
    leaf.write_text("dummy pem")
    override = tmp_path / "pq_listener_enabled"
    override.write_text("0")
    with (
        patch.object(
            config_mod, "_get_pq_listener_override_path", return_value=str(override)
        ),
        patch.object(
            config_mod,
            "_get_system_value",
            side_effect=lambda key, default=None: (
                str(leaf)
                if key == "CA_PQ_SERVER_CERT_PATH"
                else "admin-pq.gadnet" if key == "CA_PQ_SERVER_HOSTNAME" else "false"
            ),
        ),
    ):
        result = mod._resolve_listener_status_with_source()
    assert result["leaf_cert_present"] is True


def test_leaf_cert_absent_reflects_disk(tmp_path):
    override = tmp_path / "pq_listener_enabled"
    override.write_text("0")
    nonexistent = tmp_path / "no-such-leaf.crt"
    with (
        patch.object(
            config_mod, "_get_pq_listener_override_path", return_value=str(override)
        ),
        patch.object(
            config_mod,
            "_get_system_value",
            side_effect=lambda key, default=None: (
                str(nonexistent)
                if key == "CA_PQ_SERVER_CERT_PATH"
                else "admin-pq.gadnet" if key == "CA_PQ_SERVER_HOSTNAME" else "false"
            ),
        ),
    ):
        result = mod._resolve_listener_status_with_source()
    assert result["leaf_cert_present"] is False
