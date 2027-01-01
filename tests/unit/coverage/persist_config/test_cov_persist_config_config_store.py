from __future__ import annotations

import importlib
import json
import os

import pytest

cs = importlib.import_module("api.infrastructure.configuration.config_store")

from _cov_persist_config_helpers import FailingKV, FakeKV


@pytest.fixture
def paths(tmp_path, monkeypatch):
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    cfg = cfg_dir / "settings.json"
    bak = cfg_dir / "settings.json.backup"
    monkeypatch.setattr(cs, "CONFIG_FILE_PATH", str(cfg))
    monkeypatch.setattr(cs, "BACKUP_FILE_PATH", str(bak))
    real_makedirs = os.makedirs

    def makedirs(path, *a, **k):
        if str(path) == "/etc/gadnet/config":
            return None
        return real_makedirs(path, *a, **k)

    monkeypatch.setattr(os, "makedirs", makedirs)
    return cfg, bak


@pytest.fixture
def store(monkeypatch, paths):
    monkeypatch.setattr(cs.ConfigStore, "_instance", None)
    monkeypatch.setattr(cs.ConfigStore, "_initialized", False)
    monkeypatch.setattr(cs, "_config_store_instance", None)
    s = cs.ConfigStore()
    kv = FakeKV()

    async def _get_db():
        return kv

    monkeypatch.setattr(s, "_get_db", _get_db)
    s.kv = kv
    return s


@pytest.fixture
def failing_store(store, monkeypatch):
    kv = FailingKV()

    async def _get_db():
        return kv

    monkeypatch.setattr(store, "_get_db", _get_db)
    return store


def test_singleton_and_accessor(store):
    assert cs.ConfigStore() is store
    assert cs.get_config_store() is store
    assert cs.get_config_store() is store


async def test_get_db_delegates(monkeypatch, paths):
    monkeypatch.setattr(cs.ConfigStore, "_instance", None)
    monkeypatch.setattr(cs.ConfigStore, "_initialized", False)
    sentinel = object()
    monkeypatch.setattr(cs, "get_db", lambda: sentinel)
    assert await cs.ConfigStore()._get_db() is sentinel


async def test_seed_defaults_writes_everything_and_persists(store, paths):
    cfg, bak = paths
    assert await store.seed_defaults() is True
    kv = store.kv.store
    assert kv["config:ui:device_types"] == cs.DEFAULT_DEVICE_TYPES
    assert kv["config:system:default_timezone"] == json.dumps("UTC")
    assert kv["config:system:default_timeout_minutes"] == 480
    data = json.loads(cfg.read_text())
    assert data["ui"]["zone_labels"] == cs.DEFAULT_ZONE_LABELS
    assert data["system"]["default_allowed_zones"] == ["trusted"]
    store.kv.set_calls.clear()
    assert await store.seed_defaults() is True
    assert store.kv.set_calls == []


async def test_seed_defaults_skips_when_redis_already_seeded(store, paths):
    store.kv.store["config:ui:device_types"] = [{"value": "x"}]
    assert await store.seed_defaults() is True
    assert store.kv.set_calls == []
    assert not paths[0].exists()


async def test_seed_defaults_loads_from_file(store, paths):
    cfg, _ = paths
    cfg.write_text(
        json.dumps(
            {
                "ui": {"device_types": [{"value": "a"}], "timezones": None},
                "system": {"default_timezone": "Europe/Warsaw", "x": None},
            }
        )
    )
    assert await store.seed_defaults() is True
    assert store.kv.store == {
        "config:ui:device_types": [{"value": "a"}],
        "config:system:default_timezone": "Europe/Warsaw",
    }


async def test_load_from_file_corrupt_and_error(store, paths, monkeypatch):
    cfg, _ = paths
    cfg.write_text("{not json")
    assert await store._load_from_file() is False
    cfg.write_text(json.dumps({"ui": {"a": 1}}))

    async def boom():
        raise RuntimeError("db")

    monkeypatch.setattr(store, "_get_db", boom)
    assert await store._load_from_file() is False


async def test_seed_force_overwrites_and_backup_created(store, paths):
    cfg, bak = paths
    cfg.write_text(json.dumps({"ui": {"device_types": [{"value": "old"}]}}))
    store.kv.store["config:ui:device_types"] = [{"value": "old"}]
    assert await store.reset_to_defaults() is True
    assert store.kv.store["config:ui:device_types"] == cs.DEFAULT_DEVICE_TYPES
    assert json.loads(bak.read_text())["ui"]["device_types"] == [{"value": "old"}]


async def test_seed_failure_returns_false(failing_store):
    assert await failing_store.seed_defaults(force=True) is False


async def test_reset_to_defaults_exception(store, monkeypatch):
    async def boom(force=False):
        raise RuntimeError("x")

    monkeypatch.setattr(store, "seed_defaults", boom)
    assert await store.reset_to_defaults() is False


async def test_persist_failure_removes_temp(store, paths, monkeypatch):
    cfg, _ = paths
    tmp = f"{cfg}.tmp"

    def bad_rename(a, b):
        raise OSError("rename")

    monkeypatch.setattr(os, "rename", bad_rename)
    assert await store._persist_to_file() is False
    assert not os.path.exists(tmp)


async def test_persist_failure_temp_remove_error(store, paths, monkeypatch):
    cfg, _ = paths
    tmp = f"{cfg}.tmp"

    def bad_rename(a, b):
        raise OSError("rename")

    removed = []

    def bad_remove(p):
        removed.append(p)
        raise OSError("busy")

    monkeypatch.setattr(os, "rename", bad_rename)
    monkeypatch.setattr(os, "remove", bad_remove)
    assert await store._persist_to_file() is False
    assert removed == [tmp]


async def test_get_set_delete_prefixing(store, paths):
    assert await store.set("ui:foo", [1]) is True
    assert store.kv.store["config:ui:foo"] == [1]
    assert "config:modified_at" in store.kv.store
    assert await store.get("ui:foo") == [1]
    assert await store.get("config:ui:foo") == [1]
    assert await store.set("config:ui:bar", 2) is True
    assert store.kv.store["config:ui:bar"] == 2
    assert await store.delete("ui:foo") is True
    assert await store.delete("config:ui:bar") is True
    assert await store.get("ui:foo") is None
    assert paths[0].exists()


async def test_get_set_delete_errors(failing_store):
    assert await failing_store.get("x") is None
    assert await failing_store.set("x", 1) is False
    assert await failing_store.delete("x") is False


async def test_get_ui_options_from_store(store):
    store.kv.store["config:ui:device_types"] = [{"value": "custom"}]
    opts = await store.get_ui_options()
    assert opts["device_types"] == [{"value": "custom"}]
    assert opts["timezones"] == cs.DEFAULT_TIMEZONES
    assert "updated_at" in opts


async def test_get_ui_options_error_returns_defaults(failing_store):
    opts = await failing_store.get_ui_options()
    assert opts["device_types"] == cs.DEFAULT_DEVICE_TYPES
    assert opts["zone_labels"] == cs.DEFAULT_ZONE_LABELS


async def test_get_defaults(store):
    await store.seed_defaults()
    store.kv.store["config:system:default_timeout_minutes"] = 60
    d = await store.get_defaults()
    assert d["timeout_minutes"] == 60
    assert d["allowed_zones"] == ["trusted"]


async def test_get_defaults_error(failing_store):
    d = await failing_store.get_defaults()
    assert d == {
        "timezone": cs.DEFAULT_SYSTEM_TIMEZONE,
        "holiday_calendar": cs.DEFAULT_SYSTEM_HOLIDAY_CALENDAR,
        "session_mode": cs.DEFAULT_SESSION_MODE,
        "timeout_minutes": cs.DEFAULT_TIMEOUT_MINUTES,
        "unauthorized_action": cs.DEFAULT_UNAUTHORIZED_ACTION,
        "allowed_zones": cs.DEFAULT_ALLOWED_ZONES,
    }


async def test_zone_color_lookup_paths(store, monkeypatch):
    from api.network.zones import models

    monkeypatch.setattr(models, "ZONE_ID_ALIASES", {"legacy_z": "newz"})
    store.kv.store["config:ui:zone_colors"] = {
        "trusted": "#111111",
        "legacy_z": "#222222",
        "default": "#333333",
    }
    assert await store.get_zone_color("trusted") == "#111111"
    assert await store.get_zone_color("newz") == "#222222"
    assert await store.get_zone_color("nonexistent") == "#333333"


async def test_zone_color_error_uses_defaults(failing_store):
    assert (
        await failing_store.get_zone_color("nonexistent")
        == cs.DEFAULT_ZONE_COLORS["default"]
    )


async def test_set_zone_color(store):
    assert await store.set_zone_color("trusted", "red") is False
    assert await store.set_zone_color("trusted", "#abcdef") is True
    assert store.kv.store["config:ui:zone_colors"]["trusted"] == "#abcdef"
    assert cs.DEFAULT_ZONE_COLORS.get("trusted") != "#abcdef"


async def test_set_zone_color_error(failing_store):
    assert await failing_store.set_zone_color("trusted", "#abcdef") is False


async def test_device_types_add_remove(store):
    assert await store.add_device_type("desktop", "Desktop") is False
    assert await store.add_device_type("speaker", "Speaker", "volume") is True
    assert store.kv.store["config:ui:device_types"][-1] == {
        "value": "speaker",
        "label": "Speaker",
        "icon": "volume",
    }
    assert await store.remove_device_type("speaker") is True
    assert await store.remove_device_type("speaker") is False


async def test_device_types_errors(failing_store):
    assert await failing_store.add_device_type("a", "A") is False
    assert await failing_store.remove_device_type("a") is False


async def test_device_tags(store):
    assert await store.get_device_tags() == cs.DEFAULT_DEVICE_TAGS
    assert await store.add_device_tag("Bad Value", "x") is False
    assert await store.add_device_tag("ok_tag", "x", "blue") is False
    existing = cs.DEFAULT_DEVICE_TAGS[0]["value"]
    assert await store.add_device_tag(existing, "x") is False
    assert await store.add_device_tag("ok_tag", "OK", "#ef4444") is True
    assert {"value": "ok_tag", "label": "OK", "color": "#ef4444"} in store.kv.store[
        "config:ui:device_tags"
    ]
    assert await store.remove_device_tag("ok_tag") is True
    assert await store.remove_device_tag("ok_tag") is False


async def test_device_tags_errors(failing_store):
    assert await failing_store.get_device_tags() == cs.DEFAULT_DEVICE_TAGS
    assert await failing_store.add_device_tag("ok", "OK") is False
    assert await failing_store.remove_device_tag("ok") is False


async def test_wifi_security_modes(store):
    assert await store.get_wifi_security_modes() == cs.DEFAULT_WIFI_SECURITY_MODES
    assert await store.add_wifi_security_mode("BAD!", "x") is False
    existing = cs.DEFAULT_WIFI_SECURITY_MODES[0]["value"]
    assert await store.add_wifi_security_mode(existing, "x") is False
    assert await store.add_wifi_security_mode("wpa9", "WPA9") is True
    assert {"value": "wpa9", "label": "WPA9"} in store.kv.store[
        "config:ui:wifi_security_modes"
    ]
    assert await store.remove_wifi_security_mode("wpa9") is True
    assert await store.remove_wifi_security_mode("wpa9") is False


async def test_wifi_security_modes_errors(failing_store):
    assert (
        await failing_store.get_wifi_security_modes() == cs.DEFAULT_WIFI_SECURITY_MODES
    )
    assert await failing_store.add_wifi_security_mode("wpa9", "x") is False
    assert await failing_store.remove_wifi_security_mode("wpa9") is False


def test_wifi_channels(store):
    pl = store.get_wifi_channels("pl")
    assert pl == cs.WIFI_CHANNELS_BY_COUNTRY["PL"]
    assert store.get_wifi_channels("zz") == cs.WIFI_CHANNELS_BY_COUNTRY["DEFAULT"]
    countries = store.get_supported_countries()
    assert "PL" in countries and "DEFAULT" not in countries


class _Zone:
    def __init__(self, zid, name):
        self.zone_id = zid
        self.zone_name = name


class _FakeZoneManager:
    def __init__(self, zones=None, info=None, update_ok=True, raise_list=False):
        self.zones = zones or []
        self.info = info
        self.update_ok = update_ok
        self.raise_list = raise_list
        self.updates = []

    async def list_zones(self):
        if self.raise_list:
            raise RuntimeError("not ready")
        return self.zones

    async def get_zone_info(self, zid):
        return self.info

    async def update_zone(self, zid, data):
        self.updates.append((zid, data))
        return self.update_ok


@pytest.fixture
def zm(monkeypatch):
    import api.network.zones.manager as mgr

    fake = _FakeZoneManager()
    monkeypatch.setattr(mgr, "zone_manager", fake)
    return fake


async def test_zone_labels_from_zone_manager(store, zm):
    zm.zones = [_Zone("trusted", "Home")]
    assert await store.get_zone_labels() == {"trusted": "Home"}
    assert await store.get_zone_label("trusted") == "Home"
    assert await store.get_zone_label("guest") == "Guest"


async def test_zone_labels_fallback_to_store(store, zm):
    zm.raise_list = True
    store.kv.store["config:ui:device_types"] = cs.DEFAULT_DEVICE_TYPES
    store.kv.store["config:ui:zone_labels"] = {"guest": "Visitors"}
    assert await store.get_zone_labels() == {"guest": "Visitors"}


async def test_zone_labels_store_error(failing_store, zm):
    assert await failing_store.get_zone_labels() == cs.DEFAULT_ZONE_LABELS


async def test_get_zone_label_error(store, monkeypatch):
    async def boom():
        raise RuntimeError("x")

    monkeypatch.setattr(store, "get_zone_labels", boom)
    assert await store.get_zone_label("guest") == "Guest"


async def test_set_zone_label(store, zm):
    assert await store.set_zone_label("BAD ID", "x") is False
    assert await store.set_zone_label("guest", "   ") is False
    assert await store.set_zone_label("guest", "x" * 65) is False
    zm.info = {"zone_id": "guest"}
    assert await store.set_zone_label("guest", ' <b>"Visitors"</b> ') is True
    assert zm.updates == [("guest", {"zone_name": "bVisitors/b"})]
    assert store.kv.store["config:ui:zone_labels"]["guest"] == "bVisitors/b"


async def test_set_zone_label_zone_manager_error(store, monkeypatch):
    import api.network.zones.manager as mgr

    class Boom:
        async def get_zone_info(self, zid):
            raise RuntimeError("no zm")

    monkeypatch.setattr(mgr, "zone_manager", Boom())
    assert await store.set_zone_label("guest", "G") is True
    assert store.kv.store["config:ui:zone_labels"]["guest"] == "G"


async def test_set_zone_label_db_error(failing_store, zm):
    assert await failing_store.set_zone_label("guest", "G") is False
