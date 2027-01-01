from __future__ import annotations

import json
import os
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from _cov_zones_helpers import FakeDb, make_zone

from api.core.exceptions import NetworkError, ValidationError
from api.network.zones.services import persistence_service as ps


@pytest.fixture
def svc(tmp_path, monkeypatch):
    service = ps.PersistenceService()
    monkeypatch.setattr(service, "CONFIG_DIR", str(tmp_path / "zones"))
    monkeypatch.setattr(ps, "schedule_lbu_commit_debounced", MagicMock())
    monkeypatch.setattr(
        ps.PersistenceService, "_lan_bridge", staticmethod(lambda: "br-lan")
    )
    return service


async def test_save_and_load_roundtrip(svc, tmp_path):
    zone = make_zone("guest")
    await svc.save_zone_config(zone)
    path = tmp_path / "zones" / "guest.json"
    data = json.loads(path.read_text())
    assert data["zone_id"] == "guest"
    assert "device_count" not in data
    ps.schedule_lbu_commit_debounced.assert_called_with("zone config write")

    (tmp_path / "zones" / "readme.txt").write_text("ignored")
    (tmp_path / "zones" / "broken.json").write_text("{not json")
    (tmp_path / "zones" / "invalid.json").write_text(json.dumps({"zone_id": "x"}))
    loaded = await svc.load_zone_configs()
    assert list(loaded) == ["guest"]
    assert loaded["guest"].subnet == zone.subnet


async def test_load_missing_dir_returns_empty(svc):
    assert await svc.load_zone_configs() == {}


async def test_load_listdir_failure_returns_empty(svc, tmp_path):
    (tmp_path / "zones").mkdir()
    with patch.object(ps.os, "listdir", side_effect=PermissionError("denied")):
        assert await svc.load_zone_configs() == {}


async def test_load_skips_traversal_and_escaping_names(svc, tmp_path):
    (tmp_path / "zones").mkdir()
    with (
        patch.object(ps.os, "listdir", return_value=["..evil.json", "ok.json"]),
        patch.object(ps.os.path, "realpath", side_effect=lambda p: "/elsewhere/x"),
    ):
        assert await svc.load_zone_configs() == {}


async def test_save_failure_cleans_temp_and_raises(svc, tmp_path):
    zone = make_zone("guest")
    with patch.object(ps.os, "replace", side_effect=OSError("disk full")):
        with pytest.raises(NetworkError, match="disk full"):
            await svc.save_zone_config(zone)
    assert not (tmp_path / "zones" / "guest.json.tmp").exists()


async def test_delete_zone_config_creates_backup(svc, tmp_path):
    await svc.save_zone_config(make_zone("iot"))
    await svc.delete_zone_config("iot")
    remaining = os.listdir(tmp_path / "zones")
    assert len(remaining) == 1 and remaining[0].startswith("iot.json.deleted-")
    await svc.delete_zone_config("iot")
    assert len(os.listdir(tmp_path / "zones")) == 1


@pytest.mark.parametrize("bad", ["../etc", "a/b", "a\\b"])
async def test_delete_rejects_traversal(svc, bad):
    with pytest.raises(ValidationError):
        await svc.delete_zone_config(bad)


async def test_delete_rejects_resolved_escape(svc):
    with patch.object(ps.os.path, "realpath", side_effect=["/a/b", "/c"]):
        with pytest.raises(ValidationError, match="outside"):
            await svc.delete_zone_config("iot")


async def test_delete_rename_failure_wrapped(svc):
    await svc.save_zone_config(make_zone("iot"))
    with patch.object(ps.os, "rename", side_effect=OSError("busy")):
        with pytest.raises(NetworkError, match="busy"):
            await svc.delete_zone_config("iot")


async def test_sync_writes_file_redis_and_mirror(svc):
    fake = FakeDb()
    zone = make_zone("admin", subnet="10.99.0.0/24")
    with (
        patch.object(ps, "db", fake),
        patch("api.core.config._set_system_values") as set_values,
    ):

        def assert_zone_already_saved(_values):
            assert fake.store["network_zone:admin"]["subnet"] == "10.99.0.0/24"
            assert "network_zone:admin" in fake.sets["index:network_zone"]

        set_values.side_effect = assert_zone_already_saved
        await svc.sync_zone_to_file_and_redis(zone)
    set_values.assert_called_once_with(
        {"ADMIN_SUBNET": "10.99.0.0/24", "ADMIN_GATEWAY": "10.99.0.1"}
    )


@pytest.mark.parametrize("refused", [False, True])
async def test_sync_propagates_redis_failure_before_boot_mirror(svc, refused):
    fake = FakeDb()
    fake.set = AsyncMock(
        return_value=False, side_effect=None if refused else RuntimeError("redis down")
    )
    with (
        patch.object(ps, "db", fake),
        patch("api.core.config._set_system_values") as set_values,
    ):
        error = NetworkError if refused else RuntimeError
        with pytest.raises(error, match=r"unconfirmed|redis down"):
            await svc.sync_zone_to_file_and_redis(make_zone("guest"))
    set_values.assert_not_called()


class TestSubnetMirror:
    async def test_trusted_zone_on_lan_bridge_sets_router_ip(self, svc):
        with patch("api.core.config._set_system_values") as set_value:
            await svc._persist_subnet_to_system_conf(
                make_zone("trusted", subnet="10.1.2.0/24", bridge_name="br-lan")
            )
        set_value.assert_called_once_with(
            {"ROUTER_IP": "10.1.2.1", "ROUTER_SUBNET": "10.1.2.0/24"}
        )
        ps.schedule_lbu_commit_debounced.assert_called_with("system.conf subnet mirror")

    async def test_trusted_zone_on_own_bridge_never_touches_router_ip(self, svc):
        with patch("api.core.config._set_system_values") as set_value:
            await svc._persist_subnet_to_system_conf(
                make_zone("trusted", subnet="10.1.2.0/24")
            )
        set_value.assert_called_once_with(
            {"TRUSTED_SUBNET": "10.1.2.0/24", "TRUSTED_GATEWAY": "10.1.2.1"}
        )

    async def test_admin_zone_on_lan_bridge_keeps_admin_subnet(self, svc):
        with patch("api.core.config._set_system_values") as set_value:
            await svc._persist_subnet_to_system_conf(
                make_zone("admin", subnet="192.168.1.0/24", bridge_name="br-lan")
            )
        set_value.assert_not_called()
        ps.schedule_lbu_commit_debounced.assert_not_called()

    async def test_default_zone_on_own_bridge_mirrors_its_keys(self, svc):
        with patch("api.core.config._set_system_values") as set_value:
            await svc._persist_subnet_to_system_conf(make_zone("guest"))
        set_value.assert_called_once_with(
            {"GUEST_SUBNET": "10.20.0.0/24", "GUEST_GATEWAY": "10.20.0.1"}
        )

    async def test_custom_zone_is_not_mirrored(self, svc):
        with patch("api.core.config._set_system_values") as set_value:
            await svc._persist_subnet_to_system_conf(make_zone("cameras"))
            await svc._persist_subnet_to_system_conf(
                make_zone("cameras", bridge_name="br-lan")
            )
        set_value.assert_not_called()
        ps.schedule_lbu_commit_debounced.assert_not_called()

    async def test_ipv6_subnet_skipped(self, svc):
        with patch("api.core.config._set_system_values") as set_value:
            await svc._persist_subnet_to_system_conf(
                make_zone("admin", subnet="fd00::/64")
            )
        set_value.assert_not_called()

    async def test_missing_system_config_is_skipped(self, svc):
        with patch("api.core.config._set_system_values", side_effect=FileNotFoundError):
            await svc._persist_subnet_to_system_conf(make_zone("admin"))
        ps.schedule_lbu_commit_debounced.assert_not_called()

    async def test_boot_write_failure_propagates(self, svc):
        with patch("api.core.config._set_system_values", side_effect=OSError("ro")):
            with pytest.raises(OSError, match="ro"):
                await svc._persist_subnet_to_system_conf(make_zone("admin"))
        ps.schedule_lbu_commit_debounced.assert_not_called()


def test_fsync_directory_non_posix(tmp_path):
    with patch.object(ps.os, "name", "nt"), patch.object(ps.os, "open") as o:
        ps._fsync_directory(str(tmp_path))
    o.assert_not_called()


def test_fsync_directory_open_failure(tmp_path):
    with (
        patch.object(ps.os, "name", "posix"),
        patch.object(ps.os, "open", side_effect=OSError("nope")) as o,
    ):
        ps._fsync_directory(str(tmp_path))
        with pytest.raises(OSError, match="nope"):
            ps._fsync_directory(str(tmp_path), required=True)
    assert o.call_count == 2


@pytest.mark.parametrize("required", [True, False])
def test_fsync_directory_fsync_failure_still_closes(tmp_path, required):
    with (
        patch.object(ps.os, "name", "posix"),
        patch.object(ps.os, "open", return_value=5),
        patch.object(ps.os, "fsync", side_effect=OSError("io")) as fs,
        patch.object(ps.os, "close") as close,
    ):
        if required:
            with pytest.raises(OSError, match="io"):
                ps._fsync_directory(str(tmp_path), required=True)
        else:
            ps._fsync_directory(str(tmp_path))
    fs.assert_called_once_with(5)
    close.assert_called_once_with(5)
