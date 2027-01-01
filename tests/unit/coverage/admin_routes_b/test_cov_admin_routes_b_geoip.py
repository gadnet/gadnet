from __future__ import annotations

import asyncio
import io
import os
import tarfile
import zipfile
from email.utils import formatdate
from pathlib import Path
from types import SimpleNamespace

import pytest
from _cov_admin_routes_b_helpers import admin_user, module, patch_audit
from fastapi import HTTPException, UploadFile
from pydantic import ValidationError

import api.admin.routes.geoip as geo
from api.network import geoip_updates as updates

MMDB_BYTES = b"\x00\x01payload" + geo.MMDB_METADATA_MARKER + b"meta"


class FakeGeoService:
    def __init__(self):
        self.reinit = 0

    def get_status(self):
        return {"available": True, "reinit": self.reinit}

    async def reinitialize(self):
        self.reinit += 1


class FakeResp:
    def __init__(self, status, chunks, headers=None):
        self.status = status
        self._chunks = chunks
        self.content = self
        self.headers = headers or {}

    async def iter_chunked(self, size):
        for c in self._chunks:
            yield c

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class FakeSession:
    response: FakeResp = FakeResp(200, [])
    head_response: FakeResp = FakeResp(200, [])
    urls: list = []

    def __init__(self, connector=None):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    def get(self, url, timeout=None, auth=None):
        FakeSession.urls.append(url)
        FakeSession.auth = auth
        return FakeSession.response

    def head(self, url, timeout=None, auth=None, allow_redirects=False):
        assert allow_redirects
        return FakeSession.head_response


def _tar_gz(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


@pytest.fixture
def env(monkeypatch, tmp_path):
    svc = FakeGeoService()
    db_path = tmp_path / "geoip" / "GeoLite2-Country.mmdb"
    monkeypatch.setattr(geo, "geoip_service", svc)
    monkeypatch.setattr(geo, "GEOIP_DB_PATH", db_path)
    monkeypatch.setattr(geo, "make_hardened_aiohttp_connector", lambda: None)
    monkeypatch.setattr(updates.aiohttp, "ClientSession", FakeSession)
    monkeypatch.setattr(updates, "_validate_database", lambda path: None)
    monkeypatch.setattr(updates, "GEOIP_DB_PATH", db_path)
    monkeypatch.setattr(updates, "geoip_service", svc)
    monkeypatch.setattr(updates, "_settings_path", lambda: tmp_path / "settings.enc")
    FakeSession.urls = []
    patch_audit(monkeypatch)
    return SimpleNamespace(svc=svc, db_path=db_path, tmp=tmp_path)


async def test_status(env):
    out = await geo.get_geoip_status(current_user=admin_user())
    assert out == {"success": True, "message": "Success", "data": env.svc.get_status()}


def test_download_requires_account_id_and_does_not_repr_the_license():
    with pytest.raises(ValidationError):
        geo.DownloadRequest(license_key="test-secret")
    with pytest.raises(ValidationError):
        geo.DownloadRequest(account_id="invalid", license_key="test-secret")
    body = geo.DownloadRequest(account_id="12345", license_key="test-secret")
    assert "test-secret" not in repr(body)


async def test_download_success(env):
    FakeSession.response = FakeResp(
        200, [_tar_gz({"GeoLite2_20260101/GeoLite2-Country.mmdb": MMDB_BYTES})]
    )
    out = await geo.download_geoip(
        body=geo.DownloadRequest(account_id="12345", license_key="KEY123"),
        current_user=admin_user(),
    )
    assert out["data"]["reinit"] == 1
    assert env.db_path.read_bytes() == MMDB_BYTES
    assert "KEY123" not in FakeSession.urls[0]
    assert "license_key" not in FakeSession.urls[0]
    assert FakeSession.auth.login == "12345"
    assert FakeSession.auth.password == "KEY123"


@pytest.mark.parametrize(
    "status,chunks,code",
    [
        (401, [], 422),
        (403, [], 422),
        (500, [], 502),
        (200, [b"not a tarball"], 502),
        (200, [_tar_gz({"README.txt": b"x"})], 502),
    ],
)
async def test_download_failures(env, status, chunks, code):
    FakeSession.response = FakeResp(status, chunks)
    with pytest.raises(HTTPException) as exc:
        await geo.download_geoip(
            body=geo.DownloadRequest(account_id="12345", license_key="k"),
            current_user=admin_user(),
        )
    assert exc.value.status_code == code
    assert not env.db_path.exists()


async def test_download_size_limit_and_unexpected_error(env, monkeypatch):
    monkeypatch.setattr(geo, "MAX_UPLOAD_SIZE", 4)
    FakeSession.response = FakeResp(200, [b"12345678"])
    with pytest.raises(HTTPException) as exc:
        await geo.download_geoip(
            body=geo.DownloadRequest(account_id="12345", license_key="k"),
            current_user=admin_user(),
        )
    assert exc.value.status_code == 502

    class Boom(FakeSession):
        def get(self, url, timeout=None, auth=None):
            raise ConnectionError("dns")

    monkeypatch.setattr(updates.aiohttp, "ClientSession", Boom)
    with pytest.raises(HTTPException) as exc:
        await geo.download_geoip(
            body=geo.DownloadRequest(account_id="12345", license_key="k"),
            current_user=admin_user(),
        )
    assert exc.value.status_code == 500


def _upload(name, data):
    return UploadFile(file=io.BytesIO(data), filename=name)


async def test_upload_validation_and_success(env, monkeypatch):
    u = admin_user()
    for name, data in [
        ("db.bin", MMDB_BYTES),
        ("db.mmdb", b"no marker"),
    ]:
        with pytest.raises(HTTPException) as exc:
            await geo.upload_geoip(file=_upload(name, data), current_user=u)
        assert exc.value.status_code == 422
    out = await geo.upload_geoip(file=_upload("db.mmdb", MMDB_BYTES), current_user=u)
    assert env.db_path.read_bytes() == MMDB_BYTES
    assert out["data"]["reinit"] == 1
    monkeypatch.setattr(geo, "MAX_UPLOAD_SIZE", 3)
    with pytest.raises(HTTPException) as exc:
        await geo.upload_geoip(file=_upload("db.mmdb", MMDB_BYTES), current_user=u)
    assert exc.value.status_code == 422


async def test_upload_replace_failure_cleans_temp(env, monkeypatch):
    def broken_replace(src, dst):
        raise OSError("disk full")

    monkeypatch.setattr(geo.os, "replace", broken_replace)
    with pytest.raises(HTTPException) as exc:
        await geo.upload_geoip(
            file=_upload("db.mmdb", MMDB_BYTES), current_user=admin_user()
        )
    assert exc.value.status_code == 500
    assert list(env.db_path.parent.iterdir()) == []


async def test_delete_database(env):
    env.db_path.parent.mkdir(parents=True)
    env.db_path.write_bytes(MMDB_BYTES)
    out = await geo.delete_geoip(current_user=admin_user())
    assert not env.db_path.exists()
    assert out["data"]["reinit"] == 1
    out = await geo.delete_geoip(current_user=admin_user())
    assert out["data"]["reinit"] == 2


class FakeGeoblock:
    def __init__(self):
        self.applied = []
        self.invalidated = 0
        self.configuration_lock = asyncio.Lock()
        self.operation_lock = asyncio.Lock()
        self.last_apply = None
        self.firewall = {"available": True, "active": False, "matches_config": True}

    async def firewall_status(self):
        return self.firewall

    def csvs_available(self):
        return True

    async def apply_geoblock(self, admin_configured):
        self.applied.append(admin_configured)
        return {"rules": 3}

    def invalidate_cache(self):
        self.invalidated += 1


@pytest.fixture
def geoblock(monkeypatch, tmp_path):
    net = SimpleNamespace(
        GEOBLOCK_ENABLED=False,
        GEOBLOCK_COUNTRIES="",
        GEOBLOCK_DIRECTION="both",
        GEOBLOCK_BLOCKS_V4_CSV_PATH=str(tmp_path / "csv" / "v4.csv"),
        GEOBLOCK_BLOCKS_V6_CSV_PATH=str(tmp_path / "csv" / "v6.csv"),
        GEOBLOCK_LOCATIONS_CSV_PATH=str(tmp_path / "csv" / "loc.csv"),
    )
    config_mod = module("api.core.config")
    monkeypatch.setattr(config_mod, "get_config", lambda: SimpleNamespace(network=net))
    written = {}
    monkeypatch.setattr(config_mod, "_set_system_values", written.update)
    mgr = FakeGeoblock()
    monkeypatch.setattr(module("api.network.geoblock_manager"), "geoblock_manager", mgr)

    async def admin_ok():
        return True

    monkeypatch.setattr(module("api.core.admin_state"), "is_admin_configured", admin_ok)
    return SimpleNamespace(net=net, written=written, mgr=mgr)


async def test_geoblock_status_and_update(env, geoblock):
    out = await geo.get_geoblock_status(current_user=admin_user())
    assert out["data"] == {
        "enabled": False,
        "countries": [],
        "direction": "both",
        "country_directions": {},
        "csv_available": True,
        "csv_modified_at": None,
        "firewall": geoblock.mgr.firewall,
    }
    csv_path = Path(geoblock.net.GEOBLOCK_LOCATIONS_CSV_PATH)
    csv_path.parent.mkdir()
    csv_path.write_text("geoname_id,country_iso_code\n", encoding="utf-8")
    os.utime(csv_path, (1760000000, 1760000000))
    out = await geo.get_geoblock_status(current_user=admin_user())
    assert out["data"]["csv_modified_at"] == 1760000000
    body = geo.GeoBlockConfigRequest(
        enabled=True, countries=["ru", "CN"], direction="dst"
    )
    out = await geo.update_geoblock_config(body=body, current_user=admin_user())
    assert geoblock.written["GEOBLOCK_ENABLED"] == "true"
    assert set(geoblock.written["GEOBLOCK_COUNTRIES"].split(",")) == {"RU", "CN"}
    assert geoblock.net.GEOBLOCK_DIRECTION == "dst"
    assert geoblock.mgr.applied == [True]
    assert out["data"]["last_apply"] == {"rules": 3}


def _zip(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return buf.getvalue()


async def test_geoblock_csv_upload(env, geoblock):
    u = admin_user()
    with pytest.raises(HTTPException) as exc:
        await geo.upload_geoblock_csv(file=_upload("x.tar", b""), current_user=u)
    assert exc.value.status_code == 422
    with pytest.raises(HTTPException) as exc:
        await geo.upload_geoblock_csv(file=_upload("x.zip", b"garbage"), current_user=u)
    assert exc.value.status_code == 422
    with pytest.raises(HTTPException) as exc:
        await geo.upload_geoblock_csv(
            file=_upload("x.zip", _zip({"other.csv": b"a"})), current_user=u
        )
    assert exc.value.status_code == 422

    data = _zip(
        {
            "GeoLite2-Country-CSV_2026/GeoLite2-Country-Blocks-IPv4.csv": b"network,geoname_id\n",
            "GeoLite2-Country-CSV_2026/GeoLite2-Country-Blocks-IPv6.csv": b"network,geoname_id\n",
            "GeoLite2-Country-CSV_2026/GeoLite2-Country-Locations-en.csv": b"geoname_id,country_iso_code\n",
        }
    )
    out = await geo.upload_geoblock_csv(file=_upload("G.ZIP", data), current_user=u)
    assert sorted(out["data"]["loaded_files"]) == [
        "GeoLite2-Country-Blocks-IPv4.csv",
        "GeoLite2-Country-Blocks-IPv6.csv",
        "GeoLite2-Country-Locations-en.csv",
    ]
    assert (
        Path(geoblock.net.GEOBLOCK_BLOCKS_V4_CSV_PATH).read_bytes()
        == b"network,geoname_id\n"
    )
    assert geoblock.mgr.invalidated == 1
    assert geoblock.mgr.applied == [True]


async def test_geoblock_csv_upload_size_limits(env, geoblock, monkeypatch):
    u = admin_user()
    data = _zip({"GeoLite2-Country-Blocks-IPv4.csv": b"x" * 100})
    monkeypatch.setattr(geo, "MAX_GEOBLOCK_CSV_UPLOAD_SIZE", 10)
    with pytest.raises(HTTPException) as exc:
        await geo.upload_geoblock_csv(file=_upload("a.zip", data), current_user=u)
    assert exc.value.status_code == 422


async def test_geoblock_zip_enforces_total_extracted_size(env, geoblock, monkeypatch):
    data = _zip(
        {
            "GeoLite2-Country-Blocks-IPv4.csv": b"network,geoname_id\n",
            "GeoLite2-Country-Blocks-IPv6.csv": b"network,geoname_id\n",
            "GeoLite2-Country-Locations-en.csv": b"geoname_id,country_iso_code\n",
        }
    )
    monkeypatch.setattr(geo, "MAX_GEOBLOCK_CSV_TOTAL_DECOMPRESSED", 40)
    with pytest.raises(HTTPException, match="The extracted archive is too large"):
        await geo.upload_geoblock_csv(
            file=_upload("a.zip", data), current_user=admin_user()
        )
    assert not Path(geoblock.net.GEOBLOCK_BLOCKS_V4_CSV_PATH).exists()
    assert geoblock.mgr.applied == []


async def test_geoblock_save_reports_failed_firewall_readback(env, geoblock):
    geoblock.mgr.firewall["matches_config"] = False
    with pytest.raises(HTTPException) as exc:
        await geo.update_geoblock_config(
            body=geo.GeoBlockConfigRequest(enabled=False), current_user=admin_user()
        )
    assert exc.value.status_code == 500
    assert geoblock.mgr.applied == [True]
    out = await geo.get_geoblock_status(current_user=admin_user())
    assert not out["data"]["firewall"]["matches_config"]


async def test_geoblock_upload_reports_reapply_failure(env, geoblock):
    geoblock.mgr.firewall["available"] = False
    data = _zip(
        {
            "GeoLite2-Country-Blocks-IPv4.csv": b"network,geoname_id\n",
            "GeoLite2-Country-Blocks-IPv6.csv": b"network,geoname_id\n",
            "GeoLite2-Country-Locations-en.csv": b"geoname_id,country_iso_code\n",
        }
    )
    with pytest.raises(HTTPException) as exc:
        await geo.upload_geoblock_csv(
            file=_upload("db.zip", data), current_user=admin_user()
        )
    assert exc.value.status_code == 500
    assert geoblock.mgr.applied == [True]


@pytest.mark.parametrize("damage", ["missing", "invalid_header", "oversized"])
def test_invalid_csv_bundle_preserves_all_previous_files(tmp_path, monkeypatch, damage):
    members = {
        "GeoLite2-Country-Blocks-IPv4.csv": b"network,geoname_id\n5.5.0.0/16,1\n",
        "GeoLite2-Country-Blocks-IPv6.csv": b"network,geoname_id\n2a01::/32,1\n",
        "GeoLite2-Country-Locations-en.csv": b"geoname_id,country_iso_code\n1,RU\n",
    }
    targets = {name: str(tmp_path / name) for name in members}
    for dest in targets.values():
        Path(dest).write_bytes(b"previous database")
    if damage == "missing":
        members.pop("GeoLite2-Country-Locations-en.csv")
    elif damage == "invalid_header":
        members["GeoLite2-Country-Locations-en.csv"] = b"invalid,header\n"
    else:
        monkeypatch.setattr(geo, "MAX_GEOBLOCK_CSV_MEMBER_DECOMPRESSED", 100)
        members["GeoLite2-Country-Locations-en.csv"] = b"x" * 101
    archive = tmp_path / "database.zip"
    archive.write_bytes(_zip(members))
    with pytest.raises(HTTPException):
        geo._extract_geoblock_csvs(str(archive), targets)
    assert all(
        Path(dest).read_bytes() == b"previous database" for dest in targets.values()
    )


def test_csv_bundle_install_io_failure_restores_previous_files(tmp_path, monkeypatch):
    members = {
        "GeoLite2-Country-Blocks-IPv4.csv": b"network,geoname_id\n",
        "GeoLite2-Country-Blocks-IPv6.csv": b"network,geoname_id\n",
        "GeoLite2-Country-Locations-en.csv": b"geoname_id,country_iso_code\n",
    }
    targets = {name: str(tmp_path / name) for name in members}
    for dest in targets.values():
        Path(dest).write_bytes(b"previous database")
    archive = tmp_path / "database.zip"
    archive.write_bytes(_zip(members))
    replace = geo.os.replace
    failed = False

    def fail_second(src, dest):
        nonlocal failed
        if dest == targets["GeoLite2-Country-Blocks-IPv6.csv"] and not failed:
            failed = True
            raise OSError("simulated disk failure")
        return replace(src, dest)

    monkeypatch.setattr(geo.os, "replace", fail_second)
    with pytest.raises(OSError):
        geo._extract_geoblock_csvs(str(archive), targets)
    assert all(
        Path(dest).read_bytes() == b"previous database" for dest in targets.values()
    )


def test_extract_csvs_member_limits(tmp_path, monkeypatch):
    archive = tmp_path / "a.zip"
    archive.write_bytes(_zip({"GeoLite2-Country-Blocks-IPv4.csv": b"y" * 100}))
    dest = str(tmp_path / "out" / "v4.csv")
    targets = {"GeoLite2-Country-Blocks-IPv4.csv": dest}
    monkeypatch.setattr(geo, "MAX_GEOBLOCK_CSV_MEMBER_DECOMPRESSED", 50)
    with pytest.raises(HTTPException):
        geo._extract_geoblock_csvs(str(archive), targets)

    class LyingInfo:
        def __init__(self, zi):
            self.__dict__.update(
                filename=zi.filename,
                file_size=1,
                _zi=zi,
                compress_type=zi.compress_type,
            )

    real_infolist = zipfile.ZipFile.infolist

    def lying_infolist(self):
        return [LyingInfo(zi) for zi in real_infolist(self)]

    real_open = zipfile.ZipFile.open

    def open_real(self, name, *a, **kw):
        return real_open(self, getattr(name, "_zi", name), *a, **kw)

    monkeypatch.setattr(zipfile.ZipFile, "infolist", lying_infolist)
    monkeypatch.setattr(zipfile.ZipFile, "open", open_real)
    with pytest.raises(HTTPException):
        geo._extract_geoblock_csvs(str(archive), targets)
    assert list((tmp_path / "out").iterdir()) == []


def test_extract_mmdb_bad_archive(tmp_path):
    bad = tmp_path / "bad.tar.gz"
    bad.write_bytes(b"nope")
    assert (
        updates.extract_mmdb(str(bad), tmp_path / "GeoLite2-Country.mmdb", 1024) is None
    )


def test_extracted_mmdb_is_staged_on_the_destination_filesystem(env):
    archive = env.tmp / "country.tar.gz"
    archive.write_bytes(
        _tar_gz({"GeoLite2-Country/date/GeoLite2-Country.mmdb": MMDB_BYTES})
    )
    staged = Path(updates.extract_mmdb(str(archive), env.db_path, 1024))
    assert staged.parent == env.db_path.parent
    assert staged.read_bytes() == MMDB_BYTES
    assert not env.db_path.exists()


async def test_opt_in_retains_only_encrypted_credentials_and_forget_keeps_db(
    env, monkeypatch
):
    from api.core.config import get_config

    monkeypatch.setattr(get_config().security, "ENCRYPT_REDIS_DATA", True)
    user = admin_user()
    out = await geo.save_geoip_updates(
        geo.UpdateSettingsRequest(
            account_id="1234567890", license_key="very-private-key", interval_hours=6
        ),
        current_user=user,
    )
    settings_file = env.tmp / "settings.enc"
    assert settings_file.stat().st_mode & 0o777 == 0o600
    assert b"very-private-key" not in settings_file.read_bytes()
    assert "very-private-key" not in str(out)
    assert out["data"]["account_id"] == "1234567890"
    assert out["data"]["enabled"] is True
    status = await geo.get_geoip_updates(current_user=user)
    assert status["data"]["account_id"] == "1234567890"
    assert "license_key" not in status["data"]
    assert "very-private-key" not in str(status)
    await geo.save_geoip_updates(
        geo.UpdateSettingsRequest(interval_hours=24), current_user=user
    )
    assert updates.load_settings().interval_hours == 24
    assert updates.load_settings().license_key == "very-private-key"
    env.db_path.parent.mkdir()
    env.db_path.write_bytes(MMDB_BYTES)
    removed = await geo.delete_geoip_updates(current_user=user)
    assert removed["data"]["account_id"] is None
    assert removed["data"]["enabled"] is False
    assert not settings_file.exists()
    assert env.db_path.read_bytes() == MMDB_BYTES


async def test_scheduled_download_checks_header_preserves_db_and_honors_retry(
    env, monkeypatch
):
    from api.core.config import get_config

    monkeypatch.setattr(get_config().security, "ENCRYPT_REDIS_DATA", True)
    now = 1_800_000_000
    monkeypatch.setattr(updates.time, "time", lambda: now)
    updates.save_settings(updates.UpdateSettings("1234", "key", 6))
    env.db_path.parent.mkdir()
    env.db_path.write_bytes(b"previous")
    os.utime(env.db_path, (now, now))
    FakeSession.head_response = FakeResp(
        200, [], {"Last-Modified": formatdate(now, usegmt=True)}
    )
    await updates.run_due_update()
    assert not FakeSession.urls
    assert updates.load_settings().result == "current"

    now += 6 * 3600
    FakeSession.head_response = FakeResp(429, [], {"Retry-After": "43200"})
    await updates.run_due_update()
    assert updates.load_settings().next_check == now + 43200
    assert env.db_path.read_bytes() == b"previous"

    now += 43200
    FakeSession.head_response = FakeResp(
        200, [], {"Last-Modified": formatdate(now, usegmt=True)}
    )
    FakeSession.response = FakeResp(200, [_tar_gz({env.db_path.name: MMDB_BYTES})])
    await updates.run_due_update()
    assert len(FakeSession.urls) == 1
    assert env.db_path.read_bytes() == MMDB_BYTES
    assert env.svc.reinit == 1
    await updates.run_due_update()
    assert len(FakeSession.urls) == 1


async def test_geoip_save_fails_closed_if_encryption_is_off(env, monkeypatch):
    from api.core.config import get_config

    monkeypatch.setattr(get_config().security, "ENCRYPT_REDIS_DATA", False)
    with pytest.raises(HTTPException) as exc:
        await geo.save_geoip_updates(
            geo.UpdateSettingsRequest(
                account_id="1234", license_key="private-key-to-keep"
            ),
            current_user=admin_user(),
        )
    assert exc.value.status_code == 500
    assert "private-key-to-keep" not in str(exc.value)
    assert not (env.tmp / "settings.enc").exists()


async def test_newer_corrupt_download_keeps_existing_database(env, monkeypatch):
    def reject(_):
        raise updates.DownloadError()

    monkeypatch.setattr(updates, "_validate_database", reject)
    env.db_path.parent.mkdir()
    env.db_path.write_bytes(b"previous")
    FakeSession.response = FakeResp(200, [_tar_gz({env.db_path.name: b"bad"})])
    with pytest.raises(HTTPException) as exc:
        await geo.download_geoip(
            geo.DownloadRequest(account_id="1234", license_key="private-key"),
            current_user=admin_user(),
        )
    assert exc.value.status_code == 502
    assert env.db_path.read_bytes() == b"previous"
    assert list(env.db_path.parent.iterdir()) == [env.db_path]
