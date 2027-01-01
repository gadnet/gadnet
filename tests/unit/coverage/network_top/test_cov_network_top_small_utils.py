from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from _cov_network_top_helpers import fake_db  # noqa: F401

from api.infrastructure.http import client_ip as ci
from api.network import connection_geography as cg
from api.network import geoip_service as gs
from api.network import utilities as nu

RUN = "api.infrastructure.system.subprocess_manager.run_command_with_timeout"

ARP_TABLE = (
    b"IP address       HW type     Flags       HW address            Mask     Device\n"
    b"192.168.1.10     0x1         0x2         aa:bb:cc:dd:ee:10     *        br-lan\n"
    b"192.168.1.11     0x1         0x0         00:00:00:00:00:00     *        br-lan\n"
    b"192.168.1.12     0x1         0x2         zz:bad               *        br-lan\n"
)


def _request(host, headers=None):
    return SimpleNamespace(
        client=SimpleNamespace(host=host) if host else None, headers=headers or {}
    )


def test_trusted_proxies_include_router_and_env(monkeypatch):
    monkeypatch.setattr(ci, "_TRUSTED_PROXIES", None)
    cfg = SimpleNamespace(network=SimpleNamespace(ROUTER_IP="192.168.1.1"))
    monkeypatch.setenv("ZT_NET_TRUSTED_PROXIES", "9.9.9.9, not-an-ip ,")
    with patch("api.core.config.get_config", return_value=cfg):
        result = nu._get_trusted_proxies()
    assert result == {"127.0.0.1", "::1", "192.168.1.1", "9.9.9.9"}
    assert nu._get_trusted_proxies() is result


def test_trusted_proxies_config_error_falls_back(monkeypatch):
    monkeypatch.setattr(ci, "_TRUSTED_PROXIES", None)
    with patch("api.core.config.get_config", side_effect=RuntimeError("no cfg")):
        assert nu._get_trusted_proxies() == {"127.0.0.1", "::1"}
    assert ci._TRUSTED_PROXIES is None


def test_get_client_ip_paths(monkeypatch):
    monkeypatch.setattr(ci, "_TRUSTED_PROXIES", {"127.0.0.1", "::1"})
    assert nu.get_client_ip(_request(None)) == "unknown"
    assert (
        nu.get_client_ip(_request("10.0.0.5", {"x-forwarded-for": "8.8.8.8"}))
        == "10.0.0.5"
    )
    assert (
        nu.get_client_ip(
            _request("127.0.0.1", {"x-forwarded-for": "8.8.8.8, 127.0.0.1"})
        )
        == "8.8.8.8"
    )
    assert (
        nu.get_client_ip(
            _request("::1", {"x-forwarded-for": "garbage", "x-real-ip": " 1.1.1.1 "})
        )
        == "1.1.1.1"
    )
    assert nu.get_client_ip(_request("::1", {"x-real-ip": "bogus"})) == "::1"


async def test_get_mac_from_ip_invalid_ip():
    assert await nu.get_mac_from_ip("not-an-ip") is None


async def test_get_mac_from_ip_snapshot_hit(fake_db):
    fake_db.store["snapshot:arp"] = {
        "entries": {"192.168.1.10": {"mac": "AA-BB-CC-DD-EE-10"}}
    }
    mac = await nu.get_mac_from_ip("192.168.1.10")
    assert mac.lower() == "aa:bb:cc:dd:ee:10"


async def test_get_mac_from_ip_snapshot_only_miss(fake_db):
    fake_db.store["snapshot:arp"] = {"entries": {}}
    run = AsyncMock()
    with patch(RUN, run):
        assert await nu.get_mac_from_ip("192.168.1.10", allow_subprocess=False) is None
    run.assert_not_called()


async def test_get_mac_from_ip_proc_arp(fake_db):
    fake_db.fail.add("get")
    run = AsyncMock(return_value=(0, ARP_TABLE, b""))
    with patch(RUN, run):
        found = await nu.get_mac_from_ip("192.168.1.10")
        assert found.lower() == "aa:bb:cc:dd:ee:10"
        assert await nu.get_mac_from_ip("192.168.1.11") is None
        assert await nu.get_mac_from_ip("192.168.1.99") is None
    run.assert_called_with(["cat", "/proc/net/arp"], timeout=5.0)


async def test_get_mac_from_ip_read_failure_and_exception(fake_db):
    with patch(RUN, AsyncMock(return_value=(1, b"", b"denied"))):
        assert await nu.get_mac_from_ip("192.168.1.10") is None
    with patch(RUN, AsyncMock(side_effect=OSError("x"))):
        assert await nu.get_mac_from_ip("192.168.1.10") is None


async def test_get_mac_vendor():
    assert await nu.get_mac_vendor("b8:27:eb:00:11:22") == "Raspberry Pi Foundation"
    assert await nu.get_mac_vendor("12:34:56:78:9a:bc") is None
    assert await nu.get_mac_vendor("nope") is None


async def test_refresh_arp_entry():
    assert await nu.refresh_arp_entry("bad") is False
    run = AsyncMock(return_value=(0, b"", b""))
    with patch(RUN, run):
        assert await nu.refresh_arp_entry("192.168.1.5") is True
    run.assert_called_once_with(
        ["ping", "-c", "1", "-W", "1", "192.168.1.5"], timeout=3.0
    )
    with patch(RUN, AsyncMock(side_effect=OSError("x"))):
        assert await nu.refresh_arp_entry("192.168.1.5") is False


async def test_get_all_arp_entries():
    with patch(RUN, AsyncMock(return_value=(0, ARP_TABLE, b""))):
        entries = await nu.get_all_arp_entries()
    assert {k: v.lower() for k, v in entries.items()} == {
        "192.168.1.10": "aa:bb:cc:dd:ee:10"
    }
    with patch(RUN, AsyncMock(return_value=(2, b"", b""))):
        assert await nu.get_all_arp_entries() == {}
    with patch(RUN, AsyncMock(side_effect=RuntimeError("x"))):
        assert await nu.get_all_arp_entries() == {}


class _NotFound(Exception):
    pass


def _fake_geoip2(reader):
    database = SimpleNamespace(Reader=MagicMock(return_value=reader))
    errors = SimpleNamespace(AddressNotFoundError=_NotFound)
    return SimpleNamespace(database=database, errors=errors)


async def test_geoip_initialize_missing_db(tmp_path, monkeypatch):
    monkeypatch.setattr(gs, "GEOIP_DB_PATH", tmp_path / "missing.mmdb")
    svc = gs.GeoIPService()
    await svc.initialize()
    assert svc.available is False
    assert svc.lookup_country("8.8.8.8") is None
    assert svc.get_status() == {
        "available": False,
        "db_exists": False,
        "db_size_bytes": None,
        "db_modified_at": None,
    }


async def test_geoip_initialize_without_package(tmp_path, monkeypatch):
    db_file = tmp_path / "c.mmdb"
    db_file.write_bytes(b"12345")
    monkeypatch.setattr(gs, "GEOIP_DB_PATH", db_file)
    monkeypatch.setattr(gs, "geoip2", None)
    svc = gs.GeoIPService()
    await svc.initialize()
    assert svc.available is False
    assert svc.get_status()["db_size_bytes"] == 5


async def test_geoip_lookup_flow(tmp_path, monkeypatch):
    db_file = tmp_path / "c.mmdb"
    db_file.write_bytes(b"x")
    monkeypatch.setattr(gs, "GEOIP_DB_PATH", db_file)
    reader = MagicMock()
    monkeypatch.setattr(gs, "geoip2", _fake_geoip2(reader))
    svc = gs.GeoIPService()
    await svc.initialize()
    assert svc.available is True

    reader.country.return_value = SimpleNamespace(
        country=SimpleNamespace(iso_code="DE", name="Germany"),
        registered_country=SimpleNamespace(iso_code="US", name="United States"),
    )
    assert svc.lookup_country("8.8.8.8") == {
        "country_code": "DE",
        "country_name": "Germany",
    }
    assert svc.lookup_country("8.8.8.8", include_registered=True) == {
        "country_code": "DE",
        "country_name": "Germany",
    }
    reader.country.return_value = SimpleNamespace(
        country=SimpleNamespace(iso_code="PL", name=None)
    )
    assert svc.lookup_country("8.8.4.4")["country_name"] == "PL"
    reader.country.return_value = SimpleNamespace(
        country=SimpleNamespace(iso_code=None),
        registered_country=SimpleNamespace(iso_code="US", name="United States"),
    )
    assert svc.lookup_country("8.8.4.4") is None
    assert svc.lookup_country("8.8.4.4", include_registered=True) == {
        "country_code": "US",
        "country_name": "United States",
        "country_source": "registered",
    }
    assert svc.lookup_country("192.168.1.1") is None
    assert svc.lookup_country("garbage") is None
    reader.country.side_effect = _NotFound()
    assert svc.lookup_country("1.1.1.1") is None
    reader.country.side_effect = RuntimeError("corrupt")
    assert svc.lookup_country("1.1.1.1") is None

    reader.close.side_effect = RuntimeError("close fail")
    svc.close()
    assert svc.available is False
    assert svc._reader is None


async def test_geoip_initialize_reader_error_and_reinitialize(tmp_path, monkeypatch):
    db_file = tmp_path / "c.mmdb"
    db_file.write_bytes(b"x")
    monkeypatch.setattr(gs, "GEOIP_DB_PATH", db_file)
    fake = _fake_geoip2(MagicMock())
    fake.database.Reader.side_effect = OSError("bad file")
    monkeypatch.setattr(gs, "geoip2", fake)
    svc = gs.GeoIPService()
    await svc.reinitialize()
    assert svc.available is False
    fake.database.Reader.side_effect = None
    await svc.reinitialize()
    assert svc.available is True


def _obs(ip, hits, name, ts):
    return SimpleNamespace(
        destination_ip=ip, hit_count=hits, server_name=name, last_seen=ts
    )


def test_build_geography_aggregates_and_sorts():
    t1 = datetime(2026, 1, 1, tzinfo=UTC)
    t2 = datetime(2026, 2, 1, tzinfo=UTC)
    geo = MagicMock()
    geo.available = True
    geo.lookup_country.side_effect = lambda ip: (
        {"country_code": "US", "country_name": "United States"}
        if ip.startswith("8.")
        else None
    )
    observed = [
        _obs("8.8.8.8", 3, "dns.google", t1),
        _obs("8.8.4.4", 4, None, t2),
        _obs("192.168.1.2", 1, "local", t1),
    ]
    result = cg._build_geography(observed, geo)
    assert result["total_connections"] == 8
    assert result["total_countries"] == 2
    first = result["countries"][0]
    assert first["country_code"] == "US"
    assert first["connection_count"] == 7
    assert first["top_ips"] == ["8.8.4.4", "8.8.8.8"]
    assert first["top_domains"] == ["dns.google"]
    assert first["last_seen"] == t2.isoformat()
    assert result["countries"][1]["country_code"] == "XX"
    assert result["geoip_available"] is True


async def test_aggregator_caches_and_reads_cache(fake_db):
    agg = cg.ConnectionGeographyAggregator()
    manager = SimpleNamespace(list_observed=AsyncMock(return_value=[]))
    with patch("api.network.tls_fingerprint.manager.tls_fingerprint_manager", manager):
        result = await agg.get_cached()
    assert result["countries"] == []
    assert fake_db.store[cg.CACHE_KEY] == result
    assert fake_db.ttls[cg.CACHE_KEY] == cg.CACHE_TTL_SECONDS
    manager.list_observed.assert_awaited_once_with(limit=1000)
    assert await agg.get_cached() == result
    assert manager.list_observed.await_count == 1


async def test_aggregator_survives_cache_errors(fake_db):
    fake_db.fail.update({"get", "set"})
    agg = cg.ConnectionGeographyAggregator()
    manager = SimpleNamespace(list_observed=AsyncMock(return_value=[]))
    with patch("api.network.tls_fingerprint.manager.tls_fingerprint_manager", manager):
        result = await agg.get_cached()
    assert result["total_countries"] == 0
    assert cg.CACHE_KEY not in fake_db.store
