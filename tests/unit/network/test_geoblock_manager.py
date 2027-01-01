from __future__ import annotations

import ipaddress
from types import SimpleNamespace

import pytest

from api.network.geoblock_manager import (
    GeoBlockManager,
    _ipset_name,
    _is_blockable_public_network,
    _normalize_countries,
)
from api.network.netfilter import nft

LOCATIONS = """geoname_id,locale_code,continent_code,continent_name,country_iso_code,country_name
100,en,EU,Europe,RU,Russia
200,en,NA,North America,US,United States
300,en,AS,Asia,KP,North Korea
"""

BLOCKS_V4 = """network,geoname_id,registered_country_geoname_id,represented_country_geoname_id,is_anonymous_proxy,is_satellite_provider
5.5.0.0/16,100,100,,0,0
8.8.8.0/24,200,200,,0,0
1.2.3.0/24,,100,,0,0
bogus-row,100,100,,0,0
"""

BLOCKS_V6 = """network,geoname_id,registered_country_geoname_id,represented_country_geoname_id,is_anonymous_proxy,is_satellite_provider
2a00:1450::/32,100,100,,0,0
2001:4860::/32,200,200,,0,0
"""


def _write_csvs(tmp_path):
    loc = tmp_path / "loc.csv"
    v4 = tmp_path / "v4.csv"
    v6 = tmp_path / "v6.csv"
    loc.write_text(LOCATIONS, encoding="utf-8")
    v4.write_text(BLOCKS_V4, encoding="utf-8")
    v6.write_text(BLOCKS_V6, encoding="utf-8")
    return loc, v4, v6


def _cfg(tmp_path, **over):
    loc, v4, v6 = _write_csvs(tmp_path)
    base = {
        "GEOBLOCK_ENABLED": True,
        "GEOBLOCK_COUNTRIES": "RU",
        "GEOBLOCK_DIRECTION": "both",
        "GEOBLOCK_CHAIN": "GADNET_GEOBLOCK",
        "GEOBLOCK_BLOCKS_V4_CSV_PATH": str(v4),
        "GEOBLOCK_BLOCKS_V6_CSV_PATH": str(v6),
        "GEOBLOCK_LOCATIONS_CSV_PATH": str(loc),
    }
    base.update(over)
    return SimpleNamespace(**base)


def _mgr(cfg):
    m = GeoBlockManager()
    m._cfg = lambda: cfg  # type: ignore[method-assign]
    return m


def test_normalize_countries_dedup_and_filter():
    assert _normalize_countries("ru, US ,ru,,xx1,DE") == ["RU", "US", "DE"]


def test_ipset_name():
    assert _ipset_name("ru", False) == "G_GEO_RU_V4"
    assert _ipset_name("RU", True) == "G_GEO_RU_V6"


def test_blockable_network_rejects_dangerous_ranges():
    def net(c):
        return ipaddress.ip_network(c, strict=False)

    assert _is_blockable_public_network(net("5.5.0.0/16")) is True
    assert _is_blockable_public_network(net("1.2.3.0/24")) is True
    assert _is_blockable_public_network(net("2a00:1450::/32")) is True
    assert _is_blockable_public_network(net("0.0.0.0/0")) is False
    assert _is_blockable_public_network(net("::/0")) is False
    assert _is_blockable_public_network(net("1.0.0.0/4")) is False
    assert _is_blockable_public_network(net("2000::/8")) is False
    for cidr in (
        "10.0.0.0/8",
        "192.168.0.0/16",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "224.0.0.0/4",
        "100.64.0.0/10",
        "fc00::/7",
        "fe80::/10",
    ):
        assert _is_blockable_public_network(net(cidr)) is False, cidr


def test_policy_drops_poisoned_rows(tmp_path):
    poisoned = (
        "network,geoname_id,registered_country_geoname_id,represented_country_geoname_id,is_anonymous_proxy,is_satellite_provider\n"
        "0.0.0.0/0,100,100,,0,0\n"
        "10.0.0.0/8,100,100,,0,0\n"
        "77.55.0.0/16,100,100,,0,0\n"
    )
    cfg = _cfg(tmp_path)
    from pathlib import Path

    Path(cfg.GEOBLOCK_BLOCKS_V4_CSV_PATH).write_text(poisoned, encoding="utf-8")
    m = _mgr(cfg)
    got = m._policy(["RU"])[0][1]
    assert got == ["77.55.0.0/16"]


def test_policy_v4_filters_by_iso_and_family(tmp_path):
    m = _mgr(_cfg(tmp_path))
    ru_v4 = m._policy(["RU"])[0][1]
    assert "5.5.0.0/16" in ru_v4
    assert "1.2.3.0/24" in ru_v4
    assert "8.8.8.0/24" not in ru_v4
    assert all("/" in c for c in ru_v4)


def test_policy_v6(tmp_path):
    m = _mgr(_cfg(tmp_path))
    ru_v6 = m._policy(["RU"])[0][2]
    assert ru_v6 == ["2a00:1450::/32"]


def test_csvs_available_true_and_false(tmp_path):
    assert _mgr(_cfg(tmp_path)).csvs_available() is True
    missing = _cfg(tmp_path)
    missing.GEOBLOCK_LOCATIONS_CSV_PATH = str(tmp_path / "nope.csv")
    assert _mgr(missing).csvs_available() is False


@pytest.mark.asyncio
async def test_apply_stage1_is_noop(tmp_path):
    m = _mgr(_cfg(tmp_path))
    with nft.capture() as rec:
        res = await m.apply_geoblock(admin_configured=False)

    assert res["applied"] is False
    assert res["reason"] == "stage1"
    assert rec.scripts == []


@pytest.mark.asyncio
async def test_apply_disabled_tears_down(tmp_path):
    m = _mgr(_cfg(tmp_path, GEOBLOCK_ENABLED=False))
    with nft.capture() as rec:
        res = await m.apply_geoblock(admin_configured=True)

    assert res["applied"] is False
    assert res["reason"] == "disabled_or_empty"
    assert "add set" not in rec.text and "add rule" not in rec.text
    assert "flush chain inet gadnet GADNET_GEOBLOCK" in rec.text


@pytest.mark.asyncio
async def test_apply_csv_missing_is_inert(tmp_path):
    cfg = _cfg(tmp_path)
    cfg.GEOBLOCK_LOCATIONS_CSV_PATH = str(tmp_path / "nope.csv")
    cfg.GEOBLOCK_BLOCKS_V4_CSV_PATH = str(tmp_path / "nope4.csv")
    cfg.GEOBLOCK_BLOCKS_V6_CSV_PATH = str(tmp_path / "nope6.csv")
    m = _mgr(cfg)

    with nft.capture() as rec:
        res = await m.apply_geoblock(admin_configured=True)

    assert res["applied"] is False
    assert res["reason"] == "csv_missing"
    assert rec.scripts == []
