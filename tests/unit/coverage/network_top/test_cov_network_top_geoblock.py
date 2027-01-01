from __future__ import annotations

import ipaddress
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.network import geoblock_manager as gb
from api.network.netfilter import nft as nftmod

LOCATIONS = "geoname_id,country_iso_code\n100,RU\n200,DE\n300,\n"
BLOCKS_V4 = (
    "network,geoname_id,registered_country_geoname_id\n"
    "5.8.0.0/16,100,\n"
    "31.0.0.0/16,,100\n"
    "10.0.0.0/8,100,\n"
    "0.0.0.0/0,100,\n"
    "2.0.0.0/4,100,\n"
    "garbage,100,\n"
    ",100,\n"
    "2a00::/32,100,\n"
    "8.8.8.0/24,200,\n"
)
BLOCKS_V6 = "network,geoname_id,registered_country_geoname_id\n2a01::/32,100,\n"


@pytest.fixture
def csvs(tmp_path):
    (tmp_path / "loc.csv").write_text(LOCATIONS)
    (tmp_path / "v4.csv").write_text(BLOCKS_V4)
    (tmp_path / "v6.csv").write_text(BLOCKS_V6)
    return tmp_path


@pytest.fixture
def mgr(csvs, monkeypatch):
    m = gb.GeoBlockManager()
    cfg = SimpleNamespace(
        GEOBLOCK_LOCATIONS_CSV_PATH=str(csvs / "loc.csv"),
        GEOBLOCK_BLOCKS_V4_CSV_PATH=str(csvs / "v4.csv"),
        GEOBLOCK_BLOCKS_V6_CSV_PATH=str(csvs / "v6.csv"),
        GEOBLOCK_CHAIN="GADNET_GEOBLOCK",
        GEOBLOCK_DIRECTION="both",
        GEOBLOCK_COUNTRIES="ru, de,xx1,RU",
        GEOBLOCK_ENABLED=True,
    )
    monkeypatch.setattr(m, "_cfg", lambda: cfg)
    return m, cfg


class TestPureHelpers:
    def test_blockable(self):
        net = ipaddress.ip_network
        assert gb._is_blockable_public_network(net("5.8.0.0/16")) is True
        assert gb._is_blockable_public_network(net("0.0.0.0/0")) is False
        assert gb._is_blockable_public_network(net("0.0.0.0/4")) is False
        assert gb._is_blockable_public_network(net("2a00::/8", strict=False)) is False
        assert gb._is_blockable_public_network(net("192.168.0.0/16")) is False

    def test_names(self):
        assert gb._ipset_name("ru", True) == "G_GEO_RU_V6"
        assert gb._normalize_countries("ru, de,xx1,RU,1a") == ["RU", "DE"]


class TestCsv:
    def test_policy(self, mgr):
        m, _ = mgr
        assert m._policy(["RU"]) == [
            ("RU", ["5.8.0.0/16", "31.0.0.0/16"], ["2a01::/32"])
        ]
        assert m.csvs_available() is True

    def test_an_unknown_country_aborts_the_whole_policy(self, mgr):
        m, _ = mgr
        with pytest.raises(ValueError, match="FR is missing"):
            m._policy(["RU", "FR"])

    def test_missing_files(self, mgr, csvs):
        m, cfg = mgr
        cfg.GEOBLOCK_BLOCKS_V4_CSV_PATH = str(csvs / "nope.csv")
        assert m._policy(["RU"]) == [("RU", [], ["2a01::/32"])]
        cfg.GEOBLOCK_LOCATIONS_CSV_PATH = str(csvs / "nope.csv")
        m.invalidate_cache()
        with pytest.raises(ValueError, match="locations"):
            m._policy(["RU"])
        assert m.csvs_available() is False

    def test_unreadable_files_abort_the_policy(self, mgr, csvs):
        m, cfg = mgr
        cfg.GEOBLOCK_BLOCKS_V4_CSV_PATH = str(csvs)
        with pytest.raises(OSError):
            m._policy(["RU"])
        cfg.GEOBLOCK_LOCATIONS_CSV_PATH = str(csvs)
        m.invalidate_cache()
        with pytest.raises(ValueError, match="locations"):
            m._policy(["RU"])


class TestGates:

    async def test_gates(self, mgr, csvs):
        m, cfg = mgr
        with nftmod.capture() as rec:
            stage1 = await m.apply_geoblock(admin_configured=False)
            assert stage1["reason"] == "stage1" and rec.scripts == []
            cfg.GEOBLOCK_ENABLED = False
            assert (await m.apply_geoblock())["reason"] == "disabled_or_empty"
            cfg.GEOBLOCK_ENABLED = True
            cfg.GEOBLOCK_LOCATIONS_CSV_PATH = str(csvs / "missing.csv")
            assert (await m.apply_geoblock())["reason"] == "csv_missing"
        assert "add set" not in rec.text and "add rule" not in rec.text

    def test_country_over_the_prefix_cap_is_refused(self, mgr, monkeypatch):
        m, _ = mgr
        monkeypatch.setattr(gb, "_MAX_CIDRS_PER_COUNTRY", 1)
        with pytest.raises(ValueError, match="Too many prefixes"):
            m._policy(["RU"])


class TestNft:
    def test_rules(self):
        rules = gb.GeoBlockManager.geoblock_rules_nft(
            [("RU", True, False), ("DE", False, True)], "dst"
        )
        assert rules == [
            'ip daddr @G_GEO_RU_V4 counter drop comment "gadnet:geoblock:RU:dst"',
            'ip6 daddr @G_GEO_DE_V6 counter drop comment "gadnet:geoblock:DE:dst"',
        ]

    async def test_apply_and_remove(self, mgr, monkeypatch):
        m, _ = mgr

        replace_set = AsyncMock()
        replace_chain = AsyncMock()
        flush = AsyncMock()
        monkeypatch.setattr(nftmod, "replace_set", replace_set)
        monkeypatch.setattr(nftmod, "replace_chain", replace_chain)
        monkeypatch.setattr(nftmod, "flush_chain", flush)
        res = await m.apply_geoblock(["RU"])
        assert res["countries"] == ["RU"]
        assert not replace_set.called
        script = replace_chain.await_args.kwargs["before"].render()
        assert "G_GEO_RU_V4" in script and "G_GEO_RU_V6" in script
        rules = replace_chain.await_args.args[1]
        assert len(rules) == 4
        assert await m.remove_geoblock() is True
        flush.side_effect = RuntimeError("x")
        assert await m.remove_geoblock() is False
