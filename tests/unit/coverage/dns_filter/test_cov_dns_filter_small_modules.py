import importlib

import pytest
from _cov_dns_filter_helpers import fake_db  # noqa: F401
from pydantic import BaseModel

from api.core.config import SYSTEM_CONFIG

disc = importlib.import_module("api.network.dns_filter.encrypted_dns_discovery")
stats_mod = importlib.import_module("api.network.dns_filter.dns_stats")
storage = importlib.import_module("api.network.dns_filter._storage")
et = importlib.import_module("api.network.dns_filter.entry_types")


def test_discovery_wire_validation(tmp_path):
    assert disc._encode_adn_wire("a..b.") == b"\x01a\x01b\x00"
    assert disc._encode_adn_wire("b\u00fccher.example")[1:4] == b"xn-"
    with pytest.raises(ValueError, match="label too long"):
        disc._encode_adn_wire("x" * 64 + ".lan")
    with pytest.raises(ValueError, match="wire-format too long"):
        disc._encode_adn_wire(".".join(["a" * 60] * 5))
    with pytest.raises(ValueError, match="ALPN"):
        disc._encode_svcparam_alpn(["x" * 256])
    with pytest.raises(ValueError, match="must start"):
        disc.doh_path_template("dns-query")
    assert disc.doh_path_template("/q{?dns}") == "/q{?dns}"
    base = {"adn": "gadnet.lan", "ipv4_addrs": ["10.0.0.1"], "alpn": "h2", "port": 443}
    for bad, msg in (
        ({"port": 0}, "port"),
        ({"priority": 0}, "priority"),
        ({"ipv4_addrs": []}, "at least one"),
        ({"ipv4_addrs": ["10.0.0.1"] * 64}, "too many"),
    ):
        kw = {**base, "priority": 1, **bad}
        with pytest.raises(ValueError, match=msg):
            disc.build_dnr_instance_v4(**kw)
    zone = disc.ZoneDiscovery(zone_id="z", resolver_ip="10.0.0.1", doh=True, doq=True)
    with pytest.raises(ValueError, match="exceeds"):
        disc.build_dhcp_option_162_value(
            zone,
            adn=".".join(["a" * 60] * 4),
            doh_port=443,
            dohpath="/" + "q" * 200,
            doq_port=853,
        )
    path = tmp_path / "snippet.conf"
    assert disc.write_dnsmasq_encrypted_dns_snippet(path, "x") is True
    assert disc.write_dnsmasq_encrypted_dns_snippet(path, "x") is False
    path.unlink()
    path.mkdir()
    with pytest.raises(OSError):
        disc.write_dnsmasq_encrypted_dns_snippet(path, "y")


async def test_dns_stats_paths(fake_db, monkeypatch):  # noqa: F811
    agg = stats_mod.DNSStatsAggregator()
    agg.record_query("")
    agg.record_block("", 1)
    agg.record_block("x.example", 0)
    assert agg.is_empty()
    await agg.mirror_snapshot_to_redis()
    assert fake_db.store == {}
    snapshot = {"top_queried": [1, 2, 3], "queries": 9}
    fake_db.store[stats_mod._snapshot_key(24)] = snapshot
    out = await agg.get_stats(top_n=1, hours=24)
    assert out == {"top_queried": [1], "queries": 9}
    agg.record_query("a.example", "A")
    agg.record_block("a.example", 2, source="ads")
    await agg.mirror_snapshot_to_redis()
    assert fake_db.store[stats_mod._snapshot_key(24)]["blocked"] == 2

    async def _fail(*a, **k):
        raise RuntimeError("redis")

    monkeypatch.setattr(fake_db, "set", _fail)
    monkeypatch.setattr(fake_db, "get", _fail)
    await agg.mirror_snapshot_to_redis()
    assert await stats_mod.DNSStatsAggregator.read_snapshot_from_redis(24) is None


class _Item(BaseModel):
    name: str


async def test_scan_and_load_pages(fake_db, monkeypatch):  # noqa: F811
    fake_db.store.update(
        {"k:1": {"name": "b"}, "k:2": {"bad": 1}, "k:3": None, "k:4": {"name": "a"}}
    )
    pages = iter([(7, ["k:1", "k:2"]), (0, ["k:3", "k:4"])])

    async def _scan(cursor=0, match="*", count=100):
        return next(pages)

    monkeypatch.setattr(fake_db, "scan", _scan)
    items = await storage.scan_and_load(
        "k:*", _Item, filter_fn=lambda i: i.name != "z", sort_key=lambda i: i.name
    )
    assert [i.name for i in items] == ["a", "b"]
    pages2 = iter([(0, ["k:1"])])
    monkeypatch.setattr(fake_db, "scan", lambda **kw: _wrap(next(pages2)))
    assert await storage.scan_and_load("k:*", _Item, filter_fn=lambda i: False) == []


async def _wrap(value):
    return value


def test_entry_type_parsing(monkeypatch):
    monkeypatch.setitem(SYSTEM_CONFIG, "KEYWORD_RULES_MAX", "99999")
    assert et.keyword_rules_max() == 5000
    assert et._normalise_url_pattern("https://") is None
    assert et._normalise_url_pattern("http://" + "a" * 2050) is None
    ok, _ = et.normalise_entries("youtube_channel", [" | @handle1 | c:name "])
    assert ok and "@handle1" in ok[0]
    cases = {
        "https://youtu.be/dQw4w9WgXcQ": ("youtube_video", "dQw4w9WgXcQ"),
        "https://www.snapchat.com/add/bob": ("social_handle", "snapchat:bob"),
        "https://www.snapchat.com/@alice": ("social_handle", "snapchat:alice"),
        "https://www.reddit.com/user/spez": ("social_handle", "reddit:spez"),
        "https://www.facebook.com/profile.php?id=1234": (
            "social_handle",
            "facebook:1234",
        ),
        "https://www.facebook.com/people/Some-Name/100012/": (
            "social_handle",
            "facebook:100012",
        ),
        "https://www.instagram.com/stories/natgeo/": (
            "social_handle",
            "instagram:natgeo",
        ),
        "https://www.threads.net/@zuck": ("social_handle", "threads:zuck"),
    }
    for url, expected in cases.items():
        assert et.parse_entry_input(url) == expected, url
    assert et._from_url("https://youtu.be/") is None
    assert et._from_url("https://www.youtube.com/") is None
    assert et._from_url("http://[::1") is None
    assert et.parse_entry_input("   ") is None
    assert et._from_url("ftp://youtube.com/x") is None
    assert et._link_value("https://www.reddit.com/user/spez", "youtube_video") == (
        "https://www.reddit.com/user/spez"
    )


@pytest.mark.parametrize("ack", [True, False, None, 1, "OK"])
async def test_save_model_requires_confirmed_write(monkeypatch, ack):
    from types import SimpleNamespace
    from unittest.mock import AsyncMock

    setter = AsyncMock(return_value=ack)
    monkeypatch.setitem(
        storage.save_model.__globals__, "db", SimpleNamespace(set=setter)
    )
    if ack is True:
        await storage.save_model("test:confirmed-write", _Item(name="persist"))
    else:
        with pytest.raises(RuntimeError, match="not confirmed"):
            await storage.save_model("test:confirmed-write", _Item(name="persist"))
