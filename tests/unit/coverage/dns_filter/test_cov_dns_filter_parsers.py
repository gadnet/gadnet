import importlib
import json
from types import SimpleNamespace

import pytest

from api.network.dns_filter.models import ListFormat

pz = importlib.import_module("api.network.dns_filter.parsers")


def test_normalize_domain_edges(monkeypatch):
    assert pz.normalize_domain("b\u00fccher.example") == "xn--bcher-kva.example"
    assert pz.normalize_domain("*.zip") == "zip"
    assert pz.normalize_domain("zip") is None
    assert pz.normalize_domain("123") is None
    assert pz.normalize_domain("a" * 64 + ".example") is None
    assert pz.normalize_domain("192.168.1.1") is None
    assert pz.normalize_domain("bad_\u0000.example") is None
    monkeypatch.setattr(pz, "IDNA_AVAILABLE", False)
    assert pz.normalize_domain("b\u00fccher.example") is None


def test_homograph_allowed_switch(monkeypatch):
    mm = importlib.import_module("api.network.dns_filter.manager")
    monkeypatch.setattr(
        mm.dns_filter_manager,
        "_settings",
        SimpleNamespace(idn_homograph_action="ALLOW"),
    )
    assert pz._idn_homograph_allowed() is True
    assert pz.normalize_domain("p\u0430ypal.com") is not None
    monkeypatch.setattr(
        mm.dns_filter_manager,
        "_settings",
        SimpleNamespace(idn_homograph_action="block"),
    )
    assert pz.normalize_domain("p\u0430ypal.com") is None
    assert pz._find_mixed_script_label("plain.example") is None


def test_adblock_parsing():
    rules = [
        "! comment",
        "||ads.example^",
        "@@||ok.example^",
        "||track.example^$important",
        "||cos.example^$script",
        "||wild*.example^",
        "example.com##.banner",
        "/regex/",
        "|https://x.example/",
        "||zip^",
    ]
    content = "\n".join(rules)
    res = pz.parse_list_detailed(content, ListFormat.ADBLOCK)
    assert set(res.listed) == {"ads.example", "track.example", "zip"}
    assert res.exceptions == ["ok.example"]
    assert res.rejected >= 4
    assert pz.parse_adblock("||a.example^") == ["a.example"]


def test_txt_hosts_rpz_openphish():
    txt = "# c\na.example # inline\n||b.example^\n0.0.0.0 c.example\nnot a domain at all\n"
    assert set(pz.parse_txt(txt)) >= {"a.example", "b.example"}
    hosts = (
        "0.0.0.0 h1.example h2.example\n10.1.2.3 mapped.example\nplain.example\n# x\n"
    )
    assert set(pz.parse_hosts(hosts)) == {"h1.example", "h2.example", "plain.example"}
    rpz_lines = [
        "$TTL 300",
        "$ORIGIN rpz.local.",
        "@ IN SOA ns. host. (",
        "  1 3600 600 86400 300 )",
        "bad.example.rpz.local. 300 IN CNAME .",
        "*.bad.example.rpz.local. CNAME .",
        "ok.example CNAME rpz-passthru.",
        "x.example NS ns.example.",
        "y.example 300",
        "  continuation CNAME .",
    ]
    rpz = "\n".join(rpz_lines)
    res = pz.parse_list_detailed(rpz, ListFormat.RPZ)
    assert "bad.example" in res.listed and "ok.example" in res.exceptions
    assert pz.parse_rpz(rpz)
    feed = "https://phish.example/login\nnot a url\n# c\nhttp://[::1\n"
    assert pz.parse_openphish(feed) == ["phish.example"]


def test_json_shapes(monkeypatch):
    assert sorted(pz.parse_json('["a.example", 5, "b.example"]')) == [
        "a.example",
        "b.example",
    ]
    res = pz.parse_list_detailed(
        json.dumps({"blocklist": ["a.example"], "allowlist": ["c.example"]}),
        ListFormat.JSON,
    )
    assert res.listed == ["a.example"] and res.exceptions == ["c.example"]
    assert pz.parse_json('{"other": 1}') == []
    assert pz.parse_json('"just a string"') == []
    assert pz.parse_json("{broken") == []
    monkeypatch.setattr(pz, "MAX_JSON_SIZE", 3)
    assert pz.parse_json('["a.example"]') == []


def test_parse_list_dispatch_and_truncation(monkeypatch):
    res = pz.parse_list_detailed("a.example\nb.example\nc.example\n", ListFormat.TXT, 2)
    assert res.truncated is True and len(res.listed) == 2
    monkeypatch.setitem(pz._DETAILED_PARSERS, ListFormat.TXT, lambda c, m: 1 / 0)
    assert pz.parse_list("a.example", ListFormat.TXT) == []
    monkeypatch.delitem(pz._DETAILED_PARSERS, ListFormat.TXT)
    assert pz.parse_list("a.example", ListFormat.TXT) == []


def test_detect_format():
    assert pz.detect_format('["a.example"]') == ListFormat.JSON
    assert pz.detect_format("[Adblock Plus 2.0]\n||a.example^") == ListFormat.ADBLOCK
    assert pz.detect_format("# only comments\n") is None
    assert pz.detect_format("$TTL 300\nx CNAME .") == ListFormat.RPZ
    assert (
        pz.detect_format("||a.example^\n||b.example^\nc.example") == ListFormat.ADBLOCK
    )
    assert (
        pz.detect_format("0.0.0.0 a.example\n0.0.0.0 b.example\n") == ListFormat.HOSTS
    )
    assert pz.detect_format("a.example\nb.example\n") == ListFormat.TXT


def test_validators():
    assert pz.safe_rpz_value("*.Example.COM.") == "example.com"
    assert pz.safe_rpz_value("a b") is None
    assert pz.safe_rpz_value(None) is None
    assert pz._normalize_domain_or_raise("Example.com") == "example.com"
    with pytest.raises(ValueError):
        pz._normalize_domain_or_raise(5)
    with pytest.raises(ValueError):
        pz._normalize_domain_or_raise("not valid!")
    assert pz.normalize_domain_list(["a.example", "A.example", 7, "!!"]) == (
        ["a.example"],
        ["7", "!!"],
    )
    assert pz._normalize_domain_list_or_raise(None) is None
    with pytest.raises(ValueError):
        pz._normalize_domain_list_or_raise("a.example")
    with pytest.raises(ValueError, match="'!!'"):
        pz._normalize_domain_list_or_raise(["a.example", "!!"])
    assert pz._normalize_domain_list_or_raise(["b.example"]) == ["b.example"]
