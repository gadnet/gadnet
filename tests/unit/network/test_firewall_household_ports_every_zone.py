from __future__ import annotations

from types import SimpleNamespace

from api.network.firewall import FirewallManager


def _manager(zones: dict) -> FirewallManager:
    fm = FirewallManager()
    fm.zones = zones
    return fm


def test_custom_zone_bridges_are_included_and_wan_is_not():
    fm = _manager(
        {
            "trusted": SimpleNamespace(interface="br-trusted"),
            "guest": SimpleNamespace(interface="br-guest"),
            "kids": SimpleNamespace(interface="br-kids"),
            "odd": SimpleNamespace(interface="eth0"),
            "none": SimpleNamespace(interface=None),
            "bad": SimpleNamespace(interface="br-x;rm"),
        }
    )
    bridges = fm._zone_bridges("eth0")
    assert "br-kids" in bridges and "br-guest" in bridges and "br-trusted" in bridges
    assert "eth0" not in bridges
    assert "br-x;rm" not in bridges


def test_a_bridge_named_as_the_wan_is_skipped():
    fm = _manager({"wanlike": SimpleNamespace(interface="br-wan")})
    assert fm._zone_bridges("br-wan") == []
