import pytest
from pydantic import ValidationError

from api.admin.routes.geoip import GeoBlockConfigRequest
from api.network.geoblock_manager import GeoBlockManager, country_directions


def test_direction_overrides_reject_invalid_codes_and_flows():
    for overrides in ({"RU;reboot": "src"}, {"RU": "allow"}):
        with pytest.raises(ValidationError):
            GeoBlockConfigRequest(country_directions=overrides)


def test_saved_direction_overrides(monkeypatch):
    from api.core import config

    monkeypatch.setitem(
        config.SYSTEM_CONFIG,
        "GEOBLOCK_COUNTRY_DIRECTIONS",
        "RU:src,CN:dst,IR:none,BY:both,ZZ:bad,XX;:src",
    )
    assert country_directions() == {
        "RU": "src",
        "CN": "dst",
        "IR": "none",
        "BY": "both",
    }


def test_nft_rules_use_each_countrys_direction():
    rules = GeoBlockManager.geoblock_rules_nft(
        [("RU", True, True), ("CN", True, True), ("IR", True, True)],
        "both",
        {"RU": "src", "CN": "dst", "IR": "none"},
    )
    assert len(rules) == 4
    assert all(" saddr " in rule for rule in rules if "G_GEO_RU" in rule)
    assert all(" daddr " in rule for rule in rules if "G_GEO_CN" in rule)
    assert not any("G_GEO_IR" in rule for rule in rules)
