from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest
from _cov_zones_helpers import make_zone
from pydantic import ValidationError

from api.network.zones import models, utils
from api.network.zones.models import ZoneType, ZoneUpdateRequest


class TestDefaults:
    def test_default_dns_servers_reads_router_ip(self):
        with patch("api.core.config._get_system_value", return_value="10.9.9.1"):
            assert models._get_default_dns_servers() == ["10.9.9.1"]

    def test_default_dns_servers_falls_back_on_error(self):
        with patch("api.core.config._get_system_value", side_effect=RuntimeError):
            assert models._get_default_dns_servers() == ["192.168.1.1"]

    def test_default_domain_and_fallback(self):
        with patch("api.core.config._get_system_value", return_value="x.lan"):
            assert models._get_default_domain() == "x.lan"
        with patch("api.core.config._get_system_value", side_effect=RuntimeError):
            assert models._get_default_domain() == "gadnet"

    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            (None, "isolation"),
            ("", "isolation"),
            (" Quarantine ", "isolation"),
            ("IoT", "iot"),
        ],
    )
    def test_canonical_zone_id(self, raw, expected):
        assert models.canonical_zone_id(raw) == expected

    def test_intra_zone_traffic(self):
        with patch("api.core.config._get_system_value", return_value="iot, guest"):
            assert models.zone_allows_intra_zone_traffic("isolated") is False
            assert models.zone_allows_intra_zone_traffic("iot") is False
            assert models.zone_allows_intra_zone_traffic("trusted") is True

    def test_client_isolation_zones_unreadable_config(self):
        with patch("api.core.config._get_system_value", side_effect=OSError):
            assert models._client_isolation_zones() == frozenset()
            assert models.zone_allows_intra_zone_traffic("iot") is True


class TestNetworkZone:
    def test_to_api_dict(self):
        zone = make_zone("trusted")
        data = zone.to_api_dict()
        assert data["zone_type"] == "trusted"
        assert data["status"] == "inactive"
        assert data["created_at"].startswith("2026-01-01")

    def test_firewall_config_trusted_vlan(self):
        cfg = make_zone("trusted").to_firewall_zone_config()
        assert cfg["interface"] == "br-trusted"
        assert cfg["allowed_protocols"] == ["tcp", "udp", "icmp"]
        assert cfg["default_action"] == "ACCEPT"
        assert cfg["flat_mode_ip_start"] is None

    def test_firewall_config_isolation_flat(self):
        zone = make_zone(
            "isolation",
            flat_mode_ip_start="192.168.1.2",
            flat_mode_ip_end="192.168.1.9",
        )
        cfg = zone.to_firewall_zone_config(
            flat_mode=True, router_subnet="192.168.1.0/24"
        )
        assert cfg["interface"] == "br-lan"
        assert cfg["subnet"] == "192.168.1.0/24"
        assert cfg["allowed_protocols"] == []
        assert cfg["default_action"] == "DROP"
        assert cfg["flat_mode_ip_end"] == "192.168.1.9"

    def test_firewall_config_guest(self):
        cfg = make_zone("guest").to_firewall_zone_config()
        assert cfg["allowed_protocols"] == ["tcp", "udp"]


class TestZoneUpdateRequest:
    def test_valid_full_request(self):
        req = ZoneUpdateRequest(
            zone_type=ZoneType.IOT,
            subnet="10.30.0.0/24",
            dhcp_range_start="10.30.0.100",
            dhcp_range_end="10.30.0.200",
            qos_priority=3,
            bandwidth_limit_mbps=100,
            dns_servers=["10.30.0.1"],
            inter_zone_access=["trusted", "guest"],
            subnet_v6="fd00:1::/64",
            gateway_v6="fd00:1::1",
            flat_mode_ip_start="10.30.0.2",
            flat_mode_ip_end="10.30.0.9",
        )
        assert req.inter_zone_access == {"trusted": True, "guest": True}
        assert req.dns_servers == ["10.30.0.1"]

    def test_dict_inter_zone_access(self):
        req = ZoneUpdateRequest(inter_zone_access={"trusted": False})
        assert req.inter_zone_access == {"trusted": False}

    @pytest.mark.parametrize(
        "kwargs",
        [
            {"subnet": "not-a-subnet"},
            {"subnet": "10.0.0.0/4"},
            {"subnet_v6": "fd00::/32"},
            {"subnet_v6": "garbage"},
            {"gateway_v6": "10.0.0.1"},
            {"dhcp_range_start": "nope", "dhcp_range_end": "10.0.0.5"},
            {"dhcp_range_start": "10.0.0.9"},
            {"dhcp_range_start": "10.0.0.9", "dhcp_range_end": "10.0.0.5"},
            {
                "subnet": "10.0.0.0/24",
                "dhcp_range_start": "10.0.1.2",
                "dhcp_range_end": "10.0.1.9",
            },
            {
                "subnet": "10.0.0.0/24",
                "dhcp_range_start": "10.0.0.1",
                "dhcp_range_end": "10.0.0.9",
            },
            {"qos_priority": 9},
            {"qos_priority": -1},
            {"bandwidth_limit_mbps": 0},
            {"bandwidth_limit_mbps": 20000},
            {"dns_servers": ["bad"]},
            {"dns_servers": ["fd00::1"]},
            {"inter_zone_access": ["bad zone"]},
            {"inter_zone_access": {"bad zone": True}},
        ],
    )
    def test_invalid_requests_rejected(self, kwargs):
        with pytest.raises(ValidationError):
            ZoneUpdateRequest(**kwargs)

    def test_validators_directly(self):
        assert ZoneUpdateRequest.validate_qos_priority(None) is None
        with pytest.raises(ValueError):
            ZoneUpdateRequest.validate_qos_priority("3")
        with pytest.raises(ValueError):
            ZoneUpdateRequest.validate_bandwidth_limit("3")
        with pytest.raises(ValueError):
            ZoneUpdateRequest.validate_dns_servers("1.1.1.1")
        with pytest.raises(ValueError):
            ZoneUpdateRequest.validate_inter_zone_access(["ok", 5])
        with pytest.raises(ValueError):
            ZoneUpdateRequest.validate_inter_zone_access("trusted")
        with pytest.raises(ValueError, match="boolean"):
            ZoneUpdateRequest.validate_inter_zone_access({"trusted": "yes"})

    @pytest.mark.parametrize(
        ("subnet", "start", "end", "fstart", "fend", "match"),
        [
            ("10.0.0.0/24", "10.0.0.9", "10.0.0.5", None, None, "must be <="),
            ("10.0.0.0/24", "10.0.1.2", "10.0.0.5", None, None, "outside subnet"),
            ("10.0.0.0/24", "10.0.0.2", "10.0.1.5", None, None, "end"),
            (None, "10.0.0.9", "10.0.0.5", None, None, "must be <="),
            (None, None, None, "10.0.0.9", "10.0.0.1", "Flat mode"),
        ],
    )
    def test_range_within_subnet_validator(
        self, subnet, start, end, fstart, fend, match
    ):
        req = ZoneUpdateRequest.model_construct(
            subnet=subnet,
            dhcp_range_start=start,
            dhcp_range_end=end,
            flat_mode_ip_start=fstart,
            flat_mode_ip_end=fend,
        )
        with pytest.raises(ValueError, match=match):
            req.validate_dhcp_range_within_subnet()


class TestUtils:
    def test_ip_in_range(self):
        assert utils.ip_in_range("10.0.0.5", "10.0.0.1", "10.0.0.9") is True
        assert utils.ip_in_range("10.0.0.10", "10.0.0.1", "10.0.0.9") is False
        assert utils.ip_in_range("bad", "10.0.0.1", "10.0.0.9") is False

    def test_ipv6_in_subnet(self):
        assert utils.ipv6_in_subnet("fd00::5", "fd00::/64") is True
        assert utils.ipv6_in_subnet("fd01::5", "fd00::/64") is False
        assert utils.ipv6_in_subnet("zz", "fd00::/64") is False

    def test_safe_unlink(self, tmp_path):
        target = tmp_path / "x.tmp"
        target.write_text("x")
        utils._safe_unlink(str(target))
        assert not target.exists()
        utils._safe_unlink(str(target))
        utils._safe_unlink(None)
        assert not target.exists()

    async def test_execute_validated_command(self):
        result = type("R", (), {"return_code": 0, "stdout": "out", "stderr": ""})()
        with patch.object(
            utils.CommandExecutor,
            "execute_validated_command",
            AsyncMock(return_value=result),
        ) as m:
            assert await utils._execute_validated_command(["ip", "a"]) == (0, "out", "")
        assert m.call_args.kwargs["command_type"] == "network"
