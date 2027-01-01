from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

from api.devices.identity import (
    DEVICE_TYPE_ICONS,
    build_identity,
    format_fallback_name,
    hostname_is_missing,
    icon_for_device_type,
    resolve_identities,
    resolve_identity,
    resolve_identity_by_ip,
    resolve_identity_for_device_id,
)

MAC = "aa:bb:cc:dd:ee:01"
MAC2 = "aa:bb:cc:dd:ee:02"
IP = "192.0.2.10"


class TestBuildIdentityPrecedence:
    def test_custom_name_wins_over_everything(self):
        identity = build_identity(
            MAC,
            {"hostname": "real-host", "name": "map-name", "vendor": "Apple"},
            {"name": "  Kitchen iPad  ", "tags": ["family", 3]},
        )
        assert identity.name == "Kitchen iPad"
        assert identity.name_source == "custom"
        assert identity.tags == ["family"]

    def test_legacy_device_info_name_beats_hostname(self):
        identity = build_identity(
            MAC, {"hostname": "real-host", "name": "map-name"}, None
        )
        assert identity.name == "map-name"
        assert identity.name_source == "device_info_name"

    def test_hostname_used_when_meaningful(self):
        identity = build_identity(MAC, {"hostname": "Michals-iPhone"}, {})
        assert identity.name == "Michals-iPhone"
        assert identity.name_source == "hostname"

    @pytest.mark.parametrize(
        "hostname",
        ["unknown", "", "android-1a2b3c", "localhost", "dhcp-12", IP, "*"],
    )
    def test_generic_hostname_falls_through(self, hostname):
        identity = build_identity(
            MAC, {"hostname": hostname, "vendor": "Samsung", "ip_address": IP}, None
        )
        assert identity.name == "Samsung ee:01"
        assert identity.name_source == "vendor_fallback"

    def test_mdns_name_before_vendor_fallback(self):
        identity = build_identity(
            MAC,
            {"hostname": "unknown", "mdns_name": "Living-Room-TV", "vendor": "LG"},
            None,
        )
        assert identity.name == "Living-Room-TV"
        assert identity.name_source == "mdns"

    def test_nic_vendor_backs_the_vendor_fallback(self):
        identity = build_identity(
            MAC, {"hostname": "unknown", "nic_vendor": "Intel"}, None
        )
        assert identity.name == "Intel ee:01"
        assert identity.name_source == "vendor_fallback"

    def test_mac_fallback_when_nothing_known(self):
        identity = build_identity(MAC, None, None)
        assert identity.name == "Device ee:01"
        assert identity.name_source == "mac_fallback"
        assert identity.icon == DEVICE_TYPE_ICONS["unknown"]

    def test_ip_pseudo_record_without_mac(self):
        identity = build_identity(None, {"hostname": "admin-laptop"}, None, ip=IP)
        assert identity.mac is None
        assert identity.ip == IP
        assert identity.name == "admin-laptop"

    def test_unnamed_when_no_mac_no_info(self):
        identity = build_identity(None, {}, None)
        assert identity.name == "(unnamed)"
        assert identity.name_source == "unnamed"

    def test_icon_and_os_propagate(self):
        identity = build_identity(
            MAC,
            {
                "hostname": "printer-1",
                "device_type": "printer",
                "os": "Printer firmware",
                "identity_source": "dhcp_vendor_class",
                "identity_confidence": 0.9,
            },
            None,
        )
        assert identity.icon == "printer"
        assert identity.os == "Printer firmware"
        assert identity.confidence == 0.9
        public = identity.to_public_dict()
        assert public["name"] == "printer-1"
        assert "mdns_name" not in public


class TestHelpers:
    def test_format_fallback_name(self):
        assert format_fallback_name("Apple", "aa:bb:cc:dd:ee:ff") == "Apple ee:ff"
        assert format_fallback_name(None, "aa:bb:cc:dd:ee:ff") == "Device ee:ff"
        assert format_fallback_name(None, None) == "(unnamed)"

    def test_hostname_is_missing_own_ip(self):
        assert hostname_is_missing(IP, IP)
        assert hostname_is_missing("2001:db8::1")
        assert not hostname_is_missing("desk-pc", IP)

    def test_icon_map_covers_manager_types(self):
        from api.devices.manager import _HOSTNAME_TYPE_PATTERNS

        for device_type in _HOSTNAME_TYPE_PATTERNS:
            assert (
                icon_for_device_type(device_type) != DEVICE_TYPE_ICONS["unknown"]
            ), device_type
        assert icon_for_device_type(None) == "help-circle"
        assert icon_for_device_type("Printer") == "printer"


@pytest.mark.asyncio
class TestResolvers:
    async def test_resolve_identities_issues_one_mget_with_2n_keys(self):
        calls: list[list[str]] = []

        async def fake_mget(keys):
            calls.append(list(keys))
            out = []
            for key in keys:
                if key == f"device_info:{MAC}":
                    out.append({"hostname": "unknown", "vendor": "Apple"})
                elif key == f"device:{MAC2}":
                    out.append({"name": "Printer upstairs"})
                else:
                    out.append(None)
            return out

        with patch("api.devices.identity.db") as mock_db:
            mock_db.mget = AsyncMock(side_effect=fake_mget)
            result = await resolve_identities(
                [MAC, "AA-BB-CC-DD-EE-02", MAC, "garbage"]
            )

        assert len(calls) == 1
        assert len(calls[0]) == 4
        assert result[MAC].name == "Apple ee:01"
        assert result[MAC2].name == "Printer upstairs"
        assert result[MAC2].name_source == "custom"

    async def test_resolve_identities_empty_and_invalid(self):
        with patch("api.devices.identity.db") as mock_db:
            mock_db.mget = AsyncMock(return_value=[])
            assert await resolve_identities([]) == {}
            assert await resolve_identities(["not-a-mac"]) == {}
            mock_db.mget.assert_not_called()

    async def test_resolve_identities_survives_mget_failure(self):
        with patch("api.devices.identity.db") as mock_db:
            mock_db.mget = AsyncMock(side_effect=RuntimeError("redis down"))
            result = await resolve_identities([MAC])
        assert result[MAC].name == "Device ee:01"

    async def test_resolve_identity_single(self):
        with patch("api.devices.identity.db") as mock_db:
            mock_db.mget = AsyncMock(return_value=[{"hostname": "nas"}, None])
            identity = await resolve_identity(MAC)
        assert identity is not None and identity.name == "nas"
        with patch("api.devices.identity.db") as mock_db:
            mock_db.mget = AsyncMock(return_value=[])
            assert await resolve_identity("bogus") is None

    async def test_resolve_by_ip_via_lease(self):
        async def fake_get(key):
            if key == f"dhcp_lease_by_ip:{IP}":
                return {"mac_address": MAC}
            return None

        with patch("api.devices.identity.db") as mock_db:
            mock_db.get = AsyncMock(side_effect=fake_get)
            mock_db.mget = AsyncMock(return_value=[{"hostname": "phone"}, None])
            identity = await resolve_identity_by_ip(IP)
        assert identity is not None
        assert identity.name == "phone"
        assert identity.ip == IP

    async def test_resolve_by_ip_pseudo_record_fallback(self):
        async def fake_get(key):
            if key == f"device_info:ip:{IP}":
                return {"hostname": "admin-laptop", "device_type": "laptop"}
            return None

        with patch("api.devices.identity.db") as mock_db:
            mock_db.get = AsyncMock(side_effect=fake_get)
            mock_db.mget = AsyncMock(return_value=[])
            identity = await resolve_identity_by_ip(IP)
        assert identity is not None
        assert identity.name == "admin-laptop"
        assert identity.icon == "laptop"
        assert identity.mac is None

    async def test_resolve_by_ip_unknown(self):
        with patch("api.devices.identity.db") as mock_db:
            mock_db.get = AsyncMock(return_value=None)
            assert await resolve_identity_by_ip(IP) is None
            assert await resolve_identity_by_ip("not-an-ip") is None

    async def test_resolve_for_device_id_dispatch(self):
        async def fake_get(key):
            if key == f"dhcp_lease_by_ip:{IP}":
                return {"mac_address": MAC}
            return None

        with patch("api.devices.identity.db") as mock_db:
            mock_db.get = AsyncMock(side_effect=fake_get)
            mock_db.mget = AsyncMock(return_value=[{"hostname": "phone"}, None])
            by_ip = await resolve_identity_for_device_id(f"ip:{IP}")
            by_mac = await resolve_identity_for_device_id(MAC)
        assert by_ip is not None and by_ip.name == "phone"
        assert by_mac is not None and by_mac.name == "phone"
        assert await resolve_identity_for_device_id("") is None
