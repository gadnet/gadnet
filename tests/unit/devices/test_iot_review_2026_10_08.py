from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

from api.devices.device_fingerprint import compute_dhcp_fingerprint
from api.devices.identity import build_identity, suggested_zone_for_device_type
from api.devices.iot_database import iot_database
from api.devices.manager import (
    DeviceInfo,
    DeviceManager,
    hostname_device_type,
    hostname_matches_keywords,
)
from api.network.zones import models as zone_models

MAC = "aa:bb:cc:dd:ee:01"
IP = "192.0.2.10"


class TestHostnameRules:
    @pytest.mark.parametrize(
        ("hostname", "expected"),
        [
            ("apple-tv", "media"),
            ("github-runner", None),
            ("nintendo-switch", None),
            ("camden-desk", None),
            ("front-cam", "camera"),
            ("living-room-ap", "router"),
            ("michals-macbook-pro", "laptop"),
            ("office-pc", "desktop"),
            ("hue-bulb", "iot"),
        ],
    )
    def test_short_keywords_need_a_whole_token(self, hostname, expected):
        assert hostname_device_type(hostname) == expected

    def test_long_keywords_still_match_inside_a_word(self):
        assert hostname_matches_keywords("MichalsiPhone", ["iphone"])
        assert hostname_matches_keywords("HPLaserJet400", ["laserjet"])

    def test_printer_hostname_no_longer_matches_a_substring_brand(self):
        from api.network.infrastructure.dhcp_events import _hostname_is_printer

        assert _hostname_is_printer("Brother-HL-L2350")
        assert not _hostname_is_printer("unknown")


class TestAmbiguousOui:
    def test_multi_category_oui_cannot_classify_alone(self):
        matches = iot_database._match_mac_oui("18:C2:3C:00:00:01")
        assert len({m.device.category for m in matches}) > 1, "precondition"
        assert all(m.confidence <= 0.6 for m in matches)

    @pytest.mark.asyncio
    async def test_personal_hostname_beats_a_bare_oui_match(self):
        mgr = DeviceManager()
        with patch("api.devices.manager.db.get", AsyncMock(return_value=None)):
            device_type, _brand, _nic = await mgr._classify_device(
                "michals-macbook-pro", "d0:03:4b:11:22:33"
            )
        assert device_type == "laptop"


@pytest.mark.asyncio
class TestManualDeviceTypeLock:
    async def _store(self, stored, device):
        writes: list[dict] = []
        with patch("api.devices.manager.db") as mock_db:
            mock_db.get = AsyncMock(
                side_effect=lambda key: (
                    dict(stored) if key == f"device_info:{MAC}" else None
                )
            )
            mock_db.set = AsyncMock(side_effect=lambda key, value: writes.append(value))
            mock_db.sadd = AsyncMock(return_value=1)
            mock_db.zadd = AsyncMock(return_value=1)
            await DeviceManager()._store_device_info(device)
        assert len(writes) == 1
        return writes[0]

    def _tick(self, device_type):
        return DeviceInfo(
            mac_address=MAC,
            ip_address=IP,
            hostname="esp-1234",
            device_type=device_type,
            connection_type="wifi",
        )

    async def test_discovery_keeps_an_admin_chosen_type(self):
        stored = {
            "mac_address": MAC,
            "device_type": "camera",
            "device_type_manual": True,
        }
        written = await self._store(stored, self._tick("iot"))
        assert written["device_type"] == "camera"

    async def test_discovery_still_updates_an_unlocked_type(self):
        stored = {"mac_address": MAC, "device_type": "camera"}
        written = await self._store(stored, self._tick("iot"))
        assert written["device_type"] == "iot"


class TestDhcpIdentityHash:
    def test_factory_default_names_give_no_identity(self):
        for name in ("iPhone", "iPad", "MacBook-Pro", "Galaxy-S23", "Pixel-8"):
            assert (
                compute_dhcp_fingerprint(mac="02:00:00:00:00:01", hostname=name) is None
            )

    def test_vendor_class_alone_gives_no_identity(self):
        assert (
            compute_dhcp_fingerprint(
                mac="02:00:00:00:00:01", vendor_class="android-dhcp-13"
            )
            is None
        )

    def test_nic_vendor_does_not_change_the_hash(self):
        public = compute_dhcp_fingerprint(
            mac="d0:03:4b:11:22:33", hostname="Michals-iPhone", nic_vendor="Apple"
        )
        private = compute_dhcp_fingerprint(
            mac="02:00:00:00:00:01", hostname="Michals-iPhone", nic_vendor=None
        )
        assert public and public == private


class TestZoneSuggestion:
    @pytest.mark.parametrize(
        "device_type", ["iot", "media", "printer", "hub", "speaker"]
    )
    def test_iot_like_types_suggest_iot(self, device_type):
        assert suggested_zone_for_device_type(device_type) == "iot"

    @pytest.mark.parametrize(
        "device_type", ["mobile", "laptop", "camera", "unknown", None]
    )
    def test_other_types_have_no_opinion(self, device_type):
        assert suggested_zone_for_device_type(device_type) is None

    def test_identity_carries_the_suggestion(self):
        identity = build_identity(MAC, {"device_type": "printer"}, None)
        assert identity.suggested_zone == "iot"

    def test_a_camera_is_not_steered_into_iot(self):
        identity = build_identity(MAC, {"device_type": "camera"}, None)
        assert identity.suggested_zone is None


class TestClientIsolationZones:
    def test_default_keeps_intra_zone_traffic(self, monkeypatch):
        monkeypatch.setattr(zone_models, "_client_isolation_zones", frozenset)
        assert zone_models.zone_allows_intra_zone_traffic("iot")
        assert not zone_models.zone_allows_intra_zone_traffic("isolation")

    def test_listed_zone_is_cut_off(self, monkeypatch):
        monkeypatch.setattr(
            zone_models, "_client_isolation_zones", lambda: frozenset({"iot"})
        )
        assert not zone_models.zone_allows_intra_zone_traffic("iot")
        assert zone_models.zone_allows_intra_zone_traffic("trusted")
