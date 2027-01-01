#!/usr/bin/env python3

from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from api.network.wireless import he_capability
from api.network.wireless.he_capability import (
    HeCapability,
    hostapd_binary_supports_he,
    normalize_ax_mode,
    parse_he_ap_bands,
)
from api.network.wireless.wifi_config import (
    WiFiConfig,
    WiFiConfigManager,
    WiFiSecurityMode,
)

IW_CYW43455 = """Wiphy phy0
\twiphy index: 0
\tmax # scan SSIDs: 10
\tmax scan IEs length: 2048 bytes
\tmax # sched scan SSIDs: 16
\tmax # match sets: 16
\tRetry short limit: 7
\tRetry long limit: 4
\tCoverage class: 0 (up to 0m)
\tDevice supports roaming.
\tDevice supports T-DLS.
\tSupported Ciphers:
\t\t* WEP40 (00-0f-ac:1)
\t\t* WEP104 (00-0f-ac:5)
\t\t* TKIP (00-0f-ac:2)
\t\t* CCMP-128 (00-0f-ac:4)
\t\t* CMAC (00-0f-ac:6)
\tAvailable Antennas: TX 0 RX 0
\tSupported interface modes:
\t\t * IBSS
\t\t * managed
\t\t * AP
\t\t * P2P-client
\t\t * P2P-GO
\t\t * P2P-device
\tBand 1:
\t\tCapabilities: 0x1062
\t\t\tHT20/HT40
\t\t\tStatic SM Power Save
\t\t\tRX HT20 SGI
\t\t\tRX HT40 SGI
\t\t\tNo RX STBC
\t\t\tMax AMSDU length: 3839 bytes
\t\t\tDSSS/CCK HT40
\t\tMaximum RX AMPDU length 65535 bytes (exponent: 0x003)
\t\tMinimum RX AMPDU time spacing: 16 usec (0x07)
\t\tHT TX/RX MCS rate indexes supported: 0-7
\t\tBitrates (non-HT):
\t\t\t* 1.0 Mbps
\t\t\t* 2.0 Mbps (short preamble supported)
\t\t\t* 54.0 Mbps
\t\tFrequencies:
\t\t\t* 2412.0 MHz [1] (20.0 dBm)
\t\t\t* 2437.0 MHz [6] (20.0 dBm)
\t\t\t* 2472.0 MHz [13] (20.0 dBm)
\t\t\t* 2484.0 MHz [14] (disabled)
\tBand 2:
\t\tCapabilities: 0x1062
\t\t\tHT20/HT40
\t\t\tStatic SM Power Save
\t\t\tRX HT20 SGI
\t\t\tRX HT40 SGI
\t\t\tNo RX STBC
\t\t\tMax AMSDU length: 3839 bytes
\t\t\tDSSS/CCK HT40
\t\tMaximum RX AMPDU length 65535 bytes (exponent: 0x003)
\t\tMinimum RX AMPDU time spacing: 16 usec (0x07)
\t\tHT TX/RX MCS rate indexes supported: 0-7
\t\tVHT Capabilities (0x00001020):
\t\t\tMax MPDU length: 3895
\t\t\tSupported Channel Width: neither 160 nor 80+80
\t\t\tshort GI (80 MHz)
\t\t\tSU Beamformee
\t\tVHT RX MCS set:
\t\t\t1 streams: MCS 0-9
\t\t\t2 streams: not supported
\t\tVHT RX highest supported: 0 Mbps
\t\tVHT TX MCS set:
\t\t\t1 streams: MCS 0-9
\t\tVHT TX highest supported: 0 Mbps
\t\tBitrates (non-HT):
\t\t\t* 6.0 Mbps
\t\t\t* 54.0 Mbps
\t\tFrequencies:
\t\t\t* 5170.0 MHz [34] (disabled)
\t\t\t* 5180.0 MHz [36] (20.0 dBm)
\t\t\t* 5240.0 MHz [48] (20.0 dBm)
\t\t\t* 5260.0 MHz [52] (20.0 dBm) (radar detection)
\tinterface combinations are not supported
\tSupported commands:
\t\t * new_interface
\t\t * set_interface
\t\t * start_ap
\tsoftware interface modes (can always be added):
\tDevice supports scan flush.
"""

_HE_BLOCK = """\t\tHE Iftypes: {iftypes}
\t\t\tHE MAC Capabilities (0x08011a000040):
\t\t\t\t+HTC HE Supported
\t\t\t\tTRS
\t\t\t\tBSR
\t\t\t\tOM Control
\t\t\t\tMaximum A-MPDU Length Exponent: 3
\t\t\tHE PHY Capabilities: (0x{phy}):
\t\t\t\tHE40/HE80/5GHz
\t\t\t\tLDPC Coding in Payload
\t\t\t\tNDP with 4x HE-LTF and 3.2us GI
\t\t\t\tSU Beamformee
\t\t\tHE RX MCS and NSS set <= 80 MHz
\t\t\t             1 streams: MCS 0-11
\t\t\t             2 streams: MCS 0-11
\t\t\tHE TX MCS and NSS set <= 80 MHz
\t\t\t             1 streams: MCS 0-11
\t\t\t             2 streams: MCS 0-11
"""


def _mt7921(ap_iftype: str = "AP", sixghz: bool = True) -> str:
    band1_he = _HE_BLOCK.format(iftypes="managed", phy="22200e120ec0b306")
    band2_he = _HE_BLOCK.format(iftypes="managed", phy="4c200e120ec0b306")
    if ap_iftype:
        band1_he += _HE_BLOCK.format(iftypes=ap_iftype, phy="02200e120ec0b300")
        band2_he += _HE_BLOCK.format(iftypes=ap_iftype, phy="0c200e120ec0b300")
    text = f"""Wiphy phy1
\twiphy index: 1
\tmax # scan SSIDs: 4
\tmax scan IEs length: 482 bytes
\tRTS threshold: off
\tSupported Ciphers:
\t\t* CCMP-128 (00-0f-ac:4)
\t\t* GCMP-256 (00-0f-ac:9)
\tAvailable Antennas: TX 0x3 RX 0x3
\tConfigured Antennas: TX 0x3 RX 0x3
\tSupported interface modes:
\t\t * managed
\t\t * AP
\t\t * AP/VLAN
\t\t * monitor
\tBand 1:
\t\tCapabilities: 0x9ff
\t\t\tRX LDPC
\t\t\tHT20/HT40
\t\t\tSM Power Save disabled
\t\t\tRX HT20 SGI
\t\t\tRX HT40 SGI
\t\t\tTX STBC
\t\t\tRX STBC 1-stream
\t\t\tMax AMSDU length: 7935 bytes
\t\tMaximum RX AMPDU length 65535 bytes (exponent: 0x003)
\t\tHT TX/RX MCS rate indexes supported: 0-15
{band1_he}\t\tBitrates (non-HT):
\t\t\t* 1.0 Mbps
\t\t\t* 54.0 Mbps
\t\tFrequencies:
\t\t\t* 2412.0 MHz [1] (20.0 dBm)
\t\t\t* 2437.0 MHz [6] (20.0 dBm)
\tBand 2:
\t\tCapabilities: 0x9ff
\t\t\tRX LDPC
\t\t\tHT20/HT40
\t\tVHT Capabilities (0x039071b0):
\t\t\tMax MPDU length: 3895
\t\t\tSupported Channel Width: neither 160 nor 80+80
\t\t\tRX LDPC
\t\t\tshort GI (80 MHz)
{band2_he}\t\tBitrates (non-HT):
\t\t\t* 6.0 Mbps
\t\tFrequencies:
\t\t\t* 5180.0 MHz [36] (23.0 dBm)
\t\t\t* 5240.0 MHz [48] (23.0 dBm)
"""
    if sixghz:
        text += (
            "\tBand 4:\n"
            + _HE_BLOCK.format(iftypes="managed", phy="4c200e120ec0b306")
            + (
                _HE_BLOCK.format(iftypes=ap_iftype, phy="0c200e120ec0b300")
                if ap_iftype
                else ""
            )
            + "\t\tFrequencies:\n"
            "\t\t\t* 5955.0 MHz [1] (disabled)\n"
            "\t\t\t* 6415.0 MHz [93] (disabled)\n"
        )
    text += """\tSupported commands:
\t\t * new_interface
\t\t * start_ap
\tDevice supports AP-side u-APSD.
"""
    return text


IW_MT7921 = _mt7921()


class TestParseHeApBands:
    def test_onboard_cyw43455_has_no_he(self):
        assert parse_he_ap_bands(IW_CYW43455) == frozenset()

    def test_mt7921_reports_he_ap_on_every_band(self):
        assert parse_he_ap_bands(IW_MT7921) == {"2.4GHz", "5GHz", "6GHz"}

    def test_station_only_he_is_not_an_ap_capability(self):
        assert parse_he_ap_bands(_mt7921(ap_iftype="")) == frozenset()

    def test_combined_iftype_list_counts(self):
        text = IW_MT7921.replace("HE Iftypes: AP", "HE Iftypes: managed, AP")
        assert "5GHz" in parse_he_ap_bands(text)

    def test_ap_vlan_is_not_ap(self):
        assert parse_he_ap_bands(_mt7921(ap_iftype="AP/VLAN")) == frozenset()

    def test_ap_iftype_without_phy_capabilities_does_not_count(self):
        text = _mt7921(ap_iftype="").replace(
            "\tBand 2:\n", "\tBand 2:\n\t\tHE Iftypes: AP\n", 1
        )
        assert parse_he_ap_bands(text) == frozenset()

    def test_band_number_fallback_without_frequency_list(self):
        text = (
            "Wiphy phy2\n\tBand 2:\n"
            + _HE_BLOCK.format(iftypes="AP", phy="0c")
            + "\tSupported commands:\n"
        )
        assert parse_he_ap_bands(text) == {"5GHz"}

    def test_space_indented_output_parses(self):
        assert parse_he_ap_bands(IW_MT7921.replace("\t", "    ")) == {
            "2.4GHz",
            "5GHz",
            "6GHz",
        }

    @pytest.mark.parametrize("text", ["", "garbage\n\n", "Band 1:\n"])
    def test_junk_is_no_he(self, text):
        assert parse_he_ap_bands(text) == frozenset()


class TestSmallHelpers:
    @pytest.mark.parametrize(
        ("raw", "mode"),
        [
            ("auto", "auto"),
            ("AUTO", "auto"),
            ("true", "auto"),
            ("", "auto"),
            (None, "auto"),
            ("false", "false"),
            ("off", "false"),
            ("0", "false"),
        ],
    )
    def test_normalize_ax_mode(self, raw, mode):
        assert normalize_ax_mode(raw) == mode

    def test_hostapd_binary_marker(self):
        assert hostapd_binary_supports_he(
            b"\x00ieee80211ax\x00he_oper_chwidth\x00he_oper_centr_freq_seg0_idx\x00"
        )
        assert not hostapd_binary_supports_he(b"\x00ieee80211ac\x00vht_capab\x00")

    def test_capability_needs_both_radio_and_hostapd(self):
        assert not HeCapability("wlan1", "phy1", frozenset({"5GHz"})).available
        assert HeCapability(
            "wlan1", "phy1", frozenset({"5GHz"}), hostapd_he=True
        ).bands_for_config() == {"5GHz"}


class TestDetect:
    @pytest.mark.asyncio
    async def test_detect_from_iw_output(self):
        he_capability._phy_cache.clear()
        with (
            patch.object(he_capability, "_read_phy_name", return_value="phy7"),
            patch.object(he_capability, "_scan_hostapd", return_value=True),
            patch(
                "api.infrastructure.system.subprocess_manager.run_command_with_timeout",
                new=AsyncMock(return_value=(0, IW_MT7921.encode(), b"")),
            ) as run,
        ):
            cap = await he_capability.detect_he_capability("wlan1")
        assert cap.available and cap.phy == "phy7" and cap.reason is None
        assert run.await_args.args[0] == ["/usr/sbin/iw", "phy", "phy7", "info"]

    @pytest.mark.asyncio
    async def test_onboard_radio_reports_a_reason(self):
        he_capability._phy_cache.clear()
        with (
            patch.object(he_capability, "_read_phy_name", return_value="phy0"),
            patch.object(he_capability, "_scan_hostapd", return_value=True),
            patch(
                "api.infrastructure.system.subprocess_manager.run_command_with_timeout",
                new=AsyncMock(return_value=(0, IW_CYW43455.encode(), b"")),
            ),
        ):
            cap = await he_capability.detect_he_capability("wlan0")
        assert not cap.available
        assert "does not advertise 802.11ax" in (cap.reason or "")

    @pytest.mark.asyncio
    async def test_hostapd_without_he_blocks_it(self):
        he_capability._phy_cache.clear()
        with (
            patch.object(he_capability, "_read_phy_name", return_value="phy8"),
            patch.object(he_capability, "_scan_hostapd", return_value=False),
            patch(
                "api.infrastructure.system.subprocess_manager.run_command_with_timeout",
                new=AsyncMock(return_value=(0, IW_MT7921.encode(), b"")),
            ),
        ):
            cap = await he_capability.detect_he_capability("wlan1")
        assert not cap.available and cap.bands_for_config() == frozenset()
        assert "hostapd" in (cap.reason or "")

    @pytest.mark.asyncio
    async def test_iw_failure_is_no_he(self):
        he_capability._phy_cache.clear()
        with (
            patch.object(he_capability, "_read_phy_name", return_value="phy9"),
            patch(
                "api.infrastructure.system.subprocess_manager.run_command_with_timeout",
                new=AsyncMock(side_effect=OSError("no iw")),
            ),
        ):
            cap = await he_capability.detect_he_capability("wlan1")
        assert not cap.available

    @pytest.mark.asyncio
    async def test_bad_interface_name_is_refused(self):
        cap = await he_capability.detect_he_capability("wlan0; reboot")
        assert not cap.available and cap.phy is None


HOSTAPD_211_HE_OPTIONS = {
    "ieee80211ax",
    "he_oper_chwidth",
    "he_oper_centr_freq_seg0_idx",
}


def _fake_config(ax_mode="auto"):
    return SimpleNamespace(
        security=SimpleNamespace(WIFI_WPA3_SAE_AP_ENABLED=False),
        network=SimpleNamespace(
            AP_ISOLATION=True,
            WIFI_DFS_AP_ENABLED=False,
            WIFI_80211AX_ENABLED=ax_mode,
        ),
    )


def _config(**overrides) -> WiFiConfig:
    base = {
        "ssid": "GadNet-Test",
        "password": "supersecret123",
        "interface": "wlan0",
        "channel": 6,
        "security_mode": WiFiSecurityMode.WPA2_WPA3,
        "country_code": "PL",
        "last_modified": datetime(2026, 9, 24, tzinfo=UTC),
        "modified_by": "tester",
    }
    base.update(overrides)
    return WiFiConfig(**base)


def _generate(config: WiFiConfig, he_bands=frozenset()) -> str:
    manager = WiFiConfigManager()
    with patch(
        "api.network.wireless.wifi_config.get_config", return_value=_fake_config()
    ):
        return manager._generate_hostapd_config(config, he_bands=frozenset(he_bands))


def _lines(text: str) -> list[str]:
    return [ln for ln in text.splitlines() if not ln.startswith("# Generated:")]


def _directives(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            out[key] = value
    return out


class TestGeneration:
    @pytest.mark.parametrize(
        ("channel", "width"), [(6, "auto"), (36, "auto"), (36, "40"), (44, "20")]
    )
    def test_wifi5_config_is_unchanged_without_he(self, channel, width):
        cfg = _config(channel=channel, channel_width=width)
        manager = WiFiConfigManager()
        with patch(
            "api.network.wireless.wifi_config.get_config",
            return_value=_fake_config(),
        ):
            legacy = manager._generate_hostapd_config(cfg)
        assert _lines(legacy) == _lines(_generate(cfg))
        assert "ieee80211ax" not in legacy and "he_" not in legacy

    def test_he_adds_only_he_lines(self):
        cfg = _config(channel=36, channel_width="80")
        without = _lines(_generate(cfg))
        with_he = _lines(_generate(cfg, {"5GHz"}))
        added = [ln for ln in with_he if ln not in without]
        assert [ln for ln in with_he if ln not in added] == without
        assert {ln.split("=")[0] for ln in added if "=" in ln} == (
            HOSTAPD_211_HE_OPTIONS
        )

    def test_5ghz_80mhz_mirrors_the_vht_plan(self):
        d = _directives(_generate(_config(channel=36, channel_width="80"), {"5GHz"}))
        assert d["ieee80211ax"] == "1"
        assert d["he_oper_chwidth"] == d["vht_oper_chwidth"] == "1"
        assert (
            d["he_oper_centr_freq_seg0_idx"]
            == d["vht_oper_centr_freq_seg0_idx"]
            == "42"
        )
        assert d["ieee80211ac"] == "1" and d["ieee80211n"] == "1"

    def test_5ghz_20mhz_emits_no_width_override(self):
        d = _directives(_generate(_config(channel=36, channel_width="20"), {"5GHz"}))
        assert d["ieee80211ax"] == "1"
        assert "he_oper_chwidth" not in d

    def test_24ghz_he(self):
        d = _directives(_generate(_config(channel=6), {"2.4GHz", "5GHz"}))
        assert d["ieee80211ax"] == "1"
        assert not any(k.startswith("he_") for k in d)

    def test_he_is_never_emitted_for_a_band_the_radio_did_not_prove(self):
        text = _generate(_config(channel=6), {"5GHz"})
        assert "ieee80211ax" not in text

    def test_every_emitted_he_key_is_a_hostapd_211_option(self):
        for channel, width in [(36, "80"), (36, "40"), (149, "auto"), (1, "40")]:
            d = _directives(
                _generate(
                    _config(channel=channel, channel_width=width), {"2.4GHz", "5GHz"}
                )
            )
            he_keys = {k for k in d if k.startswith("he_") or k == "ieee80211ax"}
            assert he_keys <= HOSTAPD_211_HE_OPTIONS

    @pytest.mark.parametrize(
        ("channel", "width"),
        [(1, "20"), (6, "40"), (36, "80"), (44, "auto"), (149, "40")],
    )
    @pytest.mark.parametrize("he_bands", [set(), {"2.4GHz", "5GHz"}])
    def test_never_emits_eht_or_mlo(self, channel, width, he_bands):
        d = _directives(
            _generate(_config(channel=channel, channel_width=width), he_bands)
        )
        assert not [
            k
            for k in d
            if k == "ieee80211be" or k.startswith(("eht_", "mld_")) or "mlo" in k
        ]


class TestResolveHeBands:
    @pytest.mark.asyncio
    async def test_operator_off_skips_detection(self):
        manager = WiFiConfigManager()
        with (
            patch(
                "api.network.wireless.wifi_config.get_config",
                return_value=_fake_config("false"),
            ),
            patch.object(manager, "get_he_capability", new=AsyncMock()) as probe,
        ):
            assert await manager.resolve_he_bands("wlan1") == frozenset()
        probe.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_auto_follows_hardware(self):
        manager = WiFiConfigManager()
        cap = HeCapability("wlan1", "phy1", frozenset({"5GHz"}), hostapd_he=True)
        with (
            patch(
                "api.network.wireless.wifi_config.get_config",
                return_value=_fake_config("auto"),
            ),
            patch.object(manager, "get_he_capability", new=AsyncMock(return_value=cap)),
        ):
            assert await manager.resolve_he_bands("wlan1") == {"5GHz"}

    @pytest.mark.asyncio
    async def test_auto_on_onboard_radio_is_empty(self):
        manager = WiFiConfigManager()
        cap = HeCapability("wlan0", "phy0", reason="no HE")
        with (
            patch(
                "api.network.wireless.wifi_config.get_config",
                return_value=_fake_config("auto"),
            ),
            patch.object(manager, "get_he_capability", new=AsyncMock(return_value=cap)),
        ):
            assert await manager.resolve_he_bands() == frozenset()

    @pytest.mark.asyncio
    async def test_he_enabled_reads_back_from_the_file(self):
        manager = WiFiConfigManager()
        text = _generate(_config(channel=36, channel_width="80"), {"5GHz"})
        manager.hostapd_config_path = SimpleNamespace(  # type: ignore[assignment]
            exists=lambda: True,
            stat=lambda: SimpleNamespace(st_mode=0o100600),
        )
        with (
            patch(
                "api.network.wireless.wifi_config.priv_read_async",
                new=AsyncMock(return_value=text.encode()),
            ),
            patch(
                "api.network.wireless.wifi_config.db.get",
                new=AsyncMock(return_value={}),
            ),
        ):
            parsed = await manager.get_current_config()
        assert parsed is not None and parsed.he_enabled is True
        assert parsed.to_dict()["wifi6_11ax"] is True
        assert parsed.channel_width == "80"


class TestDefaultsApi:
    @staticmethod
    async def _defaults(cap: HeCapability, bands: frozenset[str]) -> dict:
        from api.admin.routes import wifi as wifi_routes

        store = SimpleNamespace(
            get=AsyncMock(return_value={}),
            get_wifi_channels=lambda cc: {
                "2ghz": list(range(1, 14)),
                "5ghz": [36, 40, 44, 48],
            },
            get_wifi_security_modes=AsyncMock(return_value=[]),
        )
        net = SimpleNamespace(
            WIFI_DFS_AP_ENABLED=False,
            WIFI_80211AX_ENABLED="auto",
            WIFI_DEFAULT_CHANNEL_WIDTH="auto",
            WIFI_DEFAULT_TX_POWER_DBM=0,
            WIFI_DEFAULT_BEACON_INTERVAL=100,
            WIFI_DEFAULT_DTIM_PERIOD=2,
            WIFI_DEFAULT_AP_MAX_INACTIVITY=300,
            AP_ISOLATION=True,
        )
        cfg = SimpleNamespace(
            network=net, security=SimpleNamespace(WIFI_WPA3_SAE_AP_ENABLED=False)
        )
        manager = SimpleNamespace(
            get_he_capability=AsyncMock(return_value=cap),
            resolve_he_bands=AsyncMock(return_value=bands),
        )
        with (
            patch.object(wifi_routes, "get_config_store", return_value=store),
            patch.object(wifi_routes, "get_config", return_value=cfg),
            patch.object(wifi_routes, "wifi_config_manager", manager),
        ):
            return await wifi_routes.get_wifi_defaults(
                current_user=SimpleNamespace(username="admin")
            )

    @pytest.mark.asyncio
    async def test_onboard_radio_reports_false_with_reason(self):
        cap = HeCapability("wlan0", "phy0", reason="radio phy0 has no HE")
        result = await self._defaults(cap, frozenset())
        caps = result["capabilities"]
        assert caps["wifi6_11ax"] is False and caps["wifi6_bands"] == []
        assert caps["wifi6_detail"]["reason"] == "radio phy0 has no HE"
        assert all("/ax" not in b["label"] for b in result["bands"])

    @pytest.mark.asyncio
    async def test_he_radio_reports_true(self):
        cap = HeCapability(
            "wlan1", "phy1", frozenset({"2.4GHz", "5GHz"}), hostapd_he=True
        )
        result = await self._defaults(cap, frozenset({"2.4GHz", "5GHz"}))
        caps = result["capabilities"]
        assert caps["wifi6_11ax"] is True
        assert caps["wifi6_bands"] == ["2.4GHz", "5GHz"]
        assert caps["wifi6_detail"]["hostapd_support"] is True
        assert all(b["label"].endswith("/ax)") for b in result["bands"])
