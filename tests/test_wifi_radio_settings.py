#!/usr/bin/env python3

from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from api.network.wireless import radio_profile
from api.network.wireless.wifi_config import (
    WiFiConfig,
    WiFiConfigManager,
    WiFiRadioSettings,
    WiFiSecurityMode,
)

ALL_5GHZ = {
    36,
    40,
    44,
    48,
    52,
    56,
    60,
    64,
    100,
    104,
    108,
    112,
    116,
    120,
    124,
    128,
    132,
    136,
    140,
    144,
    149,
    153,
    157,
    161,
    165,
}
PL_NON_DFS = {36, 40, 44, 48}
G_CHANNELS = set(range(1, 14))


def _fake_config(*, sae=False, dfs=False, ap_isolation=True):
    return SimpleNamespace(
        security=SimpleNamespace(WIFI_WPA3_SAE_AP_ENABLED=sae),
        network=SimpleNamespace(
            AP_ISOLATION=ap_isolation,
            WIFI_DFS_AP_ENABLED=dfs,
            WIFI_DEFAULT_CHANNEL_WIDTH="auto",
            WIFI_DEFAULT_TX_POWER_DBM=0,
            WIFI_DEFAULT_BEACON_INTERVAL=100,
            WIFI_DEFAULT_DTIM_PERIOD=2,
            WIFI_DEFAULT_AP_MAX_INACTIVITY=300,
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
        "last_modified": datetime.now(UTC),
        "modified_by": "tester",
    }
    base.update(overrides)
    return WiFiConfig(**base)


def _directives(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            out[key.strip()] = value.strip()
    return out


def _generate(config: WiFiConfig, *, sae=False, dfs=False) -> str:
    manager = WiFiConfigManager()
    with patch(
        "api.network.wireless.wifi_config.get_config",
        return_value=_fake_config(sae=sae, dfs=dfs),
    ):
        return manager._generate_hostapd_config(config)


class TestChannelGeometry:
    @pytest.mark.parametrize(
        ("channel", "direction"),
        [
            (36, "+"),
            (40, "-"),
            (44, "+"),
            (48, "-"),
            (52, "+"),
            (56, "-"),
            (60, "+"),
            (64, "-"),
            (100, "+"),
            (104, "-"),
            (108, "+"),
            (112, "-"),
            (116, "+"),
            (120, "-"),
            (124, "+"),
            (128, "-"),
            (132, "+"),
            (136, "-"),
            (140, "+"),
            (144, "-"),
            (149, "+"),
            (153, "-"),
            (157, "+"),
            (161, "-"),
        ],
    )
    def test_ht40_direction_matches_the_5ghz_pair_plan(self, channel, direction):
        assert radio_profile.ht40_direction(channel, ALL_5GHZ) == direction

    def test_ht40_partner_must_also_be_permitted(self):
        assert radio_profile.ht40_direction(48, {36, 40, 48}) is None

    @pytest.mark.parametrize(
        ("channel", "center"),
        [
            (36, 42),
            (48, 42),
            (52, 58),
            (64, 58),
            (100, 106),
            (132, 138),
            (149, 155),
            (161, 155),
        ],
    )
    def test_vht80_centre_is_the_block_centre(self, channel, center):
        assert radio_profile.vht80_center(channel, ALL_5GHZ) == center

    def test_vht80_needs_the_whole_block_permitted(self):
        assert radio_profile.vht80_center(52, PL_NON_DFS) is None
        assert radio_profile.vht80_center(36, {36, 40}) is None

    def test_2ghz_pairs_upward_until_the_band_runs_out(self):
        assert radio_profile.ht40_direction(1, G_CHANNELS) == "+"
        assert radio_profile.ht40_direction(9, G_CHANNELS) == "+"
        assert radio_profile.ht40_direction(13, G_CHANNELS) == "-"

    def test_channel_14_is_the_band_boundary(self):
        assert radio_profile.channel_band(14) == radio_profile.BAND_24
        assert radio_profile.channel_band(36) == radio_profile.BAND_5
        assert radio_profile.channel_frequency_mhz(14) == 2484
        assert radio_profile.channel_frequency_mhz(6) == 2437
        assert radio_profile.channel_frequency_mhz(36) == 5180


class TestWidthPlanning:
    def test_auto_is_20_on_24ghz_and_80_on_5ghz(self):
        assert radio_profile.plan_width(6, "auto", G_CHANNELS).effective == "20"
        assert radio_profile.plan_width(36, "auto", PL_NON_DFS).effective == "80"

    def test_80mhz_on_24ghz_degrades_to_40_with_a_reason(self):
        plan = radio_profile.plan_width(6, "80", G_CHANNELS)
        assert plan.effective == "40"
        assert plan.downgrade_reason

    def test_80mhz_degrades_when_the_block_is_not_fully_permitted(self):
        plan = radio_profile.plan_width(52, "80", PL_NON_DFS | {52, 56})
        assert plan.effective == "40"
        assert "80 MHz block" in plan.downgrade_reason

    def test_20mhz_emits_no_vht_directives(self):
        plan = radio_profile.plan_width(36, "20", PL_NON_DFS)
        assert plan.ht_capab is None
        assert plan.vht_oper_chwidth is None
        assert plan.vht_seg0_idx is None

    def test_40mhz_seg0_is_the_centre_of_the_pair(self):
        assert radio_profile.plan_width(36, "40", PL_NON_DFS).vht_seg0_idx == 38
        assert radio_profile.plan_width(40, "40", PL_NON_DFS).vht_seg0_idx == 38
        assert radio_profile.plan_width(44, "40", PL_NON_DFS).vht_seg0_idx == 46

    def test_an_unknown_width_is_treated_as_auto(self):
        assert radio_profile.plan_width(36, "160", PL_NON_DFS).effective == "80"


class TestHostapdRadioDirectives:
    def test_5ghz_auto_reaches_vht80(self):
        out = _directives(_generate(_config(channel=36, channel_width="auto")))
        assert out["hw_mode"] == "a"
        assert out["ieee80211ac"] == "1"
        assert out["ht_capab"] == "[HT40+]"
        assert out["vht_oper_chwidth"] == "1"
        assert out["vht_oper_centr_freq_seg0_idx"] == "42"

    def test_24ghz_auto_stays_at_ht20(self):
        out = _directives(_generate(_config(channel=6, channel_width="auto")))
        assert out["hw_mode"] == "g"
        assert out["ieee80211ac"] == "0"
        assert "ht_capab" not in out
        assert "vht_oper_chwidth" not in out

    def test_explicit_40mhz_on_24ghz_emits_the_direction(self):
        out = _directives(_generate(_config(channel=6, channel_width="40")))
        assert out["ht_capab"] == "[HT40+]"
        assert "vht_oper_chwidth" not in out

    def test_ht_capab_carries_only_the_ht40_flag(self):
        out = _directives(_generate(_config(channel=36, channel_width="40")))
        assert out["ht_capab"] == "[HT40+]"
        for unsafe in ("SHORT-GI", "STBC", "LDPC", "MAX-AMSDU"):
            assert unsafe not in out["ht_capab"]

    def test_timing_and_threshold_directives_are_emitted(self):
        out = _directives(
            _generate(
                _config(
                    beacon_interval=250,
                    dtim_period=3,
                    ap_max_inactivity=900,
                    rts_threshold=1200,
                    fragm_threshold=1500,
                )
            )
        )
        assert out["beacon_int"] == "250"
        assert out["dtim_period"] == "3"
        assert out["ap_max_inactivity"] == "900"
        assert out["rts_threshold"] == "1200"
        assert out["fragm_threshold"] == "1500"

    def test_thresholds_left_off_emit_nothing(self):
        out = _directives(_generate(_config(rts_threshold=-1, fragm_threshold=-1)))
        assert "rts_threshold" not in out
        assert "fragm_threshold" not in out

    def test_wmm_can_be_turned_off(self):
        assert _directives(_generate(_config(wmm_enabled=False)))["wmm_enabled"] == "0"
        assert _directives(_generate(_config(wmm_enabled=True)))["wmm_enabled"] == "1"

    def test_legacy_rates_dropped_only_on_24ghz(self):
        on_g = _directives(_generate(_config(channel=6, disable_legacy_rates=True)))
        assert on_g["supported_rates"] == radio_profile.OFDM_SUPPORTED_RATES
        assert on_g["basic_rates"] == radio_profile.OFDM_BASIC_RATES
        on_a = _directives(_generate(_config(channel=36, disable_legacy_rates=True)))
        assert "supported_rates" not in on_a

    def test_pmf_override_beats_the_security_mode_default(self):
        out = _directives(
            _generate(_config(security_mode=WiFiSecurityMode.WPA2, pmf_mode="required"))
        )
        assert out["ieee80211w"] == "2"

    def test_pmf_cannot_be_weakened_below_what_sae_requires(self):
        out = _directives(
            _generate(
                _config(security_mode=WiFiSecurityMode.WPA3, pmf_mode="disabled"),
                sae=True,
            )
        )
        assert out["ieee80211w"] == "2"
        assert out["wpa_key_mgmt"] == "SAE"

    def test_pmf_auto_keeps_the_security_mode_coupling(self):
        out = _directives(
            _generate(_config(security_mode=WiFiSecurityMode.WPA2, pmf_mode="auto"))
        )
        assert out["ieee80211w"] == "0"

    def test_dfs_channel_adds_80211h(self):
        out = _directives(_generate(_config(channel=52, channel_width="20"), dfs=True))
        assert out["ieee80211h"] == "1"

    def test_non_dfs_channel_does_not_claim_radar_detection(self):
        out = _directives(_generate(_config(channel=36, channel_width="20")))
        assert "ieee80211h" not in out

    def test_wps_is_never_emitted(self):
        out = _directives(_generate(_config()))
        assert not any(key.startswith("wps") for key in out)
        assert "ap_setup_locked" not in out


class TestMetadataRoundTrip:
    def test_gadnet_comments_carry_the_requested_values(self):
        text = _generate(
            _config(
                channel=36,
                channel_width="auto",
                pmf_mode="required",
                tx_power_dbm=14,
                security_mode=WiFiSecurityMode.WPA2_WPA3,
            )
        )
        assert "# gadnet-security-mode=wpa2_wpa3" in text
        assert "# gadnet-channel-width=auto" in text
        assert "# gadnet-pmf-mode=required" in text
        assert "# gadnet-tx-power-dbm=14" in text

    def test_metadata_comments_are_not_hostapd_directives(self):
        out = _directives(_generate(_config(tx_power_dbm=14)))
        assert not any(key.startswith("gadnet") for key in out)

    def test_wpa2_wpa3_survives_a_radio_that_cannot_serve_sae(self):
        text = _generate(_config(security_mode=WiFiSecurityMode.WPA2_WPA3), sae=False)
        assert _directives(text)["wpa_key_mgmt"] == "WPA-PSK"
        assert "# gadnet-security-mode=wpa2_wpa3" in text


class TestRadioValidation:
    @pytest.fixture
    def manager(self):
        return WiFiConfigManager()

    @pytest.mark.parametrize(
        ("field", "value"),
        [
            ("beacon_interval", 14),
            ("beacon_interval", 65536),
            ("dtim_period", 0),
            ("dtim_period", 256),
            ("ap_max_inactivity", 5),
            ("ap_max_inactivity", 90000),
            ("rts_threshold", 2348),
            ("rts_threshold", -2),
            ("fragm_threshold", 200),
            ("fragm_threshold", 2347),
            ("tx_power_dbm", 31),
            ("tx_power_dbm", -1),
            ("channel_width", "160"),
            ("pmf_mode", "maybe"),
        ],
    )
    def test_out_of_range_values_are_refused(self, manager, field, value):
        radio = WiFiRadioSettings(**{field: value})
        valid, message = manager.validate_radio_settings(radio)
        assert valid is False
        assert message

    @pytest.mark.parametrize(
        ("field", "value"),
        [
            ("beacon_interval", 15),
            ("beacon_interval", 65535),
            ("dtim_period", 1),
            ("rts_threshold", -1),
            ("rts_threshold", 0),
            ("fragm_threshold", -1),
            ("fragm_threshold", 256),
            ("tx_power_dbm", 0),
            ("tx_power_dbm", 30),
            ("channel_width", "auto"),
            ("pmf_mode", "required"),
        ],
    )
    def test_boundary_values_are_accepted(self, manager, field, value):
        valid, message = manager.validate_radio_settings(
            WiFiRadioSettings(**{field: value})
        )
        assert valid is True, message

    def test_defaults_validate(self, manager):
        with patch(
            "api.network.wireless.wifi_config.get_config",
            return_value=_fake_config(),
        ):
            radio = WiFiRadioSettings.from_defaults()
        assert manager.validate_radio_settings(radio)[0] is True


@pytest.mark.parametrize(
    ("policy", "preference", "expected"),
    [
        ("0", "disabled", ("disabled", "disabled")),
        ("1", "auto", ("optional", "auto")),
        ("2", "disabled", ("required", "disabled")),
        ("bad", "auto", (None, "auto")),
        (None, "bad", (None, None)),
    ],
)
async def test_saved_pmf_policy_uses_only_the_primary_bss(
    monkeypatch, tmp_path, policy, preference, expected
):
    from api.network.wireless import wifi_config

    manager = WiFiConfigManager()
    manager.hostapd_config_path = tmp_path / "hostapd.conf"
    manager.hostapd_config_path.touch(mode=0o600)
    directive = f"ieee80211w={policy}\n" if policy is not None else ""
    read = AsyncMock(
        return_value=(
            "interface=wlan0\nwpa_passphrase=private\n"
            f"{directive}# gadnet-pmf-mode={preference}\n"
            "bss=wlan1\nieee80211w=2\n# gadnet-pmf-mode=required\n"
        ).encode()
    )
    monkeypatch.setattr(wifi_config, "priv_read_async", read)
    assert await manager.get_saved_pmf_policy() == expected
    read.assert_awaited_once()


async def test_saved_pmf_policy_refuses_unprotected_config_without_repair(
    monkeypatch, tmp_path
):
    from api.network.wireless import wifi_config

    manager = WiFiConfigManager()
    manager.hostapd_config_path = tmp_path / "hostapd.conf"
    manager.hostapd_config_path.touch()
    manager.hostapd_config_path.chmod(0o644)
    read = AsyncMock()
    repair = AsyncMock()
    monkeypatch.setattr(wifi_config, "priv_read_async", read)
    monkeypatch.setattr(wifi_config, "priv_chmod_async", repair)
    assert await manager.get_saved_pmf_policy() is None
    read.assert_not_awaited()
    repair.assert_not_awaited()


class TestDfsGate:
    @pytest.fixture
    def manager(self):
        return WiFiConfigManager()

    def test_dfs_channel_refused_while_the_radio_cannot_detect_radar(self, manager):
        with patch(
            "api.network.wireless.wifi_config.get_config",
            return_value=_fake_config(dfs=False),
        ):
            valid, message = manager.validate_channel(52, band="5GHz")
        assert valid is False
        assert "DFS" in message

    def test_dfs_channel_allowed_once_the_operator_opts_in(self, manager):
        with patch(
            "api.network.wireless.wifi_config.get_config",
            return_value=_fake_config(dfs=True),
        ):
            assert manager.validate_channel(52, band="5GHz")[0] is True

    def test_non_dfs_5ghz_is_unaffected(self, manager):
        with patch(
            "api.network.wireless.wifi_config.get_config",
            return_value=_fake_config(dfs=False),
        ):
            assert manager.validate_channel(36, band="5GHz")[0] is True

    def test_allowed_set_excludes_dfs_until_opted_in(self, manager):
        with patch(
            "api.network.wireless.wifi_config.get_config",
            return_value=_fake_config(dfs=False),
        ):
            allowed = manager._allowed_channels_for("PL", radio_profile.BAND_5)
        assert allowed == PL_NON_DFS
        assert not allowed & radio_profile.DFS_CHANNELS

    def test_an_80mhz_request_on_pl_5ghz_is_served_from_the_open_block(self, manager):
        out = _directives(_generate(_config(channel=36, channel_width="80")))
        assert out["vht_oper_chwidth"] == "1"
        assert out["vht_oper_centr_freq_seg0_idx"] == "42"


class TestGeneratedConfigParsesBack:

    @staticmethod
    async def _round_trip(config: WiFiConfig, *, sae=False, dfs=False) -> WiFiConfig:
        manager = WiFiConfigManager()
        text = _generate(config, sae=sae, dfs=dfs)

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
        assert parsed is not None
        return parsed

    @pytest.mark.asyncio
    async def test_every_radio_setting_survives_the_round_trip(self):
        original = _config(
            channel=36,
            channel_width="40",
            pmf_mode="optional",
            tx_power_dbm=17,
            wmm_enabled=False,
            beacon_interval=250,
            dtim_period=3,
            ap_max_inactivity=900,
            rts_threshold=1200,
            fragm_threshold=1024,
            max_clients=80,
        )
        parsed = await self._round_trip(original)

        assert parsed.ssid == original.ssid
        assert parsed.channel == original.channel
        assert parsed.channel_width == original.channel_width
        assert parsed.pmf_mode == original.pmf_mode
        assert parsed.tx_power_dbm == original.tx_power_dbm
        assert parsed.wmm_enabled == original.wmm_enabled
        assert parsed.beacon_interval == original.beacon_interval
        assert parsed.dtim_period == original.dtim_period
        assert parsed.ap_max_inactivity == original.ap_max_inactivity
        assert parsed.rts_threshold == original.rts_threshold
        assert parsed.fragm_threshold == original.fragm_threshold
        assert parsed.max_clients == original.max_clients
        assert parsed.country_code == original.country_code

    @pytest.mark.asyncio
    async def test_auto_width_comes_back_as_auto_not_as_what_it_resolved_to(self):
        parsed = await self._round_trip(_config(channel=36, channel_width="auto"))
        assert parsed.channel_width == "auto"

    @pytest.mark.asyncio
    async def test_wpa2_wpa3_is_not_read_back_as_wpa2(self):
        parsed = await self._round_trip(
            _config(security_mode=WiFiSecurityMode.WPA2_WPA3), sae=False
        )
        assert parsed.security_mode == WiFiSecurityMode.WPA2_WPA3

    @pytest.mark.asyncio
    async def test_dropped_legacy_rates_survive(self):
        parsed = await self._round_trip(_config(channel=6, disable_legacy_rates=True))
        assert parsed.disable_legacy_rates is True

    @pytest.mark.asyncio
    async def test_legacy_rates_kept_reads_back_as_kept(self):
        parsed = await self._round_trip(_config(channel=6, disable_legacy_rates=False))
        assert parsed.disable_legacy_rates is False

    @pytest.mark.asyncio
    async def test_a_hand_edited_junk_value_does_not_void_the_whole_config(self):
        manager = WiFiConfigManager()
        text = _generate(_config()).replace("beacon_int=100", "beacon_int=fast")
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
        assert parsed is not None
        assert parsed.beacon_interval == 100
