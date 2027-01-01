#!/usr/bin/env python3

from __future__ import annotations

BAND_24 = "2.4GHz"
BAND_5 = "5GHz"

BANDS = (BAND_24, BAND_5)

MAX_24GHZ_CHANNEL = 14


def channel_band(channel: int) -> str:
    return BAND_5 if channel > MAX_24GHZ_CHANNEL else BAND_24


def channel_frequency_mhz(channel: int) -> int:
    if channel > MAX_24GHZ_CHANNEL:
        return 5000 + 5 * channel
    if channel == 14:
        return 2484
    return 2407 + 5 * channel


DFS_CHANNELS = frozenset(
    {52, 56, 60, 64, 68, 96, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144}
)


def is_dfs_channel(channel: int) -> bool:
    return channel in DFS_CHANNELS


WIDTH_AUTO = "auto"
WIDTH_20 = "20"
WIDTH_40 = "40"
WIDTH_80 = "80"

CHANNEL_WIDTHS = (WIDTH_AUTO, WIDTH_20, WIDTH_40, WIDTH_80)

_HT40_LOWER_5GHZ = frozenset({36, 44, 52, 60, 100, 108, 116, 124, 132, 140, 149, 157})

_VHT80_BLOCKS: dict[int, tuple[int, ...]] = {
    42: (36, 40, 44, 48),
    58: (52, 56, 60, 64),
    106: (100, 104, 108, 112),
    122: (116, 120, 124, 128),
    138: (132, 136, 140, 144),
    155: (149, 153, 157, 161),
}


def ht40_direction(
    channel: int, allowed_channels: set[int] | None = None
) -> str | None:
    band = channel_band(channel)
    if band == BAND_5:
        direction = "+" if channel in _HT40_LOWER_5GHZ else "-"
        partner = channel + 4 if direction == "+" else channel - 4
    elif allowed_channels is None or (channel + 4) in allowed_channels:
        direction, partner = "+", channel + 4
    else:
        direction, partner = "-", channel - 4

    if allowed_channels is not None and partner not in allowed_channels:
        return None
    if band == BAND_24 and not 1 <= partner <= MAX_24GHZ_CHANNEL:
        return None
    return direction


def vht80_center(channel: int, allowed_channels: set[int] | None = None) -> int | None:
    for center, members in _VHT80_BLOCKS.items():
        if channel in members:
            if allowed_channels is not None and not set(members) <= allowed_channels:
                return None
            return center
    return None


def default_width_for_band(band: str) -> str:
    return WIDTH_80 if band == BAND_5 else WIDTH_20


class WidthPlan:

    __slots__ = (
        "downgrade_reason",
        "effective",
        "ht_capab",
        "requested",
        "vht_oper_chwidth",
        "vht_seg0_idx",
    )

    def __init__(
        self,
        requested: str,
        effective: str,
        ht_capab: str | None,
        vht_oper_chwidth: int | None,
        vht_seg0_idx: int | None,
        downgrade_reason: str | None,
    ) -> None:
        self.requested = requested
        self.effective = effective
        self.ht_capab = ht_capab
        self.vht_oper_chwidth = vht_oper_chwidth
        self.vht_seg0_idx = vht_seg0_idx
        self.downgrade_reason = downgrade_reason


def plan_width(
    channel: int,
    requested_width: str,
    allowed_channels: set[int] | None = None,
) -> WidthPlan:
    band = channel_band(channel)
    requested = (requested_width or WIDTH_AUTO).strip().lower()
    if requested not in CHANNEL_WIDTHS:
        requested = WIDTH_AUTO

    target = default_width_for_band(band) if requested == WIDTH_AUTO else requested
    reason: str | None = None

    if target == WIDTH_80 and band == BAND_24:
        target = WIDTH_40
        reason = "80 MHz is a 5 GHz (VHT) width; 2.4 GHz has no 80 MHz block"

    if target == WIDTH_80:
        center = vht80_center(channel, allowed_channels)
        direction = ht40_direction(channel, allowed_channels)
        if center is None or direction is None:
            target = WIDTH_40
            reason = (
                f"channel {channel} has no fully permitted 80 MHz block in this "
                "regulatory domain"
            )
        else:
            return WidthPlan(
                requested, WIDTH_80, f"[HT40{direction}]", 1, center, reason
            )

    if target == WIDTH_40:
        direction = ht40_direction(channel, allowed_channels)
        if direction is None:
            return WidthPlan(
                requested,
                WIDTH_20,
                None,
                None,
                None,
                f"channel {channel} has no permitted 40 MHz pair partner",
            )
        seg0 = channel + 2 if direction == "+" else channel - 2
        return WidthPlan(
            requested,
            WIDTH_40,
            f"[HT40{direction}]",
            0 if band == BAND_5 else None,
            seg0 if band == BAND_5 else None,
            reason,
        )

    return WidthPlan(requested, WIDTH_20, None, None, None, reason)


PMF_AUTO = "auto"
PMF_DISABLED = "disabled"
PMF_OPTIONAL = "optional"
PMF_REQUIRED = "required"

PMF_MODES = (PMF_AUTO, PMF_DISABLED, PMF_OPTIONAL, PMF_REQUIRED)

PMF_TO_IEEE80211W = {PMF_DISABLED: 0, PMF_OPTIONAL: 1, PMF_REQUIRED: 2}
IEEE80211W_TO_PMF = {value: name for name, value in PMF_TO_IEEE80211W.items()}


BEACON_INTERVAL_MIN = 15
BEACON_INTERVAL_MAX = 65535

DTIM_PERIOD_MIN = 1
DTIM_PERIOD_MAX = 255

RTS_THRESHOLD_MAX = 2347

FRAGM_THRESHOLD_MIN = 256
FRAGM_THRESHOLD_MAX = 2346

AP_MAX_INACTIVITY_MIN = 10
AP_MAX_INACTIVITY_MAX = 86400

TX_POWER_MAX_DBM = 30

OFDM_SUPPORTED_RATES = "60 90 120 180 240 360 480 540"
OFDM_BASIC_RATES = "60 120 240"
