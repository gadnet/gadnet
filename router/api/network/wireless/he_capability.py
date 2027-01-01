from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass, field
from pathlib import Path

from ...infrastructure.logging.logger_factory import get_module_logger
from . import radio_profile

BAND_6 = "6GHz"

_IW_BAND_NUMBER_TO_BAND = {
    1: radio_profile.BAND_24,
    2: radio_profile.BAND_5,
    4: BAND_6,
}

_BAND_HEADER_RE = re.compile(r"^Band\s+(\d+):\s*$")
_FREQUENCY_RE = re.compile(r"^\*\s*(\d+)(?:\.\d+)?\s*MHz")
_HE_IFTYPES_RE = re.compile(r"^HE Iftypes:\s*(.*)$")

_HOSTAPD_HE_MARKERS = (b"he_oper_chwidth", b"he_oper_centr_freq_seg0_idx")

_IW_TIMEOUT_SEC = 5.0

AX_MODE_AUTO = "auto"
AX_MODE_OFF = "false"


def normalize_ax_mode(value: object) -> str:
    text = str(value if value is not None else "").strip().lower()
    if text in ("false", "0", "no", "off", "disabled"):
        return AX_MODE_OFF
    return AX_MODE_AUTO


def _indent(line: str) -> int:
    return len(line.expandtabs(8)) - len(line.expandtabs(8).lstrip())


def _iftype_tokens(text: str) -> set[str]:
    return {tok.strip() for tok in re.split(r"[,\s]+", text) if tok.strip()}


def parse_he_ap_bands(iw_phy_info: str) -> frozenset[str]:
    bands: set[str] = set()

    band_indent: int | None = None
    band_number: int | None = None
    band_name: str | None = None
    band_has_he_ap = False

    he_entry_indent: int | None = None
    he_entry_is_ap = False

    def _close_band() -> None:
        if band_indent is None or not band_has_he_ap:
            return
        name = band_name or _IW_BAND_NUMBER_TO_BAND.get(band_number or 0)
        if name:
            bands.add(name)

    for raw in iw_phy_info.splitlines():
        if not raw.strip():
            continue
        indent = _indent(raw)
        line = raw.strip()

        header = _BAND_HEADER_RE.match(line)
        if header:
            _close_band()
            band_indent = indent
            band_number = int(header.group(1))
            band_name = None
            band_has_he_ap = False
            he_entry_indent = None
            he_entry_is_ap = False
            continue

        if band_indent is None:
            continue
        if indent <= band_indent:
            _close_band()
            band_indent = None
            he_entry_indent = None
            continue

        if he_entry_indent is not None and indent <= he_entry_indent:
            he_entry_indent = None
            he_entry_is_ap = False

        iftypes = _HE_IFTYPES_RE.match(line)
        if iftypes:
            he_entry_indent = indent
            he_entry_is_ap = "AP" in _iftype_tokens(iftypes.group(1))
            continue

        if (
            he_entry_indent is not None
            and he_entry_is_ap
            and line.startswith("HE PHY Capabilities")
        ):
            band_has_he_ap = True
            continue

        if band_name is None:
            freq = _FREQUENCY_RE.match(line)
            if freq:
                mhz = int(freq.group(1))
                if mhz < 3000:
                    band_name = radio_profile.BAND_24
                elif mhz < 5925:
                    band_name = radio_profile.BAND_5
                elif mhz < 7200:
                    band_name = BAND_6

    _close_band()
    return frozenset(bands)


def hostapd_binary_supports_he(binary: bytes) -> bool:
    return all(marker in binary for marker in _HOSTAPD_HE_MARKERS)


@dataclass(frozen=True)
class HeCapability:

    interface: str
    phy: str | None = None
    he_ap_bands: frozenset[str] = field(default_factory=frozenset)
    hostapd_he: bool = False
    reason: str | None = None

    @property
    def available(self) -> bool:
        return bool(self.he_ap_bands) and self.hostapd_he

    def bands_for_config(self) -> frozenset[str]:
        return self.he_ap_bands if self.available else frozenset()


_phy_cache: dict[str, frozenset[str]] = {}
_hostapd_cache: dict[tuple[str, int, int], bool] = {}


def _read_phy_name(interface: str) -> str | None:
    try:
        return (
            Path(f"/sys/class/net/{interface}/phy80211/name")
            .read_text(encoding="ascii")
            .strip()
            or None
        )
    except OSError:
        return None


def _scan_hostapd(path: str) -> bool:
    try:
        st = Path(path).stat()
    except OSError:
        return False
    key = (path, int(st.st_mtime), st.st_size)
    cached = _hostapd_cache.get(key)
    if cached is None:
        try:
            cached = hostapd_binary_supports_he(Path(path).read_bytes())
        except OSError:
            return False
        _hostapd_cache[key] = cached
    return cached


async def detect_he_capability(
    interface: str,
    *,
    iw_path: str = "/usr/sbin/iw",
    hostapd_path: str = "/usr/sbin/hostapd",
) -> HeCapability:
    logger = get_module_logger(__name__)
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", interface or ""):
        return HeCapability(interface, reason="invalid interface name")

    phy = await asyncio.to_thread(_read_phy_name, interface)
    if not phy or not re.fullmatch(r"[A-Za-z0-9_.-]{1,32}", phy):
        return HeCapability(interface, reason=f"no wireless phy behind {interface}")

    bands = _phy_cache.get(phy)
    if bands is None:
        try:
            from ...infrastructure.system.subprocess_manager import (
                run_command_with_timeout,
            )

            rc, stdout, stderr = await run_command_with_timeout(
                [iw_path, "phy", phy, "info"], timeout=_IW_TIMEOUT_SEC
            )
        except Exception as exc:  # noqa: BLE001
            logger.debug("iw phy %s info failed: %s", phy, exc)
            return HeCapability(interface, phy, reason="iw phy info failed")
        if rc != 0:
            logger.debug(
                "iw phy %s info exited %s: %s",
                phy,
                rc,
                stderr.decode(errors="replace").strip(),
            )
            return HeCapability(interface, phy, reason="iw phy info failed")
        bands = parse_he_ap_bands(stdout.decode(errors="replace"))
        _phy_cache[phy] = bands

    hostapd_he = await asyncio.to_thread(_scan_hostapd, hostapd_path)

    reason: str | None = None
    if not bands:
        reason = f"radio {phy} does not advertise 802.11ax (HE) in AP mode"
    elif not hostapd_he:
        reason = "installed hostapd was built without 802.11ax support"
    return HeCapability(interface, phy, bands, hostapd_he, reason)


def he_config_lines(
    band: str,
    vht_oper_chwidth: int | None,
    vht_seg0_idx: int | None,
) -> str:
    lines = "# 802.11ax (HE / WiFi 6): radio advertises HE in AP mode\n"
    lines += "ieee80211ax=1\n"
    if band == radio_profile.BAND_5 and vht_oper_chwidth is not None:
        lines += f"he_oper_chwidth={vht_oper_chwidth}\n"
        if vht_seg0_idx is not None:
            lines += f"he_oper_centr_freq_seg0_idx={vht_seg0_idx}\n"
    return lines
