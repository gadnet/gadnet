#!/usr/bin/env python3

import asyncio
import contextlib
import os
import re
import secrets
import unicodedata
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from typing import Any

from ...core.config import IS_DEVELOPMENT, IS_WINDOWS, _data_subpath, get_config
from ...core.database import db
from ...core.exceptions import NetworkError
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.system.privileged import (
    priv_chmod_async,
    priv_command_argv,
    priv_read_async,
    priv_remove_async,
    priv_write_async,
)
from ...infrastructure.validation.validators import CommandValidator
from . import he_capability, radio_profile
from .wifi_state_manager import get_wifi_manager

_audit_silent_logger = get_module_logger(__name__)


def _hostapd_confd_path() -> str:
    from ...core.config import _get_system_value

    return _get_system_value("HOSTAPD_CONFD", "/etc/conf.d/hostapd")


class WiFiSecurityMode(str, Enum):

    WPA2 = "wpa2"
    WPA3 = "wpa3"
    WPA2_WPA3 = "wpa2_wpa3"


@dataclass
class WiFiRadioSettings:

    channel_width: str = radio_profile.WIDTH_AUTO
    tx_power_dbm: int = 0
    pmf_mode: str = radio_profile.PMF_AUTO
    wmm_enabled: bool = True
    beacon_interval: int = 100
    dtim_period: int = 2
    ap_max_inactivity: int = 300
    rts_threshold: int = -1
    fragm_threshold: int = -1
    disable_legacy_rates: bool = False

    @classmethod
    def from_defaults(cls) -> "WiFiRadioSettings":
        net = get_config().network
        return cls(
            channel_width=net.WIFI_DEFAULT_CHANNEL_WIDTH,
            tx_power_dbm=net.WIFI_DEFAULT_TX_POWER_DBM,
            beacon_interval=net.WIFI_DEFAULT_BEACON_INTERVAL,
            dtim_period=net.WIFI_DEFAULT_DTIM_PERIOD,
            ap_max_inactivity=net.WIFI_DEFAULT_AP_MAX_INACTIVITY,
        )


@dataclass
class WiFiConfig:

    ssid: str
    password: str
    interface: str
    channel: int
    security_mode: WiFiSecurityMode
    hidden: bool = False
    max_clients: int = 50
    country_code: str = "PL"
    last_modified: datetime | None = None
    modified_by: str | None = None

    channel_width: str = radio_profile.WIDTH_AUTO
    tx_power_dbm: int = 0

    pmf_mode: str = radio_profile.PMF_AUTO

    wmm_enabled: bool = True

    beacon_interval: int = 100
    dtim_period: int = 2
    ap_max_inactivity: int = 300

    rts_threshold: int = -1
    fragm_threshold: int = -1

    disable_legacy_rates: bool = False

    he_enabled: bool = False

    def band(self) -> str:
        return radio_profile.channel_band(self.channel)

    def to_dict(self) -> dict[str, Any]:
        plan = radio_profile.plan_width(self.channel, self.channel_width)
        return {
            "ssid": self.ssid,
            "password": "********",
            "interface": self.interface,
            "channel": self.channel,
            "band": self.band(),
            "security_mode": self.security_mode.value,
            "hidden": self.hidden,
            "max_clients": self.max_clients,
            "country_code": self.country_code,
            "channel_width": self.channel_width,
            "effective_channel_width": plan.effective,
            "channel_width_note": plan.downgrade_reason,
            "dfs_channel": radio_profile.is_dfs_channel(self.channel),
            "tx_power_dbm": self.tx_power_dbm,
            "pmf_mode": self.pmf_mode,
            "wmm_enabled": self.wmm_enabled,
            "beacon_interval": self.beacon_interval,
            "dtim_period": self.dtim_period,
            "ap_max_inactivity": self.ap_max_inactivity,
            "rts_threshold": self.rts_threshold,
            "fragm_threshold": self.fragm_threshold,
            "disable_legacy_rates": self.disable_legacy_rates,
            "wifi6_11ax": self.he_enabled,
            "last_modified": (
                self.last_modified.isoformat() if self.last_modified else None
            ),
            "modified_by": self.modified_by,
        }


async def _notify_production_restart_failure() -> None:
    try:
        wifi_manager = await get_wifi_manager()
        await wifi_manager.notify_ap_stopped("production")
    except Exception as exc:
        get_module_logger(__name__).debug("Failed to notify AP stopped: %s", exc)


class WiFiConfigManager:

    def __init__(self):
        self._ready: bool = False
        self._radio_apply_tasks: set[asyncio.Task] = set()
        if IS_WINDOWS or IS_DEVELOPMENT:
            self._skip_system_ops = True
            self.hostapd_config_path = Path("./config/hostapd.conf")
            self.backup_dir = Path("./data/hostapd-backups")
            self.config_dir = Path("./config")
        else:
            self._skip_system_ops = False
            self.hostapd_config_path = Path("/etc/hostapd/hostapd.conf")
            self.backup_dir = Path(_data_subpath("hostapd-backups"))
            self.config_dir = Path("/etc/gadnet")

        self.backup_dir.mkdir(parents=True, exist_ok=True)
        self.config_dir.mkdir(parents=True, exist_ok=True)

        self.config_metadata_key = "network:wifi_config_metadata"

        from ...core.config import _get_system_value

        self.default_interface = str(_get_system_value("WLAN_INTERFACE", "wlan0"))
        self.default_channel = 6
        self.default_security = WiFiSecurityMode.WPA2_WPA3

        self.SSID_MIN_LENGTH = 1
        self.SSID_MAX_LENGTH = 32
        self.PASSWORD_MIN_LENGTH = 8
        self.PASSWORD_MAX_LENGTH = 63
        self.VALID_CHANNELS_2GHZ = list(range(1, 14))
        self.VALID_CHANNELS_5GHZ = [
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
        ]

    async def initialize(self) -> None:
        get_module_logger(__name__).info("Initializing WiFi Configuration Manager...")

        try:
            if not self.hostapd_config_path.exists():
                get_module_logger(__name__).warning(
                    f"hostapd config not found: {self.hostapd_config_path}"
                )
                get_module_logger(__name__).info(
                    "WiFi config management will create config on first update"
                )
            else:
                get_module_logger(__name__).info(
                    f"Found hostapd config: {self.hostapd_config_path}"
                )

            metadata = await db.get(self.config_metadata_key)
            if metadata:
                get_module_logger(__name__).info(
                    f"Loaded WiFi config metadata: last modified {metadata.get('last_modified')}"
                )

            get_module_logger(__name__).info(
                "✅ WiFi Configuration Manager initialized"
            )
            self._ready = True

            with contextlib.suppress(RuntimeError):
                task = asyncio.get_running_loop().create_task(
                    self.apply_runtime_radio_settings()
                )
                self._radio_apply_tasks.add(task)
                task.add_done_callback(self._radio_apply_tasks.discard)

        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to initialize WiFi Configuration Manager: {e}"
            )
            raise NetworkError(f"WiFi config initialization failed: {e}")

    @property
    def is_ready(self) -> bool:
        return self._ready

    def validate_ssid(self, ssid: str) -> tuple[bool, str]:
        if not ssid:
            return False, "SSID cannot be empty"

        if len(ssid) < self.SSID_MIN_LENGTH:
            return False, f"SSID must be at least {self.SSID_MIN_LENGTH} character"

        if len(ssid) > self.SSID_MAX_LENGTH:
            return False, f"SSID cannot exceed {self.SSID_MAX_LENGTH} characters"

        try:
            normalized_ssid = unicodedata.normalize("NFKC", ssid)
        except Exception as e:
            get_module_logger(__name__).error(
                f"Unicode normalization failed for SSID: {e}"
            )
            return False, "SSID contains invalid Unicode characters"

        if not all(32 <= ord(c) <= 126 for c in normalized_ssid):
            return (
                False,
                "SSID must contain only printable ASCII characters",
            )

        return True, ""

    def validate_password(self, password: str) -> tuple[bool, str]:
        if not password:
            return False, "Password cannot be empty"

        if len(password) < self.PASSWORD_MIN_LENGTH:
            return (
                False,
                f"Password must be at least {self.PASSWORD_MIN_LENGTH} characters",
            )

        if len(password) > self.PASSWORD_MAX_LENGTH:
            return (
                False,
                f"Password cannot exceed {self.PASSWORD_MAX_LENGTH} characters",
            )

        try:
            normalized_password = unicodedata.normalize("NFKC", password)
        except Exception as e:
            get_module_logger(__name__).error(
                f"Unicode normalization failed for password: {e}"
            )
            return False, "Password contains invalid Unicode characters"

        if not all(32 <= ord(c) <= 126 for c in normalized_password):
            return (
                False,
                "Password must contain only printable ASCII characters (WPA2/WPA3 requirement)",
            )

        return True, ""

    def validate_channel(self, channel: int, band: str = "2.4GHz") -> tuple[bool, str]:
        if band == "2.4GHz":
            if channel not in self.VALID_CHANNELS_2GHZ:
                return (
                    False,
                    f"Invalid 2.4GHz channel. Valid: {self.VALID_CHANNELS_2GHZ}",
                )
        elif band == "5GHz":
            if channel not in self.VALID_CHANNELS_5GHZ:
                return False, f"Invalid 5GHz channel. Valid: {self.VALID_CHANNELS_5GHZ}"
        else:
            return False, f"Invalid band: {band}. Use '2.4GHz' or '5GHz'"

        if band == "5GHz" and radio_profile.is_dfs_channel(channel):
            if not get_config().network.WIFI_DFS_AP_ENABLED:
                return (
                    False,
                    f"Channel {channel} requires DFS radar detection, which this "
                    "radio cannot perform in AP mode (brcmfmac FullMAC has no "
                    "channel availability check). Pick a non-DFS channel, or set "
                    "WIFI_DFS_AP_ENABLED=true with an external mac80211 adapter.",
                )

        return True, ""

    def _allowed_channels_for(self, country_code: str, band: str) -> set[int]:
        try:
            from ...infrastructure.configuration.config_store import (
                WIFI_CHANNELS_BY_COUNTRY,
            )

            table = (
                WIFI_CHANNELS_BY_COUNTRY.get((country_code or "").upper())
                or WIFI_CHANNELS_BY_COUNTRY["DEFAULT"]
            )
            key = "5ghz" if band == radio_profile.BAND_5 else "2ghz"
            channels = set(table[key])
        except Exception as e:  # noqa: BLE001
            get_module_logger(__name__).debug(
                f"Regulatory channel table unavailable ({e}); using built-in list"
            )
            channels = set(
                self.VALID_CHANNELS_5GHZ
                if band == radio_profile.BAND_5
                else self.VALID_CHANNELS_2GHZ
            )

        if (
            band == radio_profile.BAND_5
            and not get_config().network.WIFI_DFS_AP_ENABLED
        ):
            channels -= radio_profile.DFS_CHANNELS
        return channels

    async def get_current_config(
        self, *, strict_read: bool = False
    ) -> WiFiConfig | None:
        try:
            content = (
                await self._read_hostapd_config_text(
                    repair_permissions=False, strict=True
                )
                if strict_read
                else await self._read_hostapd_config_text()
            )
            if content is None:
                return None
            config_dict, gadnet_meta = self._parse_hostapd_settings(content)

            def _int_setting(key: str, default: int) -> int:
                try:
                    return int(config_dict[key])
                except (KeyError, ValueError):
                    return default

            ssid = config_dict.get("ssid", "")
            password = config_dict.get("wpa_passphrase", "")
            interface = config_dict.get("interface", self.default_interface)
            channel = int(config_dict.get("channel", self.default_channel))
            hidden = config_dict.get("ignore_broadcast_ssid", "0") == "1"
            max_clients = min(_int_setting("max_num_sta", 50), 200)
            country_code = config_dict.get("country_code", "PL")
            security_mode = self._get_recorded_wifi_security(config_dict, gadnet_meta)
            band = radio_profile.channel_band(channel)

            channel_width = gadnet_meta.get("gadnet-channel-width", "")
            if channel_width not in radio_profile.CHANNEL_WIDTHS:
                if _int_setting("vht_oper_chwidth", 0) == 1:
                    channel_width = radio_profile.WIDTH_80
                elif "HT40" in config_dict.get("ht_capab", ""):
                    channel_width = radio_profile.WIDTH_40
                else:
                    channel_width = radio_profile.WIDTH_20

            pmf_mode = gadnet_meta.get("gadnet-pmf-mode", "")
            if pmf_mode not in radio_profile.PMF_MODES:
                pmf_mode = radio_profile.IEEE80211W_TO_PMF.get(
                    _int_setting("ieee80211w", 0), radio_profile.PMF_AUTO
                )

            try:
                tx_power_dbm = int(gadnet_meta.get("gadnet-tx-power-dbm", "0"))
            except ValueError:
                tx_power_dbm = 0

            if strict_read:
                key = self.config_metadata_key
                (record,) = await db.mget_primary([key])
                if record is None and not await db.absence_confirmed_primary(key):
                    raise ValueError("Unconfirmed WiFi configuration metadata")
                if record is not None and not isinstance(record, dict):
                    raise ValueError("Invalid WiFi configuration metadata")
                metadata = record or {}
            else:
                metadata = await db.get(self.config_metadata_key) or {}
            return WiFiConfig(
                ssid=ssid,
                password=password,
                interface=interface,
                channel=channel,
                security_mode=security_mode,
                hidden=hidden,
                max_clients=max_clients,
                country_code=country_code,
                channel_width=channel_width,
                tx_power_dbm=tx_power_dbm,
                pmf_mode=pmf_mode,
                wmm_enabled=config_dict.get("wmm_enabled", "1") == "1",
                beacon_interval=_int_setting("beacon_int", 100),
                dtim_period=_int_setting("dtim_period", 2),
                ap_max_inactivity=_int_setting("ap_max_inactivity", 300),
                rts_threshold=_int_setting("rts_threshold", -1),
                fragm_threshold=_int_setting("fragm_threshold", -1),
                disable_legacy_rates=(
                    band == radio_profile.BAND_24
                    and "supported_rates" in config_dict
                    and "10" not in config_dict["supported_rates"].split()
                ),
                he_enabled=config_dict.get("ieee80211ax", "0") == "1",
                last_modified=(
                    datetime.fromisoformat(metadata["last_modified"])
                    if metadata.get("last_modified")
                    else None
                ),
                modified_by=metadata.get("modified_by"),
            )
        except Exception as exc:
            if strict_read:
                raise
            get_module_logger(__name__).error(f"Error reading WiFi config: {exc}")
            return None

    async def get_saved_client_limits(self) -> tuple[int | None, int | None]:
        settings = await self._read_primary_hostapd_settings()
        if settings is None:
            return None, None
        directives, _ = settings

        def number(key: str, minimum: int, maximum: int) -> int | None:
            value = directives.get(key, "")
            if not re.fullmatch(r"[0-9]{1,5}", value):
                return None
            parsed = int(value)
            return parsed if minimum <= parsed <= maximum else None

        return number("max_num_sta", 0, 2007), number(
            "ap_max_inactivity",
            radio_profile.AP_MAX_INACTIVITY_MIN,
            radio_profile.AP_MAX_INACTIVITY_MAX,
        )

    async def get_saved_ssid_hidden(self) -> bool | None:
        settings = await self._read_primary_hostapd_settings()
        if settings is None:
            return None
        directives, _ = settings
        return {"0": False, "1": True, "2": True}.get(
            directives.get("ignore_broadcast_ssid", "")
        )

    async def get_saved_tx_power(self) -> int | None:
        settings = await self._read_primary_hostapd_settings()
        if settings is None:
            return None
        _, metadata = settings
        value = metadata.get("gadnet-tx-power-dbm", "")
        if not re.fullmatch(r"[0-9]{1,2}", value):
            return None
        power = int(value)
        return power if power <= radio_profile.TX_POWER_MAX_DBM else None

    async def get_saved_country(self) -> str | None:
        settings = await self._read_primary_hostapd_settings()
        if settings is None:
            return None
        directives, _ = settings
        country = directives.get("country_code", "")
        return country if re.fullmatch(r"[A-Z]{2}", country) else None

    async def get_saved_pmf_policy(self) -> tuple[str | None, str | None] | None:
        settings = await self._read_primary_hostapd_settings()
        if settings is None:
            return None

        directives, metadata = settings
        value = directives.get("ieee80211w", "")
        policy = (
            radio_profile.IEEE80211W_TO_PMF[int(value)]
            if value in {"0", "1", "2"}
            else None
        )
        preference = metadata.get("gadnet-pmf-mode")
        return policy, preference if preference in radio_profile.PMF_MODES else None

    async def get_saved_ap_isolation(self) -> tuple[str | None, bool | None] | None:
        settings = await self._read_primary_hostapd_settings()
        if settings is None:
            return None
        directives, _ = settings
        value = directives.get("ap_isolate")
        return directives.get("interface"), {"0": False, "1": True}.get(value)

    async def _read_primary_hostapd_settings(
        self,
    ) -> tuple[dict[str, str], dict[str, str]] | None:
        content = await self._read_hostapd_config_text(repair_permissions=False)
        if content is None:
            return None

        primary_lines = []
        for line in content.splitlines():
            if line.partition("=")[0].strip() == "bss":
                break
            primary_lines.append(line)
        return self._parse_hostapd_settings("\n".join(primary_lines))

    async def _read_hostapd_config_text(
        self, *, repair_permissions: bool = True, strict: bool = False
    ) -> str | None:
        logger = get_module_logger(__name__)
        config_path = self.hostapd_config_path
        try:
            file_mode = (await asyncio.to_thread(config_path.stat)).st_mode & 0o777
        except FileNotFoundError:
            logger.warning("hostapd config file does not exist")
            return None

        if file_mode & 0o077:
            if not repair_permissions:
                if strict:
                    raise PermissionError("Insecure hostapd configuration permissions")
                return None
            logger.warning(
                f"hostapd.conf has insecure permissions: {oct(file_mode)}, attempting to fix..."
            )
            try:
                await priv_chmod_async("600", str(config_path), timeout=5.0)
                logger.info("Fixed hostapd.conf permissions to 0600")
                stat_info = await asyncio.to_thread(config_path.stat)
                file_mode = stat_info.st_mode & 0o777
            except Exception as fix_error:
                logger.error(
                    f"Exception fixing permissions via gadnet-priv: {fix_error}"
                )

            if file_mode & 0o077:
                logger.error(
                    f"SECURITY: hostapd.conf has insecure permissions: {oct(file_mode)}"
                )
                logger.error(
                    "Expected: 0600 (owner read/write only). Fix with: chmod 600 /etc/hostapd/hostapd.conf"
                )
                raise PermissionError(
                    f"hostapd.conf has insecure permissions ({oct(file_mode)}). "
                    "Fix: chmod 600 /etc/hostapd/hostapd.conf"
                )

        try:
            stdout = await priv_read_async(str(config_path), timeout=5.0)
        except Exception as read_err:
            raise PermissionError(
                f"Cannot read hostapd config via gadnet-priv: {read_err}"
            ) from read_err
        return stdout.decode(errors="replace")

    @staticmethod
    def _parse_hostapd_settings(
        content: str,
    ) -> tuple[dict[str, str], dict[str, str]]:
        directives: dict[str, str] = {}
        metadata: dict[str, str] = {}
        for raw_line in content.split("\n"):
            line = raw_line.strip()
            if line.startswith("#"):
                comment = line.lstrip("#").strip()
                if comment.startswith("gadnet-"):
                    key, separator, value = comment.partition("=")
                    if separator:
                        metadata[key.strip()] = value.strip()
            else:
                key, separator, value = line.partition("=")
                if separator:
                    directives[key.strip()] = value.strip()
        return directives, metadata

    @staticmethod
    def _get_recorded_wifi_security(
        config_dict: dict[str, str], gadnet_meta: dict[str, str]
    ) -> WiFiSecurityMode:
        wpa_key_mgmt = config_dict.get("wpa_key_mgmt", "")
        has_sae = "SAE" in wpa_key_mgmt
        has_psk = "WPA-PSK" in wpa_key_mgmt
        if has_sae and has_psk:
            security_mode = WiFiSecurityMode.WPA2_WPA3
        elif has_sae:
            security_mode = WiFiSecurityMode.WPA3
        else:
            security_mode = WiFiSecurityMode.WPA2
        recorded_mode = gadnet_meta.get("gadnet-security-mode", "")
        if recorded_mode:
            try:
                security_mode = WiFiSecurityMode(recorded_mode)
            except ValueError:
                get_module_logger(__name__).debug(
                    f"Ignoring unknown recorded security mode {recorded_mode!r}"
                )
        return security_mode

    def _build_wifi_config(
        self,
        *,
        ssid: str,
        password: str,
        username: str,
        channel: int,
        security_mode: WiFiSecurityMode,
        hidden: bool,
        max_clients: int,
        country_code: str,
        radio: WiFiRadioSettings,
    ) -> WiFiConfig:
        return WiFiConfig(
            ssid=ssid,
            password=password,
            interface=self.default_interface,
            channel=channel,
            security_mode=security_mode,
            hidden=hidden,
            max_clients=max_clients,
            country_code=country_code,
            channel_width=radio.channel_width,
            tx_power_dbm=radio.tx_power_dbm,
            pmf_mode=radio.pmf_mode,
            wmm_enabled=radio.wmm_enabled,
            beacon_interval=radio.beacon_interval,
            dtim_period=radio.dtim_period,
            ap_max_inactivity=radio.ap_max_inactivity,
            rts_threshold=radio.rts_threshold,
            fragm_threshold=radio.fragm_threshold,
            disable_legacy_rates=radio.disable_legacy_rates,
            last_modified=datetime.now(UTC),
            modified_by=username,
        )

    async def save_config_only(
        self,
        ssid: str,
        password: str,
        username: str,
        channel: int | None = None,
        hidden: bool = False,
        security_mode: WiFiSecurityMode = WiFiSecurityMode.WPA2_WPA3,
        country_code: str = "PL",
        max_clients: int = 50,
        request_ip: str | None = None,
        radio: WiFiRadioSettings | None = None,
    ) -> tuple[bool, str, WiFiConfig | None, str]:
        self._invalidate_status_cache()
        try:
            get_module_logger(__name__).info(
                f"WiFi config save (no restart) requested by {username}"
            )

            rate_allowed, rate_error = await self._check_config_rate_limits(
                username, request_ip
            )
            if not rate_allowed:
                return False, rate_error or "", None, "ratelimit"

            radio = radio or WiFiRadioSettings.from_defaults()
            radio_valid, radio_error = self.validate_radio_settings(radio)
            if not radio_valid:
                get_module_logger(__name__).warning(
                    f"Invalid radio settings from {username}: {radio_error}"
                )
                return False, radio_error, None, "validation"

            inputs_valid, input_error, validated_channel = self._validate_config_inputs(
                ssid, password, channel, country_code, username
            )
            if not inputs_valid:
                return False, input_error, None, "validation"

            current_config = await self.get_current_config()

            backup_success = await self._backup_config(username)
            if not backup_success:
                get_module_logger(__name__).warning(
                    "Pre-change config backup failed; proceeding with save "
                    "(rollback point unavailable for the pending restart)"
                )

            new_config = self._build_wifi_config(
                ssid=ssid,
                password=password,
                username=username,
                channel=validated_channel,
                security_mode=security_mode,
                hidden=hidden,
                max_clients=max_clients,
                country_code=country_code,
                radio=radio,
            )

            he_bands = await self.resolve_he_bands(new_config.interface)
            config_content = self._generate_hostapd_config(
                new_config, he_bands=he_bands
            )
            write_success, write_error = await self._write_and_test_config(
                config_content
            )
            if not write_success:
                return False, write_error, None, "infra"

            await self._log_config_change(new_config, current_config, username)

            get_module_logger(__name__).info(
                f"WiFi config saved (restart pending): SSID={ssid}, "
                f"channel={validated_channel}, security={security_mode.value}"
            )
            return (
                True,
                "WiFi configuration saved. Restart pending.",
                new_config,
                "",
            )

        except Exception as e:
            get_module_logger(__name__).error(f"Error saving WiFi config: {e}")
            return False, f"Failed to save configuration: {e!s}", None, "infra"

    async def restart_hostapd_safe(
        self, *, restore_backup_on_failure: bool = True
    ) -> bool:
        succeeded = False
        try:
            await asyncio.sleep(1)

            get_module_logger(__name__).info("Starting deferred hostapd restart...")
            restart_success, restart_message = await self._restart_hostapd()

            if restart_success:
                succeeded = True
                get_module_logger(__name__).info(
                    "Deferred hostapd restart completed successfully"
                )
            else:
                get_module_logger(__name__).error(
                    f"Deferred hostapd restart failed: {restart_message}"
                )
                if restore_backup_on_failure:
                    await self._restore_latest_backup()
                    retry_success, retry_message = await self._restart_hostapd()
                    if retry_success:
                        succeeded = True
                        get_module_logger(__name__).info(
                            "hostapd restarted with restored backup config"
                        )
                    else:
                        get_module_logger(__name__).error(
                            f"hostapd retry also failed: {retry_message}"
                        )

            await self.apply_runtime_radio_settings()
        except Exception as e:
            get_module_logger(__name__).error(f"Error in deferred hostapd restart: {e}")
        return succeeded

    async def hostapd_rc_status(self, *, timeout: float = 10.0) -> str:
        from api.infrastructure.system.subprocess_manager import (
            run_command_with_timeout,
        )

        _, stdout, stderr = await run_command_with_timeout(
            ["doas", "/sbin/rc-service", "hostapd", "status"], timeout=timeout
        )
        output = (stdout + stderr).decode(errors="replace").lower()
        match = re.search(r"status:\s*([a-z]+)", output)
        return match.group(1) if match else ""

    async def _finish_production_ap_start(self, br_lan_mac: str | None) -> None:
        if br_lan_mac:
            await self._pin_bridge_mac_and_announce(br_lan_mac)

        await self._configure_wlan_port_isolation()

    async def _announce_production_ap_started(self) -> None:
        wifi_manager = await get_wifi_manager()
        current_config = await self.get_current_config()
        await wifi_manager.notify_ap_started(
            "production",
            {
                "ssid": (current_config.ssid if current_config else "unknown"),
                "channel": current_config.channel if current_config else 0,
                "interface": self.default_interface,
            },
        )
        get_module_logger(__name__).info(
            "Production AP state updated in WiFiStateManager"
        )
        await self._ensure_hostapd_survives_reboot()

    async def adopt_openrc_hostapd_start(self) -> bool:
        logger = get_module_logger(__name__)
        try:
            from ...core.config import _get_system_value

            budget = float(
                _get_system_value("HOSTAPD_BOOT_ADOPT_TIMEOUT_SECONDS", 180, int)
            )
            interval = 2.0
            loop = asyncio.get_running_loop()
            deadline = loop.time() + budget
            state = await self.hostapd_rc_status()
            while state == "starting" and loop.time() < deadline:
                await asyncio.sleep(interval)
                state = await self.hostapd_rc_status()

            if state == "started":
                br_lan_mac = (
                    None if (IS_WINDOWS or IS_DEVELOPMENT) else self._get_br_lan_mac()
                )
                await self._finish_production_ap_start(br_lan_mac)
                await self._announce_production_ap_started()
                await self.apply_runtime_radio_settings()
                logger.info("Production AP started by OpenRC and adopted")
                return True

            if state == "starting":
                logger.error(
                    f"hostapd still starting under OpenRC after {budget:.0f}s — "
                    "leaving it to OpenRC; the WiFi config was not touched"
                )
                return False

            logger.warning(
                f"OpenRC finished starting hostapd in state {state or 'unknown'!r} "
                "— restarting it with the config unchanged"
            )
            return await self.restart_hostapd_safe(restore_backup_on_failure=False)
        except Exception as e:
            logger.error(f"Error adopting the OpenRC hostapd start: {e}")
            return False

    async def apply_runtime_radio_settings(self) -> None:
        try:
            config = await self.get_current_config()
        except Exception as e:  # noqa: BLE001
            get_module_logger(__name__).debug(
                f"Cannot read config for runtime radio settings: {e}"
            )
            return
        if config is None:
            return
        await self._apply_tx_power(config.tx_power_dbm)

    async def update_config(
        self,
        ssid: str,
        password: str,
        username: str,
        channel: int | None = None,
        hidden: bool = False,
        security_mode: WiFiSecurityMode = WiFiSecurityMode.WPA2_WPA3,
        country_code: str = "PL",
        max_clients: int = 50,
        request_ip: str | None = None,
        radio: WiFiRadioSettings | None = None,
    ) -> tuple[bool, str]:
        self._invalidate_status_cache()
        try:
            get_module_logger(__name__).info(
                f"WiFi config update requested by {username}"
            )

            rate_allowed, rate_error = await self._check_config_rate_limits(
                username, request_ip
            )
            if not rate_allowed:
                return False, rate_error or ""

            radio = radio or WiFiRadioSettings.from_defaults()
            radio_valid, radio_error = self.validate_radio_settings(radio)
            if not radio_valid:
                get_module_logger(__name__).warning(
                    f"Invalid radio settings from {username}: {radio_error}"
                )
                return False, radio_error

            inputs_valid, input_error, validated_channel = self._validate_config_inputs(
                ssid, password, channel, country_code, username
            )
            if not inputs_valid:
                return False, input_error

            current_config = await self.get_current_config()

            backup_success = await self._backup_config(username)
            if not backup_success:
                get_module_logger(__name__).error(
                    "Failed to backup config before changes"
                )
                return False, "Configuration backup failed"

            new_config = self._build_wifi_config(
                ssid=ssid,
                password=password,
                username=username,
                channel=validated_channel,
                security_mode=security_mode,
                hidden=hidden,
                max_clients=max_clients,
                country_code=country_code,
                radio=radio,
            )

            he_bands = await self.resolve_he_bands(new_config.interface)
            config_content = self._generate_hostapd_config(
                new_config, he_bands=he_bands
            )
            write_success, write_error = await self._write_and_test_config(
                config_content
            )
            if not write_success:
                return False, write_error

            await self._log_config_change(new_config, current_config, username)

            restart_success, restart_message = await self._restart_hostapd()
            if not restart_success:
                get_module_logger(__name__).error(
                    f"Failed to restart hostapd: {restart_message}"
                )
                await self._restore_latest_backup()
                await self._restart_hostapd()
                return (
                    False,
                    f"Configuration applied but service restart failed: {restart_message}",
                )

            get_module_logger(__name__).info(
                f"WiFi configuration updated: SSID={ssid}, channel={validated_channel}, security={security_mode.value}"
            )
            return (
                True,
                "WiFi configuration updated successfully. Changes are now active.",
            )

        except Exception as e:
            get_module_logger(__name__).error(f"Error updating WiFi config: {e}")
            return False, f"Failed to update configuration: {e!s}"

    async def _check_config_rate_limits(
        self, username: str, request_ip: str | None
    ) -> tuple[bool, str | None]:
        from ...core.config import get_config
        from ...infrastructure.middleware.rate_limiting import (
            RateLimitStatus,
            check_auth_rate_limit,
        )

        wifi_rate_str = get_config().security.RATE_LIMIT_WIFI_CONFIG
        try:
            count_str, period = wifi_rate_str.split("/")
            user_limit = int(count_str)
            window_seconds = {"minute": 60, "hour": 3600, "day": 86400}.get(
                period, 3600
            )
        except (ValueError, AttributeError):
            user_limit = 10
            window_seconds = 3600
        ip_limit = max(user_limit + 5, int(user_limit * 1.5))

        if request_ip:
            ip_rate_status, ip_rate_details = await check_auth_rate_limit(
                identifier=f"wifi_config_ip:{request_ip}",
                limit=ip_limit,
                window_seconds=window_seconds,
            )

            if ip_rate_status == RateLimitStatus.LIMITED:
                retry_after = ip_rate_details.get("retry_after", 3600)
                get_module_logger(__name__).warning(
                    f"WiFi config IP rate limit exceeded for {request_ip}"
                )

                await audit_logger.log_security_event(
                    event_type="wifi_config_ip_rate_limit_exceeded",
                    username=username,
                    ip_address=request_ip,
                    details={
                        "retry_after": retry_after,
                        "timestamp": datetime.now(UTC).isoformat(),
                    },
                    severity="medium",
                )

                return (
                    False,
                    f"Too many configuration changes from this IP. Please wait {retry_after // 60} minutes.",
                )

        rate_status, rate_details = await check_auth_rate_limit(
            identifier=f"wifi_config:{username}",
            limit=user_limit,
            window_seconds=window_seconds,
        )

        if rate_status == RateLimitStatus.LIMITED:
            retry_after = rate_details.get("retry_after", 3600)
            get_module_logger(__name__).warning(
                f"WiFi config rate limit exceeded for {username}"
            )

            await audit_logger.log_security_event(
                event_type="wifi_config_rate_limit_exceeded",
                username=username,
                details={
                    "retry_after": retry_after,
                    "timestamp": datetime.now(UTC).isoformat(),
                },
                severity="medium",
            )

            return (
                False,
                f"Too many WiFi configuration changes. Please wait {retry_after // 60} minutes and try again.",
            )

        return True, None

    def _validate_config_inputs(
        self,
        ssid: str,
        password: str,
        channel: int | None,
        country_code: str,
        username: str,
    ) -> tuple[bool, str, int]:
        ssid_valid, ssid_error = self.validate_ssid(ssid)
        if not ssid_valid:
            get_module_logger(__name__).warning(
                f"Invalid SSID from {username}: {ssid_error}"
            )
            return False, ssid_error, 0

        password_valid, password_error = self.validate_password(password)
        if not password_valid:
            get_module_logger(__name__).warning(
                f"Invalid password from {username}: {password_error}"
            )
            return False, password_error, 0

        if channel is not None:
            validated_channel = channel
            band = "5GHz" if channel > 14 else "2.4GHz"
            channel_valid, channel_error = self.validate_channel(channel, band=band)
            if not channel_valid:
                get_module_logger(__name__).warning(
                    f"Invalid channel from {username}: {channel_error}"
                )
                return False, channel_error, 0
        else:
            validated_channel = self.default_channel

        if not re.match(r"^[A-Z]{2}$", country_code):
            return (
                False,
                "Country code must be 2 uppercase letters (e.g., 'PL', 'US', 'GB')",
                0,
            )

        return True, "", validated_channel

    def validate_radio_settings(self, radio: WiFiRadioSettings) -> tuple[bool, str]:
        if radio.channel_width not in radio_profile.CHANNEL_WIDTHS:
            return (
                False,
                "Channel width must be one of: "
                + ", ".join(radio_profile.CHANNEL_WIDTHS),
            )

        if radio.pmf_mode not in radio_profile.PMF_MODES:
            return (
                False,
                "Protected Management Frames mode must be one of: "
                + ", ".join(radio_profile.PMF_MODES),
            )

        if not (
            radio_profile.BEACON_INTERVAL_MIN
            <= radio.beacon_interval
            <= radio_profile.BEACON_INTERVAL_MAX
        ):
            return (
                False,
                f"Beacon interval must be {radio_profile.BEACON_INTERVAL_MIN}-"
                f"{radio_profile.BEACON_INTERVAL_MAX} TU",
            )

        if not (
            radio_profile.DTIM_PERIOD_MIN
            <= radio.dtim_period
            <= radio_profile.DTIM_PERIOD_MAX
        ):
            return (
                False,
                f"DTIM period must be {radio_profile.DTIM_PERIOD_MIN}-"
                f"{radio_profile.DTIM_PERIOD_MAX} beacons",
            )

        if not (
            radio_profile.AP_MAX_INACTIVITY_MIN
            <= radio.ap_max_inactivity
            <= radio_profile.AP_MAX_INACTIVITY_MAX
        ):
            return (
                False,
                f"Inactivity timeout must be {radio_profile.AP_MAX_INACTIVITY_MIN}-"
                f"{radio_profile.AP_MAX_INACTIVITY_MAX} seconds",
            )

        if radio.rts_threshold != -1 and not (
            0 <= radio.rts_threshold <= radio_profile.RTS_THRESHOLD_MAX
        ):
            return (
                False,
                f"RTS threshold must be -1 (off) or 0-{radio_profile.RTS_THRESHOLD_MAX}",
            )

        if radio.fragm_threshold != -1 and not (
            radio_profile.FRAGM_THRESHOLD_MIN
            <= radio.fragm_threshold
            <= radio_profile.FRAGM_THRESHOLD_MAX
        ):
            return (
                False,
                "Fragmentation threshold must be -1 (off) or "
                f"{radio_profile.FRAGM_THRESHOLD_MIN}-"
                f"{radio_profile.FRAGM_THRESHOLD_MAX}",
            )

        if not (0 <= radio.tx_power_dbm <= radio_profile.TX_POWER_MAX_DBM):
            return (
                False,
                "Transmit power must be 0 (regulatory maximum) or "
                f"1-{radio_profile.TX_POWER_MAX_DBM} dBm",
            )

        return True, ""

    async def resolve_auto_channel(self, band: str, country_code: str) -> int:
        allowed = sorted(self._allowed_channels_for(country_code, band))
        fallback = 6 if band == radio_profile.BAND_24 else 36
        if not allowed:
            return fallback
        if fallback not in allowed:
            fallback = allowed[0]

        if self._skip_system_ops:
            return fallback

        busy = await self._survey_channel_load(set(allowed))
        if not busy:
            get_module_logger(__name__).info(
                "No survey data for %s; auto channel falls back to %s",
                band,
                fallback,
            )
            return fallback

        best = min(busy, key=lambda ch: busy[ch])
        get_module_logger(__name__).info(
            "Auto channel picked %s on %s (busy ratio %.3f of %d surveyed)",
            best,
            band,
            busy[best],
            len(busy),
        )
        return best

    async def _survey_channel_load(self, allowed: set[int]) -> dict[int, float]:
        try:
            proc = await asyncio.create_subprocess_exec(
                "doas",
                "/usr/sbin/iw",
                "dev",
                self.default_interface,
                "survey",
                "dump",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                stdout_bytes, _ = await asyncio.wait_for(proc.communicate(), timeout=10)
            except TimeoutError:
                with contextlib.suppress(ProcessLookupError):
                    proc.kill()
                with contextlib.suppress(Exception):
                    await proc.wait()
                get_module_logger(__name__).warning("Channel survey timed out")
                return {}

            if proc.returncode != 0:
                return {}

            loads: dict[int, float] = {}
            current: int | None = None
            active = 0
            for line in stdout_bytes.decode("utf-8", errors="replace").splitlines():
                line = line.strip()
                if line.startswith("frequency:"):
                    current, active = None, 0
                    with contextlib.suppress(ValueError, IndexError):
                        freq = int(line.split()[1])
                        channel = (
                            (freq - 5000) // 5 if freq >= 5000 else (freq - 2407) // 5
                        )
                        if channel in allowed:
                            current = channel
                elif current is not None and line.startswith("channel active time:"):
                    with contextlib.suppress(ValueError, IndexError):
                        active = int(line.split()[3])
                elif current is not None and line.startswith("channel busy time:"):
                    with contextlib.suppress(ValueError, IndexError):
                        if active > 0:
                            loads[current] = int(line.split()[3]) / active
                    current = None
            return loads
        except Exception as e:  # noqa: BLE001
            get_module_logger(__name__).debug(f"Channel survey failed: {e}")
            return {}

    async def _apply_tx_power(self, tx_power_dbm: int) -> None:
        if self._skip_system_ops:
            return
        try:
            args = (
                ["set", "txpower", "auto"]
                if tx_power_dbm <= 0
                else ["set", "txpower", "fixed", str(tx_power_dbm * 100)]
            )
            proc = await asyncio.create_subprocess_exec(
                "doas",
                "/usr/sbin/iw",
                "dev",
                self.default_interface,
                *args,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            _, stderr_bytes = await asyncio.wait_for(proc.communicate(), timeout=5)
            if proc.returncode != 0:
                get_module_logger(__name__).warning(
                    "Could not set transmit power to %s dBm: %s",
                    tx_power_dbm or "auto",
                    stderr_bytes.decode(errors="replace").strip(),
                )
            else:
                get_module_logger(__name__).info(
                    "Transmit power set to %s",
                    f"{tx_power_dbm} dBm" if tx_power_dbm > 0 else "regulatory maximum",
                )
        except Exception as e:  # noqa: BLE001
            get_module_logger(__name__).warning(f"Transmit power apply failed: {e}")

    async def _write_and_test_config(self, config_content: str) -> tuple[bool, str]:
        try:
            temp_config_path = self.hostapd_config_path.with_suffix(".tmp")

            try:
                await priv_write_async(
                    str(temp_config_path),
                    config_content.encode(),
                    mode="600",
                    timeout=5.0,
                )
            except Exception as write_err:
                raise PermissionError(
                    f"Cannot write temp config: {write_err}"
                ) from write_err

            test_success = await self._test_config(
                temp_config_path, config_content=config_content
            )
            if not test_success:
                try:
                    await priv_remove_async(str(temp_config_path), timeout=5.0)
                except Exception as _silent_err:
                    _audit_silent_logger.debug(
                        f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                    )
                return False, "Configuration syntax test failed"

            try:
                from ...infrastructure.system.privileged import priv_move_async

                await priv_move_async(
                    str(temp_config_path),
                    str(self.hostapd_config_path),
                    timeout=5.0,
                )
            except Exception as mv_err:
                raise PermissionError(
                    f"Cannot move config into place: {mv_err}"
                ) from mv_err

            await priv_chmod_async("600", str(self.hostapd_config_path), timeout=5.0)

            get_module_logger(__name__).info(
                f"WiFi config file updated: {self.hostapd_config_path}"
            )
            return True, ""

        except Exception as write_error:
            get_module_logger(__name__).error(
                f"Failed to write config file: {write_error}"
            )
            await self._restore_latest_backup()
            return False, f"Failed to write configuration: {write_error}"

    async def _log_config_change(
        self, new_config: WiFiConfig, old_config: WiFiConfig | None, username: str
    ) -> None:
        metadata = {
            "last_modified": new_config.last_modified.isoformat(),
            "modified_by": username,
            "ssid": new_config.ssid,
            "channel": new_config.channel,
            "security_mode": new_config.security_mode.value,
            "change_timestamp": datetime.now(UTC).isoformat(),
        }
        await db.set(self.config_metadata_key, metadata)

        await audit_logger.log_security_event(
            event_type="wifi_config_changed",
            username=username,
            details={
                "old_ssid": old_config.ssid if old_config else None,
                "new_ssid": new_config.ssid,
                "channel": new_config.channel,
                "security_mode": new_config.security_mode.value,
                "timestamp": datetime.now(UTC).isoformat(),
            },
            severity="high",
        )

        if (
            new_config.security_mode == WiFiSecurityMode.WPA3
            and not get_config().security.WIFI_WPA3_SAE_AP_ENABLED
        ):
            await audit_logger.log_security_event(
                event_type="wifi_wpa3_downgraded_unsupported_radio",
                username=username,
                details={
                    "requested_security_mode": new_config.security_mode.value,
                    "effective_security_mode": "wpa2",
                    "reason": (
                        "built-in FullMAC radio cannot serve WPA3-SAE in AP mode; "
                        "set WIFI_WPA3_SAE_AP_ENABLED=true only with an external "
                        "mac80211 adapter"
                    ),
                    "timestamp": datetime.now(UTC).isoformat(),
                },
                severity="medium",
            )

        try:
            from ...infrastructure.notifications.notification_system import (
                notification_system,
            )

            await notification_system.send_security_alert(
                alert_id="wifi_config_changed",
                title="WiFi Configuration Changed",
                message=f"WiFi configuration was changed by {username}.\n"
                f"Old SSID: {old_config.ssid if old_config else 'N/A'}\n"
                f"New SSID: {new_config.ssid}\n"
                f"Channel: {new_config.channel}\n"
                f"Security: {new_config.security_mode.value}",
                severity="medium",
                source="wifi_config",
                details={
                    "username": username,
                    "old_ssid": old_config.ssid if old_config else None,
                    "new_ssid": new_config.ssid,
                    "channel": new_config.channel,
                    "security_mode": new_config.security_mode.value,
                    "timestamp": datetime.now(UTC).isoformat(),
                },
            )
        except Exception as notif_error:
            get_module_logger(__name__).warning(
                f"Failed to send WiFi config change notification: {notif_error}"
            )

    async def get_he_capability(
        self, interface: str | None = None
    ) -> he_capability.HeCapability:
        iface = interface or self.default_interface
        if self._skip_system_ops:
            return he_capability.HeCapability(
                iface, reason="not running on the router hardware"
            )
        return await he_capability.detect_he_capability(iface)

    async def resolve_he_bands(self, interface: str | None = None) -> frozenset[str]:
        mode = he_capability.normalize_ax_mode(
            getattr(get_config().network, "WIFI_80211AX_ENABLED", "auto")
        )
        if mode == he_capability.AX_MODE_OFF:
            return frozenset()
        cap = await self.get_he_capability(interface)
        if not cap.available:
            get_module_logger(__name__).info(
                "802.11ax not enabled on %s: %s", cap.interface, cap.reason
            )
        return cap.bands_for_config()

    @staticmethod
    def _render_hostapd_security(config: WiFiConfig, sae_ok: bool) -> str:
        if config.security_mode == WiFiSecurityMode.WPA2:
            wpa_key_mgmt = "WPA-PSK"
            pmf_value = "0"
        elif config.security_mode == WiFiSecurityMode.WPA3:
            if sae_ok:
                wpa_key_mgmt = "SAE"
                pmf_value = "2"
            else:
                wpa_key_mgmt = "WPA-PSK"
                pmf_value = "1"
                get_module_logger(__name__).warning(
                    "WPA3-only requested but WIFI_WPA3_SAE_AP_ENABLED is false "
                    "(built-in FullMAC radio cannot serve SAE in AP mode); "
                    "serving WPA2 + PMF-optional instead"
                )
        else:
            wpa_key_mgmt = "WPA-PSK SAE" if sae_ok else "WPA-PSK"
            pmf_value = "1"

        pmf_override = (config.pmf_mode or radio_profile.PMF_AUTO).strip().lower()
        if pmf_override in radio_profile.PMF_TO_IEEE80211W:
            requested_w = radio_profile.PMF_TO_IEEE80211W[pmf_override]
            if wpa_key_mgmt == "SAE" and requested_w < 2:
                get_module_logger(__name__).warning(
                    "PMF '%s' ignored: WPA3-SAE requires Protected Management "
                    "Frames, keeping ieee80211w=2",
                    pmf_override,
                )
            else:
                pmf_value = str(requested_w)
        sae_lines = "sae_pwe=2\nsae_require_mfp=1\n" if "SAE" in wpa_key_mgmt else ""
        return f"""# ===== Security Configuration =====
# Security mode: {config.security_mode.value}
auth_algs=1
wpa=2
wpa_passphrase={config.password}
wpa_key_mgmt={wpa_key_mgmt}
wpa_pairwise=CCMP
rsn_pairwise=CCMP
ieee80211w={pmf_value}
{sae_lines}
"""

    def _render_hostapd_radio(
        self, config: WiFiConfig, band: str, he_bands: frozenset[str]
    ) -> str:
        allowed = self._allowed_channels_for(config.country_code, band)
        plan = radio_profile.plan_width(config.channel, config.channel_width, allowed)
        if plan.downgrade_reason:
            get_module_logger(__name__).warning(
                "Channel width %s MHz requested on channel %s, serving %s MHz: %s",
                plan.requested,
                config.channel,
                plan.effective,
                plan.downgrade_reason,
            )

        width_lines = f"# Channel width: {plan.effective} MHz"
        if plan.requested != plan.effective:
            width_lines += f" (requested {plan.requested})"
        width_lines += "\n"
        if plan.ht_capab:
            width_lines += f"ht_capab={plan.ht_capab}\n"
        if plan.vht_oper_chwidth is not None and band == radio_profile.BAND_5:
            width_lines += f"vht_oper_chwidth={plan.vht_oper_chwidth}\n"
            if plan.vht_seg0_idx is not None:
                width_lines += f"vht_oper_centr_freq_seg0_idx={plan.vht_seg0_idx}\n"

        he_lines = ""
        if band in he_bands:
            he_lines = he_capability.he_config_lines(
                band, plan.vht_oper_chwidth, plan.vht_seg0_idx
            )

        dfs_lines = ""
        if radio_profile.is_dfs_channel(config.channel):
            dfs_lines = "# DFS channel: 802.11h spectrum management (radar detection + TPC)\nieee80211h=1\n"

        rate_lines = ""
        if config.disable_legacy_rates and band == radio_profile.BAND_24:
            rate_lines = (
                "# 802.11b (DSSS) rates dropped - OFDM-only rate set\n"
                f"supported_rates={radio_profile.OFDM_SUPPORTED_RATES}\n"
                f"basic_rates={radio_profile.OFDM_BASIC_RATES}\n"
            )
        return f"""# ===== Hardware Configuration =====
hw_mode={"a" if band == radio_profile.BAND_5 else "g"}
channel={config.channel}
ieee80211n=1
ieee80211ac={"1" if band == radio_profile.BAND_5 else "0"}
# 802.11e WMM/WME. Required for HT and VHT rates, so turning it off also drops
# the BSS to legacy 802.11a/g rates - hostapd will not run 11n without it.
wmm_enabled={"1" if config.wmm_enabled else "0"}
{width_lines}{he_lines}{dfs_lines}{rate_lines}
"""

    @staticmethod
    def _render_hostapd_network(config: WiFiConfig, ap_isolate: bool) -> str:
        threshold_lines = ""
        if config.rts_threshold >= 0:
            threshold_lines += f"rts_threshold={config.rts_threshold}\n"
        if config.fragm_threshold >= 0:
            threshold_lines += f"fragm_threshold={config.fragm_threshold}\n"
        ap_isolate_value = "1" if ap_isolate else "0"
        return f"""# ===== Network Settings =====
country_code={config.country_code}
max_num_sta={config.max_clients}
ignore_broadcast_ssid={"1" if config.hidden else "0"}

# ===== Timing and Power Saving =====
# beacon_int is in TU (1 TU = 1024 us), so 100 TU is about 102 ms.
beacon_int={config.beacon_interval}
# Beacons between buffered-multicast (DTIM) deliveries. Higher saves client
# battery and delays multicast, which mDNS and casting discovery notice.
dtim_period={config.dtim_period}
# Idle seconds before hostapd probes a station and then deauthenticates it.
ap_max_inactivity={config.ap_max_inactivity}
{threshold_lines}
# ===== Logging =====
logger_syslog=-1
logger_syslog_level=2
logger_stdout=-1
logger_stdout_level=2

# ===== Control Interface =====
ctrl_interface=/var/run/hostapd
ctrl_interface_group=0

# ===== Bridge Configuration =====
# WiFi clients will be bridged to br-lan
bridge=br-lan

# Zero Trust: do not relay station-to-station frames inside the AP. With this
# set, such frames go to br-lan and are adjudicated by the ZONE_* iptables
# matrix like every other path (the wlan0 bridge port is put in hairpin mode
# so the bridge may return them). Without it, WiFi<->WiFi traffic bypasses
# br_netfilter, the zone matrix, MAC_IP_PINNING and arptables entirely.
ap_isolate={ap_isolate_value}

"""

    def _generate_hostapd_config(
        self, config: WiFiConfig, he_bands: frozenset[str] = frozenset()
    ) -> str:
        settings = get_config()
        security = self._render_hostapd_security(
            config, settings.security.WIFI_WPA3_SAE_AP_ENABLED
        )
        radio = self._render_hostapd_radio(config, config.band(), he_bands)
        network = self._render_hostapd_network(config, settings.network.AP_ISOLATION)
        return f"""# hostapd.conf - gadnet.pl WiFi Configuration
# Generated: {datetime.now(UTC).isoformat()}
# Modified by: {config.modified_by or "system"}

# ===== Basic Configuration =====
interface={config.interface}
driver=nl80211
ssid={config.ssid}

{radio}{security}{network}# ===== Other Settings =====
# Enable 802.11d for country information
ieee80211d=1

# WPS is deliberately absent. WPS-PBC and especially the WPS PIN exchange are
# an authentication bypass by design (offline brute-force of the 8-digit PIN,
# CVE-2011-5053 class), and Zero Trust has no room for a button that enrols an
# unidentified device. Use the WiFi QR code instead - same convenience, no
# second credential path.

# ===== GADNET metadata =====
# Settings with no hostapd directive of their own, or whose requested value is
# not recoverable from the emitted one. Parsed back by
# WiFiConfigManager.get_current_config() so the admin form round-trips what the
# operator chose rather than what the radio could deliver.
# gadnet-security-mode={config.security_mode.value}
# gadnet-channel-width={config.channel_width}
# gadnet-pmf-mode={config.pmf_mode}
# gadnet-tx-power-dbm={config.tx_power_dbm}

# ===== Security Notice =====
# IMPORTANT: This configuration file contains sensitive information.
# File permissions: 600 (read/write by root only)
# Last modified: {config.last_modified.isoformat() if config.last_modified else "unknown"}
"""

    async def _backup_config(self, username: str) -> bool:
        try:
            if not self.hostapd_config_path.exists():
                get_module_logger(__name__).warning("No config file to backup")
                return True

            timestamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
            backup_filename = f"hostapd.conf.backup.{timestamp}"
            backup_path = self.backup_dir / backup_filename

            self.backup_dir.mkdir(parents=True, exist_ok=True)

            temp_backup = self.backup_dir / f"{backup_filename}.tmp"
            try:
                try:
                    stdout = await priv_read_async(
                        str(self.hostapd_config_path), timeout=5.0
                    )
                except Exception as read_err:
                    raise PermissionError(
                        f"Cannot read hostapd config for backup: {read_err}"
                    ) from read_err
                temp_backup.write_bytes(stdout)
                os.chmod(temp_backup, 0o600)
                os.rename(temp_backup, backup_path)
            except Exception:
                with contextlib.suppress(OSError):
                    temp_backup.unlink(missing_ok=True)
                raise

            get_module_logger(__name__).info(f"Config backed up to: {backup_path}")

            backup_metadata = {
                "timestamp": timestamp,
                "backup_path": str(backup_path),
                "created_by": username,
                "created_at": datetime.now(UTC).isoformat(),
            }
            await db.set(
                f"wifi_backup:{timestamp}", backup_metadata, expire=2592000
            )

            await self._cleanup_old_backups(keep_count=10)

            return True

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to backup config: {e}")
            return False

    async def _cleanup_old_backups(self, keep_count: int = 10) -> None:
        try:
            backup_files = sorted(
                self.backup_dir.glob("hostapd.conf.backup.*"),
                key=lambda p: p.stat().st_mtime,
                reverse=True,
            )

            for old_backup in backup_files[keep_count:]:
                old_backup.unlink()
                get_module_logger(__name__).debug(f"Removed old backup: {old_backup}")

        except Exception as e:
            get_module_logger(__name__).error(f"Error cleaning up old backups: {e}")

    async def _restore_latest_backup(self) -> bool:
        try:
            backup_files = sorted(
                self.backup_dir.glob("hostapd.conf.backup.*"),
                key=lambda p: p.stat().st_mtime,
                reverse=True,
            )

            if not backup_files:
                get_module_logger(__name__).error("No backup files found")
                return False

            latest_backup = backup_files[0]

            backup_text = latest_backup.read_text(encoding="utf-8", errors="replace")
            if not re.search(r"^wpa=[1-3]\s*$", backup_text, re.MULTILINE):
                get_module_logger(__name__).error(
                    f"Refusing to restore {latest_backup}: it describes an open "
                    "network, so it is not a GADNET WiFi config"
                )
                return False

            try:
                from ...infrastructure.system.privileged import priv_copy_async

                await priv_copy_async(
                    str(latest_backup),
                    str(self.hostapd_config_path),
                    timeout=5.0,
                )
            except Exception as cp_err:
                raise PermissionError(f"Cannot restore backup: {cp_err}") from cp_err
            await priv_chmod_async("600", str(self.hostapd_config_path), timeout=5.0)

            get_module_logger(__name__).info(
                f"Config restored from backup: {latest_backup}"
            )
            return True

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to restore backup: {e}")
            return False

    async def _test_config(
        self, config_path: Path, *, config_content: str = ""
    ) -> bool:
        if not config_content:
            get_module_logger(__name__).warning(
                "No config content provided for validation, skipping"
            )
            return True

        try:
            parsed: dict[str, str] = {}
            for line in config_content.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if "=" not in line:
                    continue
                key, _, value = line.partition("=")
                parsed[key.strip()] = value.strip()

            required_keys = {"interface", "ssid", "channel", "wpa", "wpa_passphrase"}
            missing = required_keys - parsed.keys()
            if missing:
                get_module_logger(__name__).error(
                    f"hostapd config missing required keys: {missing}"
                )
                return False

            try:
                channel = int(parsed["channel"])
            except ValueError:
                get_module_logger(__name__).error(
                    f"Invalid channel value (not numeric): {parsed['channel']}"
                )
                return False

            all_valid_channels = self.VALID_CHANNELS_2GHZ + self.VALID_CHANNELS_5GHZ
            if channel not in all_valid_channels:
                get_module_logger(__name__).error(
                    f"Channel {channel} not in valid range"
                )
                return False

            if "hw_mode" in parsed and parsed["hw_mode"] not in ("a", "b", "g"):
                get_module_logger(__name__).error(
                    f"Invalid hw_mode: {parsed['hw_mode']}"
                )
                return False

            if parsed["wpa"] not in ("1", "2"):
                get_module_logger(__name__).error(f"Invalid wpa value: {parsed['wpa']}")
                return False

            ssid_bytes = len(parsed["ssid"].encode("utf-8"))
            if ssid_bytes < 1 or ssid_bytes > 32:
                get_module_logger(__name__).error(
                    f"SSID length {ssid_bytes} bytes out of range (1-32)"
                )
                return False

            passphrase_len = len(parsed["wpa_passphrase"])
            if passphrase_len < 8 or passphrase_len > 63:
                get_module_logger(__name__).error(
                    f"WPA passphrase length {passphrase_len} out of range (8-63)"
                )
                return False

            get_module_logger(__name__).debug("hostapd config validation passed")
            return True

        except Exception as e:
            get_module_logger(__name__).error(f"Error validating config: {e}")
            return False

    async def _restart_hostapd(self) -> tuple[bool, str]:
        self._invalidate_status_cache()
        try:
            get_module_logger(__name__).info(
                "Restarting hostapd service (Production AP)..."
            )

            wifi_manager = await get_wifi_manager()

            interface_ready = await wifi_manager.request_interface_for_production_ap()
            if not interface_ready:
                get_module_logger(__name__).error(
                    "WiFi interface not available for Production AP"
                )
                return False, "WiFi interface busy or unavailable"

            get_module_logger(__name__).info(
                "WiFi interface acquired for Production AP"
            )

            cmd = ["doas", "/sbin/rc-service", "hostapd", "restart"]

            validator = CommandValidator()
            validation_result = validator.validate_command(cmd)
            if not validation_result.is_valid:
                await wifi_manager.notify_ap_stopped("production")
                return (
                    False,
                    f"Command validation failed: {', '.join(validation_result.errors)}",
                )

            br_lan_mac = None
            if not (IS_WINDOWS or IS_DEVELOPMENT):
                br_lan_mac = self._get_br_lan_mac()

            from api.infrastructure.system.subprocess_manager import (
                run_command_with_timeout,
            )

            return_code, _, stderr = await run_command_with_timeout(cmd, timeout=30.0)

            if return_code == 0:
                get_module_logger(__name__).info("hostapd process (re)started")

                await self._finish_production_ap_start(br_lan_mac)

                await asyncio.sleep(1)

                if await self.hostapd_rc_status() == "started":
                    await self._announce_production_ap_started()
                    return (
                        True,
                        "hostapd process restarted (client connectivity not yet confirmed)",
                    )
                await wifi_manager.notify_ap_stopped("production")
                return False, "hostapd service restarted but is not active"
            error_msg = stderr.decode().strip()
            get_module_logger(__name__).error(f"Failed to restart hostapd: {error_msg}")
            await wifi_manager.notify_ap_stopped("production")
            return False, f"Service restart failed: {error_msg}"

        except TimeoutError:
            get_module_logger(__name__).error("hostapd restart timed out")
            await _notify_production_restart_failure()
            return False, "Service restart timed out"
        except Exception as e:
            get_module_logger(__name__).error(f"Error restarting hostapd: {e}")
            await _notify_production_restart_failure()
            return False, f"Service restart error: {e!s}"

    def _get_br_lan_mac(self) -> str | None:
        logger = get_module_logger(__name__)
        mac_re = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
        persistent_path = Path(_data_subpath("br-lan-original-mac"))
        sysfs_path = Path("/sys/class/net/br-lan/address")

        if persistent_path.exists():
            saved_mac = persistent_path.read_text().strip()
            if mac_re.match(saved_mac):
                logger.debug(f"Using persistent br-lan MAC: {saved_mac}")
                return saved_mac
            logger.warning(f"Invalid MAC in persistent file: {saved_mac!r}")

        if not sysfs_path.exists():
            logger.warning("br-lan interface not found in sysfs")
            return None

        current_mac = sysfs_path.read_text().strip()
        if not mac_re.match(current_mac):
            logger.warning(f"Invalid MAC from sysfs: {current_mac!r}")
            return None

        try:
            persistent_path.parent.mkdir(parents=True, exist_ok=True)
            persistent_path.write_text(current_mac + "\n")
            logger.info(
                f"Saved original br-lan MAC to {persistent_path}: {current_mac}"
            )
        except OSError as e:
            logger.warning(f"Could not save persistent MAC file: {e}")

        return current_mac

    async def _ensure_hostapd_survives_reboot(self) -> None:
        await self._write_hostapd_ordering_override()
        try:
            from api.infrastructure.system.subprocess_manager import (
                run_command_with_timeout,
            )

            ret, _, stderr = await run_command_with_timeout(
                ["doas", "/sbin/rc-update", "add", "hostapd", "default"],
                timeout=10.0,
            )
            if ret == 0:
                get_module_logger(__name__).info(
                    "hostapd registered in the default runlevel (AP survives reboot)"
                )
            else:
                get_module_logger(__name__).warning(
                    "Could not add hostapd to the default runlevel — the AP will "
                    "not come up after a reboot until WiFi settings are saved "
                    f"again: {stderr.decode(errors='replace').strip()}"
                )
        except Exception as e:
            get_module_logger(__name__).warning(
                f"hostapd runlevel registration failed (AP will not survive reboot): {e}"
            )

    async def _write_hostapd_ordering_override(self) -> None:
        content = (
            "# Managed by GADNET — do not edit by hand.\n"
            "# Generated by wifi_config._write_hostapd_ordering_override().\n"
            "#\n"
            "# Order hostapd after the gadnet service, whose start_pre() unblocks\n"
            "# rfkill, sets the regulatory domain and brings wlan0 up. Stock Alpine\n"
            "# hostapd only declares `need net`, which is satisfied ~1 s before the\n"
            "# radio is usable on the RPi5 — see device-forensics-2026-09-14 D14-01.\n"
            'rc_after="gadnet"\n'
        )
        _confd_path = _hostapd_confd_path()
        try:
            from api.infrastructure.system.privileged import priv_write_async

            if IS_WINDOWS or IS_DEVELOPMENT:
                await priv_write_async(_confd_path, content, mode="644", timeout=10.0)
            else:
                from ...infrastructure.system.privileged import _run_async

                if _confd_path != "/etc/conf.d/hostapd":
                    raise ValueError("HOSTAPD_CONFD must be /etc/conf.d/hostapd")
                await _run_async("hostapd_ordering", [], None, 10.0)
            get_module_logger(__name__).info(
                f"hostapd ordering override written to {_confd_path} "
                "(starts after gadnet, so wlan0 is ready)"
            )
        except Exception as e:
            get_module_logger(__name__).warning(
                "Could not write the hostapd ordering override to "
                f"{_confd_path} — hostapd may start before wlan0 is ready "
                f"and die silently at boot: {e}"
            )

    async def _configure_wlan_port_isolation(self) -> None:
        logger = get_module_logger(__name__)

        if IS_WINDOWS or IS_DEVELOPMENT:
            return

        try:
            from api.infrastructure.system.subprocess_manager import (
                run_command_with_timeout,
            )

            from ...core.config import _get_system_value

            wlan_iface = _get_system_value("WLAN_INTERFACE", "wlan0")
            if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", str(wlan_iface)):
                logger.warning(
                    f"Refusing to set hairpin: implausible interface name {wlan_iface!r}"
                )
                return

            desired = "on" if get_config().network.AP_ISOLATION else "off"
            return_code, _stdout, stderr = await run_command_with_timeout(
                [
                    "doas",
                    "/sbin/bridge",
                    "link",
                    "set",
                    "dev",
                    wlan_iface,
                    "hairpin",
                    desired,
                ],
                timeout=10.0,
            )
            if return_code == 0:
                logger.info(
                    f"Bridge port {wlan_iface}: hairpin {desired} (ap_isolate companion)"
                )
            else:
                logger.warning(
                    f"Failed to set hairpin {desired} on {wlan_iface} "
                    f"(rc={return_code}): "
                    f"{stderr.decode(errors='replace').strip()[:200]} - "
                    f"WiFi-to-WiFi traffic may be dropped while ap_isolate is on"
                )
        except Exception as e:
            logger.warning(f"Bridge hairpin configuration failed: {e}")

    async def _pin_bridge_mac_and_announce(self, br_lan_mac: str) -> None:
        logger = get_module_logger(__name__)

        if IS_WINDOWS or IS_DEVELOPMENT:
            return

        try:
            from api.infrastructure.system.subprocess_manager import (
                run_command_with_timeout,
            )

            if not br_lan_mac:
                logger.warning("Cannot pin br-lan MAC: no MAC provided")
                return

            from api.infrastructure.validation.validators.unified import (
                MAC_PATTERN,
            )

            if not MAC_PATTERN.fullmatch(br_lan_mac):
                logger.error(
                    "MAC pin refused: br_lan_mac does not match canonical "
                    "MAC allowlist — potential sysfs corruption or rename race"
                )
                return

            validator = CommandValidator()

            pin_args = ["link", "set", "br-lan", "address", br_lan_mac]
            pin_cmd = priv_command_argv("ip", *pin_args)
            validation_result = validator.validate_command(["/sbin/ip", *pin_args])
            if not validation_result.is_valid:
                logger.error(
                    f"MAC pin command validation failed: {', '.join(validation_result.errors)}"
                )
                return
            rc, _, stderr = await run_command_with_timeout(pin_cmd, timeout=10.0)
            if rc == 0:
                logger.info(f"Pinned br-lan MAC to saved value: {br_lan_mac}")
                actual_mac_path = Path("/sys/class/net/br-lan/address")
                if actual_mac_path.exists():
                    actual = actual_mac_path.read_text().strip()
                    if actual != br_lan_mac:
                        logger.error(
                            f"MAC pin verification failed: expected {br_lan_mac}, got {actual}"
                        )
            else:
                logger.error(f"Failed to pin br-lan MAC: {stderr.decode().strip()}")
                return

            router_ip = get_config().network.ROUTER_IP
            import ipaddress

            try:
                ipaddress.IPv4Address(router_ip)
            except (ipaddress.AddressValueError, ValueError):
                logger.error(
                    "Gratuitous ARP refused: ROUTER_IP is not a valid IPv4 "
                    "literal (system.conf drift?)"
                )
                return
            arp_cmd = [
                "doas",
                "/usr/sbin/arping",
                "-A",
                "-c",
                "3",
                "-I",
                "br-lan",
                router_ip,
            ]
            validation_result = validator.validate_command(arp_cmd)
            if not validation_result.is_valid:
                logger.error(
                    f"ARP command validation failed: {', '.join(validation_result.errors)}"
                )
                return
            rc, _, stderr = await run_command_with_timeout(arp_cmd, timeout=15.0)
            if rc == 0:
                logger.info(f"Sent gratuitous ARP on br-lan for {router_ip}")
            else:
                logger.warning(f"Gratuitous ARP failed: {stderr.decode().strip()}")

        except Exception as e:
            logger.error(f"Error in bridge MAC pinning: {e}")

    _status_cache: tuple[float, dict[str, Any]] | None = None

    _stations_cache: tuple[float, list[dict[str, Any]]] | None = None

    def _invalidate_status_cache(self) -> None:
        self._status_cache = None
        self._stations_cache = None

    async def get_wifi_status(self) -> dict[str, Any]:
        from time import monotonic as _monotonic

        from ...core.config import _get_system_value

        cached = self._status_cache
        if cached is not None and _monotonic() < cached[0]:
            return dict(cached[1])
        cache_ttl = int(_get_system_value("WIFI_STATUS_CACHE_TTL_SEC", 10, int))

        try:
            status = await self._setup_wifi_status()
            if status is None:
                status = await self._production_wifi_status()
            if cache_ttl > 0 and status.get("service_state") != "unknown":
                self._status_cache = (_monotonic() + cache_ttl, dict(status))
            return status
        except Exception as e:
            get_module_logger(__name__).error(f"Error getting WiFi status: {e}")
            return {
                "service_active": False,
                "service_state": "unknown",
                "mode": "error",
                "config_exists": False,
                "ssid": None,
                "channel": None,
                "security_mode": None,
                "hidden": False,
                "connected_clients": None,
                "connected_clients_error": True,
                "last_modified": None,
                "modified_by": None,
                "error": str(e),
            }

    async def _setup_wifi_status(self) -> dict[str, Any] | None:
        try:
            wifi_mgr = await get_wifi_manager()
            current_state = await wifi_mgr.get_state()

            if current_state.value.startswith("setup_ap"):
                ap_info = wifi_mgr._current_ap_info
                connected_clients = await self._get_connected_clients_count()
                return {
                    "service_active": True,
                    "service_state": "started",
                    "mode": "setup_ap",
                    "config_exists": self.hostapd_config_path.exists(),
                    "ssid": ap_info.get("ssid", "GADNET-Setup"),
                    "channel": ap_info.get("channel"),
                    "security_mode": ap_info.get("security_mode"),
                    "hidden": False,
                    "connected_clients": connected_clients,
                    "connected_clients_error": (connected_clients is None),
                    "last_modified": None,
                    "modified_by": None,
                }
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "Suppressed exception (F3.17 audit best-effort cleanup)",
                exc_info=_audit_exc,
            )
        return None

    async def _production_wifi_status(self) -> dict[str, Any]:
        from ...core.config import _get_system_value

        rc_timeout = float(_get_system_value("WIFI_STATUS_RC_TIMEOUT_SEC", 2, int))

        state, current_config, connected_clients = await asyncio.gather(
            self.hostapd_rc_status(timeout=rc_timeout),
            self.get_current_config(),
            self._get_connected_clients_count(),
        )
        status = self._format_production_wifi_status(
            state == "started", current_config, connected_clients
        )
        return {**status, "service_state": state or "unknown"}

    def _format_production_wifi_status(
        self,
        service_active: bool,
        current_config: WiFiConfig | None,
        connected_clients: int | None,
    ) -> dict[str, Any]:
        return {
            "service_active": service_active,
            "mode": "production",
            "config_exists": self.hostapd_config_path.exists(),
            "ssid": current_config.ssid if current_config else None,
            "channel": current_config.channel if current_config else None,
            "band": (
                None
                if not (current_config and current_config.channel)
                else ("2.4GHz" if current_config.channel <= 14 else "5GHz")
            ),
            "security_mode": (
                current_config.security_mode.value if current_config else None
            ),
            "hidden": current_config.hidden if current_config else False,
            "connected_clients": connected_clients,
            "connected_clients_error": connected_clients is None,
            "channel_width": (current_config.channel_width if current_config else None),
            "effective_channel_width": (
                radio_profile.plan_width(
                    current_config.channel,
                    current_config.channel_width,
                    self._allowed_channels_for(
                        current_config.country_code, current_config.band()
                    ),
                ).effective
                if current_config
                else None
            ),
            "dfs_channel": (
                radio_profile.is_dfs_channel(current_config.channel)
                if current_config
                else False
            ),
            "pmf_mode": current_config.pmf_mode if current_config else None,
            "wifi6_11ax": (current_config.he_enabled if current_config else False),
            "tx_power_dbm": (current_config.tx_power_dbm if current_config else None),
            "wmm_enabled": (current_config.wmm_enabled if current_config else None),
            "beacon_interval": (
                current_config.beacon_interval if current_config else None
            ),
            "dtim_period": current_config.dtim_period if current_config else None,
            "country_code": (current_config.country_code if current_config else None),
            "max_clients": current_config.max_clients if current_config else None,
            "last_modified": (
                current_config.last_modified.isoformat()
                if current_config and current_config.last_modified
                else None
            ),
            "modified_by": current_config.modified_by if current_config else None,
        }

    async def _get_connected_clients_count(self) -> int | None:
        try:
            stations = await self.get_connected_stations()
            return sum(1 for s in stations if s.get("is_online"))
        except Exception as e:
            get_module_logger(__name__).warning(
                f"Could not get connected clients count: {e}"
            )
            return None

    async def get_connected_stations(self) -> list[dict[str, Any]]:
        from time import monotonic as _monotonic

        from ...core.config import _get_system_value

        cached = self._stations_cache
        if cached is not None and _monotonic() < cached[0]:
            return [dict(s) for s in cached[1]]
        cache_ttl = int(_get_system_value("WIFI_STATIONS_CACHE_TTL_SEC", 10, int))

        live_by_mac = await self._read_live_stations()
        registry = await self._registered_wifi_stations()
        stations: list[dict[str, Any]] = []
        for mac, dev in registry.items():
            live = live_by_mac.pop(mac, None)
            is_online = True if live is not None else bool(dev.get("is_online", False))
            stations.append(
                {
                    "mac": mac,
                    "hostname": dev.get("hostname") or "unknown",
                    "name": dev.get("name"),
                    "name_source": dev.get("name_source"),
                    "icon": dev.get("icon"),
                    "vendor": dev.get("vendor"),
                    "ip_address": dev.get("ip_address"),
                    "device_type": dev.get("device_type") or "unknown",
                    "zone": dev.get("zone") or "isolation",
                    "is_online": is_online,
                    "last_seen": dev.get("last_seen"),
                    **self._station_link_fields(live),
                }
            )

        stations.extend(await self._describe_unregistered_stations(live_by_mac))

        stations.sort(key=lambda s: (not s["is_online"], (s["hostname"] or "").lower()))
        if cache_ttl > 0:
            self._stations_cache = (
                _monotonic() + cache_ttl,
                [dict(s) for s in stations],
            )
        return stations

    async def _read_live_stations(self) -> dict[str, dict[str, Any]]:
        live_by_mac: dict[str, dict[str, Any]] = {}
        if not self._skip_system_ops:
            try:
                from api.infrastructure.system.command_executor import (
                    CommandExecutor,
                )

                result = await CommandExecutor.execute_validated_command(
                    cmd=["hostapd_cli", "all_sta"],
                    command_type="device",
                    ignore_errors=True,
                    timeout_seconds=5,
                )
                if result.return_code == 0:
                    for st in self._parse_all_sta(result.stdout or ""):
                        live_by_mac[st["mac"]] = st
                else:
                    get_module_logger(__name__).debug(
                        f"hostapd_cli all_sta exited {result.return_code}: "
                        f"{(result.stderr or '')[:120]}"
                    )
            except Exception as e:
                get_module_logger(__name__).warning(
                    f"Could not enumerate live WiFi stations: {e}"
                )
        return live_by_mac

    @staticmethod
    async def _registered_wifi_stations() -> dict[str, dict[str, Any]]:
        registry: dict[str, dict[str, Any]] = {}
        try:
            from api.devices.manager import device_manager

            for dev in await device_manager.get_all_devices():
                if (dev.get("connection_type") or "") != "wifi":
                    continue
                mac = (dev.get("mac_address") or "").lower()
                if mac:
                    registry[mac] = dev
        except Exception as exc:
            get_module_logger(__name__).debug(
                f"WiFi stations: device registry unavailable: {exc}"
            )
        return registry

    async def _describe_unregistered_stations(
        self, live_by_mac: dict[str, dict[str, Any]]
    ) -> list[dict[str, Any]]:
        if not live_by_mac:
            return []
        from api.network.zones.manager import zone_manager

        try:
            from api.devices.identity import resolve_identities

            identities = await resolve_identities(live_by_mac.keys())
        except Exception:  # noqa: BLE001
            identities = {}

        stations: list[dict[str, Any]] = []
        for mac, live in live_by_mac.items():
            try:
                zone = await zone_manager.get_device_zone(mac) or "isolation"
            except Exception:
                zone = "isolation"
            identity = identities.get(mac.lower())
            stations.append(
                {
                    "mac": mac,
                    "hostname": (identity.hostname if identity else None) or "unknown",
                    "name": identity.name if identity else None,
                    "name_source": identity.name_source if identity else None,
                    "icon": identity.icon if identity else None,
                    "vendor": identity.vendor if identity else None,
                    "ip_address": identity.ip if identity else None,
                    "device_type": identity.device_type if identity else "unknown",
                    "zone": zone,
                    "is_online": True,
                    "last_seen": None,
                    **self._station_link_fields(live),
                }
            )
        return stations

    @staticmethod
    def _station_link_fields(live: dict[str, Any] | None) -> dict[str, Any]:
        link = live or {}
        return {
            "signal_dbm": link.get("signal_dbm"),
            "rx_rate_mbps": link.get("rx_rate_mbps"),
            "tx_rate_mbps": link.get("tx_rate_mbps"),
            "connected_time_sec": link.get("connected_time_sec"),
        }

    @staticmethod
    def _parse_all_sta(text: str) -> list[dict[str, Any]]:
        mac_re = re.compile(r"^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
        num_re = re.compile(r"-?\d+(?:\.\d+)?")
        stations: list[dict[str, Any]] = []
        current: dict[str, Any] | None = None

        def _lead_number(value: str) -> float | None:
            m = num_re.search(value)
            return float(m.group()) if m else None

        for raw in text.splitlines():
            line = raw.strip()
            if not line:
                continue
            if mac_re.match(line):
                current = {
                    "mac": line.lower(),
                    "signal_dbm": None,
                    "rx_rate_mbps": None,
                    "tx_rate_mbps": None,
                    "connected_time_sec": None,
                }
                stations.append(current)
                continue
            if current is None or "=" not in line:
                continue
            key, _, value = line.partition("=")
            key = key.strip()
            num = _lead_number(value.strip())
            if num is None:
                continue
            if key == "signal":
                current["signal_dbm"] = int(num)
            elif key in ("rx_rate_info", "rx_rate"):
                current["rx_rate_mbps"] = num
            elif key in ("tx_rate_info", "tx_rate"):
                current["tx_rate_mbps"] = num
            elif key == "connected_time":
                current["connected_time_sec"] = int(num)
        return stations

    async def get_password_for_qr(self) -> str | None:
        try:
            if not await asyncio.to_thread(self.hostapd_config_path.exists):
                return None

            try:
                stdout = await priv_read_async(
                    str(self.hostapd_config_path), timeout=5.0
                )
            except Exception as e:
                get_module_logger(__name__).error(
                    f"Cannot read hostapd config via gadnet-priv: {e}"
                )
                return None

            content = stdout.decode(encoding="utf-8", errors="replace")
            for line in content.splitlines():
                stripped = line.strip()
                if stripped.startswith("wpa_passphrase="):
                    return stripped.split("=", 1)[1]

            return None
        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to read password from hostapd config: {e}"
            )
            return None

    def generate_random_credentials(self) -> tuple[str, str]:
        unique_id = secrets.token_hex(3).upper()
        ssid = f"GadNet-{unique_id}"

        chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789"
        password = "".join(secrets.choice(chars) for _ in range(16))

        return ssid, password


wifi_config_manager = WiFiConfigManager()
