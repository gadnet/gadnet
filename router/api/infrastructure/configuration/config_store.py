#!/usr/bin/env python3

import json
from datetime import UTC, datetime
from typing import Any, Optional

from ...core.database import get_db
from ...infrastructure.logging.logger_factory import get_module_logger

_audit_silent_logger = get_module_logger(__name__)
CONFIG_PREFIX = "config:"
UI_PREFIX = f"{CONFIG_PREFIX}ui:"
SYSTEM_PREFIX = f"{CONFIG_PREFIX}system:"
SETUP_PREFIX = f"{CONFIG_PREFIX}setup:"

CONFIG_FILE_PATH = "/etc/gadnet/config/settings.json"
BACKUP_FILE_PATH = "/etc/gadnet/config/settings.json.backup"

DEFAULT_DEVICE_TYPES = [
    {"value": "desktop", "label": "Desktop", "icon": "monitor"},
    {"value": "laptop", "label": "Laptop", "icon": "laptop"},
    {"value": "mobile", "label": "Mobile Phone", "icon": "smartphone"},
    {"value": "tablet", "label": "Tablet", "icon": "tablet"},
    {"value": "iot", "label": "IoT Device", "icon": "cpu"},
    {"value": "camera", "label": "Camera", "icon": "camera"},
    {"value": "router", "label": "Router", "icon": "router"},
    {"value": "switch", "label": "Network Switch", "icon": "git-branch"},
    {"value": "server", "label": "Server", "icon": "server"},
    {"value": "printer", "label": "Printer", "icon": "printer"},
    {"value": "smart_tv", "label": "Smart TV", "icon": "tv"},
    {"value": "gaming", "label": "Gaming Console", "icon": "gamepad-2"},
    {"value": "nas", "label": "NAS Storage", "icon": "hard-drive"},
    {"value": "unknown", "label": "Unknown", "icon": "help-circle"},
]

DEFAULT_TIMEZONES = [
    "UTC",
    "Europe/Warsaw",
    "Europe/London",
    "Europe/Paris",
    "Europe/Berlin",
    "Europe/Moscow",
    "America/New_York",
    "America/Chicago",
    "America/Denver",
    "America/Los_Angeles",
    "Asia/Tokyo",
    "Asia/Shanghai",
    "Asia/Singapore",
    "Australia/Sydney",
]

DEFAULT_HOLIDAY_CALENDARS = [
    {"value": "PL", "label": "Poland"},
    {"value": "US", "label": "United States"},
    {"value": "GB", "label": "United Kingdom"},
    {"value": "DE", "label": "Germany"},
    {"value": "FR", "label": "France"},
    {"value": "ES", "label": "Spain"},
    {"value": "IT", "label": "Italy"},
    {"value": "NL", "label": "Netherlands"},
    {"value": "BE", "label": "Belgium"},
    {"value": "AT", "label": "Austria"},
    {"value": "CH", "label": "Switzerland"},
    {"value": "CZ", "label": "Czech Republic"},
    {"value": "SK", "label": "Slovakia"},
    {"value": "UA", "label": "Ukraine"},
]

DEFAULT_SESSION_MODES = [
    {
        "value": "disabled",
        "label": "Disabled (MAC only)",
        "description": "No session management, MAC-based access only",
    },
    {
        "value": "per_device",
        "label": "Per Device",
        "description": "Each device maintains its own session",
    },
    {
        "value": "per_user",
        "label": "Per User",
        "description": "User session shared across all devices",
    },
    {
        "value": "per_user_with_schedule",
        "label": "Per User + Schedule",
        "description": "User session with time-based restrictions",
    },
]

DEFAULT_TIMEOUT_OPTIONS = [
    {"value": 0, "label": "No Timeout"},
    {"value": 15, "label": "15 minutes"},
    {"value": 30, "label": "30 minutes"},
    {"value": 60, "label": "1 hour"},
    {"value": 120, "label": "2 hours"},
    {"value": 240, "label": "4 hours"},
    {"value": 480, "label": "8 hours"},
    {"value": 720, "label": "12 hours"},
    {"value": 1440, "label": "24 hours"},
]

DEFAULT_UNAUTHORIZED_ACTIONS = [
    {
        "value": "block",
        "label": "Block (deny access)",
        "description": "Completely block network access",
    },
    {
        "value": "quarantine",
        "label": "Quarantine (captive portal)",
        "description": "Redirect to captive portal for re-authentication",
    },
    {
        "value": "isolation",
        "label": "Isolation (LAN only)",
        "description": "Allow local network only, no internet",
    },
]

DEFAULT_QOS_PRIORITIES = [
    {"value": 0, "label": "Lowest (0)"},
    {"value": 1, "label": "Low (1)"},
    {"value": 2, "label": "Below Normal (2)"},
    {"value": 3, "label": "Normal (3)"},
    {"value": 4, "label": "Above Normal (4)"},
    {"value": 5, "label": "High (5)"},
    {"value": 6, "label": "Higher (6)"},
    {"value": 7, "label": "Highest (7)"},
]

DEFAULT_ZONE_COLORS = {
    "admin": "#3b82f6",
    "trusted": "#22c55e",
    "guest": "#f59e0b",
    "iot": "#8b5cf6",
    "isolation": "#ef4444",
    "default": "#6b7280",
}

DEFAULT_DEVICE_TAGS = [
    {"value": "server", "label": "Server", "color": "#3b82f6"},
    {"value": "workstation", "label": "Workstation", "color": "#22c55e"},
    {"value": "laptop", "label": "Laptop", "color": "#10b981"},
    {"value": "mobile", "label": "Mobile Device", "color": "#f59e0b"},
    {"value": "tablet", "label": "Tablet", "color": "#f97316"},
    {"value": "iot", "label": "IoT Device", "color": "#8b5cf6"},
    {"value": "printer", "label": "Printer", "color": "#6b7280"},
    {"value": "camera", "label": "Camera", "color": "#ef4444"},
    {"value": "network", "label": "Network Equipment", "color": "#06b6d4"},
    {"value": "voip", "label": "VoIP Phone", "color": "#14b8a6"},
    {"value": "storage", "label": "Storage/NAS", "color": "#0ea5e9"},
    {"value": "security", "label": "Security", "color": "#dc2626"},
    {"value": "climate", "label": "Climate/HVAC", "color": "#84cc16"},
    {"value": "automation", "label": "Automation", "color": "#a855f7"},
    {"value": "display", "label": "Display/TV", "color": "#ec4899"},
    {"value": "guest", "label": "Guest", "color": "#64748b"},
    {"value": "contractor", "label": "Contractor", "color": "#f43f5e"},
    {"value": "critical", "label": "Critical", "color": "#b91c1c"},
    {"value": "temporary", "label": "Temporary", "color": "#fbbf24"},
    {"value": "blocked", "label": "Blocked", "color": "#991b1b"},
]

DEFAULT_WIFI_SECURITY_MODES = [
    {"value": "wpa2", "label": "WPA2 Only"},
    {"value": "wpa3", "label": "WPA3 Only"},
    {"value": "wpa2_wpa3", "label": "WPA2/WPA3 (Recommended)"},
]

WIFI_CHANNELS_BY_COUNTRY = {
    "PL": {"2ghz": list(range(1, 14)), "5ghz": [36, 40, 44, 48, 52, 56, 60, 64]},
    "US": {
        "2ghz": list(range(1, 12)),
        "5ghz": [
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
            132,
            136,
            140,
            149,
            153,
            157,
            161,
            165,
        ],
    },
    "DE": {
        "2ghz": list(range(1, 14)),
        "5ghz": [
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
        ],
    },
    "GB": {
        "2ghz": list(range(1, 14)),
        "5ghz": [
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
        ],
    },
    "FR": {
        "2ghz": list(range(1, 14)),
        "5ghz": [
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
        ],
    },
    "ES": {
        "2ghz": list(range(1, 14)),
        "5ghz": [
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
        ],
    },
    "IT": {
        "2ghz": list(range(1, 14)),
        "5ghz": [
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
        ],
    },
    "NL": {
        "2ghz": list(range(1, 14)),
        "5ghz": [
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
        ],
    },
    "CZ": {"2ghz": list(range(1, 14)), "5ghz": [36, 40, 44, 48, 52, 56, 60, 64]},
    "AT": {
        "2ghz": list(range(1, 14)),
        "5ghz": [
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
        ],
    },
    "CH": {"2ghz": list(range(1, 14)), "5ghz": [36, 40, 44, 48, 52, 56, 60, 64]},
    "JP": {
        "2ghz": list(range(1, 14)),
        "5ghz": [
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
        ],
    },
    "AU": {
        "2ghz": list(range(1, 14)),
        "5ghz": [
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
            132,
            136,
            140,
            149,
            153,
            157,
            161,
            165,
        ],
    },
    "CA": {
        "2ghz": list(range(1, 12)),
        "5ghz": [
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
            132,
            136,
            140,
            149,
            153,
            157,
            161,
            165,
        ],
    },
    "DEFAULT": {"2ghz": list(range(1, 12)), "5ghz": [36, 40, 44, 48]},
}

DEFAULT_ZONE_LABELS = {
    "admin": "Admin",
    "trusted": "Trusted",
    "guest": "Guest",
    "iot": "IoT",
    "isolation": "Isolation",
}

DEFAULT_SYSTEM_TIMEZONE = "UTC"
DEFAULT_SYSTEM_HOLIDAY_CALENDAR = "US"
DEFAULT_SESSION_MODE = "per_user_with_schedule"
DEFAULT_TIMEOUT_MINUTES = 480
DEFAULT_UNAUTHORIZED_ACTION = "quarantine"
DEFAULT_ALLOWED_ZONES = ["trusted"]


class ConfigStore:

    _instance: Optional["ConfigStore"] = None
    _initialized: bool = False

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def __init__(self):
        if ConfigStore._initialized:
            return
        ConfigStore._initialized = True
        self._seeded = False

    async def _get_db(self):
        return get_db()

    async def seed_defaults(self, force: bool = False) -> bool:
        if self._seeded and not force:
            return True

        try:
            db = await self._get_db()

            if not force:
                file_loaded = await self._load_from_file()
                if file_loaded:
                    get_module_logger(__name__).info(
                        "ConfigStore loaded from backup file"
                    )
                    self._seeded = True
                    return True

            if not force:
                existing = await db.get(f"{UI_PREFIX}device_types")
                if existing is not None:
                    get_module_logger(__name__).debug(
                        "ConfigStore already seeded, skipping"
                    )
                    self._seeded = True
                    return True

            get_module_logger(__name__).info("Seeding default configuration values...")

            await db.set(f"{UI_PREFIX}device_types", DEFAULT_DEVICE_TYPES)
            await db.set(f"{UI_PREFIX}timezones", DEFAULT_TIMEZONES)
            await db.set(f"{UI_PREFIX}holiday_calendars", DEFAULT_HOLIDAY_CALENDARS)
            await db.set(f"{UI_PREFIX}session_modes", DEFAULT_SESSION_MODES)
            await db.set(f"{UI_PREFIX}timeout_options", DEFAULT_TIMEOUT_OPTIONS)
            await db.set(
                f"{UI_PREFIX}unauthorized_actions", DEFAULT_UNAUTHORIZED_ACTIONS
            )
            await db.set(f"{UI_PREFIX}qos_priorities", DEFAULT_QOS_PRIORITIES)
            await db.set(f"{UI_PREFIX}zone_colors", DEFAULT_ZONE_COLORS)
            await db.set(f"{UI_PREFIX}device_tags", DEFAULT_DEVICE_TAGS)
            await db.set(f"{UI_PREFIX}wifi_security_modes", DEFAULT_WIFI_SECURITY_MODES)
            await db.set(f"{UI_PREFIX}zone_labels", DEFAULT_ZONE_LABELS)

            await db.set(
                f"{SYSTEM_PREFIX}default_timezone",
                json.dumps(DEFAULT_SYSTEM_TIMEZONE),
            )
            await db.set(
                f"{SYSTEM_PREFIX}default_holiday_calendar",
                json.dumps(DEFAULT_SYSTEM_HOLIDAY_CALENDAR),
            )
            await db.set(
                f"{SYSTEM_PREFIX}default_session_mode",
                json.dumps(DEFAULT_SESSION_MODE),
            )
            await db.set(
                f"{SYSTEM_PREFIX}default_timeout_minutes", DEFAULT_TIMEOUT_MINUTES
            )
            await db.set(
                f"{SYSTEM_PREFIX}default_unauthorized_action",
                json.dumps(DEFAULT_UNAUTHORIZED_ACTION),
            )
            await db.set(f"{SYSTEM_PREFIX}default_allowed_zones", DEFAULT_ALLOWED_ZONES)

            await db.set(
                f"{CONFIG_PREFIX}seeded_at",
                json.dumps(datetime.now(UTC).isoformat()),
            )

            self._seeded = True
            get_module_logger(__name__).info("ConfigStore seeded successfully")

            await self._persist_to_file()

            return True

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to seed ConfigStore: {e}")
            return False

    async def get(self, key: str, *, primary_only: bool = False) -> Any | None:
        full_key = f"{CONFIG_PREFIX}{key}" if not key.startswith(CONFIG_PREFIX) else key
        if primary_only:
            db = await self._get_db()
            (value,) = await db.mget_primary([full_key])
            if value is None and not await db.absence_confirmed_primary(full_key):
                raise ValueError("Unconfirmed configuration record")
            return value
        try:
            db = await self._get_db()
            value = await db.get(full_key)
            return value
        except Exception as e:
            get_module_logger(__name__).error(f"Failed to get config '{key}': {e}")
            return None

    async def set(self, key: str, value: Any) -> bool:
        try:
            db = await self._get_db()
            full_key = (
                f"{CONFIG_PREFIX}{key}" if not key.startswith(CONFIG_PREFIX) else key
            )
            result = await db.set(full_key, value)

            await db.set(f"{CONFIG_PREFIX}modified_at", datetime.now(UTC).isoformat())

            get_module_logger(__name__).debug(f"Config '{key}' updated")

            await self._persist_to_file()

            return result
        except Exception as e:
            get_module_logger(__name__).error(f"Failed to set config '{key}': {e}")
            return False

    async def delete(self, key: str) -> bool:
        try:
            db = await self._get_db()
            full_key = (
                f"{CONFIG_PREFIX}{key}" if not key.startswith(CONFIG_PREFIX) else key
            )
            result = await db.delete(full_key)

            await self._persist_to_file()

            return result
        except Exception as e:
            get_module_logger(__name__).error(f"Failed to delete config '{key}': {e}")
            return False

    async def get_ui_options(self) -> dict[str, Any]:
        try:
            await self.seed_defaults()

            db = await self._get_db()

            device_types = (
                await db.get(f"{UI_PREFIX}device_types") or DEFAULT_DEVICE_TYPES
            )
            timezones = await db.get(f"{UI_PREFIX}timezones") or DEFAULT_TIMEZONES
            holiday_calendars = (
                await db.get(f"{UI_PREFIX}holiday_calendars")
                or DEFAULT_HOLIDAY_CALENDARS
            )
            session_modes = (
                await db.get(f"{UI_PREFIX}session_modes") or DEFAULT_SESSION_MODES
            )
            timeout_options = (
                await db.get(f"{UI_PREFIX}timeout_options") or DEFAULT_TIMEOUT_OPTIONS
            )
            unauthorized_actions = (
                await db.get(f"{UI_PREFIX}unauthorized_actions")
                or DEFAULT_UNAUTHORIZED_ACTIONS
            )
            qos_priorities = (
                await db.get(f"{UI_PREFIX}qos_priorities") or DEFAULT_QOS_PRIORITIES
            )
            zone_colors = await db.get(f"{UI_PREFIX}zone_colors") or DEFAULT_ZONE_COLORS
            device_tags = await db.get(f"{UI_PREFIX}device_tags") or DEFAULT_DEVICE_TAGS
            wifi_security_modes = (
                await db.get(f"{UI_PREFIX}wifi_security_modes")
                or DEFAULT_WIFI_SECURITY_MODES
            )
            zone_labels = await db.get(f"{UI_PREFIX}zone_labels") or DEFAULT_ZONE_LABELS

            return {
                "device_types": device_types,
                "timezones": timezones,
                "holiday_calendars": holiday_calendars,
                "session_modes": session_modes,
                "timeout_options": timeout_options,
                "unauthorized_actions": unauthorized_actions,
                "qos_priorities": qos_priorities,
                "zone_colors": zone_colors,
                "device_tags": device_tags,
                "wifi_security_modes": wifi_security_modes,
                "zone_labels": zone_labels,
                "updated_at": datetime.now(UTC).isoformat(),
            }
        except Exception as e:
            get_module_logger(__name__).error(f"Failed to get UI options: {e}")
            return {
                "device_types": DEFAULT_DEVICE_TYPES,
                "timezones": DEFAULT_TIMEZONES,
                "holiday_calendars": DEFAULT_HOLIDAY_CALENDARS,
                "session_modes": DEFAULT_SESSION_MODES,
                "timeout_options": DEFAULT_TIMEOUT_OPTIONS,
                "unauthorized_actions": DEFAULT_UNAUTHORIZED_ACTIONS,
                "qos_priorities": DEFAULT_QOS_PRIORITIES,
                "zone_colors": DEFAULT_ZONE_COLORS,
                "device_tags": DEFAULT_DEVICE_TAGS,
                "wifi_security_modes": DEFAULT_WIFI_SECURITY_MODES,
                "zone_labels": DEFAULT_ZONE_LABELS,
                "updated_at": datetime.now(UTC).isoformat(),
            }

    async def get_defaults(self) -> dict[str, Any]:
        try:
            await self.seed_defaults()

            db = await self._get_db()

            timezone = (
                await db.get(f"{SYSTEM_PREFIX}default_timezone")
                or DEFAULT_SYSTEM_TIMEZONE
            )
            holiday_calendar = (
                await db.get(f"{SYSTEM_PREFIX}default_holiday_calendar")
                or DEFAULT_SYSTEM_HOLIDAY_CALENDAR
            )
            session_mode = (
                await db.get(f"{SYSTEM_PREFIX}default_session_mode")
                or DEFAULT_SESSION_MODE
            )
            timeout_minutes = (
                await db.get(f"{SYSTEM_PREFIX}default_timeout_minutes")
                or DEFAULT_TIMEOUT_MINUTES
            )
            unauthorized_action = (
                await db.get(f"{SYSTEM_PREFIX}default_unauthorized_action")
                or DEFAULT_UNAUTHORIZED_ACTION
            )
            allowed_zones = (
                await db.get(f"{SYSTEM_PREFIX}default_allowed_zones")
                or DEFAULT_ALLOWED_ZONES
            )

            return {
                "timezone": timezone,
                "holiday_calendar": holiday_calendar,
                "session_mode": session_mode,
                "timeout_minutes": timeout_minutes,
                "unauthorized_action": unauthorized_action,
                "allowed_zones": allowed_zones,
            }
        except Exception as e:
            get_module_logger(__name__).error(f"Failed to get defaults: {e}")
            return {
                "timezone": DEFAULT_SYSTEM_TIMEZONE,
                "holiday_calendar": DEFAULT_SYSTEM_HOLIDAY_CALENDAR,
                "session_mode": DEFAULT_SESSION_MODE,
                "timeout_minutes": DEFAULT_TIMEOUT_MINUTES,
                "unauthorized_action": DEFAULT_UNAUTHORIZED_ACTION,
                "allowed_zones": DEFAULT_ALLOWED_ZONES,
            }

    async def get_zone_color(self, zone_id: str) -> str:
        from ...network.zones.models import ZONE_ID_ALIASES, canonical_zone_id

        zone_id = canonical_zone_id(zone_id)
        try:
            db = await self._get_db()
            zone_colors = await db.get(f"{UI_PREFIX}zone_colors") or DEFAULT_ZONE_COLORS
            if zone_id in zone_colors:
                return zone_colors[zone_id]
            for legacy, canonical in ZONE_ID_ALIASES.items():
                if canonical == zone_id and legacy in zone_colors:
                    return zone_colors[legacy]
            return DEFAULT_ZONE_COLORS.get(
                zone_id, zone_colors.get("default", DEFAULT_ZONE_COLORS["default"])
            )
        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to get zone color for '{zone_id}': {e}"
            )
            return DEFAULT_ZONE_COLORS.get(zone_id, DEFAULT_ZONE_COLORS["default"])

    async def set_zone_color(self, zone_id: str, color: str) -> bool:
        try:
            if not color.startswith("#") or len(color) != 7:
                get_module_logger(__name__).warning(f"Invalid color format: {color}")
                return False

            from ...network.zones.models import canonical_zone_id

            zone_id = canonical_zone_id(zone_id)
            db = await self._get_db()
            zone_colors = (
                await db.get(f"{UI_PREFIX}zone_colors") or DEFAULT_ZONE_COLORS.copy()
            )
            zone_colors[zone_id] = color
            result = await db.set(f"{UI_PREFIX}zone_colors", zone_colors)

            await self._persist_to_file()

            return result
        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to set zone color for '{zone_id}': {e}"
            )
            return False

    async def add_device_type(
        self, value: str, label: str, icon: str = "help-circle"
    ) -> bool:
        try:
            db = await self._get_db()
            device_types = (
                await db.get(f"{UI_PREFIX}device_types") or DEFAULT_DEVICE_TYPES.copy()
            )

            if any(dt["value"] == value for dt in device_types):
                get_module_logger(__name__).warning(
                    f"Device type '{value}' already exists"
                )
                return False

            device_types.append({"value": value, "label": label, "icon": icon})
            result = await db.set(f"{UI_PREFIX}device_types", device_types)

            await self._persist_to_file()

            return result
        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to add device type '{value}': {e}"
            )
            return False

    async def remove_device_type(self, value: str) -> bool:
        try:
            db = await self._get_db()
            device_types = (
                await db.get(f"{UI_PREFIX}device_types") or DEFAULT_DEVICE_TYPES.copy()
            )

            original_len = len(device_types)
            device_types = [dt for dt in device_types if dt["value"] != value]

            if len(device_types) == original_len:
                get_module_logger(__name__).warning(f"Device type '{value}' not found")
                return False

            result = await db.set(f"{UI_PREFIX}device_types", device_types)

            await self._persist_to_file()

            return result
        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to remove device type '{value}': {e}"
            )
            return False

    async def get_device_tags(
        self, *, primary_only: bool = False
    ) -> list[dict[str, str]]:
        key = f"{UI_PREFIX}device_tags"
        if primary_only:
            db = await self._get_db()
            (tags,) = await db.mget_primary([key])
            if tags is None and not await db.absence_confirmed_primary(key):
                raise RuntimeError("Device tag catalog absence could not be confirmed")
            if tags is not None and not isinstance(tags, list):
                raise ValueError("Invalid device tag catalog")
            return tags or DEFAULT_DEVICE_TAGS
        try:
            await self.seed_defaults()
            db = await self._get_db()
            tags = await db.get(key) or DEFAULT_DEVICE_TAGS
            return tags
        except Exception as e:
            get_module_logger(__name__).error(f"Failed to get device tags: {e}")
            return DEFAULT_DEVICE_TAGS

    async def add_device_tag(
        self, value: str, label: str, color: str = "#6b7280"
    ) -> bool:
        try:
            import re

            if not re.match(r"^[a-z0-9_]{1,32}$", value):
                get_module_logger(__name__).warning(
                    f"Invalid tag value format: {value}"
                )
                return False

            if not color.startswith("#") or len(color) != 7:
                get_module_logger(__name__).warning(f"Invalid color format: {color}")
                return False

            db = await self._get_db()
            tags = await db.get(f"{UI_PREFIX}device_tags") or DEFAULT_DEVICE_TAGS.copy()

            if any(t["value"] == value for t in tags):
                get_module_logger(__name__).warning(
                    f"Device tag '{value}' already exists"
                )
                return False

            tags.append({"value": value, "label": label, "color": color})
            result = await db.set(f"{UI_PREFIX}device_tags", tags)

            await self._persist_to_file()

            return result
        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to add device tag '{value}': {e}"
            )
            return False

    async def remove_device_tag(self, value: str) -> bool:
        try:
            db = await self._get_db()
            tags = await db.get(f"{UI_PREFIX}device_tags") or DEFAULT_DEVICE_TAGS.copy()

            original_len = len(tags)
            tags = [t for t in tags if t["value"] != value]

            if len(tags) == original_len:
                get_module_logger(__name__).warning(f"Device tag '{value}' not found")
                return False

            result = await db.set(f"{UI_PREFIX}device_tags", tags)

            await self._persist_to_file()

            return result
        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to remove device tag '{value}': {e}"
            )
            return False

    async def get_wifi_security_modes(
        self, *, primary_only: bool = False
    ) -> list[dict[str, str]]:
        key = f"{UI_PREFIX}wifi_security_modes"
        if primary_only:
            db = await self._get_db()
            (modes,) = await db.mget_primary([key])
            if modes is None and not await db.absence_confirmed_primary(key):
                raise RuntimeError(
                    "Wi-Fi security mode catalog absence could not be confirmed"
                )
            if modes is not None and not isinstance(modes, list):
                raise ValueError("Invalid Wi-Fi security mode catalog")
            return modes or DEFAULT_WIFI_SECURITY_MODES
        try:
            await self.seed_defaults()
            db = await self._get_db()
            modes = await db.get(key) or DEFAULT_WIFI_SECURITY_MODES
            return modes
        except Exception as e:
            get_module_logger(__name__).error(f"Failed to get WiFi security modes: {e}")
            return DEFAULT_WIFI_SECURITY_MODES

    async def add_wifi_security_mode(self, value: str, label: str) -> bool:
        try:
            import re

            if not re.match(r"^[a-z0-9_]{1,32}$", value):
                get_module_logger(__name__).warning(
                    f"Invalid security mode value format: {value}"
                )
                return False

            db = await self._get_db()
            modes = (
                await db.get(f"{UI_PREFIX}wifi_security_modes")
                or DEFAULT_WIFI_SECURITY_MODES.copy()
            )

            if any(m["value"] == value for m in modes):
                get_module_logger(__name__).warning(
                    f"WiFi security mode '{value}' already exists"
                )
                return False

            modes.append({"value": value, "label": label})
            result = await db.set(f"{UI_PREFIX}wifi_security_modes", modes)

            await self._persist_to_file()

            return result
        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to add WiFi security mode '{value}': {e}"
            )
            return False

    async def remove_wifi_security_mode(self, value: str) -> bool:
        try:
            db = await self._get_db()
            modes = (
                await db.get(f"{UI_PREFIX}wifi_security_modes")
                or DEFAULT_WIFI_SECURITY_MODES.copy()
            )

            original_len = len(modes)
            modes = [m for m in modes if m["value"] != value]

            if len(modes) == original_len:
                get_module_logger(__name__).warning(
                    f"WiFi security mode '{value}' not found"
                )
                return False

            result = await db.set(f"{UI_PREFIX}wifi_security_modes", modes)

            await self._persist_to_file()

            return result
        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to remove WiFi security mode '{value}': {e}"
            )
            return False

    def get_wifi_channels(self, country_code: str) -> dict[str, list[int]]:
        country_code = country_code.upper()
        channels = WIFI_CHANNELS_BY_COUNTRY.get(country_code)

        if channels is None:
            get_module_logger(__name__).warning(
                f"Unknown country code '{country_code}', using conservative defaults"
            )
            channels = WIFI_CHANNELS_BY_COUNTRY["DEFAULT"]

        return channels

    def get_supported_countries(self) -> list[str]:
        return [c for c in WIFI_CHANNELS_BY_COUNTRY if c != "DEFAULT"]

    async def get_zone_labels(self) -> dict[str, str]:
        try:
            from ...network.zones.manager import zone_manager

            zones = await zone_manager.list_zones()
            if zones:
                return {z.zone_id: z.zone_name for z in zones}
        except Exception as e:
            get_module_logger(__name__).debug(
                f"zone_manager unavailable for labels, using stored table: {e}"
            )
        try:
            await self.seed_defaults()
            db = await self._get_db()
            labels = await db.get(f"{UI_PREFIX}zone_labels") or DEFAULT_ZONE_LABELS
            return labels
        except Exception as e:
            get_module_logger(__name__).error(f"Failed to get zone labels: {e}")
            return DEFAULT_ZONE_LABELS

    async def get_zone_label(self, zone_id: str) -> str:
        from ...network.zones.models import canonical_zone_id

        zone_id = canonical_zone_id(zone_id)
        try:
            labels = await self.get_zone_labels()
            return labels.get(zone_id, zone_id.capitalize())
        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to get zone label for '{zone_id}': {e}"
            )
            return zone_id.capitalize()

    async def set_zone_label(self, zone_id: str, label: str) -> bool:
        try:
            import re

            from ...network.zones.models import canonical_zone_id

            zone_id = canonical_zone_id(zone_id)
            if not re.match(r"^[a-z_]{2,20}$", zone_id):
                get_module_logger(__name__).warning(
                    f"Invalid zone_id format: {zone_id}"
                )
                return False

            label = label.strip()
            if len(label) > 64 or len(label) < 1:
                get_module_logger(__name__).warning(
                    f"Invalid label length: {len(label)}"
                )
                return False

            label = re.sub(r'[<>"\']', "", label)

            result = False
            try:
                from ...network.zones.manager import zone_manager

                if await zone_manager.get_zone_info(zone_id) is not None:
                    result = bool(
                        await zone_manager.update_zone(zone_id, {"zone_name": label})
                    )
            except Exception as zm_err:
                get_module_logger(__name__).debug(
                    f"zone_manager rename unavailable for {zone_id}: {zm_err}"
                )

            db = await self._get_db()
            labels = (
                await db.get(f"{UI_PREFIX}zone_labels") or DEFAULT_ZONE_LABELS.copy()
            )
            labels[zone_id] = label
            stored = await db.set(f"{UI_PREFIX}zone_labels", labels)
            result = result or bool(stored)

            await self._persist_to_file()

            return result
        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to set zone label for '{zone_id}': {e}"
            )
            return False

    async def reset_to_defaults(self) -> bool:
        try:
            get_module_logger(__name__).info("Resetting ConfigStore to defaults...")
            return await self.seed_defaults(force=True)
        except Exception as e:
            get_module_logger(__name__).error(f"Failed to reset to defaults: {e}")
            return False

    async def _persist_to_file(self) -> bool:
        import json
        import os
        import shutil

        try:
            config_dir = "/etc/gadnet/config"
            os.makedirs(config_dir, exist_ok=True)

            db = await self._get_db()
            config_data = {
                "version": "1.0",
                "persisted_at": datetime.now(UTC).isoformat(),
                "ui": {
                    "device_types": await db.get(f"{UI_PREFIX}device_types"),
                    "timezones": await db.get(f"{UI_PREFIX}timezones"),
                    "holiday_calendars": await db.get(f"{UI_PREFIX}holiday_calendars"),
                    "session_modes": await db.get(f"{UI_PREFIX}session_modes"),
                    "timeout_options": await db.get(f"{UI_PREFIX}timeout_options"),
                    "unauthorized_actions": await db.get(
                        f"{UI_PREFIX}unauthorized_actions"
                    ),
                    "qos_priorities": await db.get(f"{UI_PREFIX}qos_priorities"),
                    "zone_colors": await db.get(f"{UI_PREFIX}zone_colors"),
                    "device_tags": await db.get(f"{UI_PREFIX}device_tags"),
                    "wifi_security_modes": await db.get(
                        f"{UI_PREFIX}wifi_security_modes"
                    ),
                    "zone_labels": await db.get(f"{UI_PREFIX}zone_labels"),
                },
                "system": {
                    "default_timezone": await db.get(
                        f"{SYSTEM_PREFIX}default_timezone"
                    ),
                    "default_holiday_calendar": await db.get(
                        f"{SYSTEM_PREFIX}default_holiday_calendar"
                    ),
                    "default_session_mode": await db.get(
                        f"{SYSTEM_PREFIX}default_session_mode"
                    ),
                    "default_timeout_minutes": await db.get(
                        f"{SYSTEM_PREFIX}default_timeout_minutes"
                    ),
                    "default_unauthorized_action": await db.get(
                        f"{SYSTEM_PREFIX}default_unauthorized_action"
                    ),
                    "default_allowed_zones": await db.get(
                        f"{SYSTEM_PREFIX}default_allowed_zones"
                    ),
                },
            }

            config_file = CONFIG_FILE_PATH

            if os.path.exists(config_file):
                shutil.copy2(config_file, BACKUP_FILE_PATH)

            temp_file = f"{config_file}.tmp"
            with open(temp_file, "w") as f:
                json.dump(config_data, f, indent=2)

            os.rename(temp_file, config_file)
            os.chmod(config_file, 0o640)

            get_module_logger(__name__).debug(f"Config persisted to {config_file}")
            return True

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to persist config to file: {e}")
            temp_file = f"{CONFIG_FILE_PATH}.tmp"
            if os.path.exists(temp_file):
                try:
                    os.remove(temp_file)
                except OSError as _silent_err:
                    _audit_silent_logger.debug(
                        f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                    )
            return False

    async def _load_from_file(self) -> bool:
        import json
        import os

        try:
            config_file = CONFIG_FILE_PATH

            if not os.path.exists(config_file):
                get_module_logger(__name__).info(
                    "No config file found, using Redis/defaults"
                )
                return False

            with open(config_file) as f:
                config_data = json.load(f)

            db = await self._get_db()

            ui = config_data.get("ui", {})
            for key, value in ui.items():
                if value is not None:
                    await db.set(f"{UI_PREFIX}{key}", value)

            system = config_data.get("system", {})
            for key, value in system.items():
                if value is not None:
                    await db.set(f"{SYSTEM_PREFIX}{key}", value)

            get_module_logger(__name__).info(f"Loaded config from {config_file}")
            return True

        except json.JSONDecodeError as e:
            get_module_logger(__name__).error(
                f"Corrupt config file {CONFIG_FILE_PATH}: {e}"
            )
            return False
        except Exception as e:
            get_module_logger(__name__).error(f"Failed to load config from file: {e}")
            return False


_config_store_instance: ConfigStore | None = None


def get_config_store() -> ConfigStore:
    global _config_store_instance
    if _config_store_instance is None:
        _config_store_instance = ConfigStore()
    return _config_store_instance
