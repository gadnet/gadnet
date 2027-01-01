#!/usr/bin/env python3

import asyncio
import ipaddress as _ipaddress
import re
from collections.abc import AsyncIterator, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any

from pydantic import BaseModel, Field, field_validator

if TYPE_CHECKING:
    from ..certificates.network.ip_binding import CertificateIPBinding
    from ..core.database import UnifiedDatabase

from ..auth.models import DeviceSession
from ..core.config import get_config
from ..core.database import db
from ..core.database_keys import DatabaseKeys
from ..core.db_utils.constants import (
    REDIS_SCAN_BATCH_SIZE,
    mac_cert_binding_key,
    mac_from_cert_binding_key,
)
from ..core.exceptions import DeviceError, NetworkError, ValidationError
from ..infrastructure.logging.logger_factory import get_module_logger
from ..infrastructure.system.command_executor import execute_validated_device_command
from ..infrastructure.system.privileged import PrivilegedOperationError, priv_read_async
from ..infrastructure.system.reverse_dns import reverse_hostname

from ..infrastructure.validation.validators.unified import validate_mac_address
from ..utils.pii import mask_mac
from .identity import (
    build_identity,
    format_fallback_name,
    hostname_is_missing,
    is_ip_address,
    is_router_generated_hostname,
)

_audit_silent_logger = get_module_logger(__name__)
_logger = get_module_logger(__name__)

_DEVICE_INFO_BY_LAST_SEEN_ZSET = "index:device_info:by_last_seen"


_is_ip_address = is_ip_address
_format_fallback_name = format_fallback_name


async def _forget_device_rules(mac: str) -> None:
    try:
        from ..network.internet_access import service as internet_access

        await internet_access.forget_device(mac)
    except Exception as exc:  # noqa: BLE001
        _logger.warning(f"internet access rules of {mac} not forgotten: {exc}")
    try:
        from ..network.ai_access import service as ai_access

        await ai_access.forget_target("device", mac)
    except Exception as exc:  # noqa: BLE001
        _logger.warning(f"AI access rules of {mac} not forgotten: {exc}")


def _newest_first(keys: list, rows: list) -> list[tuple[str, Any]]:
    pairs = list(zip(keys, rows))
    pairs.sort(
        key=lambda kv: (
            str((kv[1] or {}).get("created_at", "")) if isinstance(kv[1], dict) else ""
        ),
        reverse=True,
    )
    return pairs


def _caller_first(pairs: list[tuple[str, Any]], caller_mac: str | None) -> list:
    if not caller_mac:
        return pairs
    return sorted(
        pairs, key=lambda kv: (mac_from_cert_binding_key(kv[0]) or "") != caller_mac
    )


def _is_caller(device: dict | None, caller_mac: str, client_ip: str | None) -> bool:
    if not device:
        return False
    mac = str(device.get("mac") or "").lower()
    return mac == caller_mac or (bool(client_ip) and device.get("ip") == client_ip)


async def _caller_mac_for(client_ip: str | None) -> str | None:
    if not client_ip:
        return None
    try:
        from ..network.infrastructure.lease_lookup import resolve_mac_from_ip

        mac = await resolve_mac_from_ip(client_ip)
    except Exception as exc:  # noqa: BLE001
        _logger.debug(f"caller MAC lookup failed: {exc}")
        return None
    return mac.lower() if mac else None


def _hostname_is_missing(hostname: str | None, ip_address: str | None = "") -> bool:
    return (
        not hostname
        or hostname == "unknown"
        or hostname == ip_address
        or is_ip_address(hostname)
        or is_router_generated_hostname(hostname)
    )


_OFFLINE_KEPT_IDENTITY = (
    "hostname",
    "hostname_source",
    "mdns_name",
    "vendor",
    "nic_vendor",
    "device_type",
)


def _keep_identity_while_offline(device: Any, existing: Mapping[str, Any]) -> None:
    for field in _OFFLINE_KEPT_IDENTITY:
        stored = existing.get(field)
        if stored not in (None, "", "unknown"):
            setattr(device, field, stored)
    stored_seen = existing.get("last_seen")
    if stored_seen:
        try:
            device.last_seen = datetime.fromisoformat(
                str(stored_seen).replace("Z", "+00:00")
            )
        except ValueError:
            pass


def normalize_connection_type(
    connection_type: str | None, connection_interface: str | None = None
) -> str:
    iface = connection_interface or ""
    if connection_type == "ethernet" and iface.startswith("br-"):
        return "unknown"
    if connection_type in ("wifi", "ethernet"):
        return connection_type
    if iface.startswith("wlan"):
        return "wifi"
    if iface.startswith(("eth", "en")):
        return "ethernet"
    return "unknown"


_SYS_CLASS_NET = Path("/sys/class/net")
_FDB_ENTRY_SIZE = 16


def _bridge_port_for_mac(bridge: str, mac: str) -> str | None:
    try:
        wanted = bytes.fromhex(mac.replace(":", "").replace("-", ""))
    except ValueError:
        return None
    if len(wanted) != 6 or "/" in bridge:
        return None
    base = _SYS_CLASS_NET / bridge
    try:
        raw = (base / "brforward").read_bytes()
        ports: dict[int, str] = {}
        for port_dir in (base / "brif").iterdir():
            try:
                ports[int((port_dir / "port_no").read_text().strip(), 0)] = (
                    port_dir.name
                )
            except (OSError, ValueError):
                continue
    except OSError:
        return None
    for off in range(0, len(raw) - _FDB_ENTRY_SIZE + 1, _FDB_ENTRY_SIZE):
        entry = raw[off : off + _FDB_ENTRY_SIZE]
        if entry[0:6] != wanted or entry[7]:
            continue
        return ports.get(entry[6] | (entry[12] << 8))
    return None


_IP_NEIGH_PATTERN = re.compile(r"^(\S+)\s+dev\s+\S+\s+lladdr\s+([0-9a-fA-F:]+)")
_IP_NEIGH_INTERFACE_PATTERN = re.compile(r"dev\s+(\S+)")
_IP_NEIGH_STATE_PATTERN = re.compile(
    r"\b(PERMANENT|NOARP|REACHABLE|STALE|DELAY|PROBE|FAILED|INCOMPLETE|NONE)\s*$"
)
_NEIGH_STATES_PRESENT = frozenset({"PERMANENT", "NOARP", "REACHABLE"})

_HOSTNAME_TYPE_PATTERNS: dict[str, list[str]] = {
    "media": [
        "roku",
        "firetv",
        "fire-tv",
        "chromecast",
        "appletv",
        "apple-tv",
        "androidtv",
        "android-tv",
        "googletv",
        "shield",
        "bravia",
        "webostv",
        "smarttv",
        "smart-tv",
        "tizen",
    ],
    "speaker": ["speaker", "sonos", "sonoszp", "homepod", "soundbar"],
    "mobile": ["iphone", "android", "phone", "mobile", "galaxy", "pixel"],
    "laptop": ["laptop", "macbook", "notebook", "thinkpad"],
    "desktop": ["desktop", "pc", "workstation", "imac"],
    "tablet": ["ipad", "tablet", "surface"],
    "camera": [
        "camera",
        "cam",
        "ipcam",
        "doorbell",
        "nvr",
        "dvr",
        "reolink",
        "hikvision",
        "dahua",
        "ezviz",
        "imou",
    ],
    "sensor": ["sensor", "motion", "detector", "probe"],
    "hub": [
        "hub",
        "bridge",
        "gateway",
        "homeassistant",
        "smartthings",
        "dirigera",
        "tradfri",
        "zigbee",
    ],
    "router": ["router", "ap", "access-point"],
    "server": ["server", "nas", "synology", "qnap", "unraid"],
    "printer": [
        "printer",
        "canon",
        "epson",
        "brother",
        "laserjet",
        "officejet",
        "pixma",
        "deskjet",
        "xerox",
        "kyocera",
        "lexmark",
        "ricoh",
        "mfc",
        "dcp",
    ],
    "iot": [
        "iot",
        "smart",
        "bulb",
        "plug",
        "thermostat",
        "esp",
        "esp32",
        "esp8266",
        "esphome",
        "tasmota",
        "shelly",
        "sonoff",
        "ewelink",
        "tuya",
        "wled",
        "yeelink",
        "zhimi",
        "chuangmi",
        "roborock",
        "rockrobo",
        "dreame",
        "viomi",
    ],
}

_PRINTER_FACTORY_HOSTNAME = re.compile(
    r"^(?:br[nw][0-9a-f]{12}|npi[0-9a-f]{6}|hp[0-9a-f]{6}|epson[0-9a-f]{6})$",
    re.IGNORECASE,
)

_HOSTNAME_SUBSTRING_MIN_LEN = 5

_DHCP_TYPE_HINT_MIN_CONFIDENCE = 0.7
_HOSTNAME_TOKEN_SPLIT = re.compile(r"[-_.\s]+")

_PERSONAL_DEVICE_TYPES = frozenset({"mobile", "laptop", "desktop", "tablet"})


def hostname_matches_keywords(hostname: str | None, keywords: list[str]) -> bool:
    if not hostname:
        return False
    h = hostname.lower()
    tokens = set(_HOSTNAME_TOKEN_SPLIT.split(h))
    return any(
        (kw in h) if len(kw) >= _HOSTNAME_SUBSTRING_MIN_LEN else (kw in tokens)
        for kw in keywords
    )


def hostname_device_type(hostname: str | None) -> str | None:
    if hostname and _PRINTER_FACTORY_HOSTNAME.match(hostname.strip()):
        return "printer"
    for device_type, patterns in _HOSTNAME_TYPE_PATTERNS.items():
        if hostname_matches_keywords(hostname, patterns):
            return device_type
    return None


_VENDOR_NORMALIZE: dict[str, str] = {
    "samsung electronics": "Samsung",
    "samsung electronics co.,ltd": "Samsung",
    "samsung electronics co., ltd.": "Samsung",
    "samsung/smartthings": "Samsung",
    "apple, inc.": "Apple",
    "apple inc.": "Apple",
    "amazon technologies": "Amazon",
    "amazon technologies inc.": "Amazon",
    "ring/amazon": "Ring",
    "google, inc.": "Google",
    "google llc": "Google",
    "nest labs": "Google Nest",
    "microsoft corporation": "Microsoft",
    "microsoft hyper-v": "Microsoft",
    "microsoft xbox": "Microsoft",
    "intel corporate": "Intel",
    "intel corporation": "Intel",
    "tp-link technologies": "TP-Link",
    "tp-link technologies co.,ltd.": "TP-Link",
    "netgear": "Netgear",
    "cisco systems": "Cisco",
    "cisco systems, inc": "Cisco",
    "cisco systems, inc.": "Cisco",
    "vmware, inc.": "VMware",
    "arris group, inc.": "Arris",
    "ubiquiti inc": "Ubiquiti",
    "ubiquiti networks inc.": "Ubiquiti",
    "mikrotikls sia": "MikroTik",
    "huawei technologies": "Huawei",
    "huawei technologies co.,ltd": "Huawei",
    "xiaomi communications": "Xiaomi",
    "xiaomi communications co ltd": "Xiaomi",
    "xiaomi communications co., ltd.": "Xiaomi",
    "lg electronics": "LG",
    "lg electronics (mobile communications)": "LG",
    "lg innotek": "LG",
    "sony interactive entertainment": "Sony",
    "sony interactive entertainment inc.": "Sony",
    "dell inc.": "Dell",
    "dell technologies": "Dell",
    "hewlett packard": "HP",
    "hewlett packard enterprise": "HP",
    "hp inc.": "HP",
    "lenovo group limited": "Lenovo",
    "lenovo (beijing) limited": "Lenovo",
    "notebook computer r&d center, lenovo (beijing)": "Lenovo",
    "asustek computer inc.": "ASUS",
    "acer incorporated": "Acer",
    "micro-star intl co., ltd.": "MSI",
    "micro-star international co., ltd.": "MSI",
    "raspberry pi foundation": "Raspberry Pi",
    "raspberry pi (trading) ltd": "Raspberry Pi",
    "raspberry pi ltd": "Raspberry Pi",
    "espressif inc.": "Espressif",
    "espressif systems (shanghai) co., ltd.": "Espressif",
    "tuya smart inc.": "Tuya",
    "tuya global inc.": "Tuya",
    "signify b.v.": "Philips Hue",
    "philips lighting bv": "Philips Hue",
    "sonos, inc.": "Sonos",
    "bose corporation": "Bose",
    "logitech": "Logitech",
    "synology incorporated": "Synology",
    "qnap systems, inc.": "QNAP",
    "roku, inc.": "Roku",
    "tcl king electrical appliances (huizhou) co., ltd.": "TCL",
    "hisense broadband multimedia technology co.,ltd.": "Hisense",
    "vizio, inc": "Vizio",
    "oneplus technology (shenzhen) co., ltd": "OnePlus",
    "motorola mobility llc, a lenovo company": "Motorola",
    "motorola mobility llc": "Motorola",
    "nintendo co.,ltd": "Nintendo",
    "nintendo co., ltd.": "Nintendo",
    "realtek semiconductor corp.": "Realtek",
    "qualcomm inc.": "Qualcomm",
    "broadcom limited": "Broadcom",
    "mediatek inc.": "MediaTek",
    "murata manufacturing co., ltd.": "Murata",
    "edimax technology co. ltd.": "Edimax",
    "canon inc.": "Canon",
    "seiko epson corporation": "Epson",
    "brother industries, ltd.": "Brother",
}

_CORPORATE_SUFFIX_RE = re.compile(
    r",?\s*(?:Inc\.?|Co\.?,?\s*Ltd\.?|Corporation|Limited|LLC|GmbH|S\.?A\.?|B\.?V\.?"
    r"|Technologies?\s*(?:Co\.?,?\s*Ltd\.?)?"
    r"|Group\s*(?:Limited)?"
    r"|Electronics?\s*(?:Co\.?,?\s*Ltd\.?)?)\s*$",
    re.IGNORECASE,
)


class DeviceInfo(BaseModel):

    mac_address: str
    ip_address: str | None = None
    hostname: str = "unknown"
    hostname_source: str | None = None
    mdns_name: str | None = None
    vendor: str | None = None
    nic_vendor: str | None = None
    vendor_mismatch_status: str | None = None
    device_type: str = "unknown"
    connection_type: str = "unknown"
    connection_interface: str | None = None
    first_seen: datetime = Field(default_factory=lambda: datetime.now(UTC))
    last_seen: datetime = Field(default_factory=lambda: datetime.now(UTC))
    is_online: bool = True

    @field_validator("mac_address")
    @classmethod
    def validate_mac(cls, v):
        normalized_mac = validate_mac_address(v)
        if not normalized_mac:
            raise ValueError("Invalid MAC address format or security violation")
        return normalized_mac


class DeviceStats(BaseModel):

    total_devices: int = 0
    online_devices: int = 0
    offline_devices: int = 0
    active_sessions: int = 0
    devices_by_zone: dict[str, int] = Field(default_factory=dict)
    all_devices_by_zone: dict[str, int] = Field(default_factory=dict)
    devices_by_connection_type: dict[str, int] = Field(default_factory=dict)
    recent_authorizations: int = 0


class DeviceUtils:

    @staticmethod
    def validate_zone(zone: str) -> bool:
        from ..infrastructure.validation.validators.unified import validate_zone

        return validate_zone(zone, allow_admin=True) is not None

    @staticmethod
    def sanitize_hostname(hostname: str) -> str:
        from ..infrastructure.validation.validation_utils import ValidationUtils

        return ValidationUtils.sanitize_hostname(hostname)

    @staticmethod
    def sanitize_mac_address(mac: str) -> str | None:
        from ..infrastructure.validation.validators.unified import validate_mac_address

        return validate_mac_address(mac)

    @staticmethod
    def validate_ip_address(ip: str, allow_private: bool = True) -> bool:
        from ..infrastructure.validation.validators.unified import (
            validate_ip_address as unified_validate_ip,
        )

        return unified_validate_ip(ip, allow_private=allow_private) is not None


async def _notify_discovered_isolated_device(device: DeviceInfo) -> None:
    mac = device.mac_address
    try:
        from ..infrastructure.notifications.dispatch import notify_threat

        await notify_threat(
            db,
            event_key=f"newdev:{mac}",
            alert_id="new_device",
            notification_type="security",
            title="New device on the network",
            body=(
                f"{mac} ({device.ip_address}) appeared without asking "
                "the router for an address and was placed in isolation."
            ),
            severity="medium",
            cooldown_seconds=86400,
            url="/admin/devices",
        )
    except Exception as notify_err:  # noqa: BLE001
        _logger.debug(f"new-device push failed: {notify_err}")


async def _probe_device_presence(
    ip: str, iface: str, timeout_sec: int, semaphore: asyncio.Semaphore
) -> bool | None:
    async with semaphore:
        try:
            returncode, _stdout, stderr_text = await execute_validated_device_command(
                [
                    "arping",
                    "-c",
                    "1",
                    "-w",
                    str(timeout_sec),
                    "-I",
                    iface,
                    ip,
                ],
                ignore_errors=True,
            )
        except Exception as probe_exc:
            _audit_silent_logger.debug(
                "presence probe for %s failed to run: %r", ip, probe_exc
            )
            return None

    if returncode == 0:
        return True

    stderr = (stderr_text or "").lower()
    if any(
        marker in stderr
        for marker in ("not permitted", "permission denied", "operation not")
    ):
        _logger.warning(
            "Presence probe for %s refused (arping doas permit missing?): "
            "%s — leaving online status unchanged",
            ip,
            stderr.strip()[:200],
        )
        return None
    return False


def _recent_arp_activity(
    history: list[dict[str, Any]], now: datetime
) -> tuple[dict[str, Any] | None, float, int]:
    last_entry = None
    last_age = 0.0
    recent_count = 0
    for entry in history:
        age = (now - datetime.fromisoformat(entry["timestamp"])).total_seconds()
        if age < 3600:
            last_entry = entry
            last_age = age
        if age < 300:
            recent_count += 1
    return last_entry, last_age, recent_count


class DeviceManager:

    def __init__(self):
        self.dhcp_config_path = "/etc/dhcp/dhcpd.conf"
        self.backup_dir = Path(get_config().database.BACKUP_DIR)
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        self._dhcp_cache: list[DeviceInfo] | None = None
        self._dhcp_cache_time: float = 0.0
        self._neigh_states: dict[str, str] = {}
        self._neigh_ifaces: dict[str, str] = {}

        self._all_devices_cache: tuple[float, list[dict[str, Any]]] | None = None

        self._static_ip_logged: set[str] = set()

    @staticmethod
    def _all_devices_cache_ttl() -> float:
        from ..core.config import _get_system_value

        return float(_get_system_value("DEVICES_LIST_CACHE_TTL_SEC", 180, int))

    @staticmethod
    def _fingerprint_collection_enabled() -> bool:
        try:
            return bool(get_config().network.DEVICE_FINGERPRINT_COLLECTION_ENABLED)
        except Exception:  # noqa: BLE001
            return True

    def invalidate_devices_cache(self) -> None:
        self._all_devices_cache = None

    @staticmethod
    def _merge_discovered_devices(devices: list[DeviceInfo]) -> dict[str, DeviceInfo]:
        unique_devices = {}
        for device in devices:
            mac = device.mac_address
            if mac in unique_devices:
                existing = unique_devices[mac]
                try:
                    new_is_v6 = (
                        isinstance(
                            _ipaddress.ip_address(device.ip_address),
                            _ipaddress.IPv6Address,
                        )
                        if device.ip_address
                        else False
                    )
                    old_is_v6 = (
                        isinstance(
                            _ipaddress.ip_address(existing.ip_address),
                            _ipaddress.IPv6Address,
                        )
                        if existing.ip_address
                        else False
                    )
                except ValueError:
                    new_is_v6 = False
                    old_is_v6 = False
                new_has_hostname = bool(
                    device.hostname and device.hostname != "unknown"
                )
                old_has_hostname = bool(
                    existing.hostname and existing.hostname != "unknown"
                )
                if new_is_v6 and (not old_is_v6):
                    existing.last_seen = max(device.last_seen, existing.last_seen)
                    if new_has_hostname and (not old_has_hostname):
                        existing.hostname = device.hostname
                    continue
                if not new_is_v6 and old_is_v6:
                    if old_has_hostname and (not new_has_hostname):
                        device.hostname = existing.hostname
                    device.last_seen = max(device.last_seen, existing.last_seen)
                    unique_devices[mac] = device
                    continue
                if new_has_hostname and (not old_has_hostname):
                    unique_devices[mac] = device
                elif not new_has_hostname and old_has_hostname:
                    existing.ip_address = device.ip_address or existing.ip_address
                    existing.last_seen = max(device.last_seen, existing.last_seen)
                elif device.last_seen > existing.last_seen:
                    if old_has_hostname and (not new_has_hostname):
                        device.hostname = existing.hostname
                    unique_devices[mac] = device
            else:
                unique_devices[mac] = device
        return unique_devices

    async def _discovery_static_mac_exemption(
        self, device: DeviceInfo, should_isolate: bool, exemption_reason: str | None
    ) -> tuple[bool, str | None]:
        if should_isolate and device.mac_address:
            try:
                static_ip_keys = await db.keys("admin_static_ip:*")
                for static_key in static_ip_keys:
                    reservation = await db.get(static_key)
                    if (
                        reservation
                        and reservation.get("mac_address") == device.mac_address
                    ):
                        should_isolate = False
                        exemption_reason = f"admin static IP reservation (by MAC, reserved: {reservation.get('ip_address')})"
                        break
            except Exception as mac_check_error:
                _logger.debug(
                    f"MAC-based admin check failed for {device.mac_address}: {mac_check_error}"
                )
        return (should_isolate, exemption_reason)

    async def _discovery_bridge_exemption(
        self, device: DeviceInfo, should_isolate: bool, exemption_reason: str | None
    ) -> tuple[bool, str | None]:
        if should_isolate and device.ip_address:
            try:
                cross_bridge = await db.get(f"cross_bridge_admin:{device.ip_address}")
                if cross_bridge and cross_bridge.get("zone") == "admin":
                    should_isolate = False
                    exemption_reason = "cross-bridge admin assignment"
            except Exception as cb_error:
                _logger.debug(
                    f"Cross-bridge check failed for {device.ip_address}: {cb_error}"
                )
        return (should_isolate, exemption_reason)

    async def _discovery_cert_zone_exemption(
        self, device: DeviceInfo, should_isolate: bool, exemption_reason: str | None
    ) -> tuple[bool, str | None]:
        if should_isolate and device.ip_address:
            try:
                cert_binding = await db.get(f"ip_cert_binding:{device.ip_address}")
                if cert_binding:
                    cert_serial = cert_binding.get("certificate_serial", "")
                    zone_assignment = await db.get(
                        f"zone_assignment:cert:{cert_serial}"
                    )
                    if (
                        zone_assignment
                        and zone_assignment.get("is_active", True)
                        and (zone_assignment.get("zone_id") == "admin")
                    ):
                        should_isolate = False
                        exemption_reason = (
                            f"zone assignment admin (cert:{cert_serial[:16]}...)"
                        )
            except Exception as za_error:
                _logger.debug(
                    f"Zone assignment check failed for {device.ip_address}: {za_error}"
                )
        return (should_isolate, exemption_reason)

    async def _discovery_passkey_exemption(
        self, device: DeviceInfo, should_isolate: bool, exemption_reason: str | None
    ) -> tuple[bool, str | None]:
        if should_isolate and device.mac_address:
            try:
                mac_binding = await db.get(mac_cert_binding_key(device.mac_address))
                if mac_binding:
                    cert_serial = mac_binding.get("certificate_serial", "")
                    if cert_serial.startswith("webauthn:"):
                        zone_key = f"zone_assignment:cert:{cert_serial}"
                        zone_assignment = await db.get(zone_key)
                        if (
                            zone_assignment
                            and zone_assignment.get("is_active", True)
                            and (zone_assignment.get("zone_id") == "admin")
                        ):
                            should_isolate = False
                            exemption_reason = "WebAuthn admin binding"
            except Exception as webauthn_check_error:
                _logger.debug(
                    f"WebAuthn admin check failed for {device.mac_address}: {webauthn_check_error}"
                )
        return (should_isolate, exemption_reason)

    async def _discovery_address_exemptions(
        self, device: DeviceInfo, should_isolate: bool, exemption_reason: str | None
    ) -> tuple[bool, str | None]:
        try:
            cert_data = await db.get(f"ip_cert_binding:{device.ip_address}")
            if cert_data:
                should_isolate = False
                if cert_data.get("pending_transition"):
                    exemption_reason = f"has pending zone transition (cert:{cert_data.get('certificate_serial', '?')[:16]}...)"
                else:
                    exemption_reason = f"has cert binding (cert:{cert_data.get('certificate_serial', '?')[:16]}...)"
            if should_isolate:
                static_cert = await db.get(f"static_ip_cert:{device.ip_address}")
                if static_cert:
                    should_isolate = False
                    exemption_reason = "has admin static IP reservation"
            should_isolate, exemption_reason = (
                await self._discovery_static_mac_exemption(
                    device, should_isolate, exemption_reason
                )
            )
            should_isolate, exemption_reason = await self._discovery_bridge_exemption(
                device, should_isolate, exemption_reason
            )
            should_isolate, exemption_reason = (
                await self._discovery_cert_zone_exemption(
                    device, should_isolate, exemption_reason
                )
            )
            should_isolate, exemption_reason = await self._discovery_passkey_exemption(
                device, should_isolate, exemption_reason
            )
        except Exception as check_error:
            _logger.debug(
                f"Exemption check failed for {device.mac_address}: {check_error}"
            )
        return (should_isolate, exemption_reason)

    async def _discovery_isolation_decision(
        self, device: DeviceInfo, pre_admin_snapshot: bool
    ) -> tuple[bool, str | None]:
        from ..core.admin_state import pre_admin_access_confirmed

        should_isolate = True
        exemption_reason = None
        from api.network.zones.mac_assignment import active_mac_assignments

        try:
            assignments = await active_mac_assignments(db, device.mac_address)
        except Exception as assignment_error:
            _logger.warning(
                "MAC assignment lookup failed for %s: %s",
                mask_mac(device.mac_address),
                assignment_error,
            )
            assignments = []
        if assignments and all(row["zone_id"] != "isolation" for row in assignments):
            should_isolate = False
            exemption_reason = "active MAC zone assignment"
        if pre_admin_snapshot and await pre_admin_access_confirmed(db):
            should_isolate = False
            exemption_reason = "first-boot setup (no admin configured yet)"
        if device.ip_address:
            should_isolate, exemption_reason = await self._discovery_address_exemptions(
                device, should_isolate, exemption_reason
            )
        return (should_isolate, exemption_reason)

    async def _notify_discovered_device(self, device: DeviceInfo) -> None:
        try:
            from ..admin.routes.websocket import notify_device_change

            stored = await db.get(DatabaseKeys.device_info_key(device.mac_address))
            await notify_device_change(
                "device_added",
                device.mac_address,
                {
                    "ip_address": device.ip_address,
                    "hostname": device.hostname,
                    "zone": stored.get("zone", "trusted") if stored else "trusted",
                    "connection_type": device.connection_type,
                    "is_online": device.is_online,
                },
            )
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "Suppressed exception (F3.17 audit best-effort cleanup)",
                exc_info=_audit_exc,
            )

    async def _handle_new_discovery(
        self, device: DeviceInfo, pre_admin_snapshot: bool
    ) -> None:
        should_isolate, exemption_reason = await self._discovery_isolation_decision(
            device, pre_admin_snapshot
        )
        if not should_isolate:
            _logger.info(
                f"DEVICE EXEMPT from auto-isolation: {mask_mac(device.mac_address)} ({device.ip_address}) - {exemption_reason}"
            )
            await db.set(
                f"device_discovered:{device.mac_address}",
                {
                    "ip_address": device.ip_address,
                    "first_seen": datetime.now(UTC).isoformat(),
                    "isolated": False,
                    "exemption_reason": exemption_reason,
                },
                expire=2592000,
            )
        else:
            _logger.warning(
                f"NEW DEVICE DETECTED: {mask_mac(device.mac_address)} ({device.ip_address}) - AUTO-ISOLATING (Zero Trust)"
            )
            await self._auto_isolate_new_device(device)
        await self._notify_discovered_device(device)

    async def _update_discovered_device(
        self, device: DeviceInfo, wifi_clients: set[str], pre_admin_snapshot: bool
    ) -> None:
        connection_type, interface = await self._detect_connection_type(
            device.mac_address, device.ip_address or "", wifi_clients=wifi_clients
        )
        device.connection_type = connection_type
        device.connection_interface = interface
        await self._store_device_info(device)
        existing_session = await db.get(
            DatabaseKeys.device_session_key(device.mac_address)
        )
        already_discovered = await db.get(f"device_discovered:{device.mac_address}")
        if not existing_session and (not already_discovered):
            await self._handle_new_discovery(device, pre_admin_snapshot)

    @staticmethod
    def _log_discovery_inventory(unique_devices: dict[str, DeviceInfo]) -> None:
        _logger.info(f"Discovered {len(unique_devices)} unique devices")
        if unique_devices:
            _logger.info(
                "Discovered device inventory: %s",
                "; ".join(
                    f"{mask_mac(d.mac_address)} ip={d.ip_address or '-'} host={d.hostname or '-'} iface={d.connection_interface or '-'} conn={d.connection_type or '-'} online={('yes' if d.is_online else 'no')}"
                    for d in unique_devices.values()
                ),
            )

    async def discover_devices(self) -> list[DeviceInfo]:
        try:
            devices = []
            dhcp_devices = await self._read_dhcp_leases()
            devices.extend(dhcp_devices)
            arp_devices = await self._read_arp_table()
            devices.extend(arp_devices)
            unique_devices = self._merge_discovered_devices(devices)
            await self._resolve_presence(list(unique_devices.values()))
            wifi_clients = await self._get_hostapd_clients()
            from ..core.admin_state import pre_admin_access_confirmed

            pre_admin_snapshot = await pre_admin_access_confirmed(db)
            for device in unique_devices.values():
                await self._update_discovered_device(
                    device, wifi_clients, pre_admin_snapshot
                )
            self._log_discovery_inventory(unique_devices)
            self._dhcp_cache = None
            return list(unique_devices.values())
        except (ValidationError, NetworkError, DeviceError):
            raise
        except OSError as e:
            _logger.error(f"Device discovery I/O error: {e}")
            raise DeviceError(f"Device discovery failed (I/O error): {e!s}") from e
        except Exception as e:
            _logger.error(f"Device discovery failed ({type(e).__name__}): {e}")
            raise DeviceError(f"Device discovery failed: {e!s}") from e

    async def _resolve_presence(self, devices: list[DeviceInfo]) -> None:
        from ..core.config import _get_system_value

        if not devices:
            return

        enabled = str(
            _get_system_value("DEVICE_PRESENCE_PROBE_ENABLED", "true")
        ).strip().lower() in ("true", "1", "yes", "on")
        if not enabled:
            return

        ambiguous: list[DeviceInfo] = []
        for device in devices:
            state = self._neigh_states.get(device.ip_address or "", "")
            if state in _NEIGH_STATES_PRESENT:
                device.is_online = True
            else:
                ambiguous.append(device)

        if not ambiguous:
            return

        max_devices = _get_system_value("DEVICE_PRESENCE_PROBE_MAX_DEVICES", 64, int)
        if len(ambiguous) > max_devices:
            _logger.warning(
                "Presence probe skipped: %d ambiguous devices exceeds "
                "DEVICE_PRESENCE_PROBE_MAX_DEVICES=%d — online status stays "
                "lease-derived this tick",
                len(ambiguous),
                max_devices,
            )
            return

        timeout_sec = _get_system_value("DEVICE_PRESENCE_PROBE_TIMEOUT_SEC", 2, int)
        semaphore = asyncio.Semaphore(
            max(1, _get_system_value("DEVICE_PRESENCE_PROBE_MAX_CONCURRENT", 8, int))
        )
        default_bridge = _get_system_value("BRIDGE_LAN", "br-lan")

        async def _probe(device: DeviceInfo) -> bool | None:
            ip = device.ip_address
            if not ip or not DeviceUtils.validate_ip_address(ip):
                return None
            iface = (
                self._neigh_ifaces.get(ip)
                or device.connection_interface
                or default_bridge
            )
            return await _probe_device_presence(ip, iface, timeout_sec, semaphore)

        results = await asyncio.gather(
            *(_probe(device) for device in ambiguous), return_exceptions=True
        )
        offline = []
        for device, result in zip(ambiguous, results, strict=True):
            if isinstance(result, bool):
                device.is_online = result
                if not result:
                    offline.append(device.ip_address)

        if offline:
            _logger.info(
                "Presence probe: %d device(s) did not answer ARP and are marked "
                "offline: %s",
                len(offline),
                ", ".join(str(ip) for ip in offline),
            )

    async def _read_dhcp_leases(self) -> list[DeviceInfo]:
        devices: list[DeviceInfo] = []
        dhcp_lease_file = "/var/lib/dhcp/dhcpd.leases"

        try:
            content_bytes = await priv_read_async(dhcp_lease_file)
            content = content_bytes.decode("utf-8", errors="replace")

            for line in content.strip().splitlines():
                parts = line.strip().split()
                if len(parts) >= 3:
                    mac = DeviceUtils.sanitize_mac_address(parts[1])
                    hostname_raw = parts[3] if len(parts) >= 4 else "*"
                    hostname = DeviceUtils.sanitize_hostname(
                        hostname_raw if hostname_raw != "*" else "unknown"
                    )

                    if mac:
                        device_type, vendor, nic_vendor = await self._classify_device(
                            hostname, mac
                        )
                        device = DeviceInfo(
                            mac_address=mac,
                            ip_address=parts[2],
                            hostname=hostname,
                            device_type=device_type,
                            vendor=vendor,
                            nic_vendor=nic_vendor,
                        )
                        devices.append(device)

        except FileNotFoundError:
            _logger.debug(f"DHCP lease file not found: {dhcp_lease_file}")
        except PrivilegedOperationError as e:
            _logger.error(f"Error reading DHCP leases (priv): {e}")
        except OSError as e:
            _logger.error(f"Error reading DHCP leases (I/O): {e}")
        except (re.error, ValueError) as e:
            _logger.error(f"Error parsing DHCP leases: {e}")
        except Exception as e:
            _logger.error(
                f"Unexpected error reading DHCP leases ({type(e).__name__}): {e}"
            )

        return devices

    async def _read_arp_table(self) -> list[DeviceInfo]:
        devices: list[DeviceInfo] = []
        self._neigh_states = {}
        self._neigh_ifaces = {}

        try:
            returncode, stdout, _ = await execute_validated_device_command(
                ["ip", "neigh", "show"], ignore_errors=True
            )
            if returncode != 0:
                return devices

            entries = await self._parse_arp_neighbors(stdout)
            if not entries:
                return devices
            hostnames = await self._resolve_arp_hostnames(entries)
            for ip, mac, original_mac in entries:
                hostname, source = hostnames[ip]
                device = await self._build_arp_device(
                    ip, mac, original_mac, hostname, source
                )
                if device is not None:
                    devices.append(device)
        except Exception as exc:
            _logger.error("Error reading ARP table: %s", exc)
        return devices

    async def _parse_arp_neighbors(self, stdout: str) -> list[tuple[str, str, str]]:
        wan_interface = None
        try:
            wan_interface = get_config().network.WAN_INTERFACE
        except Exception:
            _logger.debug("WAN_INTERFACE unavailable during neighbor discovery")

        excluded: set[str] = set()
        try:
            gateway = await db.get("gateway_info")
            if isinstance(gateway, dict):
                for field in ("gateway_mac", "gadnet_lan_mac"):
                    mac = DeviceUtils.sanitize_mac_address(gateway.get(field) or "")
                    if mac:
                        excluded.add(mac)
        except Exception as exc:
            _audit_silent_logger.debug(
                "Gateway MAC exclusion unavailable", exc_info=exc
            )

        entries: list[tuple[str, str, str]] = []
        states: dict[str, str] = {}
        interfaces: dict[str, str] = {}
        for line in stdout.strip().splitlines():
            match = _IP_NEIGH_PATTERN.match(line)
            if not match:
                continue
            interface = _IP_NEIGH_INTERFACE_PATTERN.search(line)
            if wan_interface and interface and interface.group(1) == wan_interface:
                continue
            ip, original_mac = match.groups()
            mac = DeviceUtils.sanitize_mac_address(original_mac)
            if not mac or mac in excluded or not DeviceUtils.validate_ip_address(ip):
                continue
            entries.append((ip, mac, original_mac))
            state = _IP_NEIGH_STATE_PATTERN.search(line.strip())
            states[ip] = state.group(1) if state else ""
            if interface:
                interfaces[ip] = interface.group(1)

        self._neigh_states = states
        self._neigh_ifaces = interfaces
        return entries

    async def _resolve_arp_hostnames(
        self, entries: list[tuple[str, str, str]]
    ) -> dict[str, tuple[str, str]]:
        dhcp_hostnames: dict[str, str] = {}
        try:
            leases = self._dhcp_cache or await self._read_dhcp_leases()
            dhcp_hostnames = {
                lease.ip_address: lease.hostname
                for lease in leases
                if lease.ip_address and lease.hostname and lease.hostname != "unknown"
            }
        except Exception as exc:
            _audit_silent_logger.debug("DHCP hostname lookup unavailable", exc_info=exc)

        semaphore = asyncio.Semaphore(10)

        async def resolve(ip: str) -> tuple[str, str]:
            async with semaphore:
                return await self._resolve_arp_hostname(ip, dhcp_hostnames)

        addresses = dict.fromkeys(ip for ip, _, _ in entries)
        results = await asyncio.gather(
            *(resolve(ip) for ip in addresses), return_exceptions=True
        )
        return {
            ip: result if isinstance(result, tuple) else ("", "")
            for ip, result in zip(addresses, results)
        }

    async def _resolve_arp_hostname(
        self, ip: str, dhcp_hostnames: Mapping[str, str]
    ) -> tuple[str, str]:
        try:
            resolved = await reverse_hostname(ip, timeout=3)
            if resolved:
                candidate = DeviceUtils.sanitize_hostname(resolved)
                if candidate and candidate != ip and not _is_ip_address(candidate):
                    return candidate, "rdns"
        except (TimeoutError, OSError) as exc:
            _audit_silent_logger.debug(
                "Reverse DNS lookup failed (%s)", type(exc).__name__
            )

        mdns = await self._resolve_arp_mdns(ip)
        if mdns:
            return mdns, "mdns"

        try:
            rc, output, _ = await asyncio.wait_for(
                execute_validated_device_command(
                    ["nbtscan", "-q", "-s", "\t", ip], ignore_errors=True
                ),
                timeout=3,
            )
            if rc == 0 and output:
                parts = output.strip().split("\t")
                if len(parts) >= 2:
                    name = parts[1].strip()
                    if name and name != "<unknown>":
                        return DeviceUtils.sanitize_hostname(name), "nbns"
        except Exception as exc:
            _audit_silent_logger.debug("NetBIOS lookup failed (%s)", type(exc).__name__)

        if hostname := dhcp_hostnames.get(ip):
            return hostname, "dhcp_file"
        try:
            lease_by_ip = await db.get(f"dhcp_lease_by_ip:{ip}")
            mac = lease_by_ip.get("mac_address") if lease_by_ip else None
            if mac:
                lease = await db.get(DatabaseKeys.dhcp_lease_key(mac))
                hostname = lease.get("hostname") if lease else None
                if hostname and hostname != "unknown":
                    return DeviceUtils.sanitize_hostname(hostname), "dhcp_redis"
        except Exception as exc:
            _audit_silent_logger.debug(
                "Redis DHCP hostname lookup failed", exc_info=exc
            )
        return "", ""

    @staticmethod
    async def _resolve_arp_mdns(ip: str) -> str:
        from ..infrastructure.system.subprocess_manager import run_command_with_timeout

        try:
            rc, output, _ = await run_command_with_timeout(
                ["avahi-resolve-address", ip], timeout=3, quiet_timeout=True
            )
            if rc == 0 and output:
                parts = output.decode(errors="replace").strip().split("\t")
                if len(parts) >= 2 and parts[1]:
                    return DeviceUtils.sanitize_hostname(parts[1].rstrip("."))
        except (TimeoutError, OSError) as exc:
            _audit_silent_logger.debug("mDNS lookup failed (%s)", type(exc).__name__)
        return ""

    async def _build_arp_device(
        self, ip: str, mac: str, original_mac: str, hostname: str, source: str
    ) -> DeviceInfo | None:
        validation = await self._validate_arp_entry(ip, mac, hostname)
        if not validation["valid"]:
            await self._log_suspicious_arp_entry(
                ip, original_mac, hostname, validation["reason"]
            )
            return None

        mdns_name = hostname if source == "mdns" and hostname else None
        device_type, vendor, nic_vendor = await self._classify_device(
            hostname, mac, mdns_name=mdns_name
        )
        return DeviceInfo(
            mac_address=mac,
            ip_address=ip,
            hostname=hostname,
            hostname_source=source or None,
            mdns_name=mdns_name,
            device_type=device_type,
            vendor=vendor,
            nic_vendor=nic_vendor,
        )

    async def _resolve_ip_for_mac(self, mac: str) -> str | None:
        try:
            mac_lower = mac.lower()
            returncode, stdout, _ = await execute_validated_device_command(
                ["ip", "neigh", "show"], ignore_errors=True
            )
            if returncode == 0 and stdout:
                for line in stdout.strip().split("\n"):
                    match = _IP_NEIGH_PATTERN.match(line)
                    if match:
                        ip, entry_mac = match.groups()
                        if entry_mac.lower() == mac_lower:
                            return ip
        except Exception as e:
            _logger.debug(f"IP resolution from ARP failed for {mac}: {e}")
        return None

    @staticmethod
    def _normalize_vendor(vendor: str | None) -> str | None:
        if not vendor or vendor == "Unknown":
            return None
        normalized = _VENDOR_NORMALIZE.get(vendor.lower())
        if normalized:
            return normalized
        cleaned = _CORPORATE_SUFFIX_RE.sub("", vendor).strip().rstrip(",").strip()
        if cleaned and cleaned != vendor:
            normalized = _VENDOR_NORMALIZE.get(cleaned.lower())
            if normalized:
                return normalized
            return cleaned
        return vendor

    async def _classify_device(
        self,
        hostname: str,
        mac_address: str | None = None,
        *,
        mdns_name: str | None = None,
        dhcp_vendor_class: str | None = None,
        dhcp_param_list: str | None = None,
    ) -> tuple[str, str | None, str | None]:
        from .iot_database import CATEGORY_DEVICE_TYPES, iot_database

        nic_vendor = self._device_nic_vendor(mac_address)
        nic_is_external = bool(
            nic_vendor and iot_database.is_external_nic_vendor(nic_vendor)
        )
        match = iot_database.identify_device(
            hostname=hostname,
            mac_address=None if nic_is_external else mac_address,
            mdns_name=mdns_name,
        )
        checked_hostname_type = bool(match and match.match_type == "mac_oui")
        hostname_type = (
            hostname_device_type(hostname) if checked_hostname_type else None
        )
        if hostname_type in _PERSONAL_DEVICE_TYPES:
            match = None
        if match and match.confidence > 0.6:
            device_type = CATEGORY_DEVICE_TYPES.get(match.device.category, "iot")
            brand = self._normalize_vendor(match.device.brand) or match.device.brand
            _logger.info(
                f"Identified {match.device.brand} {match.device.model} "
                f"(type: {device_type}, confidence: {match.confidence:.2f})"
            )
            return device_type, brand, nic_vendor

        brand = await self._brand_from_hostname_or_nic(
            hostname, mac_address, nic_vendor, nic_is_external
        )
        if not checked_hostname_type:
            hostname_type = hostname_device_type(hostname)
        if hostname_type:
            return hostname_type, brand, nic_vendor

        hint = await self._dhcp_type_hint(
            mac_address, dhcp_vendor_class, dhcp_param_list
        )
        if hint is not None:
            if not brand and hint.brand and not nic_is_external:
                brand = hint.brand
            return hint.device_type, brand, nic_vendor

        effective_vendor = brand or (None if nic_is_external else nic_vendor)
        if effective_vendor:
            db_type = iot_database.get_vendor_device_type(effective_vendor)
            if db_type:
                return db_type, brand, nic_vendor

        device_type, brand = await self._type_from_cached_scan(mac_address, brand)
        return device_type, brand, nic_vendor

    def _device_nic_vendor(self, mac_address: str | None) -> str | None:
        from .iot_database import iot_database

        nic_vendor: str | None = None
        if mac_address:
            nic_vendor = iot_database.get_vendor_by_mac(mac_address)
            if not nic_vendor:
                from ..infrastructure.validation.validation_utils import ValidationUtils

                oui_result = ValidationUtils.validate_mac_address_with_oui(
                    mac_address, warn_unknown_vendor=False
                )
                nic_vendor = oui_result.get("vendor")
            nic_vendor = self._normalize_vendor(nic_vendor)
        return nic_vendor

    async def _brand_from_hostname_or_nic(
        self,
        hostname: str,
        mac_address: str | None,
        nic_vendor: str | None,
        nic_is_external: bool,
    ) -> str | None:
        from .iot_database import iot_database

        effective_hostname = hostname
        if (not effective_hostname or effective_hostname == "unknown") and mac_address:
            effective_hostname = (
                await self._hostname_from_dhcp_lease(mac_address) or hostname
            )
        brand = iot_database.get_brand_from_hostname(effective_hostname)

        if (
            not brand
            and nic_vendor
            and not nic_is_external
            and iot_database.is_nic_device_vendor(nic_vendor)
        ):
            if await self._dhcp_os_contradicts(mac_address, nic_vendor):
                _logger.info(
                    f"NIC OUI '{nic_vendor}' not promoted to brand for "
                    f"{mac_address}: the host's DHCP fingerprint says otherwise "
                    "— treating the OUI as an external adapter"
                )
            else:
                brand = nic_vendor
        return brand

    @staticmethod
    async def _hostname_from_dhcp_lease(mac_address: str) -> str | None:
        try:
            lease = await db.get(DatabaseKeys.dhcp_lease_key(mac_address))
            if lease and lease.get("hostname") and lease["hostname"] != "unknown":
                return lease["hostname"]
        except Exception as exc:
            _audit_silent_logger.debug(
                "Could not read the DHCP lease hostname", exc_info=exc
            )
        return None

    @staticmethod
    async def _type_from_cached_scan(
        mac_address: str | None, brand: str | None
    ) -> tuple[str, str | None]:
        from .iot_database import iot_database

        if mac_address:
            try:
                from .scanner import nmap_scanner

                nmap_result = await nmap_scanner.get_scan_results(mac_address)
                if nmap_result and nmap_result.device_type_nmap:
                    if not brand and nmap_result.os_detection:
                        brand = iot_database.get_brand_from_os(nmap_result.os_detection)
                    _logger.info(
                        f"Device type from nmap for {mac_address}: "
                        f"{nmap_result.device_type_nmap} "
                        f"(OS: {nmap_result.os_detection})"
                    )
                    return nmap_result.device_type_nmap, brand
            except Exception as e:
                _logger.debug(f"Nmap fallback failed for {mac_address}: {e}")

        return "unknown", brand

    @staticmethod
    def _public_fingerprint(raw: Any) -> dict[str, Any] | None:
        if not isinstance(raw, dict):
            return None
        public = {
            key: raw.get(key)
            for key in ("dhcp_vendor_class", "dhcp_param_list", "dhcp_fp")
            if raw.get(key)
        }
        return public or None

    async def _dhcp_type_hint(
        self,
        mac_address: str | None,
        vendor_class: str | None = None,
        param_list: str | None = None,
    ) -> Any:
        try:
            from .dhcp_fingerprint_db import lookup

            if not vendor_class and not param_list and mac_address:
                record = await db.get(DatabaseKeys.device_info_key(mac_address))
                fingerprint = (
                    record.get("fingerprint") if isinstance(record, dict) else None
                )
                if isinstance(fingerprint, dict):
                    vendor_class = fingerprint.get("dhcp_vendor_class")
                    param_list = fingerprint.get("dhcp_param_list")
            if not vendor_class and not param_list:
                return None
            hint = lookup(vendor_class, param_list)
        except Exception as e:
            _logger.debug(f"DHCP type hint skipped for {mac_address}: {e}")
            return None
        if (
            hint is None
            or not hint.device_type
            or hint.confidence < _DHCP_TYPE_HINT_MIN_CONFIDENCE
        ):
            return None
        return hint

    async def _dhcp_os_contradicts(
        self, mac_address: str | None, nic_vendor: str | None
    ) -> bool:
        if not mac_address or not nic_vendor:
            return False
        try:
            from .dhcp_fingerprint_db import contradicts_vendor, lookup

            record = await db.get(DatabaseKeys.device_info_key(mac_address))
            if not isinstance(record, dict):
                return False
            fingerprint = record.get("fingerprint")
            if not isinstance(fingerprint, dict):
                return contradicts_vendor(nic_vendor, record.get("os"))
            hint = lookup(
                fingerprint.get("dhcp_vendor_class"),
                fingerprint.get("dhcp_param_list"),
            )
            os_name = hint.os if hint else record.get("os")
            return contradicts_vendor(nic_vendor, os_name)
        except Exception as e:
            _logger.debug(f"DHCP OS veto check failed for {mac_address}: {e}")
            return False

    @staticmethod
    def _classify_vendor_mismatch(
        vendor: str | None,
        nic_vendor: str | None,
        previous_nic_vendors: list[str] | None = None,
        connection_interface: str | None = None,
    ) -> str | None:
        from .iot_database import iot_database

        if not nic_vendor:
            return None
        if vendor and vendor == nic_vendor:
            return None

        if previous_nic_vendors and nic_vendor not in previous_nic_vendors:
            return "suspicious"

        if iot_database.is_external_nic_vendor(nic_vendor):
            return "normal"

        if connection_interface and any(
            x in connection_interface for x in ("usb", "enx")
        ):
            return "normal"

        if vendor:
            return "normal"

        return "info"

    _AUTO_ISOLATION_MARKER_TTL = 2592000
    _ARP_SPOOF_ALERT_REASONS = frozenset({"rapid_mac_change", "dhcp_lease_mismatch"})

    @staticmethod
    def _auto_isolation_retry_ttl() -> int:
        from ..core.config import _get_system_value

        return max(30, _get_system_value("AUTO_ISOLATION_RETRY_TTL_SEC", 300, int))

    async def _auto_isolate_new_device(self, device: DeviceInfo) -> bool:
        mac = device.mac_address
        try:
            from api.infrastructure.logging.audit_logger import audit_logger
            from api.network.firewall import (
                FirewallAction,
                FirewallManager,
                firewall_manager,
            )

            drop_result = await firewall_manager.add_device_rule(
                mac_address=mac,
                zone="isolation",
                action=FirewallAction.DROP,
                created_by="auto-isolation",
            )
            marker_key = f"device_discovered:{mac}"
            isolated = FirewallManager.rule_result_ok(drop_result)
            marker = {
                "ip_address": device.ip_address,
                "first_seen": datetime.now(UTC).isoformat(),
                "isolated": isolated,
            }

            if not isolated:
                reason = str(drop_result)
                firewall_off = reason == "disabled"
                marker["isolation_error"] = reason[:200]
                if firewall_off:
                    _logger.info(
                        f"Dynamic firewall disabled - device {mask_mac(mac)} "
                        "discovered without auto-isolation"
                    )
                else:
                    _logger.error(
                        f"Failed to auto-isolate device {mask_mac(mac)} "
                        f"({device.ip_address}): {reason}"
                    )
                await db.set(
                    marker_key,
                    marker,
                    expire=(
                        self._AUTO_ISOLATION_MARKER_TTL
                        if firewall_off
                        else self._auto_isolation_retry_ttl()
                    ),
                )
                try:
                    await audit_logger.enqueue_security_event(
                        event_type="device_auto_isolation_failed",
                        username="system",
                        details={
                            "mac_address": mac,
                            "ip_address": device.ip_address,
                            "reason": marker["isolation_error"],
                            "firewall_disabled": firewall_off,
                        },
                        severity="medium" if firewall_off else "critical",
                    )
                except Exception as audit_err:
                    _logger.warning(
                        f"device_auto_isolation_failed audit emission failed: "
                        f"{audit_err}"
                    )
                return False

            _logger.info(f"Device {mac} auto-isolated - requires admin authorization")

            await db.set(
                marker_key,
                marker,
                expire=self._AUTO_ISOLATION_MARKER_TTL,
            )

            try:
                await audit_logger.enqueue_security_event(
                    event_type="device_auto_isolated",
                    username="system",
                    details={
                        "mac_address": mac,
                        "ip_address": device.ip_address,
                        "reason": "zero_trust_new_device",
                    },
                    severity="high",
                )
            except Exception as audit_err:
                _logger.warning(
                    f"device_auto_isolated audit emission failed: {audit_err}"
                )
            await _notify_discovered_isolated_device(device)
            return True
        except Exception as isolation_error:
            _logger.error(f"Failed to auto-isolate device {mac}: {isolation_error}")
            return False

    async def _store_device_info(self, device: DeviceInfo):
        try:
            device_key = DatabaseKeys.device_info_key(device.mac_address)
            existing = await db.get(device_key)
            if not isinstance(existing, dict):
                existing = None

            await self._restore_stored_identity(device, existing)
            data = self._merge_device_record(device, existing)
            await db.set(device_key, data)
            await db.sadd("index:device_info", device_key)
            import time as _t

            await db.zadd(_DEVICE_INFO_BY_LAST_SEEN_ZSET, device_key, _t.time())
            self.invalidate_devices_cache()
            if existing and existing.get("is_online") != device.is_online:
                await self._notify_discovery_presence(device)
        except Exception as e:
            _logger.error(f"Error storing device info: {e}")

    async def _restore_stored_identity(
        self, device: DeviceInfo, existing: dict[str, Any] | None
    ) -> None:
        if existing and not device.is_online:
            _keep_identity_while_offline(device, existing)
        if existing:
            existing_host = existing.get("hostname", "")
            if (
                existing_host
                and device.hostname
                and device.hostname != existing_host
                and hostname_is_missing(device.hostname, device.ip_address)
                and not hostname_is_missing(existing_host, device.ip_address)
            ):
                device.hostname = existing_host
            if _hostname_is_missing(device.hostname, device.ip_address):
                if existing_host and not _hostname_is_missing(
                    existing_host, device.ip_address
                ):
                    device.hostname = existing_host
        if _hostname_is_missing(device.hostname, device.ip_address):
            hostname = await self._hostname_from_dhcp_lease(device.mac_address)
            if hostname:
                device.hostname = hostname
        if existing:
            if not device.vendor:
                device.vendor = existing.get("vendor")
            if not device.nic_vendor:
                device.nic_vendor = existing.get("nic_vendor")
            elif existing.get("nic_vendor") and device.nic_vendor != existing.get(
                "nic_vendor"
            ):
                _logger.warning(
                    "NIC vendor changed for %s: %s -> %s",
                    device.mac_address,
                    existing["nic_vendor"],
                    device.nic_vendor,
                )
            if not device.mdns_name and existing.get("mdns_name"):
                device.mdns_name = existing.get("mdns_name")
            if not device.hostname_source and existing.get("hostname_source"):
                device.hostname_source = existing.get("hostname_source")
            if device.device_type == "unknown":
                existing_type = existing.get("device_type", "unknown")
                if existing_type != "unknown":
                    device.device_type = existing_type
            if device.connection_type in (None, "unknown"):
                existing_conn = normalize_connection_type(
                    existing.get("connection_type"),
                    existing.get("connection_interface"),
                )
                if existing_conn != "unknown":
                    device.connection_type = existing_conn
                    if not device.connection_interface:
                        device.connection_interface = existing.get(
                            "connection_interface"
                        )

    def _merge_device_record(
        self, device: DeviceInfo, existing: dict[str, Any] | None
    ) -> dict[str, Any]:
        data: dict[str, Any] = dict(existing) if existing else {}
        data.update(device.model_dump())
        if existing and existing.get("device_type_manual"):
            data["device_type"] = existing.get("device_type", data["device_type"])
        if existing:
            if existing.get("first_seen"):
                data["first_seen"] = existing["first_seen"]
            prev_vendors = list(existing.get("previous_nic_vendors", []))
            old_nic = existing.get("nic_vendor")
            new_nic = data.get("nic_vendor")
            if old_nic and new_nic and old_nic != new_nic:
                if old_nic not in prev_vendors:
                    prev_vendors.append(old_nic)
                prev_vendors = prev_vendors[-3:]
            if prev_vendors:
                data["previous_nic_vendors"] = prev_vendors
        if self._fingerprint_collection_enabled():
            try:
                from .dhcp_fingerprint_db import apply_fingerprint_hints

                apply_fingerprint_hints(data)
            except Exception as hint_exc:  # noqa: BLE001
                _logger.debug("fingerprint hints skipped: %s", hint_exc)
        return data

    @staticmethod
    async def _notify_discovery_presence(device: DeviceInfo) -> None:
        try:
            from ..admin.routes.websocket import notify_device_change

            await notify_device_change(
                "device_updated",
                device.mac_address,
                {
                    "is_online": device.is_online,
                    "ip_address": device.ip_address,
                },
            )
        except Exception as event_exc:
            _logger.debug("Presence event skipped: %s", event_exc)

    async def authorize_device(
        self,
        mac: str,
        zone: str,
        username: str,
        duration_hours: int = 8,
        certificate_serial: str | None = None,
        device_uuid: str | None = None,
    ) -> tuple[bool, str]:
        from ..auth.security_lock import IPS_MUTATION_LOCK_KEY, security_lock

        try:
            normalized_mac = DeviceUtils.sanitize_mac_address(mac) if mac else None
            if not normalized_mac and not certificate_serial and not device_uuid:
                raise ValidationError(
                    "At least one identifier required: MAC address, certificate serial, or device UUID"
                )
            if not DeviceUtils.validate_zone(zone):
                raise ValidationError(f"Invalid zone: {zone}")

            async with security_lock(IPS_MUTATION_LOCK_KEY):
                keys = self._authorization_session_keys(
                    normalized_mac, certificate_serial, device_uuid
                )
                existing = await db.get(keys[0])
                if self._is_active_authorization(existing):
                    changed = await self._update_device_session_zone(
                        db, keys, existing, normalized_mac, zone, username
                    )
                    if changed:
                        return True, f"Device session updated to {zone} zone"
                    return True, f"Device already authorized in {zone} zone"

                info = await self._prepare_authorized_device(
                    normalized_mac, device_uuid
                )
                session = DeviceSession(
                    device_uuid=device_uuid,
                    mac_address=normalized_mac,
                    username=username,
                    zone=zone,
                    ip_address=info.get("ip_address") or "",
                    expires_at=datetime.now(UTC) + timedelta(hours=duration_hours),
                )
                await self._publish_authorization(
                    keys, existing, session, certificate_serial
                )
                await self._finish_device_authorization(session, certificate_serial)
            return True, f"Device authorized to {zone} zone"
        except (ValidationError, NetworkError) as exc:
            _logger.error("Device authorization failed: %s", exc)
            return False, str(exc)
        except Exception as exc:
            _logger.error(
                "Unexpected error during authorization (%s)", type(exc).__name__
            )
            return False, "Internal error during authorization"

    @staticmethod
    def _is_active_authorization(row: Any) -> bool:
        if (
            not isinstance(row, dict)
            or row.get("is_active", True) is not True
            or not isinstance(row.get("expires_at"), str)
        ):
            return False
        try:
            expires = datetime.fromisoformat(row["expires_at"].replace("Z", "+00:00"))
            return expires > datetime.now(UTC)
        except (ValueError, TypeError):
            return False

    def _authorization_session_keys(
        self, mac: str | None, serial: str | None, device_uuid: str | None
    ) -> list[str]:
        keys = [
            self._get_session_key(
                device_uuid=device_uuid, certificate_serial=serial, mac=mac
            )
        ]
        if device_uuid and serial:
            keys.append(self._get_session_key(certificate_serial=serial))
        if mac and (device_uuid or serial):
            keys.append(self._get_session_key(mac=mac))
        return keys

    async def sync_device_session_zone(
        self, mac: str, zone: str, *, database: "UnifiedDatabase"
    ) -> None:
        from ..auth.security_lock import IPS_MUTATION_LOCK_KEY, security_lock

        normalized = DeviceUtils.sanitize_mac_address(mac)
        if not normalized:
            return
        async with security_lock(IPS_MUTATION_LOCK_KEY):
            key = DatabaseKeys.device_session_key(normalized)
            existing = await database.get(key)
            if isinstance(existing, dict):
                if existing.get(
                    "mac_address"
                ) and not self._matches_device_session_alias(
                    existing, normalized, None
                ):
                    raise NetworkError(
                        "Device session owner does not match its MAC key"
                    )
                await self._update_device_session_zone(
                    database, [key], existing, normalized, zone
                )

    async def _update_device_session_zone(
        self,
        database: "UnifiedDatabase",
        keys: list[str],
        existing: dict[str, Any],
        mac: str | None,
        zone: str,
        username: str | None = None,
    ) -> bool:
        previous = {keys[0]: existing}
        session_id = existing.get("session_id")
        if isinstance(session_id, str) and session_id:
            stored_mac = existing.get("mac_address")
            if isinstance(stored_mac, str):
                mac = DeviceUtils.sanitize_mac_address(stored_mac)
            serial = existing.get("certificate_serial")
            uuid = existing.get("device_uuid")
            serial = serial if isinstance(serial, str) else None
            uuid = uuid if isinstance(uuid, str) else None
            aliases = dict.fromkeys(keys)
            if mac or serial or uuid:
                aliases.update(
                    dict.fromkeys(self._authorization_session_keys(mac, serial, uuid))
                )
            for key in aliases:
                if key == keys[0]:
                    continue
                row = await database.get(key)
                if self._matches_device_session_alias(row, mac, session_id):
                    previous[key] = row
                elif await database.confirm_durable_value(key, row) is not True:
                    raise NetworkError("Device session alias ownership unconfirmed")
            if "certificate_serial" not in existing:
                previous.update(
                    await self._legacy_session_aliases(
                        database, mac, session_id, set(aliases)
                    )
                )

        changed_zone = existing.get("zone") != zone
        fields = {"zone": zone}
        if username is not None:
            fields["username"] = (
                username if changed_zone else existing.get("username") or username
            )

        updates = {
            key: {**row, **fields}
            for key, row in previous.items()
            if row.get("zone") != zone
            or (
                changed_zone
                and username is not None
                and row.get("username") != username
            )
        }
        for key in updates:
            if await database.confirm_durable_value(key, previous[key]) is not True:
                raise NetworkError("Previous device session state unconfirmed")

        attempted: dict[str, dict[str, Any]] = {}
        try:
            for key, data in updates.items():
                attempted[key] = data
                if await database.set_durable(key, data) is not True:
                    raise NetworkError("Device session update unconfirmed")
        except BaseException:
            await self._rollback_authorization_sessions(database, attempted, previous)
            raise
        return bool(updates)

    async def _prepare_authorized_device(
        self, mac: str | None, device_uuid: str | None
    ) -> dict[str, Any]:
        if not mac:
            return {}
        key = DatabaseKeys.device_info_key(mac)
        info = await db.get(key)
        if not info:
            if not device_uuid:
                raise ValidationError(
                    "Device UUID required for new device registration. "
                    "MAC-only auth is only allowed for legacy devices registered before 2025-01."
                )
            resolved_ip = await self._resolve_ip_for_mac(mac)
            info = DeviceInfo(mac_address=mac, ip_address=resolved_ip).model_dump()
        info = dict(info)
        connection_type, interface = await self._detect_connection_type(
            mac, info.get("ip_address", "")
        )
        info.update(
            connection_type=connection_type,
            connection_interface=interface,
            last_seen=datetime.now(UTC).isoformat(),
        )
        if await db.set(key, info) is not True:
            raise NetworkError("Device information write unconfirmed")
        return info

    async def _publish_authorization(
        self,
        keys: list[str],
        existing: Any,
        session: DeviceSession,
        certificate_serial: str | None,
    ) -> None:
        previous = {keys[0]: existing}
        for key in keys[1:]:
            previous[key] = await db.get(key)
        for key, value in previous.items():
            if await db.confirm_durable_value(key, value) is not True:
                raise NetworkError("Previous device session state unconfirmed")

        data = session.model_dump(mode="json")
        data["certificate_serial"] = certificate_serial
        attempted: dict[str, dict[str, Any]] = {}
        try:
            for key in keys:
                attempted[key] = data
                if await db.set_durable(key, data) is not True:
                    raise NetworkError("Device session write unconfirmed")
            if session.mac_address:
                allowed = await self._apply_firewall_rules(
                    session.mac_address, session.zone, "ACCEPT"
                )
            else:
                allowed = await self._apply_firewall_rules_by_ip(
                    session.ip_address, session.zone, "ACCEPT", certificate_serial
                )
            if not allowed:
                raise NetworkError("Failed to apply firewall rules")
        except BaseException:
            await self._rollback_authorization_sessions(db, attempted, previous)
            raise

        for key in keys:
            try:
                await db.sadd("index:device_session", key)
            except Exception as exc:
                _logger.warning(
                    "Could not index authorized device session (%s)", type(exc).__name__
                )

    @staticmethod
    async def _rollback_authorization_sessions(
        database: "UnifiedDatabase",
        attempted: dict[str, dict[str, Any]],
        previous: dict[str, Any],
    ) -> None:
        for key in reversed(attempted):
            value = previous[key]
            data = attempted[key]
            try:
                if await database.confirm_durable_value(key, value) is True:
                    continue
                if value is None:
                    restored = await database.delete_matching_durable(key, data)
                elif (
                    await database.confirm_durable_candidates(key, [value, data])
                    is True
                ):
                    restored = await database.set_durable(key, value)
                else:
                    restored = False
                if restored is not True:
                    _logger.error(
                        "Device authorization rollback could not confirm a session copy"
                    )
            except Exception as exc:
                _logger.error(
                    "Device authorization rollback failed (%s)", type(exc).__name__
                )

    async def _finish_device_authorization(
        self, session: DeviceSession, certificate_serial: str | None
    ) -> None:
        mac = session.mac_address
        device_uuid = session.device_uuid
        if device_uuid and mac:
            try:
                key = DatabaseKeys.device_uuid_key(device_uuid)
                existing = await db.get(key) or {}
                if not existing.get("mac_address"):
                    await db.set(
                        key,
                        {
                            **existing,
                            "mac_address": mac,
                            "mac_linked_at": datetime.now(UTC).isoformat(),
                        },
                    )
            except Exception as exc:
                _logger.warning(
                    "Could not link authorized device MAC (%s)", type(exc).__name__
                )
        try:
            if mac:
                await self._update_dhcp_config(mac, session.zone)
            from ..admin.routes.websocket import notify_device_change

            await notify_device_change(
                "device_authorized",
                mac or device_uuid or certificate_serial,
                {"zone": session.zone, "username": session.username},
            )
        except Exception as exc:
            _logger.warning(
                "Could not finish device authorization metadata (%s)",
                type(exc).__name__,
            )

    async def revoke_device_access(self, mac: str) -> tuple[bool, str]:
        from ..auth.security_lock import IPS_MUTATION_LOCK_KEY, security_lock

        try:
            normalized = DeviceUtils.sanitize_mac_address(mac)
            if not normalized:
                raise ValidationError("Invalid MAC address format")

            async with security_lock(IPS_MUTATION_LOCK_KEY):
                rows = await self._device_revocation_rows(normalized)
                if not rows:
                    return True, "Device not currently authorized"

                zones = {
                    DeviceSession.model_validate(row).zone for row in rows.values()
                }
                for zone in sorted(zones):
                    if (
                        await self._apply_firewall_rules(normalized, zone, "DROP")
                        is not True
                    ):
                        return False, "Firewall revocation unconfirmed"

                mac_key = DatabaseKeys.device_session_key(normalized)
                for key in sorted(rows, key=lambda key: key == mac_key):
                    if await db.delete_matching_durable(key, rows[key]) is not True:
                        return False, "Device session deletion unconfirmed"
                    await db.srem("index:device_session", key)

                await self._update_dhcp_config(normalized, "isolation")

            _logger.info("Device %s access revoked", mask_mac(normalized))
            return True, "Device access revoked"
        except Exception as exc:
            _logger.error("Error revoking device access: %s", exc)
            return False, str(exc)

    async def _device_revocation_rows(self, mac: str) -> dict[str, dict[str, Any]]:
        mac_key = DatabaseKeys.device_session_key(mac)
        primary = await db.get(mac_key)
        if primary is None:
            if await db.confirm_durable_value(mac_key, None) is not True:
                raise NetworkError("Device session absence unconfirmed")
        elif not isinstance(primary, dict):
            raise NetworkError("Device session record invalid")
        elif primary.get("mac_address") and not self._matches_device_session_alias(
            primary, mac, None
        ):
            raise NetworkError("Device session owner does not match its MAC key")

        rows = {mac_key: primary} if primary is not None else {}
        session_id = primary.get("session_id") if primary is not None else None
        serial = primary.get("certificate_serial") if primary is not None else None
        device_uuid = primary.get("device_uuid") if primary is not None else None
        candidates = []
        if isinstance(serial, str) and serial:
            candidates.append(self._get_session_key(certificate_serial=serial))
        if isinstance(device_uuid, str) and device_uuid:
            candidates.append(self._get_session_key(device_uuid=device_uuid))

        for key in candidates:
            row = await db.get(key)
            if self._matches_device_session_alias(row, mac, session_id):
                rows[key] = row
            elif await db.confirm_durable_value(key, row) is not True:
                raise NetworkError("Device session alias ownership unconfirmed")

        if primary is None or (session_id and "certificate_serial" not in primary):
            rows.update(
                await self._legacy_session_aliases(db, mac, session_id, set(candidates))
            )

        for key, row in rows.items():
            if await db.confirm_durable_candidates(key, [row, None]) is not True:
                raise NetworkError("Device session state unconfirmed")
        return rows

    @staticmethod
    def _matches_device_session_alias(
        row: Any, mac: str | None, session_id: Any
    ) -> bool:
        if not isinstance(row, dict):
            return False
        stored_mac = row.get("mac_address")
        if mac is None:
            return (
                not stored_mac
                and bool(session_id)
                and row.get("session_id") == session_id
            )
        return (
            isinstance(stored_mac, str)
            and DeviceUtils.sanitize_mac_address(stored_mac) == mac
            and (not session_id or row.get("session_id") == session_id)
        )

    async def _legacy_session_aliases(
        self,
        database: "UnifiedDatabase",
        mac: str | None,
        session_id: Any,
        inspected: set[str],
    ) -> dict[str, dict[str, Any]]:
        keys = [
            key
            for key in await database.keys("device_session:*")
            if key not in inspected
            and key.startswith(("device_session:cert:", "device_session:device:"))
        ]
        aliases: dict[str, dict[str, Any]] = {}
        for offset in range(0, len(keys), REDIS_SCAN_BATCH_SIZE):
            batch = keys[offset : offset + REDIS_SCAN_BATCH_SIZE]
            for key, row in zip(batch, await database.mget(batch), strict=True):
                if self._matches_device_session_alias(row, mac, session_id):
                    aliases[key] = row
                elif (
                    row is None
                    and await database.confirm_durable_value(key, None) is not True
                ):
                    raise NetworkError("Legacy device session state unconfirmed")
        return aliases

    def _get_session_key(
        self,
        device_uuid: str | None = None,
        certificate_serial: str | None = None,
        mac: str | None = None,
    ) -> str:
        if device_uuid:
            return f"device_session:device:{device_uuid}"
        if certificate_serial:
            return f"device_session:cert:{certificate_serial}"
        if mac:
            return DatabaseKeys.device_session_key(mac)
        raise ValueError(
            "At least one identifier required: device_uuid, certificate_serial, or mac"
        )

    async def get_device_session_with_fallback(
        self,
        device_uuid: str | None = None,
        certificate_serial: str | None = None,
        mac: str | None = None,
    ) -> dict[str, Any] | None:
        try:
            if device_uuid:
                session_key = f"device_session:device:{device_uuid}"
                session_data = await db.get(session_key)
                if session_data:
                    _logger.debug(f"Found session by device_uuid: {device_uuid[:8]}...")
                    return session_data

            if certificate_serial:
                session_key = f"device_session:cert:{certificate_serial}"
                session_data = await db.get(session_key)
                if session_data:
                    _logger.debug(
                        f"Found session by cert serial: {certificate_serial[:16]}..."
                    )
                    return session_data

            if mac:
                session_key = DatabaseKeys.device_session_key(mac)
                session_data = await db.get(session_key)
                if session_data:
                    _logger.debug(f"Found session by MAC: {mac}")
                    return session_data

            return None

        except Exception as e:
            _logger.error(f"Error in get_device_session_with_fallback: {e}")
            return None

    async def _apply_firewall_rules_by_ip(
        self, ip_address: str, zone: str, action: str, certificate_serial: str | None
    ) -> bool:
        try:
            if not get_config().network.ENABLE_DYNAMIC_FIREWALL:
                _logger.info("Dynamic firewall disabled, skipping IP-based rule")
                return True

            from api.network.firewall import FirewallAction, firewall_manager

            firewall_action = (
                FirewallAction.ACCEPT if action == "ACCEPT" else FirewallAction.DROP
            )

            success = await firewall_manager.add_ip_based_rule(
                ip_address=ip_address,
                zone=zone,
                action=firewall_action,
                reference_id=f"cert:{certificate_serial}",
                created_by="device_manager",
            )

            _logger.info(
                f"Applied IP-based firewall rule: {ip_address} -> {zone} ({action}) "
                f"for cert:{certificate_serial}"
            )
            return success

        except Exception as e:
            _logger.error(f"Failed to apply IP-based firewall rule: {e}")
            return False

    async def _apply_firewall_rules(self, mac: str, zone: str, action: str) -> bool:
        try:
            if not get_config().network.ENABLE_DYNAMIC_FIREWALL:
                _logger.info("Dynamic firewall disabled, skipping rule application")
                return True

            from api.network.firewall import FirewallAction, firewall_manager

            firewall_action = (
                FirewallAction.ACCEPT if action == "ACCEPT" else FirewallAction.DROP
            )

            if action == "ACCEPT":
                from api.network.firewall import FirewallManager

                success = FirewallManager.rule_result_ok(
                    await firewall_manager.add_device_rule(
                        mac_address=mac,
                        zone=zone,
                        action=firewall_action,
                        created_by="device_manager",
                    )
                )
            else:
                success = bool(
                    await firewall_manager.remove_device_rule(
                        mac_address=mac, zone=zone
                    )
                )

            if success:
                _logger.info(
                    f"Firewall rule applied via firewall_manager: {mac} -> {zone} ({action})"
                )
            else:
                _logger.error(
                    f"Failed to apply firewall rule via firewall_manager: {mac} -> {zone} ({action})"
                )

            return success

        except Exception as e:
            _logger.error(f"Error applying firewall rules via firewall_manager: {e}")
            return False

    async def _rollback_firewall_rules(
        self, rules_to_rollback: list[dict[str, str]]
    ) -> bool:
        _logger.warning(f"Rolling back {len(rules_to_rollback)} firewall rules...")

        all_success = True
        for rule in reversed(rules_to_rollback):
            mac = rule.get("mac", "")
            zone = rule.get("zone", "")
            original_action = rule.get("action", "ACCEPT")

            rollback_action = "DROP" if original_action == "ACCEPT" else "ACCEPT"

            try:
                success = await self._apply_firewall_rules(mac, zone, rollback_action)
                if success:
                    _logger.info(
                        f"Rolled back firewall rule: {mac} -> {zone} ({original_action} -> {rollback_action})"
                    )
                else:
                    _logger.error(f"Failed to rollback firewall rule: {mac} -> {zone}")
                    all_success = False
            except Exception as e:
                _logger.error(f"Exception during firewall rollback for {mac}: {e}")
                all_success = False

        if all_success:
            _logger.info(
                f"Successfully rolled back all {len(rules_to_rollback)} firewall rules"
            )
        else:
            _logger.error(
                "Some firewall rules failed to rollback - manual intervention may be required"
            )

        return all_success

    async def _update_dhcp_config(self, mac: str, zone: str):
        try:
            config_update = {
                "mac": mac,
                "zone": zone,
                "updated_at": datetime.now(UTC).isoformat(),
            }
            await db.set(f"dhcp_config:{mac}", config_update)

            from ..network.zones.services.dhcp_service import DHCPService

            dhcp_svc = DHCPService()

            await dhcp_svc.generate_flat_mode_hosts(zone)

            if zone != "isolation":
                await dhcp_svc.generate_flat_mode_hosts("isolation")

            await dhcp_svc.reload_dnsmasq_debounced()

            if zone != "admin":
                try:
                    released = await dhcp_svc.release_and_remove_lease(mac)
                    if released:
                        _logger.info(
                            f"Released DHCP lease for {mac} (zone change to {zone})"
                        )
                except Exception as release_err:
                    _logger.warning(
                        f"Failed to release DHCP lease for {mac}: {release_err}"
                    )

            _logger.info(f"DHCP server configuration updated for {mac} -> {zone}")

        except Exception as e:
            _logger.error(f"Error updating DHCP server configuration: {e}")
            raise

    async def get_all_devices(
        self,
        *,
        limit: int | None = None,
        offset: int = 0,
        force_refresh: bool = False,
    ) -> list[dict[str, Any]]:
        import time as _t

        if not force_refresh and self._all_devices_cache is not None:
            cached_at, cached_devices = self._all_devices_cache
            if _t.monotonic() - cached_at < self._all_devices_cache_ttl():
                if limit is None and offset == 0:
                    return cached_devices
                end = (offset + limit) if limit is not None else None
                return cached_devices[offset:end]

        try:
            devices_map, had_info_keys = await self._load_listed_discovered_devices()

            self._merge_ip_only_device_records(devices_map)

            await self._merge_listed_device_sessions(devices_map)

            ip_to_key, target_ip_to_key = self._listed_device_ip_indexes(devices_map)

            await self._merge_listed_certificate_devices(
                devices_map, ip_to_key, target_ip_to_key
            )

            try:
                folded = await self._fold_rotated_macs(
                    devices_map, ip_to_key, target_ip_to_key
                )
                if folded:
                    _logger.info(
                        f"Folded {folded} rotated-MAC row(s) into their devices"
                    )
            except Exception as e:
                _logger.debug(f"rotated-MAC fold skipped: {e}")

            custom_by_mac = await self._load_listed_custom_devices(devices_map)

            self._apply_listed_device_identity(devices_map, custom_by_mac)

            devices = list(devices_map.values())
            total = len(devices)
            if devices or not had_info_keys:
                self._all_devices_cache = (_t.monotonic(), devices)
            if limit is not None:
                devices = devices[offset : offset + limit]
            elif offset:
                devices = devices[offset:]
            _logger.info(
                f"Retrieved {len(devices)}/{total} devices "
                f"(discovered + authorized; limit={limit}, offset={offset})"
            )
            return devices

        except Exception as e:
            _logger.error(f"Error getting all devices: {e}")
            return []

    async def recent_device_labels(self, limit: int) -> list[dict[str, str]]:
        if limit <= 0:
            return []
        keys = await db.zrevrange(_DEVICE_INFO_BY_LAST_SEEN_ZSET, 0, limit - 1)
        lookups: list[tuple[str, str, str]] = []
        for key in keys:
            if not isinstance(key, str) or not key.startswith(
                DatabaseKeys.DEVICE_INFO_PREFIX
            ):
                continue
            mac = key.removeprefix(DatabaseKeys.DEVICE_INFO_PREFIX)
            try:
                custom_key = DatabaseKeys.device_key(mac)
            except ValueError:
                continue
            lookups.append((mac, key, custom_key))
        if not lookups:
            return []

        observations, custom_records = await asyncio.gather(
            db.mget_primary([key for _, key, _ in lookups]),
            db.mget([key for _, _, key in lookups]),
        )
        labels = []
        for (mac, _, _), info, custom in zip(
            lookups, observations, custom_records, strict=True
        ):
            if not isinstance(info, dict) or info.get("mac_address") != mac:
                continue
            identity = build_identity(mac, info, custom)
            labels.append(
                {
                    "mac_address": mac,
                    "name": identity.name,
                    "device_type": identity.device_type,
                }
            )
        return labels

    def _listed_discovered_device(self, device_data: dict[str, Any]) -> dict[str, Any]:
        mac = device_data.get("mac_address")
        ip = device_data.get("ip_address")
        return {
            "mac_address": mac,
            "ip_address": ip,
            "hostname": device_data.get("hostname", "unknown"),
            "info_name": device_data.get("name"),
            "mdns_name": device_data.get("mdns_name"),
            "hostname_source": device_data.get("hostname_source"),
            "fingerprint": self._public_fingerprint(device_data.get("fingerprint")),
            "os": device_data.get("os"),
            "identity_source": device_data.get("identity_source"),
            "identity_confidence": device_data.get("identity_confidence"),
            "vendor": device_data.get("vendor"),
            "nic_vendor": device_data.get("nic_vendor"),
            "device_type": device_data.get("device_type", "unknown"),
            "connection_type": normalize_connection_type(
                device_data.get("connection_type"),
                device_data.get("connection_interface"),
            ),
            "connection_interface": device_data.get("connection_interface"),
            "first_seen": device_data.get("first_seen"),
            "last_seen": device_data.get("last_seen"),
            "is_online": device_data.get("is_online", False),
            "observed_online": device_data.get("is_online", False),
            "zone": device_data.get("zone", "isolation"),
            "target_ip": device_data.get("target_ip"),
            "zone_application": device_data.get("zone_application"),
            "previous_nic_vendors": device_data.get("previous_nic_vendors"),
            "vendor_mismatch_status": self._classify_vendor_mismatch(
                device_data.get("vendor"),
                device_data.get("nic_vendor"),
                device_data.get("previous_nic_vendors"),
                device_data.get("connection_interface"),
            ),
            "status": "discovered",
        }

    async def _load_listed_discovered_devices(
        self,
    ) -> tuple[dict[str, dict[str, Any]], bool]:
        devices_map: dict[str, dict[str, Any]] = {}
        device_info_keys = await db.smembers("index:device_info")
        if not device_info_keys:
            device_info_keys = await db.keys("device_info:*", user_context=None)
        else:
            device_info_keys = [
                k.decode("utf-8") if isinstance(k, bytes) else k
                for k in device_info_keys
            ]
        if device_info_keys:
            pipeline = db.pipeline()
            for key in device_info_keys:
                pipeline.get(key)
            device_data_list = await pipeline.execute()

            for device_data in device_data_list:
                if device_data:
                    try:
                        mac = device_data.get("mac_address")
                        ip = device_data.get("ip_address")
                        map_key = mac or (f"ip:{ip}" if ip else None)
                        if map_key:
                            devices_map[map_key] = self._listed_discovered_device(
                                device_data
                            )
                    except Exception as e:
                        _logger.warning(f"Error processing device entry: {e}")

        return devices_map, bool(device_info_keys)

    @staticmethod
    def _merge_ip_only_device_records(devices_map: dict[str, dict[str, Any]]) -> None:
        mac_device_by_ip: dict[str, str] = {}
        mac_device_by_target_ip: dict[str, str] = {}
        mac_device_by_hostname: dict[str, str] = {}
        for key, device in devices_map.items():
            if not key.startswith("ip:"):
                device_ip = device.get("ip_address")
                if device_ip:
                    mac_device_by_ip[device_ip] = key
                tip = device.get("target_ip")
                if tip:
                    mac_device_by_target_ip[tip] = key
                host = device.get("hostname")
                if host and host != "unknown":
                    mac_device_by_hostname[host] = key

        ip_keys_to_remove = []
        for key, device in devices_map.items():
            if key.startswith("ip:"):
                ip = device.get("ip_address")
                host = device.get("hostname")
                mac_key = None
                if ip and ip in mac_device_by_ip:
                    mac_key = mac_device_by_ip[ip]
                elif ip and ip in mac_device_by_target_ip:
                    mac_key = mac_device_by_target_ip[ip]
                elif host and host != "unknown" and host in mac_device_by_hostname:
                    mac_key = mac_device_by_hostname[host]
                if mac_key is not None:
                    other_device = devices_map[mac_key]
                    for field in (
                        "hostname",
                        "device_type",
                        "vendor",
                        "zone",
                    ):
                        if not other_device.get(field) or other_device[field] in (
                            "unknown",
                            None,
                        ):
                            if device.get(field) and device[field] not in (
                                "unknown",
                                None,
                            ):
                                other_device[field] = device[field]
                    ip_keys_to_remove.append(key)
        for key in ip_keys_to_remove:
            del devices_map[key]

    @staticmethod
    def _merge_listed_session(
        devices_map: dict[str, dict[str, Any]],
        session_data: dict[str, Any],
        mac: str,
        assignment_zone: str | None = None,
    ) -> None:
        expires_at_str = session_data.get("expires_at")
        is_valid_session = False
        if expires_at_str:
            try:
                expires_at = datetime.fromisoformat(
                    expires_at_str.replace("Z", "+00:00")
                )
                is_valid_session = expires_at > datetime.now(UTC)
            except (ValueError, TypeError) as _silent_err:
                _audit_silent_logger.debug(
                    f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                )

        zone = assignment_zone or session_data.get("zone", "isolation")
        if mac in devices_map:
            devices_map[mac]["zone"] = zone
            devices_map[mac]["status"] = (
                "connected" if is_valid_session else "authorized"
            )
            devices_map[mac]["username"] = session_data.get("username")
            devices_map[mac]["expires_at"] = expires_at_str
            if session_data.get("ip_address"):
                devices_map[mac]["ip_address"] = session_data.get("ip_address")
            if session_data.get("device_uuid"):
                devices_map[mac]["device_uuid"] = session_data.get("device_uuid")
        else:
            devices_map[mac] = {
                "mac_address": mac,
                "ip_address": session_data.get("ip_address"),
                "hostname": "unknown",
                "device_type": "unknown",
                "connection_type": "unknown",
                "zone": zone,
                "status": ("connected" if is_valid_session else "authorized"),
                "username": session_data.get("username"),
                "expires_at": expires_at_str,
                "is_online": is_valid_session,
                "device_uuid": session_data.get("device_uuid"),
            }

    async def _merge_listed_device_sessions(
        self, devices_map: dict[str, dict[str, Any]]
    ) -> None:
        session_keys = await db.smembers("index:device_session")
        if not session_keys:
            session_keys = await db.keys("device_session:*", user_context=None)
            if session_keys:
                await db.sadd("index:device_session", *session_keys)

        if session_keys:
            session_keys = [
                k.decode("utf-8") if isinstance(k, bytes) else k for k in session_keys
            ]

        mac_session_keys = [
            key for key in session_keys if "cert:" not in key and "device:" not in key
        ]

        if not mac_session_keys:
            return
        pipeline = db.pipeline()
        for key in mac_session_keys:
            pipeline.get(key)
        sessions = [
            (session["mac_address"], session)
            for session in await pipeline.execute()
            if isinstance(session, dict)
            and isinstance(session.get("mac_address"), str)
            and session["mac_address"]
        ]
        conflicts = {
            mac
            for mac, session in sessions
            if devices_map.get(mac, {}).get("zone") != session.get("zone", "isolation")
        }
        zones: dict[str, str] = {}
        if conflicts:
            try:
                from ..network.zones.mac_assignment import active_mac_assignment_zones

                zones = await active_mac_assignment_zones(db, conflicts)
            except Exception as exc:
                _logger.warning(
                    "Could not resolve assignment zones for device list (%s)",
                    type(exc).__name__,
                )

        for mac, session in sessions:
            assignment_zone = zones.get(mac.lower().replace("-", ":"))
            self._merge_listed_session(devices_map, session, mac, assignment_zone)

    @staticmethod
    def _listed_device_ip_indexes(
        devices_map: dict[str, dict[str, Any]],
    ) -> tuple[dict[str, str], dict[str, str]]:
        ip_to_key: dict[str, str] = {}
        target_ip_to_key: dict[str, str] = {}
        for key, device in devices_map.items():
            device_ip = device.get("ip_address")
            if device_ip:
                ip_to_key[device_ip] = key
            tip = device.get("target_ip")
            if tip:
                target_ip_to_key[tip] = key

        return ip_to_key, target_ip_to_key

    @staticmethod
    async def _iter_listed_certificate_bindings() -> (
        AsyncIterator["CertificateIPBinding"]
    ):
        from ..certificates.network.ip_binding import cert_ip_binding_manager

        cursor = 0
        while True:
            bindings, cursor = await cert_ip_binding_manager.get_all_bindings(
                limit=100, cursor=cursor
            )
            for binding in bindings:
                yield binding
            if cursor == 0:
                return

    async def _merge_listed_certificate_devices(
        self,
        devices_map: dict[str, dict[str, Any]],
        ip_to_key: dict[str, str],
        target_ip_to_key: dict[str, str],
    ) -> None:
        try:
            now = datetime.now(UTC)
            async for binding in self._iter_listed_certificate_bindings():
                if getattr(binding, "expires_at", None) and binding.expires_at <= now:
                    continue
                await self._merge_listed_certificate(
                    devices_map, ip_to_key, target_ip_to_key, binding
                )
        except ImportError:
            _logger.debug("Certificate IP binding manager not available")
        except Exception as error:
            _logger.warning(f"Could not add admin cert-bound devices: {error}")

    async def _merge_listed_certificate(
        self,
        devices_map: dict[str, dict[str, Any]],
        ip_to_key: dict[str, str],
        target_ip_to_key: dict[str, str],
        binding: "CertificateIPBinding",
    ) -> None:
        mac = getattr(binding, "mac_address", None)
        ip = getattr(binding, "ip_address", None)
        if not mac and not ip:
            return
        existing_key = None
        if mac and mac in devices_map:
            existing_key = mac
        elif ip and ip in ip_to_key:
            existing_key = ip_to_key[ip]
        elif ip and ip in target_ip_to_key:
            existing_key = target_ip_to_key[ip]
        if existing_key:
            self._update_listed_certificate_device(
                devices_map[existing_key], binding, existing_key, ip_to_key
            )
            return
        resolved_mac = mac or await self._resolve_listed_certificate_mac(ip)
        if resolved_mac:
            devices_map[resolved_mac] = self._listed_certificate_device(
                binding, resolved_mac, ip
            )
            if ip:
                ip_to_key[ip] = resolved_mac
            return
        ip_key = f"ip:{ip}" if ip else None
        if ip_key and ip_key not in devices_map:
            devices_map[ip_key] = self._listed_certificate_device(binding, None, ip)
            ip_to_key[ip] = ip_key
            _logger.info(
                f"Added admin cert binding without MAC as IP-keyed entry (IP: {ip})"
            )

    @staticmethod
    async def _resolve_listed_certificate_mac(ip: str | None) -> str | None:
        if not ip:
            return None
        try:
            from ..network.utilities import get_mac_from_ip

            return await get_mac_from_ip(ip, allow_subprocess=False)
        except Exception as error:
            _audit_silent_logger.debug(
                "Certificate MAC resolution skipped", exc_info=error
            )
            return None

    @staticmethod
    def _listed_certificate_device(
        binding: "CertificateIPBinding", mac: str | None, ip: str | None
    ) -> dict[str, Any]:
        username = getattr(binding, "username", None)
        if mac:
            hostname = (
                getattr(binding, "hostname", None)
                or getattr(binding, "device_name", None)
                or "Admin Device"
            )
            last_seen = getattr(binding, "last_used", None) or getattr(
                binding, "created_at", None
            )
        else:
            hostname = (
                getattr(binding, "device_name", None)
                or (f"{username}-device" if username else None)
                or "Admin Device"
            )
            last_seen = getattr(binding, "last_activity", None) or getattr(
                binding, "created_at", None
            )
        return {
            "mac_address": mac,
            "ip_address": ip,
            "hostname": hostname,
            "device_type": getattr(binding, "device_type", "laptop"),
            "connection_type": "unknown",
            "auth_method": "certificate",
            "zone": "admin",
            "status": "connected",
            "is_online": True,
            "first_seen": getattr(binding, "created_at", None),
            "last_seen": last_seen,
            "username": username or getattr(binding, "common_name", None),
        }

    @staticmethod
    def _update_listed_certificate_device(
        device: dict[str, Any],
        binding: "CertificateIPBinding",
        key: str,
        ip_to_key: dict[str, str],
    ) -> None:
        device["zone"] = "admin"
        device["status"] = "connected"
        device["auth_method"] = "certificate"
        device["connection_type"] = normalize_connection_type(
            device.get("connection_type"), device.get("connection_interface")
        )
        if not device.get("hostname") or device["hostname"] == "unknown":
            device["hostname"] = (
                getattr(binding, "hostname", None)
                or getattr(binding, "device_name", None)
                or "Admin Device"
            )
        if not device.get("username"):
            device["username"] = getattr(binding, "username", None) or getattr(
                binding, "common_name", None
            )
        device["is_online"] = True
        if getattr(binding, "device_type", None):
            device["device_type"] = binding.device_type
        binding_ip = getattr(binding, "ip_address", None)
        if binding_ip and binding_ip != device.get("ip_address"):
            old_ip = device.get("ip_address")
            device["ip_address"] = binding_ip
            if old_ip:
                ip_to_key.pop(old_ip, None)
            ip_to_key[binding_ip] = key

    @staticmethod
    async def _load_listed_custom_devices(
        devices_map: dict[str, dict[str, Any]],
    ) -> dict[str, dict[str, Any]]:
        custom_lookups: list[tuple[str, str]] = []
        custom_by_mac: dict[str, dict[str, Any]] = {}
        for map_key in devices_map:
            if map_key.startswith("ip:"):
                continue
            try:
                custom_lookups.append((map_key, DatabaseKeys.device_key(map_key)))
            except ValueError:
                continue
        if custom_lookups:
            pipeline = db.pipeline()
            for _mac, custom_key in custom_lookups:
                pipeline.get(custom_key)
            custom_data_list = await pipeline.execute()

            for (mac, _custom_key), custom_data in zip(
                custom_lookups, custom_data_list, strict=False
            ):
                if not custom_data or not isinstance(custom_data, dict):
                    continue
                custom_by_mac[mac] = custom_data

        return custom_by_mac

    def _apply_listed_device_identity(
        self,
        devices_map: dict[str, dict[str, Any]],
        custom_by_mac: dict[str, dict[str, Any]],
    ) -> None:
        for map_key, device in devices_map.items():
            info_view = dict(device)
            info_view["name"] = device.pop("info_name", None)
            identity = build_identity(
                device.get("mac_address"),
                info_view,
                custom_by_mac.get(map_key),
                ip=device.get("ip_address"),
            )
            device["name"] = identity.name
            device["name_source"] = identity.name_source
            device["icon"] = identity.icon
            device["suggested_zone"] = identity.suggested_zone
            device["is_online"] = device.pop("observed_online", False)
            if device.get("last_seen"):
                device["is_online"] = self.is_recently_seen(
                    device,
                    datetime.now(UTC)
                    - timedelta(
                        minutes=get_config().network.DEVICE_ONLINE_FRESHNESS_MINUTES
                    ),
                )
            if identity.tags:
                device["tags"] = identity.tags

    @staticmethod
    def is_recently_seen(device: dict[str, Any], cutoff: datetime) -> bool:
        if not device.get("is_online"):
            return False
        last_seen = device.get("last_seen")
        if not last_seen:
            return False
        try:
            seen_at = datetime.fromisoformat(str(last_seen).replace("Z", "+00:00"))
            if seen_at.tzinfo is None:
                seen_at = seen_at.replace(tzinfo=UTC)
            return seen_at >= cutoff
        except (ValueError, TypeError):
            return False

    @staticmethod
    def _stats_online_cutoff() -> datetime:
        try:
            freshness_minutes = get_config().network.DEVICE_ONLINE_FRESHNESS_MINUTES
        except Exception:
            freshness_minutes = 30
        return datetime.now(UTC) - timedelta(minutes=freshness_minutes)

    async def _recent_device_authorizations(self) -> int:
        import time as _time

        from ..infrastructure.logging.audit_logger import AUDIT_INDEX_AUTH

        one_hour_ns = 3600 * 1000000000
        recent_auth_keys = await db.zrevrangebyscore(
            AUDIT_INDEX_AUTH,
            min_score=_time.time_ns() - one_hour_ns,
            max_score=float("+inf"),
        )
        recent_authorizations = 0
        cutoff_time = datetime.now(UTC) - timedelta(hours=1)
        if recent_auth_keys:
            pipeline = db.pipeline()
            for key in recent_auth_keys:
                pipeline.get(key)
            auth_data_list = await pipeline.execute()
            for auth_data in auth_data_list:
                if auth_data:
                    try:
                        auth_time = datetime.fromisoformat(
                            auth_data.get("timestamp", "")
                        )
                        if auth_time > cutoff_time and auth_data.get("success"):
                            recent_authorizations += 1
                    except (ValueError, TypeError) as _silent_err:
                        _audit_silent_logger.debug(
                            f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                        )
        return recent_authorizations

    @staticmethod
    async def _configured_stats_zone_ids() -> set[str]:
        try:
            from ..network.zones import zone_manager

            if not zone_manager.is_initialized:
                raise RuntimeError("zone manager not ready yet")
            zones_list = await zone_manager.list_zones()
            configured_zones = {z.zone_id for z in zones_list}
        except Exception:
            try:
                from ..core.config import get_config

                configured_zones = get_config().network.ALLOWED_ZONES
            except Exception:
                configured_zones = set()
        return configured_zones

    async def get_device_stats(self) -> DeviceStats:
        try:
            all_devices = await self.get_all_devices()
            total_devices = len(all_devices)
            active_sessions = 0
            online_devices = 0
            devices_by_zone: dict[str, int] = {}
            devices_by_connection_type: dict[str, int] = {}
            online_cutoff = self._stats_online_cutoff()
            for d in all_devices:
                zone = d.get("zone") or "isolation"
                devices_by_zone[zone] = devices_by_zone.get(zone, 0) + 1
                conn_type = normalize_connection_type(
                    d.get("connection_type"), d.get("connection_interface")
                )
                devices_by_connection_type[conn_type] = (
                    devices_by_connection_type.get(conn_type, 0) + 1
                )
                is_connected = d.get("status") == "connected"
                if is_connected:
                    active_sessions += 1
                if d.get("is_online") and (
                    is_connected or self.is_recently_seen(d, online_cutoff)
                ):
                    online_devices += 1
            recent_authorizations = await self._recent_device_authorizations()
            configured_zones = await self._configured_stats_zone_ids()
            all_devices_by_zone = dict.fromkeys(configured_zones, 0)
            all_devices_by_zone.update(devices_by_zone)
            offline_devices = max(0, total_devices - online_devices)
            return DeviceStats(
                total_devices=total_devices,
                online_devices=online_devices,
                offline_devices=offline_devices,
                active_sessions=active_sessions,
                devices_by_zone=devices_by_zone,
                all_devices_by_zone=all_devices_by_zone,
                devices_by_connection_type=devices_by_connection_type,
                recent_authorizations=recent_authorizations,
            )
        except Exception as e:
            _logger.error(f"Error getting device stats: {e}")
            return DeviceStats()

    async def cleanup_stale_devices(self, max_age_days: int = 30) -> int:
        cleaned = 0
        now = datetime.now(UTC)
        stale_cutoff = now - timedelta(days=max_age_days)
        extended_cutoff = now - timedelta(days=90)

        try:
            device_keys = await db.smembers("index:device_info")
            if not device_keys:
                device_keys = await db.keys("device_info:*", user_context=None)
            else:
                device_keys = [
                    k.decode("utf-8") if isinstance(k, bytes) else k
                    for k in device_keys
                ]

            if not device_keys:
                return 0

            pipeline = db.pipeline()
            for key in device_keys:
                pipeline.get(key)
            device_data_list = await pipeline.execute()

            for key, device_data in zip(device_keys, device_data_list):
                if not device_data:
                    continue

                mac = device_data.get("mac_address")
                if not mac:
                    continue

                if device_data.get("zone") == "admin":
                    continue

                last_seen_str = device_data.get("last_seen")
                if not last_seen_str:
                    continue
                try:
                    last_seen = datetime.fromisoformat(
                        last_seen_str.replace("Z", "+00:00")
                    )
                except (ValueError, TypeError):
                    continue

                if last_seen > stale_cutoff:
                    continue

                session = await db.get(DatabaseKeys.device_session_key(mac))
                if session:
                    expires_str = session.get("expires_at", "")
                    try:
                        expires = datetime.fromisoformat(
                            expires_str.replace("Z", "+00:00")
                        )
                        if expires > now:
                            continue
                    except (ValueError, TypeError) as _silent_err:
                        _audit_silent_logger.debug(
                            f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                        )

                custom_data = await db.get(f"device:{mac}")
                if custom_data:
                    has_custom = bool((custom_data.get("name") or "").strip()) or bool(
                        custom_data.get("tags")
                    )
                    if has_custom and last_seen > extended_cutoff:
                        continue

                await db.delete(key)
                await db.srem("index:device_info", key)
                await db.zrem(_DEVICE_INFO_BY_LAST_SEEN_ZSET, key)
                await db.delete(f"device_discovered:{mac}")
                _logger.info(
                    f"Cleaned up stale device: {mac} " f"(last seen: {last_seen_str})"
                )
                cleaned += 1

        except Exception as e:
            _logger.error(f"Stale device cleanup failed: {e}")

        if cleaned > 0:
            _logger.info(f"Stale device cleanup: removed {cleaned} devices")
        return cleaned

    async def _admin_fingerprint_block(
        self,
        device_uuid: str | None,
        cert_serial: str | None,
        request_headers: Mapping[str, str] | None,
    ) -> dict:
        from .ua_display import friendly_from_headers

        block: dict = {"ua_display": friendly_from_headers(request_headers)}

        if not device_uuid and not cert_serial:
            return block

        try:
            from .fingerprinting import device_fingerprint_manager

            fingerprint = await device_fingerprint_manager.get_fingerprint(
                device_uuid or cert_serial or "",
                certificate_serial=cert_serial,
            )
        except Exception as fp_err:
            _logger.warning(
                f"Admin fingerprint lookup failed for cert:"
                f"{(cert_serial or '')[:16]}...: {fp_err}"
            )
            return block

        if not fingerprint:
            return block

        block.update(
            {
                "ua_family": fingerprint.ua_family_hash,
                "display_class": fingerprint.display_class,
                "timezone_offset": fingerprint.timezone_offset,
                "lang_primary": fingerprint.lang_primary,
                "created_at": (
                    fingerprint.first_seen.isoformat()
                    if fingerprint.first_seen
                    else None
                ),
            }
        )
        return block

    async def _fold_rotated_macs(
        self,
        devices_map: dict[str, dict[str, Any]],
        ip_to_key: dict[str, str],
        target_ip_to_key: dict[str, str],
    ) -> int:
        from ..core.db_utils.cert_macs import macs_per_cert

        grouped = await macs_per_cert(db)
        if not grouped:
            return 0
        by_lower = {
            key.lower(): key for key in devices_map if not str(key).startswith("ip:")
        }
        removed = 0
        for macs in grouped.values():
            present = [by_lower[m] for m, _ in macs if m in by_lower]
            if len(present) < 2:
                continue
            keep_key = present[0]
            row = devices_map[keep_key]
            previous_macs = [str(m) for m in row.get("previous_macs") or []]
            previous_ips = [str(ip) for ip in row.get("previous_ips") or []]
            for old_key in present[1:]:
                old_row = devices_map.pop(old_key, None)
                if old_row is None:
                    continue
                removed += 1
                if old_key not in previous_macs:
                    previous_macs.append(old_key)
                old_ip = old_row.get("ip_address")
                if (
                    old_ip
                    and old_ip != row.get("ip_address")
                    and old_ip not in previous_ips
                ):
                    previous_ips.append(str(old_ip))
                for ip_map in (ip_to_key, target_ip_to_key):
                    for ip, key in list(ip_map.items()):
                        if key == old_key:
                            ip_map[ip] = keep_key
                old_first = old_row.get("first_seen")
                if old_first and (
                    not row.get("first_seen") or str(old_first) < str(row["first_seen"])
                ):
                    row["first_seen"] = old_first
                merged_tags = list(row.get("tags") or [])
                for tag in old_row.get("tags") or []:
                    if tag not in merged_tags:
                        merged_tags.append(tag)
                if merged_tags:
                    row["tags"] = merged_tags
                if _hostname_is_missing(
                    row.get("hostname")
                ) and not _hostname_is_missing(old_row.get("hostname")):
                    row["hostname"] = old_row["hostname"]
            row["previous_macs"] = previous_macs
            row["previous_ips"] = previous_ips
        return removed

    async def get_admin_device(
        self,
        username: str,
        request_headers: Mapping[str, str] | None = None,
        client_ip: str | None = None,
    ) -> dict | None:
        try:
            identity_forms = {username}
            user_rec = await db.get_user_safe(username)
            if user_rec:
                for form in (user_rec.get("uuid"), user_rec.get("username")):
                    if form:
                        identity_forms.add(form)
            caller_mac = await _caller_mac_for(client_ip)
            admin_device = await self._certificate_admin_device(
                identity_forms, client_ip, request_headers
            )
            if admin_device is None:
                admin_device = await self._webauthn_admin_device(
                    identity_forms, caller_mac, request_headers
                )
            if admin_device is None:
                admin_device = await self._x509_admin_device(
                    identity_forms, caller_mac, request_headers
                )
            if caller_mac and (not _is_caller(admin_device, caller_mac, client_ip)):
                admin_device = await self._caller_admin_device(
                    username,
                    identity_forms,
                    caller_mac,
                    client_ip or "",
                    request_headers,
                )
            if admin_device and admin_device.get("mac"):
                await self._set_admin_isolation_status(admin_device)
            return admin_device
        except Exception as e:
            _logger.error(f"Error getting admin device: {e}")
            return None

    async def _admin_binding_address(
        self, binding: "CertificateIPBinding"
    ) -> tuple[str | None, str | None]:
        mac_address = getattr(binding, "mac_address", None)
        hostname = None
        if not mac_address and binding.ip_address:
            device_keys = await db.smembers("index:device_info")
            if not device_keys:
                device_keys = await db.keys("device_info:*")
            if device_keys:
                pipeline = db.pipeline()
                decoded_keys = [
                    dk.decode("utf-8") if isinstance(dk, bytes) else dk
                    for dk in device_keys
                ]
                for dk in decoded_keys:
                    pipeline.get(dk)
                device_data_list = await pipeline.execute()
                for dk, device_data in zip(decoded_keys, device_data_list):
                    if (
                        device_data
                        and device_data.get("ip_address") == binding.ip_address
                    ):
                        mac_address = dk.split(":", 1)[1] if ":" in dk else None
                        hostname = device_data.get("hostname") or None
                        break
            if not mac_address and binding.ip_address:
                try:
                    returncode, stdout, _ = await execute_validated_device_command(
                        ["ip", "neigh", "show", binding.ip_address], ignore_errors=True
                    )
                    if returncode == 0 and stdout.strip():
                        arp_match = _IP_NEIGH_PATTERN.match(
                            stdout.strip().split("\n")[0]
                        )
                        if arp_match:
                            mac_address = DeviceUtils.sanitize_mac_address(
                                arp_match.group(2)
                            )
                except Exception as arp_err:
                    _logger.debug(f"ARP fallback for admin MAC failed: {arp_err}")
        return (mac_address, hostname)

    async def _certificate_admin_row(
        self, binding: "CertificateIPBinding", request_headers: Mapping[str, str] | None
    ) -> dict:
        mac_address, hostname = await self._admin_binding_address(binding)
        vendor: str | None = None
        display_name: str
        icon: str | None = None
        identity = None
        if mac_address:
            try:
                from .identity import resolve_identity

                identity = await resolve_identity(mac_address)
            except Exception as _id_exc:
                _logger.debug(f"admin identity lookup failed: {_id_exc}")
        if identity is not None:
            hostname = hostname or identity.hostname
            vendor = identity.vendor
            display_name = identity.name
            icon = identity.icon
        elif hostname and hostname != "unknown":
            display_name = hostname
        else:
            display_name = _format_fallback_name(vendor, mac_address)
        admin_device = {
            "cert_serial": (
                binding.certificate_serial[:16] + "..."
                if binding.certificate_serial
                else None
            ),
            "mac": mac_address,
            "ip": binding.ip_address,
            "hostname": hostname,
            "name": display_name,
            "name_source": identity.name_source if identity else None,
            "icon": icon,
            "vendor": vendor,
            "trust_status": "confirmed",
            "bound_at": binding.created_at.isoformat() if binding.created_at else None,
            "last_verified": (
                binding.last_activity.isoformat() if binding.last_activity else None
            ),
        }
        admin_device["fingerprint"] = await self._admin_fingerprint_block(
            device_uuid=getattr(binding, "device_uuid", None),
            cert_serial=binding.certificate_serial,
            request_headers=request_headers,
        )
        return admin_device

    async def _certificate_admin_device(
        self,
        identity_forms: set[str],
        client_ip: str | None,
        request_headers: Mapping[str, str] | None,
    ) -> dict | None:
        candidate = None
        try:
            async for binding in self._iter_listed_certificate_bindings():
                if binding.username not in identity_forms:
                    continue
                if candidate is None:
                    candidate = binding
                if not client_ip or binding.ip_address == client_ip:
                    candidate = binding
                    break
        except Exception:
            if candidate is None:
                raise
            _logger.debug("Admin certificate lookup incomplete; retaining first match")
        if candidate is None:
            return None
        return await self._certificate_admin_row(candidate, request_headers)

    async def _webauthn_admin_row(
        self, key: str, cert_serial: str, zone_data: dict[str, Any]
    ) -> dict:
        mac = mac_from_cert_binding_key(key)
        lease = await db.get(DatabaseKeys.dhcp_lease_key(mac)) if mac else None
        ip_address = lease.get("ip_address") if lease else None
        hostname = lease.get("hostname") if lease else None
        vendor = None
        custom_name = None
        if mac:
            dev_info = await db.get(DatabaseKeys.device_info_key(mac))
            if dev_info:
                if not ip_address:
                    ip_address = dev_info.get("ip_address")
                hostname = hostname or dev_info.get("hostname")
                vendor = dev_info.get("vendor")
            custom = await db.get(f"device:{mac}")
            if isinstance(custom, dict):
                candidate = custom.get("name")
                if isinstance(candidate, str) and candidate.strip():
                    custom_name = candidate.strip()
        if custom_name:
            display_name = custom_name
        elif hostname and hostname != "unknown":
            display_name = hostname
        else:
            display_name = _format_fallback_name(vendor, mac)
        admin_device = {
            "cert_serial": cert_serial[:16] + "...",
            "mac": mac,
            "ip": ip_address,
            "hostname": hostname,
            "name": display_name,
            "vendor": vendor,
            "trust_status": "webauthn",
            "bound_at": zone_data.get("created_at"),
            "last_verified": zone_data.get("updated_at"),
        }
        return admin_device

    async def _webauthn_admin_device(
        self,
        identity_forms: set[str],
        caller_mac: str | None,
        request_headers: Mapping[str, str] | None,
    ) -> dict | None:
        admin_device = None
        try:
            keys = await db.keys("mac_cert_binding:*")
            if keys:
                pipeline = db.pipeline()
                decoded_keys = [
                    k.decode("utf-8") if isinstance(k, bytes) else k for k in keys
                ]
                for key in decoded_keys:
                    pipeline.get(key)
                binding_data_list = await pipeline.execute()
                for key, binding_data in _caller_first(
                    _newest_first(decoded_keys, binding_data_list), caller_mac
                ):
                    if not binding_data:
                        continue
                    cert_serial = binding_data.get("certificate_serial", "")
                    if not cert_serial.startswith("webauthn:"):
                        continue
                    zone_data = await db.get(f"zone_assignment:cert:{cert_serial}")
                    if zone_data and zone_data.get("username") in identity_forms:
                        admin_device = await self._webauthn_admin_row(
                            key, cert_serial, zone_data
                        )
                        admin_device["fingerprint"] = (
                            await self._admin_fingerprint_block(
                                device_uuid=zone_data.get("device_uuid"),
                                cert_serial=cert_serial,
                                request_headers=request_headers,
                            )
                        )
                        break
        except Exception as webauthn_err:
            _logger.debug(f"WebAuthn device binding lookup failed: {webauthn_err}")
        return admin_device

    async def _x509_admin_row(
        self, mac: str, cert_serial: str, binding_data: dict[str, Any]
    ) -> dict:
        ip_address = None
        hostname = None
        vendor = None
        custom_name = None
        lease = await db.get(DatabaseKeys.dhcp_lease_key(mac))
        if lease:
            ip_address = lease.get("ip_address")
            hostname = lease.get("hostname")
        dev_info = await db.get(DatabaseKeys.device_info_key(mac))
        if dev_info:
            if not ip_address:
                ip_address = dev_info.get("ip_address")
            hostname = hostname or dev_info.get("hostname")
            vendor = dev_info.get("vendor")
        custom = await db.get(f"device:{mac}")
        if isinstance(custom, dict):
            candidate = custom.get("name")
            if isinstance(candidate, str) and candidate.strip():
                custom_name = candidate.strip()
        if custom_name:
            display_name = custom_name
        elif hostname and hostname != "unknown":
            display_name = hostname
        else:
            display_name = _format_fallback_name(vendor, mac)
        admin_device = {
            "cert_serial": cert_serial[:16] + "..." if cert_serial else None,
            "mac": mac,
            "ip": ip_address,
            "hostname": hostname,
            "name": display_name,
            "vendor": vendor,
            "trust_status": "confirmed",
            "bound_at": binding_data.get("created_at"),
            "last_verified": binding_data.get("created_at"),
        }
        return admin_device

    async def _x509_admin_device(
        self,
        identity_forms: set[str],
        caller_mac: str | None,
        request_headers: Mapping[str, str] | None,
    ) -> dict | None:
        admin_device = None
        try:
            keys = await db.keys("mac_cert_binding:*")
            if keys:
                pipeline = db.pipeline()
                decoded_keys = [
                    k.decode("utf-8") if isinstance(k, bytes) else k for k in keys
                ]
                for key in decoded_keys:
                    pipeline.get(key)
                binding_data_list = await pipeline.execute()
                for key, binding_data in _caller_first(
                    _newest_first(decoded_keys, binding_data_list), caller_mac
                ):
                    if not binding_data:
                        continue
                    if binding_data.get("username") not in identity_forms:
                        continue
                    if binding_data.get("zone") != "admin":
                        continue
                    cert_serial = binding_data.get("certificate_serial", "")
                    mac = mac_from_cert_binding_key(key)
                    if not mac:
                        continue
                    admin_device = await self._x509_admin_row(
                        mac, cert_serial, binding_data
                    )
                    admin_device["fingerprint"] = await self._admin_fingerprint_block(
                        device_uuid=binding_data.get("device_uuid"),
                        cert_serial=cert_serial,
                        request_headers=request_headers,
                    )
                    break
        except Exception as x509_err:
            _logger.debug(f"X509 mac_cert_binding lookup failed: {x509_err}")
        return admin_device

    async def _set_admin_isolation_status(self, admin_device: dict) -> None:
        try:
            mac_clean = admin_device["mac"].replace(":", "")
            rule_keys = []
            cursor = 0
            while True:
                cursor, keys = await db.scan(
                    cursor=cursor, match=f"firewall_rule:device_{mac_clean}_*", count=50
                )
                rule_keys.extend(keys)
                if cursor == 0:
                    break
            is_isolated = False
            if rule_keys:
                rule_values = await db.mget(rule_keys)
                for rule_data in rule_values:
                    if rule_data and rule_data.get("action") == "DROP":
                        is_isolated = True
                        break
            admin_device["is_isolated"] = is_isolated
        except Exception as iso_err:
            _logger.debug(f"Isolation check failed: {iso_err}")
            admin_device["is_isolated"] = False

    async def _caller_admin_device(
        self,
        username: str,
        identity_forms: set[str],
        mac: str,
        ip: str,
        request_headers: Mapping[str, str] | None,
    ) -> dict:
        from .identity import resolve_identity

        identity = None
        try:
            identity = await resolve_identity(mac)
        except Exception as exc:  # noqa: BLE001
            _logger.debug(f"caller identity lookup failed: {exc}")

        cert_serial = ""
        trust = "unknown"
        bound_at = None
        device_uuid = None
        try:
            row = await db.get(mac_cert_binding_key(mac))
            serial = str(row.get("certificate_serial") or "") if row else ""
            owner = row.get("username") if row else None
            if serial.startswith("webauthn:"):
                zone_data = await db.get(f"zone_assignment:cert:{serial}")
                owner = owner or (zone_data or {}).get("username")
            if serial and owner in identity_forms:
                cert_serial = serial
                trust = "webauthn" if serial.startswith("webauthn:") else "confirmed"
                bound_at = row.get("created_at")
                device_uuid = row.get("device_uuid")
        except Exception as exc:  # noqa: BLE001
            _logger.debug(f"caller binding lookup failed: {exc}")

        if trust == "unknown":
            try:
                from ..auth.webauthn.manager import webauthn_manager

                for cred in await webauthn_manager.get_user_credentials(username):
                    cred_mac = getattr(cred, "device_mac", None) or ""
                    if cred_mac.lower() == mac:
                        trust = "webauthn"
                        break
            except Exception as exc:  # noqa: BLE001
                _logger.debug(f"caller passkey lookup failed: {exc}")

        hostname = identity.hostname if identity else None
        device = {
            "cert_serial": cert_serial[:16] + "..." if cert_serial else None,
            "mac": mac,
            "ip": ip,
            "hostname": hostname,
            "name": identity.name if identity else _format_fallback_name(None, mac),
            "name_source": identity.name_source if identity else None,
            "icon": identity.icon if identity else None,
            "vendor": identity.vendor if identity else None,
            "trust_status": trust,
            "bound_at": bound_at,
            "last_verified": None,
        }
        device["fingerprint"] = await self._admin_fingerprint_block(
            device_uuid=device_uuid,
            cert_serial=cert_serial or None,
            request_headers=request_headers,
        )
        return device

    async def _pending_authorization_records(
        self, *, require_complete: bool
    ) -> AsyncIterator[dict]:
        scan = db.scan_primary if require_complete else db.scan
        read = db.mget_primary if require_complete else db.mget
        seen: set[str] = set()
        visited: set[int] = set()
        cursor = 0
        while cursor not in visited:
            visited.add(cursor)
            cursor, keys = await scan(
                cursor=cursor, match="device_auth_pending:*", count=100
            )
            batch = list(dict.fromkeys(key for key in keys if key not in seen))
            seen.update(batch)
            for offset in range(0, len(batch), 100):
                page = batch[offset : offset + 100]
                records = await read(page)
                if require_complete and len(records) != len(page):
                    raise ValueError("Incomplete authorization records")
                for record in records:
                    if record is None or (not require_complete and not record):
                        continue
                    if not isinstance(record, dict):
                        raise ValueError("Invalid pending authorization record")
                    status = record.get("status")
                    if require_complete and not isinstance(status, str):
                        raise ValueError("Pending authorization status unavailable")
                    if status == "pending":
                        yield record
            if cursor == 0:
                return
        raise ValueError("Pending authorization scan repeated its cursor")

    async def count_pending_certificate_authorizations(self) -> int:
        now = datetime.now(UTC)
        count = 0
        async for record in self._pending_authorization_records(require_complete=True):
            raw_expiry = record.get("expires_at")
            if not isinstance(raw_expiry, str):
                raise ValueError("Pending authorization expiry unavailable")
            expiry = datetime.fromisoformat(raw_expiry)
            if expiry.utcoffset() is None:
                raise ValueError("Pending authorization expiry has no timezone")
            count += expiry > now
        return count

    async def get_pending_devices(self, username: str) -> list:
        try:
            pending_devices = []
            async for pending in self._pending_authorization_records(
                require_complete=False
            ):
                fingerprint_hash = pending.get("device_fingerprint_hash")
                device_uuid = pending.get("device_uuid")
                pending_devices.append(
                    {
                        "cert_serial": pending.get("certificate_serial", "")[:16]
                        + "...",
                        "device_uuid": device_uuid[:8] + "..." if device_uuid else None,
                        "fingerprint": (
                            fingerprint_hash[:12] + "..." if fingerprint_hash else None
                        ),
                        "device_info": pending.get("device_info"),
                        "ip": pending.get("client_ip"),
                        "username": pending.get("username"),
                        "requested_zone": pending.get("requested_zone"),
                        "created_at": pending.get("created_at"),
                        "expires_at": pending.get("expires_at"),
                    }
                )

            return pending_devices

        except Exception as e:
            _logger.error(f"Error getting pending devices: {e}")
            return []

    async def _is_known_rebind(self, ip: str, mac: str) -> bool:
        try:
            mac_l = mac.lower()
            reservation = await db.get(f"dhcp_reservation:{mac_l}")
            if isinstance(reservation, dict) and reservation.get("ip_address") == ip:
                return True
            binding = await db.get(mac_cert_binding_key(mac_l))
            serial = (
                str(binding.get("certificate_serial") or "")
                if isinstance(binding, dict)
                else ""
            )
            if not serial:
                return False
            reserved = await db.get(f"admin_static_ip:{serial}")
            if isinstance(reserved, dict) and reserved.get("ip_address") == ip:
                return True
            ip_binding = await db.get(f"ip_cert_binding:{ip}")
            return (
                isinstance(ip_binding, dict)
                and str(ip_binding.get("certificate_serial") or "") == serial
            )
        except Exception as exc:  # noqa: BLE001
            _logger.debug(f"ARP re-bind check for {ip} failed: {exc}")
            return False

    async def _validate_arp_entry(
        self, ip: str, mac: str, hostname: str
    ) -> dict[str, Any]:
        try:
            history_key = f"arp_history:{ip}"
            history_data = await db.get(history_key) or []

            current_time = datetime.now(UTC)

            history_entry = {
                "mac": mac,
                "hostname": hostname,
                "timestamp": current_time.isoformat(),
                "source": "arp_table",
                "fingerprint": await self._generate_device_fingerprint(
                    mac, ip, hostname
                ),
            }

            last_entry, last_age, recent_count = _recent_arp_activity(
                history_data, current_time
            )
            if last_entry is not None and (last_mac := last_entry["mac"]) != mac:
                if await self._is_known_rebind(ip, mac):
                    _logger.info(
                        f"ARP: {ip} moved {last_mac} -> {mac}, which holds "
                        "the reservation / certificate binding for it - "
                        "known re-bind, no alert"
                    )
                else:
                    await self._record_arp_anomaly(ip, mac, last_mac, "mac_change")
                    if last_age < 300:
                        return {
                            "valid": False,
                            "reason": "rapid_mac_change",
                            "details": f"MAC changed from {last_mac} to {mac} in {last_age:.0f} seconds",
                        }

            if not self._validate_mac_vendor(mac, ip=ip):
                await self._record_arp_anomaly(ip, mac, None, "invalid_vendor_oui")
                return {
                    "valid": False,
                    "reason": "invalid_vendor_oui",
                    "details": f"MAC address {mac} has invalid or suspicious vendor OUI",
                }

            dhcp_validation = await self._cross_reference_dhcp(ip, mac)
            if not dhcp_validation["valid"]:
                return dhcp_validation

            if len(history_data) > 20 and recent_count > 10:
                await self._record_arp_anomaly(ip, mac, None, "arp_flooding")
                return {
                    "valid": False,
                    "reason": "arp_flooding",
                    "details": f"Too many ARP entries ({recent_count}) in 5 minutes",
                }

            history_data.append(history_entry)
            if len(history_data) > 50:
                history_data = history_data[-50:]

            await db.set(history_key, history_data, expire=86400)

            return {
                "valid": True,
                "reason": "validation_passed",
                "details": "ARP entry validation successful",
            }

        except Exception as e:
            _logger.error(f"Error validating ARP entry ip={ip} mac={mac}: {e}")
            return {
                "valid": False,
                "reason": "validation_error",
                "details": f"Validation system error: {str(e)[:100]}",
            }

    def _validate_mac_vendor(self, mac: str, ip: str | None = None) -> bool:
        try:
            from ..infrastructure.validation.validation_utils import ValidationUtils

            result = ValidationUtils.validate_mac_address_with_oui(
                mac, warn_unknown_vendor=False
            )

            if not result["valid"]:
                return False

            if result.get("is_multicast"):
                return False

            if result.get("is_locally_administered"):
                return True

            return True

        except Exception as e:
            _logger.warning(f"Error validating MAC vendor for {mac}: {e}")
            return False

    async def _cross_reference_dhcp(self, ip: str, mac: str) -> dict[str, Any]:
        try:
            import time

            cache_ttl = 5.0

            if (
                self._dhcp_cache is None
                or (time.time() - self._dhcp_cache_time) > cache_ttl
            ):
                self._dhcp_cache = await self._read_dhcp_leases()
                self._dhcp_cache_time = time.time()

            dhcp_devices = self._dhcp_cache

            matching_lease = None
            for device in dhcp_devices:
                if device.ip_address == ip:
                    matching_lease = device
                    break

            if matching_lease:
                if matching_lease.mac_address != mac:
                    await self._record_arp_anomaly(
                        ip, mac, matching_lease.mac_address, "dhcp_mismatch"
                    )
                    return {
                        "valid": False,
                        "reason": "dhcp_lease_mismatch",
                        "details": f"IP {ip} leased to {matching_lease.mac_address}, not {mac}",
                    }

            if not matching_lease:
                message = (
                    f"ARP entry ip={ip} mac={mac} has no corresponding "
                    f"DHCP lease (static IP?)"
                )
                if mac in self._static_ip_logged:
                    _logger.debug(message)
                else:
                    self._static_ip_logged.add(mac)
                    _logger.info(message)

            return {"valid": True, "reason": "dhcp_check_passed"}

        except Exception as e:
            _logger.warning(f"Error cross-referencing DHCP for ip={ip} mac={mac}: {e}")
            return {"valid": True, "reason": "dhcp_check_unavailable"}

    async def _record_arp_anomaly(
        self, ip: str, mac: str, previous_mac: str | None, anomaly_type: str
    ):
        try:
            anomaly_data = {
                "ip": ip,
                "mac": mac,
                "previous_mac": previous_mac,
                "anomaly_type": anomaly_type,
                "timestamp": datetime.now(UTC).isoformat(),
                "severity": "MEDIUM",
            }

            anomaly_key = f"arp_anomaly:{int(datetime.now(UTC).timestamp())}"
            await db.set(anomaly_key, anomaly_data, expire=86400)

            from ..security.manager import security_manager

            await security_manager.log_security_event(
                severity="MEDIUM",
                event_type="arp_anomaly_detected",
                details={
                    "ip_address": ip,
                    "mac_address": mac,
                    "previous_mac": previous_mac,
                    "anomaly_type": anomaly_type,
                    "source": "device_manager",
                },
            )

            _logger.warning(
                f"ARP anomaly detected: {anomaly_type} for ip={ip} mac={mac}"
            )

        except Exception as e:
            _logger.error(f"Error recording ARP anomaly: {e}")

    async def _log_suspicious_arp_entry(
        self, ip: str, mac: str, hostname: str, reason: str
    ):
        try:
            _logger.warning(
                f"Suspicious ARP entry blocked: ip={ip} mac={mac} ({hostname}) - {reason}"
            )

            from ..security.manager import security_manager

            await security_manager.log_security_event(
                severity="HIGH",
                event_type="suspicious_arp_entry_blocked",
                details={
                    "ip_address": ip,
                    "mac_address": mac,
                    "hostname": hostname,
                    "failure_reason": reason,
                    "source": "device_manager",
                },
            )

            if reason in self._ARP_SPOOF_ALERT_REASONS:
                from ..infrastructure.notifications.dispatch import notify_admin_alert

                await notify_admin_alert(
                    "arp_spoofing",
                    event_key=f"{ip}:{mac}",
                    title="Possible ARP spoofing",
                    body=(
                        f"{mac} ({hostname or 'unknown'}) answers for {ip}, an "
                        f"address that belongs to another device ({reason})."
                    ),
                    severity="high",
                    cooldown_seconds=3600,
                    url="/admin/devices",
                )

        except Exception as e:
            _logger.error(f"Error logging suspicious ARP entry: {e}")

    async def _generate_device_fingerprint(
        self, mac: str, ip: str, hostname: str
    ) -> dict[str, Any]:
        try:
            fingerprint = {
                "mac_oui": mac[:8].upper(),
                "hostname_pattern": self._analyze_hostname_pattern(hostname),
                "ip_geolocation": self._analyze_ip_geolocation(ip),
                "timing_behavior": await self._analyze_timing_behavior(mac),
                "network_behavior": await self._analyze_network_behavior(mac, ip),
                "generated_at": datetime.now(UTC).isoformat(),
            }

            import hashlib

            fingerprint_str = f"{mac}:{hostname}:{fingerprint['hostname_pattern']}:{fingerprint['timing_behavior']}"
            fingerprint["hash"] = hashlib.sha256(fingerprint_str.encode()).hexdigest()[
                :16
            ]

            return fingerprint

        except Exception as e:
            _logger.error(f"Error generating device fingerprint: {e}")
            return {"error": str(e), "generated_at": datetime.now(UTC).isoformat()}

    def _analyze_hostname_pattern(self, hostname: str) -> str:
        try:
            hostname_lower = hostname.lower()

            if any(
                pattern in hostname_lower
                for pattern in ["android", "iphone", "ipad", "samsung"]
            ):
                return "mobile_device"
            if any(
                pattern in hostname_lower
                for pattern in ["raspberrypi", "pi-", "ubuntu", "debian"]
            ):
                return "embedded_linux"
            if any(
                pattern in hostname_lower
                for pattern in ["desktop", "laptop", "pc-", "workstation"]
            ):
                return "workstation"
            if any(
                pattern in hostname_lower
                for pattern in ["router", "gateway", "ap-", "wifi"]
            ):
                return "network_device"
            if hostname_lower.startswith(("esp", "arduino", "node")):
                return "iot_device"
            if len(hostname) <= 3 or hostname.isdigit():
                return "suspicious_short"
            if not hostname.replace("-", "").replace("_", "").isalnum():
                return "suspicious_chars"
            return "generic_pattern"

        except Exception:
            return "analysis_error"

    def _analyze_ip_geolocation(self, ip: str) -> str:
        try:
            if ip.startswith(("192.168.", "10.", "172.")):
                return "private_network"
            if ip.startswith("169.254."):
                return "link_local"
            if ip.startswith(("127.", "0.")):
                return "loopback_invalid"
            return "public_ip"
        except Exception:
            return "analysis_error"

    async def _analyze_timing_behavior(self, mac: str) -> dict[str, Any]:
        try:
            timing_key = f"device_timing:{mac}"
            timing_data = await db.get(timing_key) or []

            current_time = datetime.now(UTC)

            timing_data.append(current_time.isoformat())

            if len(timing_data) > 50:
                timing_data = timing_data[-50:]

            await db.set(timing_key, timing_data, expire=86400 * 7)

            if len(timing_data) < 2:
                return {"pattern": "insufficient_data", "count": len(timing_data)}

            intervals = []
            for i in range(1, min(len(timing_data), 10)):
                try:
                    prev_time = datetime.fromisoformat(timing_data[i - 1])
                    curr_time = datetime.fromisoformat(timing_data[i])
                    interval = (curr_time - prev_time).total_seconds()
                    intervals.append(interval)
                except Exception:
                    continue

            if not intervals:
                return {"pattern": "timing_error", "count": len(timing_data)}

            avg_interval = sum(intervals) / len(intervals)

            if avg_interval < 60:
                pattern = "very_frequent"
            elif avg_interval < 300:
                pattern = "frequent"
            elif avg_interval < 3600:
                pattern = "normal"
            else:
                pattern = "infrequent"

            return {
                "pattern": pattern,
                "avg_interval": avg_interval,
                "sample_count": len(intervals),
                "total_observations": len(timing_data),
            }

        except Exception as e:
            _logger.error(f"Error analyzing timing behavior: {e}")
            return {"pattern": "analysis_error", "error": str(e)}

    async def _analyze_network_behavior(self, mac: str, ip: str) -> dict[str, Any]:
        try:
            behavior_key = f"network_behavior:{mac}"
            behavior_data = await db.get(behavior_key) or {
                "ip_history": [],
                "port_activity": {},
            }

            current_time = datetime.now(UTC)

            ip_history = behavior_data.get("ip_history", [])
            if not ip_history or ip_history[-1]["ip"] != ip:
                ip_history.append(
                    {
                        "ip": ip,
                        "timestamp": current_time.isoformat(),
                        "change_count": len([h for h in ip_history if h["ip"] != ip])
                        + 1,
                    }
                )

            if len(ip_history) > 20:
                ip_history = ip_history[-20:]

            behavior_data["ip_history"] = ip_history

            unique_ips = len(set(h["ip"] for h in ip_history))
            ip_changes_24h = len(
                [
                    h
                    for h in ip_history
                    if (
                        current_time - datetime.fromisoformat(h["timestamp"])
                    ).total_seconds()
                    < 86400
                ]
            )

            await db.set(behavior_key, behavior_data, expire=86400 * 30)

            if unique_ips > 5:
                behavior_type = "highly_mobile"
            elif ip_changes_24h > 3:
                behavior_type = "frequent_changes"
            elif unique_ips > 1:
                behavior_type = "occasional_changes"
            else:
                behavior_type = "stable"

            return {
                "behavior_type": behavior_type,
                "unique_ips": unique_ips,
                "ip_changes_24h": ip_changes_24h,
                "total_observations": len(ip_history),
            }

        except Exception as e:
            _logger.error(f"Error analyzing network behavior: {e}")
            return {"behavior_type": "analysis_error", "error": str(e)}

    async def _detect_connection_type(
        self,
        mac: str,
        ip: str,
        wifi_clients: set | None = None,
    ) -> tuple[str, str | None]:
        try:
            if wifi_clients is None:
                wifi_clients = await self._get_hostapd_clients()
            if mac.upper() in wifi_clients:
                _logger.debug(f"Device {mac} detected as WiFi (via hostapd)")
                return ("wifi", "wlan0")

            interface = await self._get_arp_interface(mac, ip)
            if interface and interface.startswith("br-"):
                interface = await asyncio.to_thread(
                    _bridge_port_for_mac, interface, mac
                )
            if interface:
                if interface.startswith("wlan"):
                    _logger.debug(
                        f"Device {mac} detected as WiFi (via ARP, interface: {interface})"
                    )
                    return ("wifi", interface)
                if interface.startswith(("eth", "en")):
                    _logger.debug(
                        f"Device {mac} detected as Ethernet (via ARP, interface: {interface})"
                    )
                    return ("ethernet", interface)

            _logger.debug(f"Device {mac} connection type unknown")
            return ("unknown", None)

        except Exception as e:
            _logger.error(f"Error detecting connection type for {mac}: {e}")
            return ("unknown", None)

    async def _get_hostapd_clients(self) -> set:
        try:
            mac_addresses: set[str] = set()
            interfaces_to_check: list[str] = []

            from api.infrastructure.system.command_executor import CommandExecutor

            link_result = await CommandExecutor.execute_validated_command(
                ["ip", "link", "show"], command_type="network", ignore_errors=True
            )
            if link_result.return_code == 0:
                interfaces_to_check = re.findall(
                    r"^\d+:\s*(wlan[\w\-]*):", link_result.stdout, re.MULTILINE
                )

            if not interfaces_to_check:
                interfaces_to_check = ["wlan0", "wlan1"]

            found_via_hostapd = False

            for iface in interfaces_to_check:
                result = await CommandExecutor.execute_validated_command(
                    ["hostapd_cli", "-i", iface, "all_sta"],
                    command_type="device",
                    ignore_errors=True,
                    timeout_seconds=2,
                )

                if result.return_code == 0:
                    output = result.stdout
                    macs = re.findall(
                        r"^([0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2})",
                        output,
                        re.MULTILINE,
                    )
                    if macs:
                        found_via_hostapd = True
                        mac_addresses.update(mac.upper() for mac in macs)

            iw_macs = await self._get_iw_stations(interfaces_to_check)
            mac_addresses.update(iw_macs)

            _logger.debug(
                "WiFi clients: %d total (hostapd=%s, iw=%d)",
                len(mac_addresses),
                found_via_hostapd,
                len(iw_macs),
            )

            return mac_addresses

        except Exception as e:
            _logger.debug(f"Could not get WiFi clients: {e}")
            return set()

    async def _get_iw_stations(self, interfaces: list[str] | None = None) -> set:
        try:
            from api.infrastructure.system.command_executor import CommandExecutor

            if not interfaces:
                interfaces = []
                link_result = await CommandExecutor.execute_validated_command(
                    ["ip", "link", "show"], command_type="network", ignore_errors=True
                )
                if link_result.return_code == 0:
                    interfaces = re.findall(
                        r"^\d+:\s*(wlan[\w\-]*):", link_result.stdout, re.MULTILINE
                    )
                if not interfaces:
                    interfaces = ["wlan0", "wlan1"]

            mac_addresses: set[str] = set()
            for iface in interfaces:
                result = await CommandExecutor.execute_validated_command(
                    ["iw", "dev", iface, "station", "dump"],
                    command_type="network",
                    ignore_errors=True,
                    timeout_seconds=2,
                )
                if result.return_code == 0:
                    macs = re.findall(
                        r"Station\s+([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})",
                        result.stdout,
                    )
                    mac_addresses.update(mac.upper() for mac in macs)

            return mac_addresses

        except Exception as e:
            _logger.debug(f"Could not get iw stations: {e}")
            return set()

    async def _get_arp_interface(self, mac: str, ip: str) -> str | None:
        try:
            returncode, stdout, _ = await execute_validated_device_command(
                ["ip", "neigh", "show"], ignore_errors=True
            )

            if returncode == 0:
                output = stdout
                for line in output.split("\n"):
                    tokens = line.lower().split()
                    if not tokens or (
                        mac.lower() not in tokens and tokens[0] != ip.lower()
                    ):
                        continue
                    match = _IP_NEIGH_INTERFACE_PATTERN.search(line)
                    if match:
                        interface = match.group(1)
                        _logger.debug(f"Found interface {interface} for {mac}/{ip}")
                        return interface

            _logger.debug(f"No interface found for {mac}/{ip} in ARP table")
            return None

        except Exception as e:
            _logger.debug(f"Error getting ARP interface: {e}")
            return None

    async def register_device(self, device_data: dict[str, Any]) -> dict[str, Any]:
        try:
            mac = DeviceUtils.sanitize_mac_address(device_data.get("mac_address", ""))
            if not mac:
                raise ValidationError("Invalid or missing MAC address")

            hostname = DeviceUtils.sanitize_hostname(
                device_data.get("hostname", "unknown")
            )

            zone = device_data.get("zone", "isolation")
            if not DeviceUtils.validate_zone(zone):
                raise ValidationError(f"Invalid zone: {zone}")

            ip_address = device_data.get("ip_address")
            if ip_address and not DeviceUtils.validate_ip_address(ip_address):
                raise ValidationError(f"Invalid IP address: {ip_address}")

            existing_device = await db.get(DatabaseKeys.device_info_key(mac))

            classified_type, classified_vendor, classified_nic_vendor = (
                await self._classify_device(hostname, mac)
            )
            resolved_device_type = device_data.get("device_type") or classified_type
            resolved_vendor = device_data.get("vendor") or classified_vendor
            observed_at = datetime.now(UTC)
            device_info = DeviceInfo(
                mac_address=mac,
                ip_address=ip_address
                or (existing_device.get("ip_address") if existing_device else None),
                hostname=hostname,
                device_type=resolved_device_type,
                vendor=resolved_vendor,
                nic_vendor=classified_nic_vendor,
                first_seen=(
                    datetime.fromisoformat(existing_device["first_seen"])
                    if existing_device
                    else observed_at
                ),
                last_seen=observed_at,
                is_online=True,
            )

            await self._store_device_info(device_info)

            if zone and zone != "isolation":
                username = device_data.get("authorized_by", "system")
                duration = device_data.get("duration_hours", 8)
                success, message = await self.authorize_device(
                    mac, zone, username, duration
                )

                if not success:
                    _logger.warning(
                        f"Device registered but authorization failed: {message}"
                    )

            _logger.info(f"Device {mac} registered successfully in zone {zone}")

            if existing_device is None:
                from ..infrastructure.system.lbu_debounce import (
                    schedule_lbu_commit_debounced,
                )

                schedule_lbu_commit_debounced("device registered")

            try:
                from ..admin.routes.websocket import notify_device_change

                await notify_device_change(
                    "device_added", mac, {"hostname": hostname, "zone": zone}
                )
            except Exception as _audit_exc:
                _audit_silent_logger.debug(
                    "Suppressed exception (F3.17 audit best-effort cleanup)",
                    exc_info=_audit_exc,
                )

            return {
                "success": True,
                "device": device_info.model_dump(),
                "message": "Device registered successfully",
            }

        except (ValidationError, DeviceError) as e:
            _logger.error(f"Device registration failed: {e}")
            return {
                "success": False,
                "error": str(e),
                "message": f"Registration failed: {e!s}",
            }
        except Exception as e:
            _logger.error(f"Unexpected error during device registration: {e}")
            return {
                "success": False,
                "error": "internal_error",
                "message": "Internal error during registration",
            }

    async def _delete_removed_device_records(self, keys_to_delete: list[str]) -> None:
        pipeline_factory = getattr(db, "pipeline", None)
        if callable(pipeline_factory):
            try:
                removal_pipe = pipeline_factory()
                for k in keys_to_delete:
                    removal_pipe.delete(k)
                await removal_pipe.execute()
            except Exception as pipe_err:
                _audit_silent_logger.debug(
                    "Pipeline delete fell back to sequential: %s",
                    pipe_err,
                    exc_info=True,
                )
                for k in keys_to_delete:
                    await db.delete(k)
        else:
            for k in keys_to_delete:
                await db.delete(k)

    async def remove_device(self, mac_address: str) -> dict[str, Any]:
        try:
            mac = DeviceUtils.sanitize_mac_address(mac_address)
            if not mac:
                raise ValidationError("Invalid MAC address format")

            device_info = await db.get(DatabaseKeys.device_info_key(mac))
            if not device_info:
                return {
                    "success": False,
                    "error": "not_found",
                    "message": f"Device {mac} not found",
                }

            revoke_success, revoke_msg = await self.revoke_device_access(mac)
            if revoke_success is not True:
                _logger.warning(f"Failed to revoke access during removal: {revoke_msg}")
                return {
                    "success": False,
                    "error": "revocation_failed",
                    "message": f"Device removal stopped: {revoke_msg}",
                }

            device_ip = device_info.get("ip_address")
            keys_to_delete: list[str] = [
                DatabaseKeys.device_info_key(mac),
                DatabaseKeys.device_session_key(mac),
                f"dhcp_config:{mac}",
            ]
            if device_ip:
                keys_to_delete.append(f"arp_history:{device_ip}")

            await self._delete_removed_device_records(keys_to_delete)

            _logger.info(f"Device {mac} removed successfully")

            await _forget_device_rules(mac)

            try:
                from ..admin.routes.websocket import notify_device_change

                await notify_device_change("device_removed", mac)
            except Exception as _audit_exc:
                _audit_silent_logger.debug(
                    "Suppressed exception (F3.17 audit best-effort cleanup)",
                    exc_info=_audit_exc,
                )

            return {"success": True, "message": f"Device {mac} removed successfully"}

        except ValidationError as e:
            _logger.error(f"Device removal failed - validation: {e}")
            return {"success": False, "error": "validation_error", "message": str(e)}
        except Exception as e:
            _logger.error(f"Unexpected error during device removal: {e}")
            return {
                "success": False,
                "error": "internal_error",
                "message": "Internal error during removal",
            }


device_manager = DeviceManager()
