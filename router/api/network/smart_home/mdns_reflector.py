from __future__ import annotations

import hashlib
import re
from configparser import ConfigParser
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from ...core.admin_state import is_admin_configured
from ...core.config import _get_system_value, get_config
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.system.subprocess_manager import run_command_with_timeout
from ..dns_filter.unbound_utils import atomic_write
from .participants import is_mdns_participant

if TYPE_CHECKING:
    from ..zones.models import DeviceZoneAssignment, NetworkZone
    from ..zones.services.device_service import DeviceService

_AVAHI_CONF_PATH = Path("/etc/avahi/avahi-daemon.conf")
_DISABLED_STUB_HEADER = "# GADNET mDNS reflector - disabled"

_VERBOSE_LOG_LEVELS = frozenset({"debug", "info"})

_SERVER_COMMON = (
    "use-ipv4=yes",
    "use-ipv6=yes",
    "enable-dbus=no",
)

_SERVICE_TYPE_RE = re.compile(r"^_[A-Za-z0-9][A-Za-z0-9-]{0,62}\._(tcp|udp)$")
_REFLECT_FILTERS_DEFAULT = "_googlecast._tcp,_airplay._tcp,_raop._tcp,_hap._tcp,_ipp._tcp,_ipps._tcp,_spotify-connect._tcp"


@dataclass(frozen=True)
class SavedReflectorConfig:
    enabled: bool
    allowed_interfaces: frozenset[str] | None
    denied_interfaces: frozenset[str]
    service_filters: tuple[str, ...]
    has_other_filters: bool


def read_saved_reflector_config() -> SavedReflectorConfig:
    config = ConfigParser(interpolation=None, inline_comment_prefixes=("#",))
    with _AVAHI_CONF_PATH.open(encoding="utf-8") as source:
        config.read_file(source)

    def entries(section: str, key: str) -> tuple[str, ...]:
        value = config.get(section, key, fallback="")
        return tuple(
            sorted({part.strip() for part in value.split(",") if part.strip()})
        )

    interfaces = entries("server", "allow-interfaces")
    filters = entries("reflector", "reflect-filters")
    service_filters = tuple(
        item for item in filters if _SERVICE_TYPE_RE.fullmatch(item)
    )
    return SavedReflectorConfig(
        enabled=config.getboolean("reflector", "enable-reflector", fallback=False),
        allowed_interfaces=frozenset(interfaces) if interfaces else None,
        denied_interfaces=frozenset(entries("server", "deny-interfaces")),
        service_filters=service_filters,
        has_other_filters=len(service_filters) != len(filters),
    )


def reflect_filters() -> list[str]:
    raw = str(_get_system_value("AVAHI_REFLECT_FILTERS", _REFLECT_FILTERS_DEFAULT))
    kept: list[str] = []
    for entry in (part.strip() for part in raw.split(",")):
        if not entry:
            continue
        if not _SERVICE_TYPE_RE.match(entry):
            get_module_logger(__name__).warning(
                f"AVAHI_REFLECT_FILTERS: ignoring {entry!r} (not a _name._tcp/_udp type)"
            )
            continue
        if entry not in kept:
            kept.append(entry)
    return kept


def _avahi_flags_path() -> Path:
    from ...core.config import _printing_overlay_path

    return Path(_printing_overlay_path("avahi-flags"))


class MDNSReflectorConfigManager:

    def __init__(
        self,
        device_service: DeviceService,
        zones_dict: dict[str, NetworkZone],
    ) -> None:
        self._device_service = device_service
        self._zones = zones_dict
        self._logger = get_module_logger(__name__)

    async def collect_active_devices(self) -> list[DeviceZoneAssignment]:
        devices: list[DeviceZoneAssignment] = []
        for zone_id in self._zones:
            zone_devices = await self._device_service.get_zone_devices(zone_id)
            devices.extend(d for d in zone_devices if is_mdns_participant(d))
        return devices

    def collect_active_bridges(
        self,
        devices: list[DeviceZoneAssignment],
        extra_bridges: list[str] | None = None,
    ) -> list[str]:
        bridges: set[str] = set()
        for d in devices:
            zone = self._zones.get(d.zone_id)
            if zone is None:
                continue
            if zone.bridge_name:
                bridges.add(zone.bridge_name)
        for bridge in extra_bridges or []:
            if bridge:
                bridges.add(bridge)
        return sorted(bridges)

    def generate_avahi_daemon_config(
        self,
        devices: list[DeviceZoneAssignment],
        admin_configured: bool,
        extra_bridges: list[str] | None = None,
    ) -> str:
        bridges = self.collect_active_bridges(devices, extra_bridges)

        if not admin_configured or not bridges:
            reason = (
                "Stage 1 (no admin)" if not admin_configured else "no capable devices"
            )
            lan_bridges = ",".join(
                sorted(
                    {
                        zone.bridge_name
                        for zone in self._zones.values()
                        if getattr(zone, "bridge_name", None)
                    }
                )
            )
            allow_line = f"allow-interfaces={lan_bridges}\n" if lan_bridges else ""
            return (
                f"{_DISABLED_STUB_HEADER}\n"
                f"# Reason: {reason}\n"
                "[server]\n"
                + "".join(f"{line}\n" for line in _SERVER_COMMON)
                + f"{allow_line}"
                "ratelimit-interval-usec=1000000\n"
                "ratelimit-burst=1000\n"
                "\n"
                "[publish]\n"
                "disable-publishing=yes\n"
                "\n"
                "[reflector]\n"
                "enable-reflector=no\n"
            )

        allow_interfaces = ",".join(bridges)
        reflect_ipv = "yes" if get_config().network.AVAHI_REFLECT_IPV else "no"
        lines = [
            "# Generated by GADNET MDNSReflectorConfigManager",
            "# audit-reports/smart-home-discoverability-audit.md - SHD-HIGH-01",
            "[server]",
            *_SERVER_COMMON,
            f"allow-interfaces={allow_interfaces}",
            "ratelimit-interval-usec=1000000",
            "ratelimit-burst=1000",
            "",
            "[publish]",
            "publish-addresses=no",
            "publish-hinfo=no",
            "publish-workstation=no",
            "publish-domain=no",
            "",
            "[reflector]",
            "enable-reflector=yes",
            f"reflect-ipv={reflect_ipv}",
        ]
        filters = reflect_filters()
        if filters:
            lines.append(f"reflect-filters={','.join(filters)}")
        lines.append("")
        return "\n".join(lines)

    async def apply_configuration(
        self, extra_bridges: list[str] | None = None
    ) -> tuple[bool, str]:
        from ...core.config import _resolve_mdns_reflector_enabled
        from .knobs import avahi_log_level

        log_level = avahi_log_level()
        master_enabled = _resolve_mdns_reflector_enabled()
        admin_configured = await is_admin_configured()

        if not admin_configured:
            return (True, "stage-1 noop")

        if not master_enabled:
            devices: list[DeviceZoneAssignment] = []
            participating_bridges: list[str] = []
        else:
            devices = await self.collect_active_devices()
            participating_bridges = list(extra_bridges or [])

        text = self.generate_avahi_daemon_config(
            devices=devices,
            admin_configured=admin_configured,
            extra_bridges=participating_bridges,
        )
        flags_changed = await self._write_daemon_flags(log_level)
        active_bridges = self.collect_active_bridges(devices, participating_bridges)
        reflector_wanted = bool(active_bridges)

        if _AVAHI_CONF_PATH.exists():
            try:
                current = _AVAHI_CONF_PATH.read_text(encoding="utf-8")
            except OSError:
                current = ""
            if current == text and not flags_changed:
                self._logger.debug(
                    "mDNS reflector config unchanged "
                    f"(hash={hashlib.sha256(text.encode()).hexdigest()[:12]}); "
                    "skipping write"
                )
                service_ok = await self._converge_daemon_state(running=reflector_wanted)
                if not service_ok:
                    await audit_logger.log_event(
                        "smart_home:reflector_config_failed",
                        details={"error": "avahi-daemon state change failed"},
                        severity="ERROR",
                    )
                    return (False, "avahi-daemon state change failed")
                return (True, "config unchanged")

        try:
            await atomic_write(_AVAHI_CONF_PATH, text)
        except Exception as exc:  # noqa: BLE001
            await audit_logger.log_event(
                "smart_home:reflector_config_failed",
                details={
                    "error": repr(exc),
                    "admin_configured": admin_configured,
                    "master_enabled": master_enabled,
                },
                severity="ERROR",
            )
            return (False, f"atomic_write failed: {exc!r}")

        service_ok = await self._converge_daemon_state(
            running=reflector_wanted, restart=True
        )

        await audit_logger.log_event(
            (
                "smart_home:reflector_config_applied"
                if service_ok
                else "smart_home:reflector_config_failed"
            ),
            details={
                "bridges": active_bridges,
                "device_count": len(devices),
                "admin_configured": admin_configured,
                "master_enabled": master_enabled,
                "daemon_should_run": reflector_wanted,
                "daemon_command_succeeded": service_ok,
            },
            severity="INFO" if service_ok else "ERROR",
        )
        if not service_ok:
            return (False, "avahi-daemon state change failed")
        return (True, "applied")

    @staticmethod
    def avahi_daemon_flags(log_level: str) -> str:
        return "--debug" if log_level.strip().lower() in _VERBOSE_LOG_LEVELS else ""

    async def _write_daemon_flags(self, log_level: str) -> bool:
        want = f'AVAHI_EXTRA_OPTS="{self.avahi_daemon_flags(log_level)}"\n'
        path = _avahi_flags_path()
        try:
            if path.exists() and path.read_text(encoding="utf-8") == want:
                return False
            await atomic_write(path, want)
        except Exception as exc:  # noqa: BLE001
            self._logger.info(f"avahi flags write skipped: {exc!r}")
            return False
        return True

    async def _converge_daemon_state(
        self, *, running: bool, restart: bool = False
    ) -> bool:
        if not running:
            return await self._rc_service("stop")
        return await self._rc_service("restart" if restart else "start")

    async def _rc_service(self, verb: str) -> bool:
        try:
            rc, _stdout, stderr = await run_command_with_timeout(
                ["doas", "/sbin/rc-service", "avahi-daemon", verb],
                timeout=15.0,
            )
        except Exception as exc:  # noqa: BLE001
            self._logger.info(f"avahi-daemon {verb} failed: {exc!r}")
            return False
        if rc == 0:
            self._logger.info(f"avahi-daemon {verb} ok")
            return True
        self._logger.warning(
            f"avahi-daemon {verb} returned rc={rc} stderr={stderr[:200]!r}"
        )
        return False


__all__ = ["MDNSReflectorConfigManager"]
