#!/usr/bin/env python3

import asyncio
import platform
import re
import time
from datetime import UTC, datetime
from typing import Optional

from pydantic import BaseModel

from ..core.database import db
from ..infrastructure.logging.logger_factory import get_module_logger
from ..infrastructure.system import execute_validated_network_command
from ..monitoring.metrics import time_subprocess

_audit_silent_logger = get_module_logger(__name__)

_logger = get_module_logger(__name__)

_REDIS_KEY = "gateway_info"
_CACHE_TTL = 300


class GatewayInfo(BaseModel):

    gateway_ip: str
    gateway_mac: str | None = None
    wan_interface: str
    gadnet_wan_ip: str | None = None
    gadnet_lan_ip: str | None = None
    gadnet_lan_mac: str | None = None
    detected_at: datetime
    detection_method: str


class GatewayDetector:

    _instance: Optional["GatewayDetector"] = None
    _last_info: GatewayInfo | None = None

    def __new__(cls) -> "GatewayDetector":
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    async def detect_gateway(self) -> GatewayInfo | None:
        try:
            gw_ip, wan_iface = await self._detect_default_gateway()
            point_to_point = False
            if not gw_ip and not wan_iface:
                ptp = await self._detect_point_to_point_uplink()
                if ptp:
                    wan_iface, gw_ip = ptp
                    point_to_point = True
            if gw_ip is None or not wan_iface:
                _logger.warning("Could not detect default gateway from routing table")
                return await self._try_netifaces_fallback()

            gw_mac = None if point_to_point else await self._resolve_mac_for_ip(gw_ip)
            wan_ip, _ = await self._detect_local_interface_info(wan_iface)
            lan_iface = await self._detect_lan_bridge_interface()
            lan_ip, lan_mac = (
                await self._detect_local_interface_info(lan_iface)
                if lan_iface
                else (None, None)
            )

            info = GatewayInfo(
                gateway_ip=gw_ip,
                gateway_mac=gw_mac,
                wan_interface=wan_iface,
                gadnet_wan_ip=wan_ip,
                gadnet_lan_ip=lan_ip,
                gadnet_lan_mac=lan_mac,
                detected_at=datetime.now(UTC),
                detection_method="ip_route_ptp" if point_to_point else "ip_route",
            )

            previous = getattr(self, "_last_info", None)
            self._last_info = info
            await self._cache_info(info)
            unchanged = previous is not None and (
                previous.gateway_ip,
                previous.gateway_mac,
                previous.wan_interface,
                previous.gadnet_lan_mac,
            ) == (gw_ip, gw_mac, wan_iface, lan_mac)
            (_logger.debug if unchanged else _logger.info)(
                f"Gateway detected: {gw_ip} (MAC={gw_mac}) via {wan_iface}, "
                f"LAN bridge={lan_iface} (MAC={lan_mac})"
            )
            return info

        except Exception as e:
            _logger.error(f"Gateway detection failed: {e}")
            return self._last_info

    async def get_cached_gateway(
        self, *, detect_on_miss: bool = True
    ) -> GatewayInfo | None:
        try:
            data = await db.get(_REDIS_KEY)
            if data and isinstance(data, dict):
                info = GatewayInfo(**data)
                if detect_on_miss:
                    self._last_info = info
                return info
        except Exception as e:
            _logger.debug(f"Redis cache miss for gateway info: {e}")

        return await self.detect_gateway() if detect_on_miss else None

    async def refresh_if_changed(self) -> bool:
        previous = self._last_info
        current = await self.detect_gateway()
        if not previous or not current:
            return False

        changed = False
        uplink_switched = _recent_uplink_switch()
        if previous.gateway_ip != current.gateway_ip:
            if uplink_switched:
                _logger.info(
                    f"Gateway changed after an uplink switch: "
                    f"{previous.gateway_ip} → {current.gateway_ip}"
                )
            else:
                _logger.warning(
                    f"SECURITY: Gateway IP changed: {previous.gateway_ip} → {current.gateway_ip}"
                )
            changed = True
        if (
            previous.gateway_mac
            and current.gateway_mac
            and previous.gateway_mac != current.gateway_mac
            and not uplink_switched
        ):
            _logger.warning(
                f"SECURITY: Gateway MAC changed for {current.gateway_ip}: "
                f"{previous.gateway_mac} → {current.gateway_mac} (possible ARP spoof!)"
            )
            changed = True

        if changed:
            try:
                await db.delete("network_topology")
                cache_keys = await db.keys("network_map:*")
                if cache_keys:
                    for key in cache_keys:
                        await db.delete(key)
            except Exception as _audit_exc:
                _audit_silent_logger.debug(
                    "Suppressed exception (F3.17 audit best-effort cleanup)",
                    exc_info=_audit_exc,
                )

        return changed

    async def _detect_default_gateway(self) -> tuple[str | None, str | None]:
        if platform.system() == "Windows":
            return self._detect_default_gateway_windows()

        try:
            _, stdout, _ = await execute_validated_network_command(
                ["ip", "route", "show", "default"], ignore_errors=True
            )
            return self._parse_default_route(stdout)
        except Exception as e:
            _logger.debug(f"ip route show default failed: {e}")
            return None, None

    @staticmethod
    def _parse_default_route(output: str) -> tuple[str | None, str | None]:
        for line in output.strip().splitlines():
            if not line.startswith("default"):
                continue
            parts = line.split()
            gateway_ip = None
            interface = None
            for i, part in enumerate(parts):
                if part == "via" and i + 1 < len(parts):
                    gateway_ip = parts[i + 1]
                elif part == "dev" and i + 1 < len(parts):
                    interface = parts[i + 1]
            if gateway_ip and interface:
                return gateway_ip, interface
        return None, None

    @staticmethod
    def _parse_point_to_point_default(output: str) -> str | None:
        for line in output.strip().splitlines():
            parts = line.split()
            if not parts or parts[0] != "default" or "via" in parts:
                continue
            if "dev" in parts:
                i = parts.index("dev")
                if i + 1 < len(parts):
                    return parts[i + 1]
        return None

    @staticmethod
    def _parse_peer_address(output: str) -> str | None:
        match = re.search(
            r"(?:^|\s)inet\s+\S+\s+peer\s+(\d{1,3}(?:\.\d{1,3}){3})", output
        )
        return match.group(1) if match else None

    async def _detect_point_to_point_uplink(self) -> tuple[str, str] | None:
        if platform.system() == "Windows":
            return None
        try:
            _, stdout, _ = await execute_validated_network_command(
                ["ip", "route", "show", "default"], ignore_errors=True
            )
            iface = self._parse_point_to_point_default(stdout)
            if not iface:
                return None
            _, addr_out, _ = await execute_validated_network_command(
                ["ip", "-4", "addr", "show", "dev", iface], ignore_errors=True
            )
            return iface, self._parse_peer_address(addr_out) or ""
        except Exception as e:
            _logger.debug(f"point-to-point uplink detection failed: {e}")
            return None

    def _detect_default_gateway_windows(self) -> tuple[str | None, str | None]:
        try:
            from . import netifaces_compat

            result = netifaces_compat.default_gateway(netifaces_compat.AF_INET)
            if result:
                return result[0], result[1]
        except Exception as e:
            _logger.debug(f"Windows gateway detection failed: {e}")
        return None, None

    async def _resolve_mac_for_ip(self, ip: str) -> str | None:
        if platform.system() == "Windows":
            return await self._resolve_mac_windows(ip)

        mac = await self._read_arp_mac(ip)
        if mac:
            return mac

        try:
            proc = await asyncio.create_subprocess_exec(
                "ping",
                "-c",
                "1",
                "-W",
                "1",
                ip,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            await asyncio.wait_for(proc.communicate(), timeout=3.0)
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "Suppressed exception (F3.17 audit best-effort cleanup)",
                exc_info=_audit_exc,
            )

        await asyncio.sleep(0.2)
        return await self._read_arp_mac(ip)

    async def _read_arp_mac(self, ip: str) -> str | None:
        try:
            with time_subprocess(tool="ip_neigh"):
                _, stdout, _ = await execute_validated_network_command(
                    ["ip", "neigh", "show", ip], ignore_errors=True
                )
            match = re.search(r"lladdr\s+([0-9a-fA-F:]{17})", stdout)
            if match:
                return match.group(1).lower()
        except Exception as e:
            _logger.debug(f"ARP resolve failed for {ip}: {e}")
        return None

    async def _resolve_mac_windows(self, ip: str) -> str | None:
        try:
            proc = await asyncio.create_subprocess_exec(
                "arp",
                "-a",
                ip,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=5.0)
            output = stdout.decode("utf-8", errors="replace")
            match = re.search(
                r"([0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2})",
                output,
            )
            if match:
                return match.group(1).replace("-", ":").lower()
        except Exception as e:
            _logger.debug(f"Windows ARP resolve failed for {ip}: {e}")
        return None

    async def _detect_local_interface_info(
        self, interface: str
    ) -> tuple[str | None, str | None]:
        try:
            from . import netifaces_compat

            addrs = netifaces_compat.ifaddresses(interface)
            ip_addr = None
            mac_addr = None

            if netifaces_compat.AF_INET in addrs:
                ip_addr = addrs[netifaces_compat.AF_INET][0].get("addr")
            if netifaces_compat.AF_LINK in addrs:
                mac_addr = addrs[netifaces_compat.AF_LINK][0].get("addr")
                if mac_addr:
                    mac_addr = mac_addr.lower()

            return ip_addr, mac_addr
        except Exception as e:
            _logger.debug(f"Interface info detection failed for {interface}: {e}")
            return None, None

    async def _detect_lan_bridge_interface(self) -> str | None:
        if platform.system() == "Windows":
            return self._get_config_lan_interface()

        try:
            _, stdout, _ = await execute_validated_network_command(
                ["ip", "link", "show", "type", "bridge"], ignore_errors=True
            )
            for line in stdout.strip().splitlines():
                match = re.match(r"\d+:\s+(\S+?):", line)
                if match:
                    bridge_name = match.group(1)
                    if bridge_name != "lo":
                        _logger.debug(f"Detected LAN bridge: {bridge_name}")
                        return bridge_name
        except Exception as e:
            _logger.debug(f"Bridge detection failed: {e}")

        return self._get_config_lan_interface()

    @staticmethod
    def _get_config_lan_interface() -> str | None:
        try:
            from ..core.config import get_config

            iface = get_config().network.ROUTER_INTERFACE
            return iface or None
        except Exception:
            return None

    async def _try_netifaces_fallback(self) -> GatewayInfo | None:
        try:
            from . import netifaces_compat

            result = netifaces_compat.default_gateway(netifaces_compat.AF_INET)
            if not result:
                return None

            gw_ip, wan_iface = result
            gw_mac = await self._resolve_mac_for_ip(gw_ip)
            wan_ip, _ = await self._detect_local_interface_info(wan_iface)
            lan_iface = await self._detect_lan_bridge_interface()
            lan_ip, lan_mac = (
                await self._detect_local_interface_info(lan_iface)
                if lan_iface
                else (None, None)
            )

            info = GatewayInfo(
                gateway_ip=gw_ip,
                gateway_mac=gw_mac,
                wan_interface=wan_iface,
                gadnet_wan_ip=wan_ip,
                gadnet_lan_ip=lan_ip,
                gadnet_lan_mac=lan_mac,
                detected_at=datetime.now(UTC),
                detection_method="netifaces",
            )
            self._last_info = info
            await self._cache_info(info)
            _logger.info(
                f"Gateway detected (netifaces fallback): {gw_ip} via {wan_iface}"
            )
            return info
        except Exception as e:
            _logger.warning(f"Netifaces fallback failed: {e}")
            return None

    async def _cache_info(self, info: GatewayInfo) -> None:
        try:
            data = info.model_dump(mode="json")
            data["detected_at"] = info.detected_at.isoformat()
            await db.set(_REDIS_KEY, data, expire=_CACHE_TTL)
        except Exception as e:
            _logger.debug(f"Failed to cache gateway info: {e}")


_SWITCH_WINDOW_SECONDS = 600


def _recent_uplink_switch(within_seconds: int = _SWITCH_WINDOW_SECONDS) -> bool:
    try:
        from .ports.failover import recent_switch

        if recent_switch(within_seconds):
            return True
    except Exception:  # noqa: BLE001
        pass
    try:
        from .ports.wan_switch import result_path

        marker = result_path().with_name("wan-switch.applied")
        text = marker.read_text(encoding="utf-8")
    except Exception:  # noqa: BLE001
        return False
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep and key.strip() == "SWITCHED_AT":
            try:
                at = int(value.strip())
            except ValueError:
                return False
            return at > 0 and time.time() - at <= within_seconds
    return False


gateway_detector = GatewayDetector()


async def get_gadnet_mac() -> str:
    info = await gateway_detector.get_cached_gateway()
    if info and info.gadnet_lan_mac:
        return info.gadnet_lan_mac
    return "00:00:00:00:00:01"
