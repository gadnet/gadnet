#!/usr/bin/env python3

import asyncio
import os
import re
import time
from datetime import UTC, datetime, timedelta
from typing import Any

import aiofiles
import psutil
from pydantic import BaseModel

from api.infrastructure.validation.validators.unified import validate_ip_address
from api.network import (
    netifaces_compat as netifaces,
)

from ..cache.advanced_cache import CacheLevel, advanced_cache, cached
from ..core.config import get_config
from ..core.database import db
from ..core.exceptions import NetworkError
from ..infrastructure.logging.logger_factory import get_module_logger
from ..infrastructure.system import execute_validated_network_command
from ..monitoring.metrics import time_subprocess
from ..version import BACKEND_VERSION

_audit_silent_logger = get_module_logger(__name__)


def _collect_disk_usage() -> dict[str, dict[str, float]]:
    usage_map: dict[str, dict[str, float]] = {}
    seen_devices: set[str] = set()
    for partition in psutil.disk_partitions():
        device = getattr(partition, "device", "")
        if device and device in seen_devices:
            continue
        seen_devices.add(device)
        try:
            usage = psutil.disk_usage(partition.mountpoint)
            usage_map[partition.mountpoint] = {
                "total": usage.total,
                "used": usage.used,
                "free": usage.free,
                "percent": (usage.used / usage.total) * 100,
            }
        except PermissionError:
            continue
    return usage_map


class NetworkInterface(BaseModel):

    name: str
    type: str
    ip_addresses: list[str]
    mac_address: str
    speed: str | None = None
    status: str
    rx_bytes: int = 0
    tx_bytes: int = 0
    rx_packets: int = 0
    tx_packets: int = 0
    errors: int = 0
    drops: int = 0


class SystemStats(BaseModel):

    uptime: str
    uptime_seconds: int
    cpu_usage: float
    cpu_count: int
    memory_total: int
    memory_used: int
    memory_available: int
    memory_percent: float
    disk_usage: dict[str, Any]
    load_average: list[float]
    temperature: float | None = None


class NetworkStats(BaseModel):

    interfaces: list[NetworkInterface]
    routing_table: list[dict[str, str]]
    active_connections: int
    total_bandwidth_in: int
    total_bandwidth_out: int
    dhcp_leases: int
    firewall_rules: int


class RouterStatus(BaseModel):

    hostname: str
    uptime: str
    version: str
    status: str
    system_stats: SystemStats
    network_stats: NetworkStats
    last_updated: datetime


class NetworkMonitor:

    def __init__(self):
        try:
            self.monitoring_interval = get_config().network.MONITORING_INTERVAL
        except Exception:
            self.monitoring_interval = 60
            get_module_logger(__name__).warning(
                "Using default monitoring interval: 60 seconds"
            )

        try:
            self.router_ip = get_config().network.ROUTER_IP
        except Exception:
            self.router_ip = "192.168.1.1"
            get_module_logger(__name__).warning("Using default router IP: 192.168.1.1")

        try:
            self.router_interface = get_config().network.ROUTER_INTERFACE
        except Exception:
            self.router_interface = "eth0"
            get_module_logger(__name__).warning("Using default router interface: eth0")

        self._monitoring_task = None
        self._last_stats = {}
        self.last_router_status: RouterStatus | None = None
        self.last_router_status_at: float | None = None

        self._fw_rule_count_cache: tuple[float, int] | None = None
        self._fw_rule_count_ttl = 5.0

    def _gateway_refresh_interval(self) -> float:
        try:
            return float(get_config().network.GATEWAY_REFRESH_INTERVAL_SECONDS)
        except Exception:
            return 300.0

    async def start_monitoring(self):
        if self._monitoring_task:
            get_module_logger(__name__).info("Network monitoring already running")
            return

        get_module_logger(__name__).info("Starting network monitoring")
        self._monitoring_task = asyncio.create_task(self._monitoring_loop())

    async def stop_monitoring(self):
        if self._monitoring_task:
            self._monitoring_task.cancel()
            try:
                await self._monitoring_task
            except asyncio.CancelledError:
                get_module_logger(__name__).info(
                    "Network monitoring task cancelled gracefully"
                )
            except Exception as e:
                get_module_logger(__name__).error(
                    f"Error during network monitoring shutdown: {e}"
                )
            self._monitoring_task = None
            get_module_logger(__name__).info("Network monitoring stopped")

    async def _monitoring_loop(self):
        last_gateway_refresh = 0.0
        try:
            while True:
                try:
                    try:
                        from .gateway_detector import gateway_detector

                        now = time.monotonic()
                        if (
                            now - last_gateway_refresh
                            >= self._gateway_refresh_interval()
                        ):
                            last_gateway_refresh = now
                            await gateway_detector.refresh_if_changed()
                        else:
                            await gateway_detector.get_cached_gateway()
                    except Exception as gw_err:
                        get_module_logger(__name__).debug(
                            f"Gateway refresh in monitor loop: {gw_err}"
                        )

                    router_status = await self.get_router_status()
                    self.last_router_status = router_status
                    self.last_router_status_at = time.monotonic()

                    await db.set(
                        "router_status:current",
                        router_status.model_dump(),
                        expire=self.monitoring_interval * 2,
                    )

                    await advanced_cache.set(
                        "network:router_status:current",
                        router_status.model_dump(),
                        ttl=self.monitoring_interval * 2,
                        cache_level=CacheLevel.REDIS,
                        tags=["network", "router_status", "monitoring"],
                    )

                    timestamp = int(datetime.now(UTC).timestamp())
                    await db.set(
                        f"router_history:{timestamp}",
                        router_status.model_dump(),
                        expire=get_config().monitoring.ROUTER_HISTORY_RETENTION_DAYS
                        * 86400,
                    )

                    await self._check_alerts(router_status)

                except Exception as e:
                    get_module_logger(__name__).error(f"Error in monitoring loop: {e}")

                await asyncio.sleep(self.monitoring_interval)

        except asyncio.CancelledError:
            get_module_logger(__name__).info("Monitoring loop cancelled")
            raise

    @cached(ttl=30, cache_level=CacheLevel.MEMORY, tags=["network", "router_status"])
    async def get_router_status(self) -> RouterStatus:
        try:
            system_stats = await self._get_system_stats()

            network_stats = await self._get_network_stats()

            status = self._determine_system_status(system_stats, network_stats)

            import socket

            hostname = (
                os.uname().nodename if hasattr(os, "uname") else socket.gethostname()
            )

            router_status = RouterStatus(
                hostname=hostname,
                uptime=system_stats.uptime,
                version=f"gadnet.pl v{BACKEND_VERSION}",
                status=status,
                system_stats=system_stats,
                network_stats=network_stats,
                last_updated=datetime.now(UTC),
            )

            return router_status

        except Exception as e:
            get_module_logger(__name__).error(f"Error getting router status: {e}")
            raise NetworkError(f"Failed to get router status: {e!s}")

    async def _get_system_stats(self) -> SystemStats:
        try:
            uptime_seconds = int(psutil.boot_time())
            current_time = int(datetime.now(UTC).timestamp())
            uptime_delta = current_time - uptime_seconds
            uptime_str = str(timedelta(seconds=uptime_delta))

            loop = asyncio.get_running_loop()
            cpu_usage = await loop.run_in_executor(
                None, lambda: psutil.cpu_percent(interval=0.5)
            )
            cpu_count = psutil.cpu_count()

            memory = psutil.virtual_memory()

            disk_usage = await loop.run_in_executor(None, _collect_disk_usage)

            load_avg = os.getloadavg() if hasattr(os, "getloadavg") else [0.0, 0.0, 0.0]

            temperature = await self._get_system_temperature()

            return SystemStats(
                uptime=uptime_str,
                uptime_seconds=uptime_delta,
                cpu_usage=cpu_usage,
                cpu_count=cpu_count,
                memory_total=memory.total,
                memory_used=memory.used,
                memory_available=memory.available,
                memory_percent=memory.percent,
                disk_usage=disk_usage,
                load_average=list(load_avg),
                temperature=temperature,
            )

        except Exception as e:
            get_module_logger(__name__).error(f"Error getting system stats: {e}")
            raise

    async def _get_network_stats(self) -> NetworkStats:
        try:
            interfaces = await self._get_network_interfaces()

            routing_table = await self._get_routing_table()

            active_connections = len(psutil.net_connections())

            total_rx, total_tx = 0, 0
            for interface in interfaces:
                total_rx += interface.rx_bytes
                total_tx += interface.tx_bytes

            dhcp_leases = await self._get_dhcp_lease_count()

            firewall_rules = await self._get_firewall_rule_count()

            return NetworkStats(
                interfaces=interfaces,
                routing_table=routing_table,
                active_connections=active_connections,
                total_bandwidth_in=total_rx,
                total_bandwidth_out=total_tx,
                dhcp_leases=dhcp_leases,
                firewall_rules=firewall_rules,
            )

        except Exception as e:
            get_module_logger(__name__).error(f"Error getting network stats: {e}")
            raise

    @cached(ttl=60, cache_level=CacheLevel.REDIS, tags=["network", "interfaces"])
    async def _get_network_interfaces(self) -> list[NetworkInterface]:
        interfaces = []

        try:
            net_io = psutil.net_io_counters(pernic=True)

            for interface_name in netifaces.interfaces():
                try:
                    ip_addresses = []
                    mac_address = ""

                    try:
                        addrs = netifaces.ifaddresses(interface_name)
                        if netifaces.AF_INET in addrs:
                            for addr in addrs[netifaces.AF_INET]:
                                ip_addresses.append(addr["addr"])
                        if netifaces.AF_LINK in addrs:
                            mac_address = addrs[netifaces.AF_LINK][0].get("addr", "")
                    except (ValueError, OSError):
                        try:
                            mac_path = f"/sys/class/net/{interface_name}/address"
                            if os.path.exists(mac_path):
                                async with aiofiles.open(mac_path) as f:
                                    mac_address = (await f.read()).strip()
                        except OSError as _silent_err:
                            _audit_silent_logger.debug(
                                f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                            )

                    interface_type = self._get_interface_type(interface_name)

                    status = await self._get_interface_status(interface_name)

                    stats = net_io.get(interface_name)
                    if stats:
                        rx_bytes = stats.bytes_recv
                        tx_bytes = stats.bytes_sent
                        rx_packets = stats.packets_recv
                        tx_packets = stats.packets_sent
                        errors = stats.errin + stats.errout
                        drops = stats.dropin + stats.dropout
                    else:
                        rx_bytes = tx_bytes = rx_packets = tx_packets = errors = (
                            drops
                        ) = 0

                    interface = NetworkInterface(
                        name=interface_name,
                        type=interface_type,
                        ip_addresses=ip_addresses,
                        mac_address=mac_address,
                        status=status,
                        rx_bytes=rx_bytes,
                        tx_bytes=tx_bytes,
                        rx_packets=rx_packets,
                        tx_packets=tx_packets,
                        errors=errors,
                        drops=drops,
                    )

                    interfaces.append(interface)

                except Exception as e:
                    get_module_logger(__name__).warning(
                        f"Error processing interface {interface_name}: {e}"
                    )

        except Exception as e:
            get_module_logger(__name__).error(f"Error getting network interfaces: {e}")

        return interfaces

    def _get_interface_type(self, interface_name: str) -> str:
        name_lower = interface_name.lower()

        if name_lower.startswith("br-"):
            return "bridge"
        if name_lower.startswith("eth"):
            return "lan" if interface_name == self.router_interface else "wan"
        if name_lower.startswith("wlan"):
            return "wireless"
        if name_lower.startswith("lo"):
            return "loopback"
        if "vlan" in name_lower or "." in name_lower:
            return "vlan"
        return "unknown"

    async def _get_interface_status(self, interface_name: str) -> str:
        try:
            status_file = f"/sys/class/net/{interface_name}/operstate"
            if os.path.exists(status_file):
                async with aiofiles.open(status_file) as f:
                    status = (await f.read()).strip()
                    return "up" if status == "up" else "down"
        except Exception as e:
            get_module_logger(__name__).debug(f"Failed to get interface status: {e}")

        return "unknown"

    def validate_interface_name(self, interface_name: str) -> bool:
        try:
            if not interface_name or not isinstance(interface_name, str):
                get_module_logger(__name__).warning(
                    f"Invalid interface name type: {type(interface_name)}"
                )
                return False

            if (
                len(interface_name) > 16
            ):
                get_module_logger(__name__).warning(
                    f"Interface name too long: {interface_name}"
                )
                return False

            if not re.match(r"^[a-zA-Z0-9._-]+$", interface_name):
                get_module_logger(__name__).warning(
                    f"Invalid interface name format: {interface_name}"
                )
                return False

            dangerous_chars = [
                "|",
                ";",
                "&",
                "$",
                "`",
                "(",
                ")",
                "<",
                ">",
                "\n",
                "\r",
                "\t",
                " ",
            ]
            if any(char in interface_name for char in dangerous_chars):
                get_module_logger(__name__).warning(
                    f"Dangerous characters in interface name: {interface_name}"
                )
                return False

            if ".." in interface_name or "/" in interface_name:
                get_module_logger(__name__).warning(
                    f"Path traversal attempt in interface name: {interface_name}"
                )
                return False

            dangerous_patterns = [
                "rm ",
                "wget ",
                "curl ",
                "nc ",
                "sh ",
                "bash ",
                "python",
            ]
            if any(pattern in interface_name.lower() for pattern in dangerous_patterns):
                get_module_logger(__name__).warning(
                    f"Dangerous pattern in interface name: {interface_name}"
                )
                return False

            safe_path = f"/sys/class/net/{interface_name}"
            try:
                normalized_path = os.path.normpath(safe_path)
                if not normalized_path.startswith("/sys/class/net/"):
                    get_module_logger(__name__).warning(
                        f"Path traversal detected: {interface_name}"
                    )
                    return False

                if not os.path.exists(normalized_path):
                    get_module_logger(__name__).warning(
                        f"Interface does not exist: {interface_name}"
                    )
                    return False
            except (OSError, ValueError) as e:
                get_module_logger(__name__).warning(
                    f"Failed to check interface existence: {e}"
                )
                return False

            return True

        except Exception as e:
            get_module_logger(__name__).error(
                f"Interface validation error for {interface_name}: {e}"
            )
            return False

    async def _get_routing_table(self) -> list[dict[str, str]]:
        routing_table = []

        try:
            returncode, stdout, stderr = await execute_validated_network_command(
                ["ip", "route", "show"], ignore_errors=True
            )

            if returncode == 0:
                output = (
                    stdout.strip()
                )
                if not output:
                    get_module_logger(__name__).debug("No routing table entries found")
                    return routing_table

                lines = output.split("\n")
                for line_num, line in enumerate(lines):
                    if line.strip():
                        try:
                            parts = line.split()
                            if not parts:
                                continue

                            route_info = {
                                "destination": "",
                                "gateway": "",
                                "interface": "",
                                "metric": "",
                            }

                            destination = parts[0]
                            if self._validate_route_destination(destination):
                                route_info["destination"] = destination
                            else:
                                get_module_logger(__name__).warning(
                                    f"Invalid route destination: {destination}"
                                )
                                continue

                            for i, part in enumerate(parts):
                                if part == "via" and i + 1 < len(parts):
                                    gateway = parts[i + 1]
                                    if validate_ip_address(gateway, allow_private=True):
                                        route_info["gateway"] = gateway
                                elif part == "dev" and i + 1 < len(parts):
                                    interface = parts[i + 1]
                                    if self.validate_interface_name(interface):
                                        route_info["interface"] = interface
                                elif part == "metric" and i + 1 < len(parts):
                                    metric = parts[i + 1]
                                    if self._validate_metric(metric):
                                        route_info["metric"] = metric

                            routing_table.append(route_info)

                        except Exception as parse_error:
                            get_module_logger(__name__).warning(
                                f"Failed to parse routing table line {line_num}: {parse_error}"
                            )
                            continue
            else:
                get_module_logger(__name__).error(
                    f"Failed to get routing table: {stderr}"
                )

        except Exception as e:
            get_module_logger(__name__).error(f"Error getting routing table: {e}")

        return routing_table

    def _validate_route_destination(self, destination: str) -> bool:
        try:
            if destination == "default":
                return True

            if "/" in destination:
                import ipaddress

                ipaddress.IPv4Network(destination, strict=False)
                return True
            import ipaddress

            ipaddress.IPv4Address(destination)
            return True

        except (ValueError, ipaddress.AddressValueError):
            return False

    def _validate_metric(self, metric: str) -> bool:
        try:
            metric_val = int(metric)
            return 0 <= metric_val <= 4294967295
        except ValueError:
            return False

    async def _get_dhcp_lease_count(self) -> int:
        from .infrastructure.lease_lookup import lease_file_candidates, read_lease_file

        try:
            from ..core.config import get_config

            max_age = float(get_config().network.DHCP_LEASE_CACHE_SECONDS)
        except Exception:
            max_age = 15.0

        total = 0
        try:
            for path in lease_file_candidates():
                entries = await read_lease_file(path, max_age=max_age)
                if entries:
                    total += len(entries)
        except Exception as e:
            get_module_logger(__name__).error(f"Error getting DHCP lease count: {e}")
            return 0
        return total

    async def _get_firewall_rule_count(self) -> int:
        import time as _t

        if self._fw_rule_count_cache is not None:
            cached_at, cached_count = self._fw_rule_count_cache
            if _t.monotonic() - cached_at < self._fw_rule_count_ttl:
                return cached_count

        return await self._get_nft_rule_count()

    async def _get_nft_rule_count(self) -> int:
        import time as _t

        from ..monitoring import nft_state

        try:
            with time_subprocess(tool="nft"):
                view = await nft_state.read_table()
        except Exception as e:
            get_module_logger(__name__).error(f"Error getting firewall rule count: {e}")
            return 0
        count = nft_state.filter_rule_count(view)
        self._fw_rule_count_cache = (_t.monotonic(), count)
        return count

    async def _get_system_temperature(self) -> float | None:
        try:
            temp_files = [
                "/sys/class/thermal/thermal_zone0/temp",
                "/sys/class/hwmon/hwmon0/temp1_input",
            ]

            for temp_file in temp_files:
                if os.path.exists(temp_file):
                    async with aiofiles.open(temp_file) as f:
                        temp_str = (await f.read()).strip()
                        temp = (
                            float(temp_str) / 1000.0
                        )
                        return temp

        except Exception as e:
            get_module_logger(__name__).debug(f"Could not read temperature: {e}")

        return None

    def _determine_system_status(
        self, system_stats: SystemStats, network_stats: NetworkStats
    ) -> str:
        try:
            if system_stats.cpu_usage > 90:
                return "critical"
            if system_stats.memory_percent > 95:
                return "critical"
            if system_stats.temperature is not None:
                from ..monitoring.hardware_health import temperature_thresholds

                temp_warn, temp_crit = temperature_thresholds()
                if system_stats.temperature >= temp_crit:
                    return "critical"
                if system_stats.temperature >= temp_warn:
                    return "warning"

            if system_stats.cpu_usage > 80:
                return "warning"
            if system_stats.memory_percent > 85:
                return "warning"

            for _, usage in system_stats.disk_usage.items():
                if usage["percent"] > 95:
                    return "critical"
                if usage["percent"] > 85:
                    return "warning"

            for interface in network_stats.interfaces:
                if interface.errors > 100:
                    return "warning"

            return "healthy"

        except Exception as e:
            get_module_logger(__name__).error(f"Error determining system status: {e}")
            return "unknown"

    async def _check_alerts(self, router_status: RouterStatus):
        try:
            alerts = self._resource_alerts(router_status)
            from ..monitoring.hardware_health import hardware_alerts, read_throttled

            hw_alerts = hardware_alerts(
                router_status.system_stats.temperature, await read_throttled()
            )
            for hw in hw_alerts:
                alerts.append({**hw, "timestamp": datetime.now(UTC).isoformat()})

            if alerts:
                await db.set(
                    f"system_alerts:{int(datetime.now(UTC).timestamp())}",
                    {"alerts": alerts},
                    expire=86400,
                )

                for alert in alerts:
                    if alert["severity"] == "critical":
                        get_module_logger(__name__).error(
                            f"CRITICAL ALERT: {alert['message']}"
                        )
                    else:
                        get_module_logger(__name__).warning(
                            f"WARNING ALERT: {alert['message']}"
                        )

                await self._notify_monitor_alerts(alerts, hw_alerts)
        except Exception as e:
            get_module_logger(__name__).error(f"Error checking alerts: {e}")

    @staticmethod
    def _resource_alerts(router_status: RouterStatus) -> list[dict[str, Any]]:
        alerts: list[dict[str, Any]] = []
        stats = router_status.system_stats

        if router_status.status in ["critical", "warning"]:
            alerts.append(
                {
                    "type": "system_health",
                    "severity": router_status.status,
                    "message": f"System status: {router_status.status}",
                    "timestamp": datetime.now(UTC).isoformat(),
                }
            )

        if stats.cpu_usage > 80:
            alerts.append(
                {
                    "type": "high_cpu",
                    "severity": ("warning" if stats.cpu_usage < 90 else "critical"),
                    "message": f"High CPU usage: {stats.cpu_usage:.1f}%",
                    "timestamp": datetime.now(UTC).isoformat(),
                }
            )

        if stats.memory_percent > 85:
            alerts.append(
                {
                    "type": "high_memory",
                    "severity": (
                        "warning" if stats.memory_percent < 95 else "critical"
                    ),
                    "message": f"High memory usage: {stats.memory_percent:.1f}%",
                    "timestamp": datetime.now(UTC).isoformat(),
                }
            )

        for mount, usage in stats.disk_usage.items():
            percent = usage.get("percent", 0)
            if percent > 85:
                alerts.append(
                    {
                        "type": "high_disk",
                        "severity": "critical" if percent > 95 else "warning",
                        "message": (
                            f"Disk {mount} {percent:.0f}% full "
                            f"({usage.get('free', 0) / 2**20:.0f} MB free of "
                            f"{usage.get('total', 0) / 2**20:.0f} MB)"
                        ),
                        "timestamp": datetime.now(UTC).isoformat(),
                    }
                )
        return alerts

    @staticmethod
    async def _notify_monitor_alerts(
        alerts: list[dict[str, Any]], hw_alerts: list[dict[str, Any]]
    ) -> None:
        from ..infrastructure.notifications.dispatch import notify_admin_alert

        hw_types = {h["type"] for h in hw_alerts}
        if hw_alerts:
            hw_critical = any(h["severity"] == "critical" for h in hw_alerts)
            await notify_admin_alert(
                "hardware_health",
                event_key=",".join(sorted(hw_types))
                + (":critical" if hw_critical else ":warning"),
                title=(
                    "Router hardware at risk"
                    if hw_critical
                    else "Router running hot or slowed down"
                ),
                body="; ".join(h["message"] for h in hw_alerts)[:600],
                severity="high" if hw_critical else "medium",
                cooldown_seconds=21600,
                url="/admin/settings",
            )
        if hw_alerts:
            hw_types.add("system_health")
        alerts = [alert for alert in alerts if alert["type"] not in hw_types]
        if not alerts:
            return

        critical = any(a["severity"] == "critical" for a in alerts)
        kinds = ",".join(sorted({str(a["type"]) for a in alerts}))
        await notify_admin_alert(
            "disk_space",
            event_key=f"{kinds}:{'critical' if critical else 'warning'}",
            title=(
                "Router resources critical"
                if critical
                else "Router resources running low"
            ),
            body="; ".join(str(a["message"]) for a in alerts)[:600],
            severity="high" if critical else "medium",
            cooldown_seconds=21600,
            url="/admin",
        )

    @cached(ttl=300, cache_level=CacheLevel.REDIS, tags=["network", "history"])
    async def get_historical_stats(self, hours: int = 24) -> list[dict[str, Any]]:
        try:
            cutoff_time = datetime.now(UTC) - timedelta(hours=hours)
            cutoff_timestamp = int(cutoff_time.timestamp())

            history_keys = await db.keys("router_history:*")

            relevant_keys = [
                key
                for key in history_keys
                if int(key.split(":")[1]) >= cutoff_timestamp
            ]
            relevant_keys.sort()

            historical_data = []
            for key in relevant_keys:
                data = await db.get(key)
                if data:
                    historical_data.append(data)

            return historical_data

        except Exception as e:
            get_module_logger(__name__).error(f"Error getting historical stats: {e}")
            return []


_network_monitor_instance = None


def get_network_monitor():
    global _network_monitor_instance
    if _network_monitor_instance is None:
        try:
            _network_monitor_instance = NetworkMonitor()
            get_module_logger(__name__).info(
                "Network monitor instance created successfully"
            )
        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to create network monitor instance: {e}"
            )
            _network_monitor_instance = NetworkMonitor()
    return _network_monitor_instance


try:
    network_monitor = NetworkMonitor()
    get_module_logger(__name__).info("Network monitor global instance initialized")
except Exception as e:
    get_module_logger(__name__).warning(
        f"Failed to initialize network monitor global instance: {e}"
    )
    network_monitor = None
