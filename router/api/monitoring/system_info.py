import asyncio
import os
import platform
from datetime import UTC, datetime, timedelta
from typing import Any

from ..core.config import _get_system_value
from ..infrastructure.logging.logger_factory import get_module_logger
from ..version import BACKEND_VERSION

_audit_silent_logger = get_module_logger(__name__)


class SystemInfoCollector:

    def __init__(self):
        self._cache: dict[str, Any] = {}
        self._cache_timeout = 30

    async def get_system_info(self) -> dict[str, Any]:
        return {
            "versions": await self.get_versions(),
            "cpu": await self._get_cpu_info(),
            "memory": await self.get_memory_info(),
            "disk": await self._get_disk_info(),
            "uptime": await self._get_uptime_info(),
            "hostname": await self._get_hostname(),
            "cpu_temperature": await self._get_cpu_temperature(),
            "timestamp": datetime.now(UTC).isoformat(),
        }

    async def get_versions(self) -> dict[str, str]:
        try:
            app_version = BACKEND_VERSION

            alpine_version = _get_system_value("ALPINE_VERSION", "unknown")

            kernel_version = await self._get_kernel_version()

            return {
                "app_version": app_version,
                "alpine_version": alpine_version,
                "kernel_version": kernel_version,
            }
        except Exception as e:
            get_module_logger(__name__).error(f"Error getting versions: {e}")
            return {
                "app_version": "unknown",
                "alpine_version": "unknown",
                "kernel_version": "unknown",
            }

    async def _get_kernel_version(self) -> str:
        try:
            if os.path.exists("/proc/version"):
                with open("/proc/version") as f:
                    version_line = f.read().strip()
                    parts = version_line.split()
                    if len(parts) >= 3:
                        return parts[2]
            return platform.release()
        except Exception:
            return platform.release()

    async def _get_cpu_info(self) -> dict[str, Any]:
        try:
            import asyncio

            import psutil

            loop = asyncio.get_running_loop()
            cpu_percent = await loop.run_in_executor(
                None, lambda: psutil.cpu_percent(interval=0.5)
            )
            cpu_count = psutil.cpu_count(logical=True) or 1

            cpu_model = await self._get_cpu_model()

            return {
                "usage_percent": round(cpu_percent, 1),
                "cores": cpu_count,
                "model": cpu_model,
            }
        except ImportError:
            get_module_logger(__name__).debug(
                "psutil not available, using fallback CPU measurement"
            )
            return await self._get_cpu_info_fallback()
        except Exception as e:
            get_module_logger(__name__).error(f"Error getting CPU info: {e}")
            return {"usage_percent": 0.0, "cores": 1, "model": "unknown"}

    async def _get_cpu_model(self) -> str:
        try:
            if os.path.exists("/proc/cpuinfo"):
                with open("/proc/cpuinfo") as f:
                    for line in f:
                        if line.startswith("model name") or line.startswith("Model"):
                            return line.split(":")[1].strip()
            return platform.processor() or "unknown"
        except Exception:
            return platform.processor() or "unknown"

    async def _get_cpu_info_fallback(self) -> dict[str, Any]:
        try:
            with open("/proc/stat") as f:
                line = f.readline()
                cpu_times = [int(x) for x in line.split()[1:]]
                idle_time = cpu_times[3]
                total_time = sum(cpu_times)
                cpu_usage = 100.0 * (total_time - idle_time) / total_time

            cpu_count = os.cpu_count() or 1
            cpu_model = await self._get_cpu_model()

            return {
                "usage_percent": round(min(100.0, max(0.0, cpu_usage)), 1),
                "cores": cpu_count,
                "model": cpu_model,
            }
        except Exception as e:
            get_module_logger(__name__).warning(f"Fallback CPU measurement failed: {e}")
            return {"usage_percent": 0.0, "cores": 1, "model": "unknown"}

    async def get_memory_info(self) -> dict[str, Any]:
        try:
            import psutil

            mem = await asyncio.to_thread(psutil.virtual_memory)
            return {
                "usage_percent": round(mem.percent, 1),
                "total_gb": round(mem.total / (1024**3), 2),
                "used_gb": round(mem.used / (1024**3), 2),
                "free_gb": round(mem.available / (1024**3), 2),
            }
        except ImportError:
            get_module_logger(__name__).debug(
                "psutil not available, using fallback memory measurement"
            )
            return await self._get_memory_info_fallback()
        except Exception as e:
            get_module_logger(__name__).error(f"Error getting memory info: {e}")
            return {
                "usage_percent": 0.0,
                "total_gb": 0.0,
                "used_gb": 0.0,
                "free_gb": 0.0,
            }

    async def _get_memory_info_fallback(self) -> dict[str, Any]:
        try:
            with open("/proc/meminfo") as f:
                meminfo: dict[str, int] = {}
                for line in f:
                    parts = line.split(":")
                    if len(parts) == 2:
                        key = parts[0].strip()
                        value_str = parts[1].strip().split()[0]
                        meminfo[key] = int(value_str)

            total_kb = meminfo.get("MemTotal", 0)
            free_kb = meminfo.get("MemAvailable", meminfo.get("MemFree", 0))
            used_kb = total_kb - free_kb

            if total_kb > 0:
                return {
                    "usage_percent": round((used_kb / total_kb) * 100, 1),
                    "total_gb": round(total_kb / (1024**2), 2),
                    "used_gb": round(used_kb / (1024**2), 2),
                    "free_gb": round(free_kb / (1024**2), 2),
                }
            return {
                "usage_percent": 0.0,
                "total_gb": 0.0,
                "used_gb": 0.0,
                "free_gb": 0.0,
            }
        except Exception as e:
            get_module_logger(__name__).warning(
                f"Fallback memory measurement failed: {e}"
            )
            return {
                "usage_percent": 0.0,
                "total_gb": 0.0,
                "used_gb": 0.0,
                "free_gb": 0.0,
            }

    async def _get_disk_info(self) -> dict[str, Any]:
        try:
            import psutil

            disk = psutil.disk_usage("/")
            return {
                "usage_percent": round((disk.used / disk.total) * 100, 1),
                "total_gb": round(disk.total / (1024**3), 2),
                "used_gb": round(disk.used / (1024**3), 2),
                "free_gb": round(disk.free / (1024**3), 2),
            }
        except ImportError:
            get_module_logger(__name__).debug(
                "psutil not available, using fallback disk measurement"
            )
            return await self._get_disk_info_fallback()
        except Exception as e:
            get_module_logger(__name__).error(f"Error getting disk info: {e}")
            return {
                "usage_percent": 0.0,
                "total_gb": 0.0,
                "used_gb": 0.0,
                "free_gb": 0.0,
            }

    async def _get_disk_info_fallback(self) -> dict[str, Any]:
        try:
            import sys

            if sys.platform == "win32":
                get_module_logger(__name__).debug("os.statvfs not available on Windows")
                return {
                    "usage_percent": 0.0,
                    "total_gb": 0.0,
                    "used_gb": 0.0,
                    "free_gb": 0.0,
                }

            statvfs = os.statvfs("/")
            total = statvfs.f_frsize * statvfs.f_blocks
            free = statvfs.f_frsize * statvfs.f_bavail
            used = total - free

            if total > 0:
                return {
                    "usage_percent": round((used / total) * 100, 1),
                    "total_gb": round(total / (1024**3), 2),
                    "used_gb": round(used / (1024**3), 2),
                    "free_gb": round(free / (1024**3), 2),
                }
            return {
                "usage_percent": 0.0,
                "total_gb": 0.0,
                "used_gb": 0.0,
                "free_gb": 0.0,
            }
        except Exception as e:
            get_module_logger(__name__).warning(
                f"Fallback disk measurement failed: {e}"
            )
            return {
                "usage_percent": 0.0,
                "total_gb": 0.0,
                "used_gb": 0.0,
                "free_gb": 0.0,
            }

    async def _get_uptime_info(self) -> dict[str, Any]:
        try:
            import psutil

            boot_time = datetime.fromtimestamp(psutil.boot_time(), UTC)
            uptime_seconds = (datetime.now(UTC) - boot_time).total_seconds()

            uptime_str = self._format_uptime(int(uptime_seconds))

            return {
                "uptime_seconds": int(uptime_seconds),
                "uptime_formatted": uptime_str,
                "boot_time": boot_time.isoformat(),
            }
        except ImportError:
            get_module_logger(__name__).debug(
                "psutil not available, using fallback uptime measurement"
            )
            return await self._get_uptime_info_fallback()
        except Exception as e:
            get_module_logger(__name__).error(f"Error getting uptime info: {e}")
            return {
                "uptime_seconds": 0,
                "uptime_formatted": "unknown",
                "boot_time": None,
            }

    async def _get_uptime_info_fallback(self) -> dict[str, Any]:
        try:
            if os.path.exists("/proc/uptime"):
                with open("/proc/uptime") as f:
                    uptime_seconds = float(f.read().split()[0])

                uptime_str = self._format_uptime(int(uptime_seconds))
                boot_time = datetime.now(UTC) - timedelta(seconds=uptime_seconds)

                return {
                    "uptime_seconds": int(uptime_seconds),
                    "uptime_formatted": uptime_str,
                    "boot_time": boot_time.isoformat(),
                }
            return {
                "uptime_seconds": 0,
                "uptime_formatted": "unknown",
                "boot_time": None,
            }
        except Exception as e:
            get_module_logger(__name__).warning(
                f"Fallback uptime measurement failed: {e}"
            )
            return {
                "uptime_seconds": 0,
                "uptime_formatted": "unknown",
                "boot_time": None,
            }

    def _format_uptime(self, uptime_seconds: int) -> str:
        uptime_delta = timedelta(seconds=uptime_seconds)
        days = uptime_delta.days
        hours, remainder = divmod(uptime_delta.seconds, 3600)
        minutes, _ = divmod(remainder, 60)

        if days > 0:
            return f"{days}d {hours}h {minutes}m"
        if hours > 0:
            return f"{hours}h {minutes}m"
        return f"{minutes}m"

    async def _get_hostname(self) -> str:
        try:
            if os.path.exists("/etc/hostname"):
                with open("/etc/hostname") as f:
                    hostname = f.read().strip()
                    if hostname:
                        return hostname
            return platform.node() or "unknown"
        except Exception:
            return platform.node() or "unknown"

    async def _get_cpu_temperature(self) -> dict[str, Any]:
        try:
            import psutil

            if hasattr(psutil, "sensors_temperatures"):
                temps = psutil.sensors_temperatures()
                if temps:
                    for name in [
                        "coretemp",
                        "cpu_thermal",
                        "cpu-thermal",
                        "k10temp",
                        "acpitz",
                    ]:
                        if temps.get(name):
                            current_temp = temps[name][0].current
                            return {
                                "available": True,
                                "celsius": round(current_temp, 1),
                                "source": name,
                            }
        except (ImportError, AttributeError) as _silent_err:
            _audit_silent_logger.debug(
                f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
            )
        except Exception as e:
            get_module_logger(__name__).debug(f"psutil temperature reading failed: {e}")

        return await self._get_cpu_temperature_fallback()

    async def _get_cpu_temperature_fallback(self) -> dict[str, Any]:
        try:
            thermal_zones = [
                "/sys/class/thermal/thermal_zone0/temp",
                "/sys/class/thermal/thermal_zone1/temp",
                "/sys/devices/virtual/thermal/thermal_zone0/temp",
                "/sys/class/hwmon/hwmon0/temp1_input",
            ]

            for zone_path in thermal_zones:
                if os.path.exists(zone_path):
                    with open(zone_path) as f:
                        temp_millidegrees = int(f.read().strip())
                        temp_celsius = temp_millidegrees / 1000.0
                        return {
                            "available": True,
                            "celsius": round(temp_celsius, 1),
                            "source": zone_path,
                        }

            return {"available": False, "celsius": None, "source": None}
        except Exception as e:
            get_module_logger(__name__).debug(f"CPU temperature not available: {e}")
            return {"available": False, "celsius": None, "source": None}


system_info_collector = SystemInfoCollector()
