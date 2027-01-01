#!/usr/bin/env python3

import asyncio
import os
from datetime import UTC, datetime
from enum import Enum
from typing import Any, Optional

from ...core.config import get_config
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.system.privileged import priv_command_argv
from ...infrastructure.system.subprocess_manager import run_command_with_timeout
from ...infrastructure.system.system_events import get_event_bus

logger = get_module_logger(__name__)

config = get_config()


class WiFiState(Enum):

    IDLE = "idle"
    SETUP_AP_STARTING = "setup_ap_starting"
    SETUP_AP_RUNNING = "setup_ap_running"
    SETUP_AP_STOPPING = "setup_ap_stopping"
    PRODUCTION_AP_STARTING = "production_ap_starting"
    PRODUCTION_AP_RUNNING = "production_ap_running"
    PRODUCTION_AP_STOPPING = "production_ap_stopping"
    TRANSITIONING = "transitioning"
    ERROR = "error"


class WiFiStateManager:

    _instance: Optional["WiFiStateManager"] = None
    _lock = asyncio.Lock()

    def __init__(self):
        if WiFiStateManager._instance is not None:
            raise RuntimeError("Use get_instance() to get WiFiStateManager")

        self._state = WiFiState.IDLE
        self._interface = "wlan0"
        self._state_lock = asyncio.Lock()
        self._event_bus = get_event_bus()
        self._transition_task: asyncio.Task | None = None
        self._current_ap_info: dict[str, Any] = {}

        from ...core.config import _get_system_value

        self._interface = _get_system_value("WLAN_INTERFACE", "wlan0")

        logger.info(f"WiFiStateManager initialized for interface: {self._interface}")

    @classmethod
    async def get_instance(cls) -> "WiFiStateManager":
        if cls._instance is None:
            async with cls._lock:
                if cls._instance is None:
                    cls._instance = cls()
                    await cls._instance._initialize()
        return cls._instance

    async def _initialize(self):
        if await self._interface_exists():
            logger.info(f"WiFi interface {self._interface} found")
            await self._detect_current_state()
        else:
            logger.warning(
                f"WiFi interface {self._interface} not found, will wait for it"
            )
            self._state = WiFiState.IDLE

    async def _interface_exists(self) -> bool:
        return os.path.exists(f"/sys/class/net/{self._interface}")

    async def _detect_current_state(self):
        try:
            returncode, stdout, stderr = await run_command_with_timeout(
                ["pgrep", "-x", "hostapd"], timeout=5.0
            )

            if returncode == 0:
                ps_returncode, ps_stdout, _ = await run_command_with_timeout(
                    ["ps", "aux"], timeout=5.0
                )

                ps_output = ps_stdout.decode(errors="replace")
                if "hostapd-setup.conf" in ps_output:
                    self._state = WiFiState.SETUP_AP_RUNNING
                    logger.info("Detected Setup AP running")
                elif "hostapd.conf" in ps_output:
                    self._state = WiFiState.PRODUCTION_AP_RUNNING
                    logger.info("Detected Production AP running")
                else:
                    self._state = WiFiState.IDLE
            else:
                self._state = WiFiState.IDLE
                logger.info("No AP currently running")

        except Exception as e:
            logger.error(f"Error detecting WiFi state: {e}")
            self._state = WiFiState.ERROR

    async def get_state(self) -> WiFiState:
        return self._state

    async def request_interface_for_setup_ap(self) -> bool:
        async with self._state_lock:
            logger.info(f"Request for Setup AP, current state: {self._state}")

            if self._state in (WiFiState.SETUP_AP_STARTING, WiFiState.SETUP_AP_RUNNING):
                logger.info("Already in Setup AP state")
                return True

            if self._state == WiFiState.TRANSITIONING:
                logger.warning("Already transitioning, please wait")
                return False

            previous_state = self._state
            self._state = WiFiState.TRANSITIONING
            await self._event_bus.emit(
                "wifi.state.transitioning",
                {"from": previous_state.value, "to": "setup_ap"},
            )

            try:
                if previous_state == WiFiState.PRODUCTION_AP_RUNNING:
                    await self._stop_production_ap_internal()

                if not await self._ensure_interface_ready():
                    raise Exception("Failed to prepare WiFi interface")

                self._state = WiFiState.SETUP_AP_STARTING
                await self._event_bus.emit(
                    "wifi.state.setup_ap_starting", {"interface": self._interface}
                )

                logger.info("WiFi interface ready for Setup AP")
                return True

            except Exception as e:
                logger.error(f"Failed to prepare interface for Setup AP: {e}")
                self._state = WiFiState.ERROR
                await self._event_bus.emit("wifi.state.error", {"error": str(e)})
                return False

    async def request_interface_for_production_ap(self) -> bool:
        async with self._state_lock:
            logger.info(f"Request for Production AP, current state: {self._state}")

            if self._state in (
                WiFiState.PRODUCTION_AP_STARTING,
                WiFiState.PRODUCTION_AP_RUNNING,
            ):
                logger.info("Already in Production AP state")
                return True

            if self._state == WiFiState.TRANSITIONING:
                logger.warning("Already transitioning, please wait")
                return False

            previous_state = self._state
            self._state = WiFiState.TRANSITIONING
            await self._event_bus.emit(
                "wifi.state.transitioning",
                {"from": previous_state.value, "to": "production_ap"},
            )

            try:
                if previous_state == WiFiState.SETUP_AP_RUNNING:
                    from .setup_ap import setup_ap_manager

                    if not await setup_ap_manager.is_admin_configured():
                        logger.warning(
                            "Cannot release WiFi for production AP "
                            "-- admin not configured"
                        )
                        self._state = previous_state
                        return False
                    try:
                        await setup_ap_manager.stop_setup_ap(
                            reason="production_wifi_starting",
                            skip_state_notify=True,
                        )
                    except Exception as e:
                        logger.warning(
                            f"Full setup AP stop failed, using internal fallback: {e}"
                        )
                        await self._stop_setup_ap_internal()
                    self._state = WiFiState.IDLE
                    self._current_ap_info = {}
                    await self._event_bus.emit("wifi.setup_ap.stopped", {})

                if not await self._ensure_interface_ready():
                    raise Exception("Failed to prepare WiFi interface")

                self._state = WiFiState.PRODUCTION_AP_STARTING
                await self._event_bus.emit(
                    "wifi.state.production_ap_starting", {"interface": self._interface}
                )

                logger.info("WiFi interface ready for Production AP")
                return True

            except Exception as e:
                logger.error(f"Failed to prepare interface for Production AP: {e}")
                self._state = WiFiState.ERROR
                await self._event_bus.emit("wifi.state.error", {"error": str(e)})
                return False

    async def notify_ap_started(self, ap_type: str, info: dict[str, Any] | None = None):
        async with self._state_lock:
            if ap_type == "setup":
                self._state = WiFiState.SETUP_AP_RUNNING
                await self._event_bus.emit("wifi.setup_ap.started", info or {})
            elif ap_type == "production":
                self._state = WiFiState.PRODUCTION_AP_RUNNING
                await self._event_bus.emit("wifi.production_ap.started", info or {})

            self._current_ap_info = info or {}
            logger.info(f"{ap_type.capitalize()} AP started successfully")

    async def notify_ap_stopped(self, ap_type: str):
        async with self._state_lock:
            self._state = WiFiState.IDLE
            self._current_ap_info = {}

            if ap_type == "setup":
                await self._event_bus.emit("wifi.setup_ap.stopped", {})
            elif ap_type == "production":
                await self._event_bus.emit("wifi.production_ap.stopped", {})

            logger.info(f"{ap_type.capitalize()} AP stopped")

    async def _ensure_interface_ready(self) -> bool:
        try:
            if not await self._interface_exists():
                logger.info(f"Interface {self._interface} not found, loading driver")

                returncode, _, stderr = await run_command_with_timeout(
                    ["doas", "/sbin/modprobe", "brcmfmac"], timeout=5.0
                )
                if returncode != 0:
                    logger.warning(
                        f"Failed to load brcmfmac driver: {stderr.decode(errors='replace')}"
                    )

                await run_command_with_timeout(
                    ["doas", "/sbin/udevadm", "trigger", "--subsystem-match=net"],
                    timeout=5.0,
                )
                await run_command_with_timeout(
                    ["doas", "/sbin/udevadm", "settle", "--timeout=5"],
                    timeout=10.0,
                )

                for i in range(100):
                    if await self._interface_exists():
                        logger.info(
                            f"Interface {self._interface} appeared after {i * 100}ms"
                        )
                        break
                    await asyncio.sleep(0.1)

                if not await self._interface_exists():
                    logger.error(
                        f"Interface {self._interface} still not found after driver load"
                    )
                    return False

            returncode, stdout, _ = await run_command_with_timeout(
                ["doas", "/usr/sbin/rfkill", "list", "wifi"], timeout=5.0
            )
            if "blocked" in stdout.decode(errors="replace").lower():
                logger.info("WiFi is rfkill blocked, unblocking")
                await run_command_with_timeout(
                    ["doas", "/usr/sbin/rfkill", "unblock", "wifi"], timeout=5.0
                )

            returncode, stdout, _ = await run_command_with_timeout(
                priv_command_argv("ip", "link", "show", self._interface), timeout=5.0
            )

            stdout_str = stdout.decode(errors="replace")
            if "state DOWN" in stdout_str or "state UNKNOWN" in stdout_str:
                logger.info(f"Bringing {self._interface} up")
                await run_command_with_timeout(
                    priv_command_argv("ip", "link", "set", self._interface, "up"),
                    timeout=5.0,
                )

                await asyncio.sleep(0.1)

            await self._event_bus.emit(
                "wifi.interface.ready", {"interface": self._interface}
            )

            return True

        except Exception as e:
            logger.error(f"Error ensuring interface ready: {e}")
            return False

    async def _stop_setup_ap_internal(self):
        try:
            logger.info("Stopping Setup AP")

            await run_command_with_timeout(
                ["doas", "/usr/bin/pkill", "-f", "hostapd-setup.conf"], timeout=5.0
            )

            await run_command_with_timeout(
                ["doas", "/usr/bin/pkill", "-f", "/etc/gadnet/dnsmasq-setup.conf"],
                timeout=5.0,
            )

            await run_command_with_timeout(
                priv_command_argv("ip", "addr", "flush", "dev", self._interface),
                timeout=5.0,
            )

            logger.info("Setup AP stopped")

        except (TimeoutError, OSError) as e:
            logger.error(f"Error stopping Setup AP: {e}")

    async def _stop_production_ap_internal(self):
        try:
            logger.info("Stopping Production AP")

            returncode, _, stderr = await run_command_with_timeout(
                ["doas", "/sbin/rc-service", "hostapd", "stop"], timeout=10.0
            )

            if returncode != 0:
                logger.warning(
                    f"Failed to stop hostapd service: {stderr.decode(errors='replace')}"
                )
                await run_command_with_timeout(
                    ["doas", "/usr/bin/pkill", "-f", "hostapd"], timeout=5.0
                )

            logger.info("Production AP stopped")

        except (TimeoutError, OSError) as e:
            logger.error(f"Error stopping Production AP: {e}")

    async def get_status(self) -> dict[str, Any]:
        return {
            "state": self._state.value,
            "interface": self._interface,
            "ap_info": self._current_ap_info,
            "timestamp": datetime.now(UTC).isoformat(),
        }


_wifi_manager: WiFiStateManager | None = None


async def get_wifi_manager() -> WiFiStateManager:
    global _wifi_manager
    if _wifi_manager is None:
        _wifi_manager = await WiFiStateManager.get_instance()
    return _wifi_manager
