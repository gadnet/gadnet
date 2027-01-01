#!/usr/bin/env python3

import asyncio
import re
import shutil
from datetime import UTC, datetime
from pathlib import Path

from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.system.privileged_tail import syslog_follow_command


def _kernel_log_path() -> str:
    from ...core.config import _get_system_value

    return str(_get_system_value("KERNEL_LOG_PATH", "/var/log/messages"))


_audit_silent_logger = get_module_logger(__name__)


def _get_wifi_security_monitor():
    from .wifi_security_monitor import wifi_security_monitor

    return wifi_security_monitor


class HostapdLogMonitor:

    PATTERNS = {
        "auth_success": re.compile(
            r"(\w+): STA ([0-9a-fA-F:]{17}) IEEE 802\.11: authenticated"
        ),
        "auth_failed": re.compile(
            r"(\w+): STA ([0-9a-fA-F:]{17}) IEEE 802\.11: (authentication failed|did not ACK)"
        ),
        "handshake_complete": re.compile(
            r"(\w+): STA ([0-9a-fA-F:]{17}) WPA: pairwise key handshake completed"
        ),
        "associated": re.compile(
            r"(\w+): STA ([0-9a-fA-F:]{17}) IEEE 802\.11: associated"
        ),
        "disassociated": re.compile(
            r"(\w+): STA ([0-9a-fA-F:]{17}) IEEE 802\.11: disassociated"
        ),
        "radius_failed": re.compile(
            r"(\w+): STA ([0-9a-fA-F:]{17}) RADIUS: (.*failed.*)"
        ),
        "group_key": re.compile(
            r"(\w+): STA ([0-9a-fA-F:]{17}) WPA: group key handshake completed"
        ),
        "sae_started": re.compile(
            r"(\w+): STA ([0-9a-fA-F:]{17}) SAE: (?:authentication )?started"
        ),
        "sae_completed": re.compile(r"(\w+): STA ([0-9a-fA-F:]{17}) SAE: completed"),
        "sae_failed": re.compile(
            r"(\w+): STA ([0-9a-fA-F:]{17}) SAE: (?:authentication )?failed"
        ),
    }

    def __init__(self):
        self.monitoring = False
        self._monitor_task: asyncio.Task | None = None
        self._process: asyncio.subprocess.Process | None = (
            None  # pylint: disable=no-member
        )

        from ...core.config import _get_system_value

        self.log_dir = Path(_get_system_value("GADNET_RAM_LOG_DIR", "/var/log/gadnet"))
        self.wifi_log_file = self.log_dir / "wifi-connections.log"

        self._assoc_no_handshake: dict[str, list[float]] = {}
        self._cannot_auth_macs: dict[str, float] = {}
        self.CANNOT_AUTH_ASSOC_THRESHOLD = 5
        self.CANNOT_AUTH_WINDOW_SEC = 60.0
        self.CANNOT_AUTH_FLAG_TTL_SEC = 300.0

    async def start_monitoring(self) -> None:
        if self.monitoring:
            get_module_logger(__name__).warning("Hostapd log monitor already running")
            return

        self.monitoring = True
        get_module_logger(__name__).info("Starting Hostapd Log Monitor...")

        try:
            self.log_dir.mkdir(parents=True, exist_ok=True)
        except Exception as e:
            get_module_logger(__name__).warning(f"Could not create log directory: {e}")

        self._monitor_task = asyncio.create_task(self._monitor_loop())
        get_module_logger(__name__).info("✅ Hostapd Log Monitor started")

    async def stop_monitoring(self) -> None:
        self.monitoring = False

        if self._process:
            try:
                self._process.terminate()
                await asyncio.wait_for(self._process.wait(), timeout=5.0)
            except TimeoutError:
                self._process.kill()
            except ProcessLookupError:
                pass
            except PermissionError:
                self._close_pipes(self._process)
            except Exception as e:
                get_module_logger(__name__).warning(
                    f"Error terminating log monitor process: {e}"
                )
            finally:
                self._process = None

        if self._monitor_task:
            self._monitor_task.cancel()
            try:
                await self._monitor_task
            except asyncio.CancelledError as _silent_err:
                _audit_silent_logger.debug(
                    f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                )
            self._monitor_task = None

        get_module_logger(__name__).info("Hostapd Log Monitor stopped")

    @staticmethod
    def _close_pipes(process: asyncio.subprocess.Process) -> None:
        transport = getattr(process, "_transport", None)
        try:
            if transport is not None:
                transport.close()
        except (PermissionError, ProcessLookupError):
            pass
        get_module_logger(__name__).debug(
            "Log follower runs as root; closed its pipe so it exits on its next write"
        )

    async def _monitor_loop(self) -> None:
        retry_delay = 5
        max_retry_delay = 60

        syslog_path = Path(_kernel_log_path())
        if shutil.which("journalctl"):
            log_source = "journalctl"
        elif syslog_path.exists():
            log_source = "syslog"
        else:
            get_module_logger(__name__).warning(
                "No log source available for hostapd monitoring. "
                "Neither journalctl nor /var/log/messages found."
            )
            self.monitoring = False
            return

        get_module_logger(__name__).info(f"Hostapd log monitor using: {log_source}")

        while self.monitoring:
            try:
                if log_source == "journalctl":
                    cmd = [
                        "journalctl",
                        "-u",
                        "hostapd",
                        "-f",
                        "--no-pager",
                        "-o",
                        "cat",
                        "-n",
                        "0",
                    ]
                else:
                    cmd = syslog_follow_command(str(syslog_path))

                get_module_logger(__name__).debug(
                    f"Starting log monitor: {' '.join(cmd)}"
                )

                self._process = await asyncio.create_subprocess_exec(
                    *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
                )

                retry_delay = 5

                while self.monitoring and self._process.stdout:
                    try:
                        line = await asyncio.wait_for(
                            self._process.stdout.readline(), timeout=30.0
                        )

                        if not line:
                            break

                        await self._process_log_line(
                            line.decode("utf-8", errors="replace").strip()
                        )

                    except TimeoutError:
                        continue
                    except Exception as e:
                        get_module_logger(__name__).error(
                            f"Error reading hostapd log line: {e}"
                        )

            except FileNotFoundError:
                get_module_logger(__name__).warning(
                    "Log monitoring command not found - hostapd log monitoring disabled."
                )
                self.monitoring = False
                return

            except Exception as e:
                get_module_logger(__name__).error(f"Error in hostapd log monitor: {e}")

            if self.monitoring:
                get_module_logger(__name__).debug(
                    f"Restarting hostapd log monitor in {retry_delay}s"
                )
                await asyncio.sleep(retry_delay)
                retry_delay = min(retry_delay * 2, max_retry_delay)

    async def _process_log_line(self, line: str) -> None:
        if not line:
            return

        if "STA" not in line and "hostapd" not in line:
            return

        for event_type, pattern in self.PATTERNS.items():
            match = pattern.search(line)
            if match:
                interface = match.group(1)
                mac_address = match.group(2).upper()
                reason = match.group(3) if match.lastindex >= 3 else None

                await self._handle_event(
                    event_type, interface, mac_address, reason, line
                )
                return

    async def _handle_event(
        self,
        event_type: str,
        interface: str,
        mac_address: str,
        reason: str | None,
        raw_line: str,
    ) -> None:
        timestamp = datetime.now(UTC)

        success_events = {
            "auth_success",
            "handshake_complete",
            "associated",
            "group_key",
            "sae_completed",
        }
        failure_events = {"auth_failed", "radius_failed", "sae_failed"}

        is_success = event_type in success_events
        is_failure = event_type in failure_events

        if event_type == "disassociated" and not reason:
            from .router_disassoc import is_router_disassociation

            if await is_router_disassociation(mac_address):
                reason = "router_initiated"

        await self._write_to_log_file(
            timestamp=timestamp,
            mac_address=mac_address,
            event_type=event_type,
            success=is_success,
            reason=reason,
            interface=interface,
        )

        if reason == "router_initiated":
            return

        await self._track_assoc_without_handshake(event_type, mac_address, interface)

        if is_failure:
            try:
                monitor = _get_wifi_security_monitor()
                await monitor.record_auth_attempt(
                    mac_address=mac_address,
                    success=False,
                    reason=reason or event_type,
                    ip_address=None,
                )
            except Exception as e:
                get_module_logger(__name__).error(f"Failed to record auth attempt: {e}")

        elif event_type == "handshake_complete":
            try:
                monitor = _get_wifi_security_monitor()
                await monitor.record_auth_attempt(
                    mac_address=mac_address,
                    success=True,
                    reason="WPA handshake completed",
                    ip_address=None,
                )
            except Exception as e:
                get_module_logger(__name__).error(
                    f"Failed to record successful auth: {e}"
                )

        get_module_logger(__name__).debug(
            f"WiFi event: {event_type} MAC={mac_address[:8]}... "
            f"interface={interface} success={is_success}"
        )

    async def _track_assoc_without_handshake(
        self, event_type: str, mac_address: str, interface: str
    ) -> bool:
        now = datetime.now(UTC).timestamp()

        if event_type == "handshake_complete":
            self._assoc_no_handshake.pop(mac_address, None)
            self._cannot_auth_macs.pop(mac_address, None)
            return False

        if event_type != "associated":
            return mac_address in self._cannot_auth_macs

        window_start = now - self.CANNOT_AUTH_WINDOW_SEC
        stamps = [
            t
            for t in self._assoc_no_handshake.get(mac_address, [])
            if t >= window_start
        ]
        stamps.append(now)
        self._assoc_no_handshake[mac_address] = stamps

        self._cannot_auth_macs = {
            m: t
            for m, t in self._cannot_auth_macs.items()
            if now - t < self.CANNOT_AUTH_FLAG_TTL_SEC
        }

        if len(stamps) >= self.CANNOT_AUTH_ASSOC_THRESHOLD:
            self._cannot_auth_macs[mac_address] = now
            try:
                monitor = _get_wifi_security_monitor()
                await monitor.record_client_cannot_authenticate(
                    mac_address=mac_address,
                    assoc_count=len(stamps),
                    interface=interface,
                )
            except Exception as e:
                get_module_logger(__name__).error(
                    f"Failed to record cannot-authenticate loop: {e}"
                )
            return True

        return mac_address in self._cannot_auth_macs

    async def _write_to_log_file(
        self,
        timestamp: datetime,
        mac_address: str,
        event_type: str,
        success: bool,
        reason: str | None,
        interface: str,
    ) -> None:
        try:
            monitor = _get_wifi_security_monitor()
            mac_hash = monitor._hash_pii(mac_address)

            status = "OK" if success else "FAIL"
            reason_str = reason.replace("|", "/") if reason else "-"

            log_line = (
                f"{timestamp.isoformat()} | "
                f"{mac_hash} | "
                f"{event_type} | "
                f"{status} | "
                f"{reason_str} | "
                f"{interface}\n"
            )

            if self.log_dir.exists():
                with open(self.wifi_log_file, "a", encoding="utf-8") as f:
                    f.write(log_line)

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to write to WiFi log file: {e}")


hostapd_log_monitor = HostapdLogMonitor()
