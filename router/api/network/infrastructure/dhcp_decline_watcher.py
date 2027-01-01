from __future__ import annotations

import asyncio
import os
import re
import time

from ...core.config import _get_system_value
from ...infrastructure.logging.logger_factory import get_module_logger
from .dhcp_decline_reconciler import DHCPDeclineReconciler

_audit_silent_logger = get_module_logger(__name__)


class DHCPDeclineWatcher:

    DEFAULT_LOG_PATH = "/var/log/dnsmasq.log"

    _DECLINE_RE = re.compile(
        r"DHCPDECLINE\((?P<iface>[^)]*)\)\s+"
        r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+"
        r"(?P<mac>[0-9a-fA-F:]{17})"
    )

    _RETRY_DELAY_SECONDS = 5

    DEFAULT_ANNOUNCE_INTERVAL_SECONDS = 300
    _ANNOUNCED_MAX = 1024

    def __init__(
        self,
        log_path: str | None = None,
        reconciler: DHCPDeclineReconciler | None = None,
    ) -> None:
        self._logger = get_module_logger(__name__)
        self._log_path = (
            log_path
            or _get_system_value("DHCP_LOG_PATH", self.DEFAULT_LOG_PATH)
            or self.DEFAULT_LOG_PATH
        )
        self._reconciler = reconciler or DHCPDeclineReconciler()
        raw = str(
            _get_system_value(
                "DHCP_DECLINE_ANNOUNCE_INTERVAL_SECONDS",
                str(self.DEFAULT_ANNOUNCE_INTERVAL_SECONDS),
            )
        ).strip()
        self._announce_interval = (
            int(raw) if raw.isdigit() else self.DEFAULT_ANNOUNCE_INTERVAL_SECONDS
        )
        self._announced: dict[tuple[str, str], float] = {}

    async def start(self) -> None:
        self._logger.info(f"DHCP-DECLINE-WATCHER: starting (log={self._log_path})")
        while True:
            try:
                await self._watch_once()
            except asyncio.CancelledError:
                self._logger.info("DHCP-DECLINE-WATCHER: cancelled")
                raise
            except Exception as e:
                self._logger.warning(f"DHCP-DECLINE-WATCHER: loop error: {e}")
            await asyncio.sleep(self._RETRY_DELAY_SECONDS)

    async def _watch_once(self) -> None:
        if not os.path.exists(self._log_path):
            return

        proc = await asyncio.create_subprocess_exec(
            "tail",
            "-n",
            "0",
            "-F",
            self._log_path,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        if proc.stdout is None:
            try:
                proc.terminate()
            except ProcessLookupError as _silent_err:
                _audit_silent_logger.debug(
                    f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                )
            return

        try:
            while True:
                line_bytes = await proc.stdout.readline()
                if not line_bytes:
                    break
                line = line_bytes.decode("utf-8", errors="replace")
                if "DHCPDECLINE" not in line:
                    continue
                match = self._DECLINE_RE.search(line)
                if not match:
                    continue
                ip = match.group("ip")
                mac = match.group("mac").lower()
                try:
                    invalidated = await self._reconciler.invalidate_on_decline(
                        mac=mac, declined_ip=ip
                    )
                    if invalidated:
                        self._logger.info(
                            "DHCP-DECLINE-WATCHER: invalidated reservation "
                            f"mac={mac} ip={ip}"
                        )
                except Exception as e:
                    self._logger.error(
                        f"DHCP-DECLINE-WATCHER: invalidation error for "
                        f"mac={mac} ip={ip}: {e}"
                    )
                if self._should_announce(ip, mac):
                    await self._announce(ip, mac, match.group("iface"))
        finally:
            try:
                proc.terminate()
            except ProcessLookupError as _silent_err:
                _audit_silent_logger.debug(
                    f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                )
            try:
                await proc.wait()
            except Exception as _audit_exc:
                _audit_silent_logger.debug(
                    "Suppressed exception (F3.17 audit best-effort cleanup)",
                    exc_info=_audit_exc,
                )

    def _should_announce(self, ip: str, mac: str) -> bool:
        if self._announce_interval <= 0:
            return True
        now = time.monotonic()
        last = self._announced.get((ip, mac))
        if last is not None and now - last < self._announce_interval:
            return False
        if len(self._announced) >= self._ANNOUNCED_MAX:
            self._announced = {
                k: t
                for k, t in self._announced.items()
                if now - t < self._announce_interval
            }
        self._announced[(ip, mac)] = now
        return True

    async def _announce(self, ip: str, mac: str, iface: str) -> None:
        self._logger.warning(
            f"DHCP-DECLINE-WATCHER: {mac} declined {ip} on {iface} "
            "(address already in use)"
        )
        try:
            from ...infrastructure.notifications.dispatch import notify_admin_alert

            await notify_admin_alert(
                "dhcp_address_conflict",
                event_key=ip,
                title="Address conflict on the network",
                body=(
                    f"Device {mac} refused {ip} because another device already "
                    "uses it. The router offers it another address; a device "
                    "with a manually set address is the usual cause."
                ),
                severity="medium",
                url="/admin/devices",
            )
        except Exception as exc:  # noqa: BLE001
            self._logger.debug(f"DHCP-DECLINE-WATCHER: push failed: {exc}")
        try:
            from ...infrastructure.logging.audit_logger import audit_logger

            await audit_logger.log_security_event(
                event_type="dhcp_decline",
                ip_address=ip,
                details={"mac": mac, "interface": iface},
                severity="medium",
            )
        except Exception as exc:  # noqa: BLE001
            self._logger.debug(f"DHCP-DECLINE-WATCHER: audit failed: {exc}")
