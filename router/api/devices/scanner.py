#!/usr/bin/env python3

import asyncio
import ipaddress
import uuid
from datetime import UTC, datetime
from enum import Enum

try:
    import defusedxml.ElementTree as ET  # noqa: N817
except ImportError:
    import xml.etree.ElementTree as ET  # noqa: N817  # nosec B405

from pydantic import BaseModel, Field

from ..core.database import db
from ..core.database_keys import DatabaseKeys
from ..infrastructure.logging.logger_factory import get_module_logger
from ..infrastructure.system.command_executor import CommandExecutor
from .dhcp_fingerprint_db import SOURCE_NMAP

_logger = get_module_logger(__name__)

MAX_CONCURRENT_SCANS = 1
SCAN_RESULT_TTL = 3600


class ScanProfile(str, Enum):

    QUICK = "quick"
    STANDARD = "standard"
    DETAILED = "detailed"
    DEVICE = "device"


class PortInfo(BaseModel):

    port: int
    protocol: str = "tcp"
    state: str = "open"
    service: str = ""
    version: str = ""


class NmapScanResult(BaseModel):

    mac: str = ""
    ip: str = ""
    os_detection: str = ""
    os_accuracy: int = 0
    open_ports: list[PortInfo] = Field(default_factory=list)
    services: list[str] = Field(default_factory=list)
    hostname_nmap: str = ""
    device_type_nmap: str = ""
    scan_timestamp: str = ""
    scan_duration: float = 0.0


class NetworkScanStatus(BaseModel):

    scan_id: str
    status: str = "pending"
    profile: str = ""
    target: str = ""
    started_at: str = ""
    completed_at: str = ""
    devices_found: int = 0
    error: str = ""


_PRIVATE_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
]

_MIN_PREFIX_LEN = 16


def _validate_scan_target(target: str) -> bool:
    try:
        net = ipaddress.ip_network(target.strip(), strict=False)
    except ValueError:
        return False
    if net.version != 4:
        return False
    if net.prefixlen < _MIN_PREFIX_LEN:
        return False
    return any(net.subnet_of(priv) for priv in _PRIVATE_NETWORKS)


def _normalize_mac(mac: str) -> str:
    return mac.upper().replace("-", ":")


class NmapScanner:

    def __init__(self):
        self._active_scans: dict[str, asyncio.Task] = {}
        self._scan_lock = asyncio.Lock()

    async def start_scan(
        self, target: str, profile: ScanProfile = ScanProfile.QUICK
    ) -> str:
        if not isinstance(profile, ScanProfile):
            profile = ScanProfile(profile)
        if not _validate_scan_target(target):
            try:
                from ..infrastructure.logging.audit_logger import audit_logger

                await audit_logger.log_security_event(
                    event_type="ssrf_scan_target_rejected",
                    details={"target": target, "profile": profile.value},
                    severity="critical",
                )
            except Exception as audit_err:  # pragma: no cover
                _logger.error(
                    f"Failed to emit ssrf_scan_target_rejected audit: {audit_err}"
                )
            raise ValueError(
                f"Invalid scan target: {target}. Only private IP ranges allowed."
            )

        async with self._scan_lock:
            active = [
                sid for sid, task in self._active_scans.items() if not task.done()
            ]
            if len(active) >= MAX_CONCURRENT_SCANS:
                raise RuntimeError(
                    f"Maximum concurrent scans ({MAX_CONCURRENT_SCANS}) reached. "
                    f"Active scan: {active[0]}"
                )

            scan_id = str(uuid.uuid4())[:8]
            status = NetworkScanStatus(
                scan_id=scan_id,
                status="running",
                profile=profile.value,
                target=target,
                started_at=datetime.now(UTC).isoformat(),
            )
            await db.set(
                DatabaseKeys.nmap_scan_status_key(scan_id),
                status.model_dump(),
                expire=SCAN_RESULT_TTL,
            )

            task = asyncio.create_task(self._execute_scan(scan_id, target, profile))
            self._active_scans[scan_id] = task
            _logger.info(
                f"Started nmap scan {scan_id}: profile={profile.value}, target={target}"
            )
            return scan_id

    async def _execute_scan(
        self, scan_id: str, target: str, profile: ScanProfile
    ) -> None:
        import time

        from ..monitoring.metrics import nmap_scan_duration_seconds

        start = time.time()
        outcome = "success"
        try:
            cmd = self._build_nmap_command(target, profile)
            result = await CommandExecutor.execute_validated_command(
                cmd=cmd,
                command_type="security",
                timeout_seconds=self._get_timeout(profile),
                ignore_errors=True,
            )

            if result.stderr:
                _logger.warning(f"nmap stderr (scan {scan_id}): {result.stderr[:500]}")

            if result.return_code != 0:
                stderr = result.stderr or ""
                if (
                    "Operation not permitted" in stderr or "NSE" in stderr
                ) and profile == ScanProfile.QUICK:
                    _logger.warning(
                        f"Scan {scan_id}: ping scan failed, falling back to TCP connect"
                    )
                    fallback_cmd = self._build_fallback_command(target)
                    result = await CommandExecutor.execute_validated_command(
                        cmd=fallback_cmd,
                        command_type="security",
                        timeout_seconds=self._get_timeout(profile),
                        ignore_errors=True,
                    )
                if result.return_code != 0:
                    raise RuntimeError(
                        f"nmap exited with code {result.return_code}: "
                        f"{result.stderr[:200] if result.stderr else 'no error output'}"
                    )

            devices = self._parse_nmap_xml(result.stdout)
            duration = time.time() - start

            for device in devices:
                device.scan_timestamp = datetime.now(UTC).isoformat()
                device.scan_duration = duration
                if device.mac:
                    await self._store_discovered_device(device, device.mac)

            await self._finish_scan_status(scan_id, device_count=len(devices))
            _logger.info(
                f"Scan {scan_id} completed: {len(devices)} devices found in {duration:.1f}s"
            )

        except TimeoutError as exc:
            outcome = "timeout"
            _logger.error(f"Scan {scan_id} timed out: {exc}")
            await self._finish_scan_status(scan_id, error=f"timeout: {exc}")
        except Exception as exc:
            outcome = "failed"
            _logger.error(f"Scan {scan_id} failed: {exc}")
            await self._finish_scan_status(scan_id, error=str(exc))
        finally:
            self._active_scans.pop(scan_id, None)
            duration_total = time.time() - start
            nmap_scan_duration_seconds.labels(
                profile=profile.value, outcome=outcome
            ).observe(duration_total)
            await self._audit_scan_completion(
                scan_id, target, profile, outcome, duration_total
            )

    @staticmethod
    async def _store_discovered_device(device: NmapScanResult, mac: str) -> None:
        await db.set(
            DatabaseKeys.nmap_scan_key(mac), device.model_dump(), expire=SCAN_RESULT_TTL
        )

        try:
            info_key = DatabaseKeys.device_info_key(mac)
            existing_info = await db.get(info_key)
            if existing_info:
                info = existing_info
                info["last_seen"] = device.scan_timestamp
                info["is_online"] = True
                if device.ip and not info.get("ip_address"):
                    info["ip_address"] = device.ip
                if device.hostname_nmap and info.get("hostname", "") in ("", "unknown"):
                    info["hostname"] = device.hostname_nmap
                if (
                    device.device_type_nmap
                    and info.get("device_type", "unknown") == "unknown"
                ):
                    info["device_type"] = device.device_type_nmap
            else:
                info = {
                    "mac_address": mac,
                    "ip_address": device.ip,
                    "hostname": device.hostname_nmap or device.ip or mac,
                    "device_type": device.device_type_nmap or "unknown",
                    "zone": "isolation",
                    "status": "connected",
                    "is_online": True,
                    "connection_type": "unknown",
                    "first_seen": device.scan_timestamp,
                    "last_seen": device.scan_timestamp,
                    "discovery_method": "nmap",
                }

            if device.os_detection:
                info["os"] = device.os_detection
                info["identity_source"] = SOURCE_NMAP
                if device.os_accuracy is not None:
                    info["identity_confidence"] = round(
                        min(max(device.os_accuracy, 0), 100) / 100, 2
                    )
            await db.set(info_key, info)
            if not existing_info:
                await db.sadd("index:device_info", info_key)
        except Exception as exc:
            _logger.warning(
                f"Could not update device_info from nmap scan for {mac}: {exc}"
            )

    @staticmethod
    async def _finish_scan_status(
        scan_id: str, *, device_count: int | None = None, error: str = ""
    ) -> None:
        status_key = DatabaseKeys.nmap_scan_status_key(scan_id)
        stored = await db.get(status_key)
        if not stored:
            return

        status = NetworkScanStatus(**stored)
        status.completed_at = datetime.now(UTC).isoformat()
        if device_count is None:
            status.status = "failed"
            status.error = error[:500]
        else:
            status.status = "completed"
            status.devices_found = device_count
        await db.set(status_key, status.model_dump(), expire=SCAN_RESULT_TTL)

    @staticmethod
    async def _audit_scan_completion(
        scan_id: str, target: str, profile: ScanProfile, outcome: str, duration: float
    ) -> None:
        try:
            from ..infrastructure.logging.audit_logger import audit_logger

            status_after = await db.get(DatabaseKeys.nmap_scan_status_key(scan_id))
            devices_found = status_after.get("devices_found", 0) if status_after else 0
            await audit_logger.log_security_event(
                event_type="nmap_scan_completed",
                username="system",
                details={
                    "scan_id": scan_id,
                    "target": target,
                    "profile": profile.value,
                    "outcome": outcome,
                    "duration_seconds": round(duration, 3),
                    "devices_found": devices_found,
                },
                severity="low" if outcome == "success" else "medium",
            )
        except Exception as audit_err:
            _logger.warning(f"nmap_scan_completed audit emission failed: {audit_err}")

    def _build_nmap_command(self, target: str, profile: ScanProfile) -> list[str]:
        base = ["nmap"]

        if profile == ScanProfile.QUICK:
            base.extend(["-sn"])
        elif profile == ScanProfile.STANDARD:
            base.extend(["-sT", "-sV", "--top-ports", "100", "-T4"])
        elif profile == ScanProfile.DETAILED:
            base.extend(["-sT", "-sV", "-O", "--top-ports", "1000", "-T3"])
        elif profile == ScanProfile.DEVICE:
            base.extend(
                ["-sT", "-sV", "-O", "--osscan-guess", "--top-ports", "100", "-T4"]
            )

        base.extend(["-oX", "-", "--no-stylesheet"])
        base.append(target)
        return base

    @staticmethod
    def _build_fallback_command(target: str) -> list[str]:
        return [
            "nmap",
            "-sT",
            "-Pn",
            "--top-ports",
            "20",
            "-T4",
            "-oX",
            "-",
            "--no-stylesheet",
            target,
        ]

    def _get_timeout(self, profile: ScanProfile) -> int:
        return {
            ScanProfile.QUICK: 60,
            ScanProfile.STANDARD: 600,
            ScanProfile.DETAILED: 1200,
            ScanProfile.DEVICE: 600,
        }[profile]

    def _parse_nmap_xml(self, xml_output: str) -> list[NmapScanResult]:
        devices = []
        try:
            root = ET.fromstring(xml_output)  # nosec B314
        except ET.ParseError as e:
            _logger.error(f"Failed to parse nmap XML: {e}")
            return devices

        for host in root.findall("host"):
            try:
                parsed = self._parse_nmap_host(host)
            except Exception as host_err:  # pragma: no cover
                _logger.debug(
                    "Skipped malformed nmap host element: %s", host_err, exc_info=True
                )
                continue
            if parsed is not None:
                devices.append(parsed)

        return devices

    def _parse_nmap_host(self, host) -> "NmapScanResult | None":
        status_el = host.find("status")
        if status_el is not None and status_el.get("state") != "up":
            return None

        def _safe_int(value: str | None, default: int = 0) -> int:
            try:
                return int(value) if value is not None else default
            except (TypeError, ValueError):
                return default

        result = NmapScanResult()

        for addr in host.findall("address"):
            addr_type = addr.get("addrtype", "")
            if addr_type == "ipv4":
                result.ip = addr.get("addr", "")
            elif addr_type == "mac":
                result.mac = _normalize_mac(addr.get("addr", ""))

        hostnames = host.find("hostnames")
        if hostnames is not None:
            hostname_el = hostnames.find("hostname")
            if hostname_el is not None:
                result.hostname_nmap = hostname_el.get("name", "")

        os_el = host.find("os")
        if os_el is not None:
            best_match = None
            best_accuracy = 0
            for osmatch in os_el.findall("osmatch"):
                accuracy = _safe_int(osmatch.get("accuracy"))
                if accuracy > best_accuracy:
                    best_accuracy = accuracy
                    best_match = osmatch.get("name", "")
            if best_match:
                result.os_detection = best_match
                result.os_accuracy = best_accuracy
                result.device_type_nmap = self._os_to_device_type(best_match)

        ports_el = host.find("ports")
        if ports_el is not None:
            for port_el in ports_el.findall("port"):
                state_el = port_el.find("state")
                if state_el is None or state_el.get("state") != "open":
                    continue

                service_el = port_el.find("service")
                port_info = PortInfo(
                    port=_safe_int(port_el.get("portid")),
                    protocol=port_el.get("protocol", "tcp"),
                    state="open",
                    service=(
                        service_el.get("name", "") if service_el is not None else ""
                    ),
                    version=(
                        service_el.get("version", "") if service_el is not None else ""
                    ),
                )
                result.open_ports.append(port_info)

                service_name = port_info.service
                if port_info.version:
                    service_name += f" {port_info.version}"
                if service_name:
                    result.services.append(service_name)

        return result

    @staticmethod
    def _os_to_device_type(os_name: str) -> str:
        os_lower = os_name.lower()
        if any(k in os_lower for k in ("printer", "jetdirect", "print server")):
            return "printer"
        if any(k in os_lower for k in ("camera", "nvr", "dvr")):
            return "camera"
        if any(k in os_lower for k in ("synology", "qnap", "network attached storage")):
            return "nas"
        if "windows server" in os_lower:
            return "server"
        if any(k in os_lower for k in ("windows", "microsoft")):
            return "desktop"
        if any(k in os_lower for k in ("router", "switch", "firewall", "cisco")):
            return "router"
        if any(k in os_lower for k in ("iphone", "ipad", "apple ios")):
            return "mobile"
        if "android" in os_lower:
            return "mobile"
        if any(k in os_lower for k in ("mac os", "macos", "darwin")):
            return "desktop"
        if "linux" in os_lower:
            return "unknown"
        return "unknown"

    async def get_scan_status(self, scan_id: str) -> NetworkScanStatus | None:
        data = await db.get(DatabaseKeys.nmap_scan_status_key(scan_id))
        if data:
            return NetworkScanStatus(**data)
        return None

    async def get_scan_results(self, mac: str) -> NmapScanResult | None:
        normalized = _normalize_mac(mac)
        data = await db.get(DatabaseKeys.nmap_scan_key(normalized))
        if data:
            return NmapScanResult(**data)
        return None

    async def scan_single_device(self, ip: str, mac: str) -> str:
        if not _validate_scan_target(ip):
            raise ValueError(f"Invalid IP: {ip}")
        return await self.start_scan(ip, ScanProfile.DEVICE)


nmap_scanner = NmapScanner()
