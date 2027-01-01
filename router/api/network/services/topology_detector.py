#!/usr/bin/env python3

import asyncio
import os
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum
from typing import Any

from ...auth.security_lock import ADDRESS_RECONCILIATION_LOCK_KEY, security_lock
from ...core.config import (
    _get_system_value,
    resolve_vlan_base_interface,
    vlan_subif_name,
)
from ...core.database import db
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.persistence.atomic_config import write_override_atomic
from ...infrastructure.system.command_executor import CommandExecutor

_audit_silent_logger = get_module_logger(__name__)

_logger = get_module_logger(__name__)

TOPOLOGY_REDIS_KEY = "system:network_topology"
TOPOLOGY_RUNTIME_FILE = "/run/gadnet/network_mode"

TOPOLOGY_CACHE_TTL = 600

TEST_VLAN_ID = 4094

PROBE_VLAN_IDS = [1, 5, 10, 20, 30, 99]

PROBE_TRAFFIC_WAIT_SECONDS = 5


class NetworkTopology(str, Enum):

    VLAN_MANAGED = "vlan"
    FLAT_NETWORK = "flat"


@dataclass
class _TopologyPublication:
    topology: NetworkTopology
    reason: str
    file_pending: bool
    redis_pending: bool = True


class TopologyDetector:

    _pending_publication: _TopologyPublication | None = None

    @staticmethod
    async def detect() -> NetworkTopology:
        mode, reason = await TopologyDetector.probe()
        await TopologyDetector.publish_applied_topology(mode, reason)
        return mode

    @staticmethod
    async def probe() -> tuple[NetworkTopology, str]:
        network_mode = _get_system_value("NETWORK_MODE", "auto")
        if network_mode in ("vlan", "flat"):
            _logger.info("Network mode forced to %s by config", network_mode)
            return NetworkTopology(network_mode), "config_override"

        vlan_base = resolve_vlan_base_interface()
        if not await TopologyDetector._interface_exists(vlan_base):
            _logger.info(f"VLAN base interface {vlan_base} not found → FLAT mode")
            return NetworkTopology.FLAT_NETWORK, "no_vlan_interface"

        failure = await TopologyDetector._probe_vlan_support(vlan_base)
        if failure is not None:
            return NetworkTopology.FLAT_NETWORK, failure

        if await TopologyDetector._check_tagged_traffic(vlan_base):
            _logger.info(f"Tagged traffic detected on {vlan_base} → VLAN mode")
            return NetworkTopology.VLAN_MANAGED, "tagged_traffic_detected"

        try:
            from ..switch.models import SwitchCapability
            from ..switch.orchestrator import switch_orchestrator

            managed_switch = await switch_orchestrator.get_managed_switch()
            if (
                managed_switch
                and SwitchCapability.VLAN_802_1Q in managed_switch.capabilities
            ):
                _logger.info(
                    f"Managed switch {managed_switch.manufacturer} "
                    f"{managed_switch.model} found at {managed_switch.ip} "
                    f"with VLAN support → VLAN mode"
                )
                return NetworkTopology.VLAN_MANAGED, "managed_switch_detected"
        except Exception as e:
            _logger.debug(f"Switch orchestrator not available: {e}")

        _logger.info(
            f"No tagged traffic on {vlan_base}, defaulting to FLAT mode. "
            f"Admin can override to 'vlan' in Settings > Network."
        )
        return NetworkTopology.FLAT_NETWORK, "no_tagged_traffic"

    @staticmethod
    async def _probe_vlan_support(vlan_base: str) -> str | None:
        result = await CommandExecutor.execute_validated_command(
            cmd=["modprobe", "8021q"],
            command_type="system",
            ignore_errors=True,
            timeout_seconds=10,
        )
        if result.return_code != 0:
            detail = (result.stderr or "").strip() or f"rc={result.return_code}"
            _logger.warning(
                f"8021q probe failed → FLAT mode ({detail}). If this reads "
                f"'command not permitted', it is the doas policy, not the "
                f"kernel — the module ships in the image."
            )
            return "no_8021q_module"

        test_iface = vlan_subif_name(vlan_base, TEST_VLAN_ID)
        result = await CommandExecutor.execute_validated_command(
            cmd=[
                "ip",
                "link",
                "add",
                "link",
                vlan_base,
                "name",
                test_iface,
                "type",
                "vlan",
                "id",
                str(TEST_VLAN_ID),
            ],
            command_type="network",
            ignore_errors=True,
            timeout_seconds=10,
        )
        if result.return_code != 0:
            if "File exists" in (result.stderr or ""):
                return None
            _logger.info(f"Cannot create VLAN interface on {vlan_base} → FLAT mode")
            return "vlan_creation_failed"

        await CommandExecutor.execute_validated_command(
            cmd=["ip", "link", "del", test_iface],
            command_type="network",
            ignore_errors=True,
            timeout_seconds=10,
        )
        return None

    @staticmethod
    async def get_cached_topology() -> NetworkTopology | None:
        try:
            data = await db.get(TOPOLOGY_REDIS_KEY)
            if data and isinstance(data, dict) and "mode" in data:
                return NetworkTopology(data["mode"])
        except Exception as e:
            _logger.debug(f"No cached topology: {e}")
        return None

    @staticmethod
    async def redetect() -> NetworkTopology:
        _logger.info("Forcing topology re-detection")
        topology, _ = await TopologyDetector.probe()
        return topology

    @staticmethod
    async def get_topology_info() -> dict[str, Any]:
        try:
            data = await db.get(TOPOLOGY_REDIS_KEY)
            if data and isinstance(data, dict):
                return data
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "Suppressed exception (F3.17 audit best-effort cleanup)",
                exc_info=_audit_exc,
            )
        return {
            "mode": "unknown",
            "detected_at": None,
            "reason": "not_detected",
        }

    @staticmethod
    async def _interface_exists(name: str) -> bool:
        if not name:
            return False
        result = await CommandExecutor.execute_validated_command(
            cmd=["ip", "link", "show", name],
            command_type="network",
            ignore_errors=True,
            timeout_seconds=10,
        )
        return result.return_code == 0

    @staticmethod
    async def _check_tagged_traffic(vlan_base: str) -> bool:
        import re

        if not re.match(r"^[a-z][a-z0-9]*$", vlan_base):
            _logger.warning(f"Invalid VLAN base interface name: {vlan_base}")
            return False

        if not await TopologyDetector._interface_has_carrier(vlan_base):
            _logger.info(
                f"No carrier on {vlan_base} — skipping VLAN probe "
                f"(cable not connected or link not established)"
            )
            return False

        created_probes: list[str] = []
        probe_ips_assigned: list[tuple[str, int]] = []
        try:
            for vlan_id in PROBE_VLAN_IDS:
                probe_iface = vlan_subif_name(vlan_base, vlan_id)
                result = await CommandExecutor.execute_validated_command(
                    cmd=[
                        "ip",
                        "link",
                        "add",
                        "link",
                        vlan_base,
                        "name",
                        probe_iface,
                        "type",
                        "vlan",
                        "id",
                        str(vlan_id),
                    ],
                    command_type="network",
                    ignore_errors=True,
                    timeout_seconds=5,
                )
                if result.return_code == 0:
                    created_probes.append(probe_iface)

            if not created_probes:
                _logger.debug("Could not create any probe VLAN interfaces")
                return False

            _logger.debug(
                f"Created {len(created_probes)} probe VLANs: {', '.join(created_probes)}"
            )

            for probe_iface in created_probes:
                await CommandExecutor.execute_validated_command(
                    cmd=["ip", "link", "set", probe_iface, "up"],
                    command_type="network",
                    ignore_errors=True,
                    timeout_seconds=5,
                )

            for probe_iface in created_probes:
                vlan_id = int(probe_iface.split(".")[-1])
                if await TopologyDetector._assign_probe_ip(probe_iface, vlan_id):
                    probe_ips_assigned.append((probe_iface, vlan_id))

            if probe_ips_assigned:
                _logger.debug(
                    f"Sending active ARP probes on {len(probe_ips_assigned)} VLAN interfaces"
                )
                await asyncio.gather(
                    *(
                        TopologyDetector._send_arping_probe(iface, vid)
                        for iface, vid in probe_ips_assigned
                    ),
                    return_exceptions=True,
                )

            remaining_wait = max(1, PROBE_TRAFFIC_WAIT_SECONDS - 2)
            await asyncio.sleep(remaining_wait)

            for probe_iface in created_probes:
                rx_packets = TopologyDetector._read_sysfs_rx_packets(probe_iface)
                if rx_packets is not None and rx_packets > 0:
                    _logger.info(
                        f"Tagged traffic detected: {probe_iface} received {rx_packets} packets"
                    )
                    return True

            _logger.debug("No tagged traffic detected on any probe VLAN interface")
            return False

        finally:
            for probe_iface, vlan_id in probe_ips_assigned:
                await TopologyDetector._remove_probe_ip(probe_iface, vlan_id)
            for probe_iface in created_probes:
                await CommandExecutor.execute_validated_command(
                    cmd=["ip", "link", "del", probe_iface],
                    command_type="network",
                    ignore_errors=True,
                    timeout_seconds=5,
                )
            _logger.debug(f"Cleaned up {len(created_probes)} probe VLAN interfaces")

    @staticmethod
    def _read_sysfs_rx_packets(iface: str) -> int | None:
        import re

        if not re.match(r"^[a-z][a-z0-9]*(\.[0-9]+)?$", iface):
            return None

        sysfs_path = f"/sys/class/net/{iface}/statistics/rx_packets"
        try:
            with open(sysfs_path) as f:
                return int(f.read().strip())
        except (OSError, ValueError):
            return None

    @staticmethod
    async def _assign_probe_ip(probe_iface: str, vlan_id: int) -> bool:
        probe_ip = f"169.254.{vlan_id}.1/16"
        result = await CommandExecutor.execute_validated_command(
            cmd=["ip", "addr", "add", probe_ip, "dev", probe_iface],
            command_type="network",
            ignore_errors=True,
            timeout_seconds=5,
        )
        return result.return_code == 0 or "File exists" in result.stderr

    @staticmethod
    async def _send_arping_probe(probe_iface: str, vlan_id: int) -> None:
        source_ip = f"169.254.{vlan_id}.1"
        await CommandExecutor.execute_validated_command(
            cmd=[
                "arping",
                "-A",
                "-c",
                "2",
                "-w",
                "1",
                "-I",
                probe_iface,
                "-s",
                source_ip,
                "169.254.255.255",
            ],
            command_type="network",
            ignore_errors=True,
            timeout_seconds=3,
        )

    @staticmethod
    async def _remove_probe_ip(probe_iface: str, vlan_id: int) -> None:
        probe_ip = f"169.254.{vlan_id}.1/16"
        await CommandExecutor.execute_validated_command(
            cmd=["ip", "addr", "del", probe_ip, "dev", probe_iface],
            command_type="network",
            ignore_errors=True,
            timeout_seconds=5,
        )

    @staticmethod
    async def _interface_has_carrier(name: str) -> bool:
        import re

        if not re.match(r"^[a-z][a-z0-9]*$", name):
            return False

        carrier_path = f"/sys/class/net/{name}/carrier"
        try:
            with open(carrier_path) as f:
                return f.read().strip() == "1"
        except (OSError, ValueError):
            return False

    @staticmethod
    async def publish_applied_topology(topology: NetworkTopology, reason: str) -> None:
        await TopologyDetector._publish(
            _TopologyPublication(topology, reason, file_pending=os.name == "posix")
        )

    @staticmethod
    async def _publish(publication: _TopologyPublication) -> None:
        from ..zones.utils import _finish_zone_write

        await _finish_zone_write(TopologyDetector._write_topology_cache(publication))

    @staticmethod
    async def _write_topology_cache(publication: _TopologyPublication) -> None:
        if publication.file_pending:
            try:
                await asyncio.to_thread(
                    write_override_atomic,
                    TOPOLOGY_RUNTIME_FILE,
                    publication.topology.value,
                )
            except OSError as error:
                _logger.warning("Could not publish the runtime topology: %s", error)
            else:
                publication.file_pending = False

        if publication.redis_pending:
            await TopologyDetector._write_topology_redis(publication)
        TopologyDetector._pending_publication = (
            publication
            if publication.file_pending or publication.redis_pending
            else None
        )

    @staticmethod
    async def _write_topology_redis(publication: _TopologyPublication) -> None:
        try:
            publication.redis_pending = not await db.set(
                TOPOLOGY_REDIS_KEY,
                {
                    "mode": publication.topology.value,
                    "detected_at": datetime.now(UTC).isoformat(),
                    "reason": publication.reason,
                },
                expire=TOPOLOGY_CACHE_TTL,
            )
            if publication.redis_pending:
                _logger.warning("Topology cache update unconfirmed")
        except Exception as e:
            _logger.warning(f"Failed to cache topology result: {e}")


class MonitorState(str, Enum):

    NO_CARRIER = "no_carrier"
    DETECTING = "detecting"
    CONFIRMED = "confirmed"


class TopologyMonitor:

    POLL_NO_CARRIER = 30
    POLL_DETECTING = 60
    POLL_CONFIRMED = 60

    def __init__(self) -> None:
        self._running = False
        self._task: asyncio.Task | None = None
        self._state: MonitorState = MonitorState.NO_CARRIER
        self._current_topology: NetworkTopology | None = None
        self._vlan_base = resolve_vlan_base_interface()
        self._redetect_event: asyncio.Event | None = None

    @property
    def state(self) -> str:
        return self._state.value

    async def start(self, current_topology: NetworkTopology) -> None:
        self._current_topology = current_topology
        self._running = True
        self._redetect_event = asyncio.Event()

        has_carrier = await TopologyDetector._interface_has_carrier(self._vlan_base)
        if has_carrier:
            info = await TopologyDetector.get_topology_info()
            reason = info.get("reason", "")
            if reason in ("config_override", "tagged_traffic_detected"):
                self._state = MonitorState.CONFIRMED
            else:
                self._state = MonitorState.DETECTING
        else:
            self._state = MonitorState.NO_CARRIER

        self._task = asyncio.create_task(self._monitor_loop())
        _logger.info(
            f"Topology monitor started: state={self._state.value}, "
            f"topology={current_topology.value}"
        )

    async def stop(self) -> None:
        self._running = False
        if self._redetect_event:
            self._redetect_event.set()
        if self._task and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError as _silent_err:
                _audit_silent_logger.debug(
                    f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                )
        _logger.info("Topology monitor stopped")

    async def trigger_redetect(self) -> None:
        if self._state != MonitorState.DETECTING:
            return

        _logger.info("DHCP event triggered topology re-detection")

        new_topology, _ = await TopologyDetector.probe()
        self._state = MonitorState.CONFIRMED

        _logger.info(
            f"Topology confirmed after device connection: {new_topology.value}"
        )

        await self._notify_upgrade_available(new_topology)

    def _get_poll_interval(self) -> int:
        if self._state == MonitorState.NO_CARRIER:
            return self.POLL_NO_CARRIER
        if self._state == MonitorState.DETECTING:
            return self.POLL_DETECTING
        return self.POLL_CONFIRMED

    async def _monitor_loop(self) -> None:
        while self._running:
            try:
                interval = self._get_poll_interval()
                await asyncio.sleep(interval)
                if not self._running:
                    break

                await self._refresh_cache()

                has_carrier = await TopologyDetector._interface_has_carrier(
                    self._vlan_base
                )

                if self._state == MonitorState.NO_CARRIER:
                    await self._handle_no_carrier(has_carrier)

                elif self._state == MonitorState.DETECTING:
                    await self._handle_detecting(has_carrier)

                elif self._state == MonitorState.CONFIRMED:
                    await self._handle_confirmed(has_carrier)

            except asyncio.CancelledError:
                break
            except Exception as e:
                _logger.debug(f"Topology monitor error: {e}")
                await asyncio.sleep(self._get_poll_interval())

    async def _refresh_cache(self) -> None:
        if self._current_topology is None:
            return
        cache_alive = await self._renew_cache()
        if cache_alive and TopologyDetector._pending_publication is None:
            return
        from ..zones import zone_manager

        try:
            async with security_lock(ADDRESS_RECONCILIATION_LOCK_KEY, timeout=0):
                if zone_manager.topology_recovery_required:
                    return
                cache_alive = await self._renew_cache()
                pending = TopologyDetector._pending_publication
                applied = zone_manager.live_topology or self._current_topology
                if pending is not None and pending.topology == applied:
                    pending.redis_pending = pending.redis_pending or not cache_alive
                    await TopologyDetector._publish(pending)
                elif pending is not None or not cache_alive:
                    await TopologyDetector.publish_applied_topology(
                        applied, "monitor_cache_restored"
                    )
        except TimeoutError:
            return

    @staticmethod
    async def _renew_cache() -> bool:
        try:
            return await db.expire(TOPOLOGY_REDIS_KEY, TOPOLOGY_CACHE_TTL)
        except Exception as error:
            _logger.debug("Could not renew the topology cache: %s", error)
            return False

    async def _handle_no_carrier(self, has_carrier: bool) -> None:
        if not has_carrier:
            return

        _logger.info(f"Carrier detected on {self._vlan_base}, running VLAN probe")

        new_topology, reason = await TopologyDetector.probe()

        if reason == "tagged_traffic_detected":
            self._state = MonitorState.CONFIRMED
            _logger.info("VLAN mode confirmed via tagged traffic")
            await self._notify_upgrade_available(new_topology)
        else:
            self._state = MonitorState.DETECTING
            _logger.info(
                "No tagged traffic detected — waiting for device connection to confirm topology"
            )

    async def _handle_detecting(self, has_carrier: bool) -> None:
        if not has_carrier:
            self._state = MonitorState.NO_CARRIER
            _logger.info(
                f"Carrier lost on {self._vlan_base} while detecting — returning to NO_CARRIER"
            )
            return

    async def _handle_confirmed(self, has_carrier: bool) -> None:
        if has_carrier:
            return

        self._state = MonitorState.NO_CARRIER
        _logger.info(
            f"Carrier lost on {self._vlan_base} — resetting to NO_CARRIER. "
            f"Will re-detect when cable is reconnected."
        )

    async def _notify_upgrade_available(self, new_topology: NetworkTopology) -> None:
        if (
            self._current_topology != NetworkTopology.FLAT_NETWORK
            or new_topology != NetworkTopology.VLAN_MANAGED
        ):
            return
        try:
            await db.set(
                "system:topology_upgrade_available",
                {
                    "available": True,
                    "detected_at": datetime.now(UTC).isoformat(),
                    "current_mode": NetworkTopology.FLAT_NETWORK.value,
                    "suggested_mode": new_topology.value,
                },
            )
            _logger.info("Managed switch detected — upgrade available in dashboard")
        except Exception as e:
            _logger.warning(f"Failed to store topology upgrade notification: {e}")


__all__ = ["MonitorState", "NetworkTopology", "TopologyDetector", "TopologyMonitor"]
