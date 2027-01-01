from __future__ import annotations

import asyncio
import os
from pathlib import Path
from typing import TYPE_CHECKING

from api.project_paths import PROJECT_ROOT

from ...core.admin_state import is_admin_configured
from ...core.config import (
    _printing_overlay_path,
    _resolve_print_mode,
    get_config,
)
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.system.subprocess_manager import run_command_with_timeout
from ..dns_filter.unbound_utils import atomic_write
from ..pinhole_targets import LeasePin, PinholeTargetTracker, with_lease_ips
from .models import PrintMode

if TYPE_CHECKING:
    from ..zones.models import NetworkZone
    from ..zones.services.device_service import DeviceService
    from ..zones.services.firewall_service import FirewallService

_logger = get_module_logger(__name__)

_SENTINEL_NAME = ".transition-in-progress"
_SENTINEL_REL_DIR = "printing"
AUDIT_INTAKE_UNAVAILABLE = (
    "Audit printing requires a private job receiver with verified device identity."
)


def _sentinel_path() -> Path:
    from ...core.config import IS_DEVELOPMENT, IS_WINDOWS

    if IS_WINDOWS or IS_DEVELOPMENT:
        repo_root = PROJECT_ROOT
        return Path(repo_root) / "config" / _SENTINEL_REL_DIR / _SENTINEL_NAME
    return Path("/etc/gadnet") / _SENTINEL_REL_DIR / _SENTINEL_NAME


async def _write_print_mode_overlay(mode: PrintMode) -> None:
    path = Path(_printing_overlay_path("print_mode"))
    path.parent.mkdir(parents=True, exist_ok=True)
    await atomic_write(path, mode + "\n")


class PrintModeManager:

    def __init__(
        self,
        *,
        device_service: DeviceService,
        firewall_service: FirewallService,
        zones_dict: dict[str, NetworkZone],
    ) -> None:
        self._device_service = device_service
        self._firewall_service = firewall_service
        self._zones = zones_dict
        self._lock = asyncio.Lock()
        self._targets = PinholeTargetTracker()
        self.accepting_jobs: bool = False

    def current_mode(self) -> PrintMode:
        return _resolve_print_mode()

    async def apply_mode_transition(
        self,
        target: PrintMode,
        *,
        actor: str,
        reason: str,
    ) -> tuple[bool, str]:
        async with self._lock:
            from_mode = self.current_mode()
            await audit_logger.log_event(
                "printing:mode_transition_started",
                details={
                    "from_mode": from_mode,
                    "to_mode": target,
                    "actor": actor,
                    "reason": reason,
                },
                severity="INFO",
            )

            if not await is_admin_configured():
                await audit_logger.log_event(
                    "printing:mode_transition_failed",
                    details={
                        "from_mode": from_mode,
                        "to_mode": target,
                        "failed_step": "stage1_gate",
                        "error": "admin not configured",
                    },
                    severity="WARNING",
                )
                return (False, "stage-1: admin not configured")

            if target == "audit":
                await audit_logger.log_event(
                    "printing:mode_transition_failed",
                    details={
                        "from_mode": from_mode,
                        "to_mode": target,
                        "failed_step": "audit_intake",
                        "error": AUDIT_INTAKE_UNAVAILABLE,
                    },
                    severity="WARNING",
                )
                return False, AUDIT_INTAKE_UNAVAILABLE

            if from_mode == target:
                ok, msg = await self.reapply(reason=f"noop transition ({target})")
                return (ok, "noop" if ok else msg)

            sentinel = _sentinel_path()
            try:
                sentinel.parent.mkdir(parents=True, exist_ok=True)
                sentinel.write_text(f"{from_mode}->{target}\n", encoding="utf-8")
            except OSError as exc:
                _logger.warning(f"sentinel write failed (continuing): {exc!r}")

            was_accepting = self.accepting_jobs
            if from_mode == "audit" and target != "audit":
                self.accepting_jobs = False
                drained_ok = await self._drain_audit_queue(reason=reason)
                if not drained_ok:
                    _logger.warning(
                        "audit drain timed out; remaining jobs were force-cancelled"
                    )

            try:
                await _write_print_mode_overlay(target)
            except OSError as exc:
                self.accepting_jobs = was_accepting
                await self._clear_sentinel(sentinel)
                await audit_logger.log_event(
                    "printing:mode_transition_failed",
                    details={
                        "from_mode": from_mode,
                        "to_mode": target,
                        "failed_step": "overlay_write",
                        "error": repr(exc),
                    },
                    severity="ERROR",
                )
                return (False, f"overlay write failed: {exc!r}")

            ok, msg = await self.reapply(
                reason=f"mode transition {from_mode}->{target} ({reason})",
            )

            if not ok:
                return await self._rollback_mode_transition(
                    from_mode, target, sentinel, msg
                )

            self.accepting_jobs = False
            await self._clear_sentinel(sentinel)
            await audit_logger.log_event(
                "printing:mode_transition_completed",
                details={
                    "from_mode": from_mode,
                    "to_mode": target,
                    "actor": actor,
                    "reason": reason,
                },
                severity="INFO",
            )
            return (True, f"{from_mode} -> {target}")

    async def _rollback_mode_transition(
        self, from_mode: PrintMode, target: PrintMode, sentinel: Path, error: str
    ) -> tuple[bool, str]:
        try:
            await _write_print_mode_overlay(from_mode)
            restored, rollback_error = await self.reapply(
                reason=f"rollback to {from_mode}"
            )
        except Exception as exc:  # noqa: BLE001
            restored, rollback_error = False, repr(exc)

        if not restored:
            self.accepting_jobs = False
            _logger.error("Printer mode rollback failed: %s", rollback_error)
            await audit_logger.log_event(
                "printing:mode_transition_failed",
                details={
                    "from_mode": from_mode,
                    "to_mode": target,
                    "failed_step": "rollback",
                    "error": rollback_error,
                },
                severity="ERROR",
            )
            return (
                False,
                f"transition failed: {error}. Rollback failed: {rollback_error}",
            )

        self.accepting_jobs = False
        await self._clear_sentinel(sentinel)
        await audit_logger.log_event(
            "printing:mode_transition_rolled_back",
            details={"from_mode": from_mode, "attempted_to": target, "error": error},
            severity="ERROR",
        )
        return (False, f"transition failed, rolled back: {error}")

    async def reapply(
        self, *, reason: str, extra_pins: list[LeasePin] | None = None
    ) -> tuple[bool, str]:
        mode = self.current_mode()
        admin_configured = await is_admin_configured()

        await audit_logger.log_event(
            "printing:reapply_started",
            details={
                "mode": mode,
                "reason": reason,
                "admin_configured": admin_configured,
            },
            severity="INFO",
        )

        if not admin_configured:
            await audit_logger.log_event(
                "printing:reapply_completed",
                details={"mode": mode, "reason": reason, "stage1_noop": True},
                severity="INFO",
            )
            return (True, "stage-1 noop")

        if mode == "audit":
            self.accepting_jobs = False
            await self._reapply_firewall("disabled", reason, [], [])
            self._targets.record([])
            await self._reapply_avahi("disabled", reason, [])
            await self._control_ippeveprinter(mode="disabled")
            return await self._report_reapply_failure(
                mode,
                reason,
                "audit_intake",
                AUDIT_INTAKE_UNAVAILABLE,
                AUDIT_INTAKE_UNAVAILABLE,
            )

        targets, consumers = await self._collect_printer_devices(extra_pins=extra_pins)
        fw_ok, fw_msg = await self._reapply_firewall(mode, reason, targets, consumers)
        if not fw_ok:
            return False, fw_msg

        self._targets.record(targets)
        avahi_ok, avahi_msg = await self._reapply_avahi(mode, reason, targets)
        if not avahi_ok:
            return False, avahi_msg

        daemon_ok, daemon_msg = await self._control_ippeveprinter(mode=mode)
        if not daemon_ok:
            return await self._report_reapply_failure(
                mode,
                reason,
                "ippeveprinter",
                daemon_msg,
                f"ippeveprinter: {daemon_msg}",
            )

        await audit_logger.log_event(
            "printing:reapply_completed",
            details={
                "mode": mode,
                "reason": reason,
                "target_count": len(targets),
                "consumer_count": len(consumers),
            },
            severity="INFO",
        )
        return (True, f"reapplied (mode={mode})")

    def emitted_target_pins(self) -> list[LeasePin]:
        return self._targets.emitted_pins()

    async def _reapply_firewall(
        self, mode: PrintMode, reason: str, targets: list, consumers: list
    ) -> tuple[bool, str]:
        try:
            from .firewall_extension import apply_printer_firewall_rules

            fw_ok, fw_msg = await apply_printer_firewall_rules(
                firewall_service=self._firewall_service,
                mode=mode,
                targets=targets,
                consumers=consumers,
                zones=self._zones,
            )
        except Exception as exc:  # noqa: BLE001
            return await self._report_reapply_failure(
                mode, reason, "firewall", repr(exc), f"firewall apply: {exc!r}"
            )
        if not fw_ok:
            return await self._report_reapply_failure(
                mode, reason, "firewall", fw_msg, f"firewall: {fw_msg}"
            )
        return True, fw_msg

    async def _reapply_avahi(
        self, mode: PrintMode, reason: str, targets: list
    ) -> tuple[bool, str]:
        try:
            from ..smart_home.capabilities import reapply_smart_home_artefacts

            conf_ok, conf_msg = await reapply_smart_home_artefacts(
                device_service=self._device_service,
                firewall_service=self._firewall_service,
                zones_dict=self._zones,
                reason=f"printing:{reason}",
            )
            if not conf_ok:
                _logger.warning(f"avahi conf reapply after printing change: {conf_msg}")
        except Exception as exc:  # noqa: BLE001
            _logger.warning(f"avahi conf reapply skipped: {exc!r}")

        try:
            from .reflector_extension import (
                clear_gadnet_printer_service_file,
                write_gadnet_printer_service_file,
            )

            if mode == "audit" and targets:
                advert_target = targets[0]
                config = get_config()
                avahi_ok, avahi_msg = await write_gadnet_printer_service_file(
                    target=advert_target,
                    service_name=config.network.AIRPRINT_ADVERTISED_NAME,
                    ipp_port=config.network.IPP_LISTEN_PORT,
                )
            else:
                avahi_ok, avahi_msg = await clear_gadnet_printer_service_file()
        except Exception as exc:  # noqa: BLE001
            return await self._report_reapply_failure(
                mode,
                reason,
                "avahi_static_service",
                repr(exc),
                f"avahi service file: {exc!r}",
            )
        if not avahi_ok:
            return await self._report_reapply_failure(
                mode,
                reason,
                "avahi_static_service",
                avahi_msg,
                f"avahi static service: {avahi_msg}",
            )
        return True, avahi_msg

    @staticmethod
    async def _report_reapply_failure(
        mode: PrintMode, reason: str, stage: str, error: str, message: str
    ) -> tuple[bool, str]:
        await audit_logger.log_event(
            "printing:reapply_failed",
            details={"mode": mode, "reason": reason, "stage": stage, "error": error},
            severity="ERROR",
        )
        return False, message

    async def on_lease(self, mac_address: str, ip_address: str) -> None:
        if not self._targets.needs_rebuild(mac_address, ip_address):
            return
        await self.reapply(
            reason=f"printer {mac_address} leased {ip_address}",
            extra_pins=[(mac_address, ip_address, None)],
        )

    async def reconcile_on_boot(self) -> tuple[bool, str]:
        sentinel = _sentinel_path()
        if sentinel.exists():
            try:
                content = sentinel.read_text(encoding="utf-8").strip()
            except OSError:
                content = "<unreadable>"
            await audit_logger.log_event(
                "printing:transition_interrupted_recovered",
                details={"sentinel_content": content},
                severity="WARNING",
            )
            try:
                await _write_print_mode_overlay("disabled")
            except OSError as exc:
                _logger.error(f"force-disable overlay write failed: {exc!r}")
            await self._clear_sentinel(sentinel)

        return await self.reapply(reason="boot reconcile")

    async def _collect_printer_devices(
        self, *, extra_pins: list[LeasePin] | None = None
    ) -> tuple[list, list]:
        targets: list = []
        consumers: list = []
        for zone_id in self._zones:
            zone_devices = await self._device_service.get_zone_devices(zone_id)
            for d in zone_devices:
                if getattr(d, "printer_target", False):
                    targets.append(d)
                if getattr(d, "printer_consumer", False):
                    consumers.append(d)
        targets = await with_lease_ips(
            targets, self._firewall_service, extra_pins=extra_pins
        )
        return targets, consumers

    async def _drain_audit_queue(self, *, reason: str) -> bool:
        config = get_config()
        timeout = config.network.PRINTER_DRAIN_TIMEOUT_SEC
        try:
            from .ipp_proxy import drain_in_flight_jobs

            return await drain_in_flight_jobs(timeout=timeout, reason=reason)
        except ImportError:
            return True

    async def _control_ippeveprinter(self, *, mode: PrintMode) -> tuple[bool, str]:
        action = "start" if mode == "audit" else "stop"
        try:
            rc, _stdout, stderr = await run_command_with_timeout(
                ["doas", "/sbin/rc-service", "ippeveprinter", action],
                timeout=15.0,
            )
        except Exception as exc:  # noqa: BLE001
            if action == "stop":
                _logger.info(f"ippeveprinter stop best-effort failure: {exc!r}")
                return (True, "stop best-effort (exec failed)")
            return (False, f"start exec failed: {exc!r}")

        if rc != 0:
            if action == "stop":
                _logger.info(
                    f"ippeveprinter stop returned rc={rc} stderr={stderr[:200]!r}"
                )
                return (True, "stop best-effort (non-zero)")
            return (False, f"start rc={rc} stderr={stderr[:200]!r}")
        return (True, f"{action} ok")

    async def _clear_sentinel(self, sentinel: Path) -> None:
        try:
            if sentinel.exists():
                sentinel.unlink()
        except OSError as exc:
            _logger.warning(f"sentinel clear failed (non-fatal): {exc!r}")


__all__ = ["PrintModeManager"]
