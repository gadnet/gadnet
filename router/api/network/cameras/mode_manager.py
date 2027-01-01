from __future__ import annotations

import asyncio
import os
from pathlib import Path
from typing import TYPE_CHECKING

from api.project_paths import PROJECT_ROOT

from ...core.admin_state import is_admin_configured
from ...core.config import (
    _printing_overlay_path,
    _resolve_camera_mode,
)
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger
from ..dns_filter.unbound_utils import atomic_write
from ..pinhole_targets import LeasePin, PinholeTargetTracker, with_lease_ips
from .firewall_extension import apply_camera_firewall_rules
from .models import CameraMode

if TYPE_CHECKING:
    from ..zones.models import NetworkZone
    from ..zones.services.device_service import DeviceService
    from ..zones.services.firewall_service import FirewallService

_logger = get_module_logger(__name__)

_SENTINEL_NAME = ".camera-transition-in-progress"


def _sentinel_path() -> Path:
    from ...core.config import IS_DEVELOPMENT, IS_WINDOWS

    if IS_WINDOWS or IS_DEVELOPMENT:
        repo_root = PROJECT_ROOT
        return Path(repo_root) / "config" / "cameras" / _SENTINEL_NAME
    return Path("/etc/gadnet/cameras") / _SENTINEL_NAME


async def _write_camera_mode_overlay(mode: CameraMode) -> None:
    path = Path(_printing_overlay_path("camera_mode"))
    path.parent.mkdir(parents=True, exist_ok=True)
    await atomic_write(path, mode + "\n")


class CameraModeManager:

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

    def current_mode(self) -> CameraMode:
        return _resolve_camera_mode()

    async def collect_devices(
        self, *, extra_pins: list[LeasePin] | None = None
    ) -> tuple[list, list]:
        cameras: list = []
        recorders: list = []
        for zone_id in self._zones:
            for d in await self._device_service.get_zone_devices(zone_id):
                if getattr(d, "camera_target", False):
                    cameras.append(d)
                if getattr(d, "camera_recorder", False):
                    recorders.append(d)
        cameras = await with_lease_ips(
            cameras, self._firewall_service, extra_pins=extra_pins
        )
        return (cameras, recorders)

    async def reapply(
        self, *, reason: str, extra_pins: list[LeasePin] | None = None
    ) -> tuple[bool, str]:
        mode = self.current_mode()
        admin_configured = await is_admin_configured()

        await audit_logger.log_event(
            "cameras:reapply_started",
            details={
                "reason": reason,
                "mode": mode,
                "admin_configured": admin_configured,
            },
            severity="INFO",
        )

        effective: CameraMode = mode if admin_configured else "disabled"

        cameras, recorders = (
            await self.collect_devices(extra_pins=extra_pins)
            if effective != "disabled"
            else ([], [])
        )

        ok, msg = await apply_camera_firewall_rules(
            firewall_service=self._firewall_service,
            mode=effective,
            cameras=cameras,
            recorders=recorders,
        )
        if ok:
            self._targets.record(cameras)

        await audit_logger.log_event(
            "cameras:reapply_succeeded" if ok else "cameras:reapply_failed",
            details={"reason": reason, "mode": effective, "detail": msg},
            severity="INFO" if ok else "ERROR",
        )
        return (ok, msg)

    def emitted_target_pins(self) -> list[LeasePin]:
        return self._targets.emitted_pins()

    async def on_lease(self, mac_address: str, ip_address: str) -> None:
        if not self._targets.needs_rebuild(mac_address, ip_address):
            return
        await self.reapply(
            reason=f"camera {mac_address} leased {ip_address}",
            extra_pins=[(mac_address, ip_address, None)],
        )

    async def apply_mode_transition(
        self, target: CameraMode, *, actor: str, reason: str
    ) -> tuple[bool, str]:
        async with self._lock:
            from_mode = self.current_mode()
            await audit_logger.log_event(
                "cameras:mode_transition_started",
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
                    "cameras:mode_transition_failed",
                    details={
                        "from_mode": from_mode,
                        "to_mode": target,
                        "failed_step": "stage1_gate",
                    },
                    severity="WARNING",
                )
                return (False, "stage-1: admin not configured")

            if from_mode == target:
                ok, msg = await self.reapply(reason=f"noop transition ({target})")
                return (ok, "noop" if ok else msg)

            sentinel = _sentinel_path()
            try:
                sentinel.parent.mkdir(parents=True, exist_ok=True)
                sentinel.write_text(f"{from_mode}->{target}\n", encoding="utf-8")
            except OSError as exc:
                _logger.warning(f"sentinel write failed (continuing): {exc!r}")

            try:
                await _write_camera_mode_overlay(target)
            except OSError as exc:
                await self._clear_sentinel(sentinel)
                await audit_logger.log_event(
                    "cameras:mode_transition_failed",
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
                reason=f"mode transition {from_mode}->{target} ({reason})"
            )

            if not ok:
                try:
                    await _write_camera_mode_overlay(from_mode)
                    await self.reapply(reason=f"rollback to {from_mode}")
                except Exception as exc:  # noqa: BLE001
                    _logger.error(f"rollback failed: {exc!r}")
                await audit_logger.log_event(
                    "cameras:mode_transition_rolled_back",
                    details={
                        "from_mode": from_mode,
                        "attempted_to": target,
                        "error": msg,
                    },
                    severity="ERROR",
                )
                await self._clear_sentinel(sentinel)
                return (False, f"transition failed, rolled back: {msg}")

            if from_mode == "preview" and target != "preview":
                from .preview import camera_preview_service

                await camera_preview_service.shutdown()

            await self._clear_sentinel(sentinel)
            await audit_logger.log_event(
                "cameras:mode_transition_completed",
                details={
                    "from_mode": from_mode,
                    "to_mode": target,
                    "actor": actor,
                    "reason": reason,
                },
                severity="INFO",
            )
            return (True, f"{from_mode} -> {target}")

    async def reconcile_on_boot(self) -> tuple[bool, str]:
        sentinel = _sentinel_path()
        if sentinel.exists():
            try:
                content = sentinel.read_text(encoding="utf-8").strip()
            except OSError:
                content = "<unreadable>"
            await audit_logger.log_event(
                "cameras:transition_sentinel_found",
                details={"sentinel": content},
                severity="WARNING",
            )
            await self._clear_sentinel(sentinel)
        return await self.reapply(reason="boot reconcile")

    @staticmethod
    async def _clear_sentinel(path: Path) -> None:
        try:
            path.unlink(missing_ok=True)
        except OSError as exc:
            _logger.warning(f"sentinel clear failed: {exc!r}")


__all__ = ["CameraModeManager"]
