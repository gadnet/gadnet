from __future__ import annotations

from typing import TYPE_CHECKING

from ...core.admin_state import is_admin_configured
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.system.subprocess_manager import run_command_with_timeout
from .mdns_reflector import MDNSReflectorConfigManager

if TYPE_CHECKING:
    from ..zones.models import NetworkZone
    from ..zones.services.device_service import DeviceService
    from ..zones.services.firewall_service import FirewallService

_logger = get_module_logger(__name__)


async def _printer_bridges(
    device_service: DeviceService,
    zones_dict: dict[str, NetworkZone],
) -> list[str]:
    from ..printing.reflector_extension import printer_bridges_for_smart_home
    from .participants import is_mdns_participant

    printers = []
    for zone_id in zones_dict:
        for d in await device_service.get_zone_devices(zone_id):
            if not is_mdns_participant(d):
                continue
            if getattr(d, "printer_target", False) or getattr(
                d, "printer_consumer", False
            ):
                printers.append(d)
    if not printers:
        return []
    return printer_bridges_for_smart_home(
        printer_targets=printers, zones_dict=zones_dict
    )


async def reapply_smart_home_artefacts(
    *,
    device_service: DeviceService,
    firewall_service: FirewallService,
    zones_dict: dict[str, NetworkZone],
    reason: str,
) -> tuple[bool, str]:
    admin_configured = await is_admin_configured()

    await audit_logger.log_event(
        "smart_home:reapply_started",
        details={"reason": reason, "admin_configured": admin_configured},
        severity="INFO",
    )

    reflector = MDNSReflectorConfigManager(
        device_service=device_service,
        zones_dict=zones_dict,
    )

    from ...core.config import _resolve_mdns_reflector_enabled

    if admin_configured and _resolve_mdns_reflector_enabled():
        devices = await reflector.collect_active_devices()
        printer_bridges = await _printer_bridges(device_service, zones_dict)
    else:
        devices = []
        printer_bridges = []

    try:
        avahi_ok, avahi_msg = await reflector.apply_configuration(
            extra_bridges=printer_bridges
        )
    except Exception as exc:  # noqa: BLE001
        await audit_logger.log_event(
            "smart_home:reapply_failed",
            details={
                "reason": reason,
                "stage": "mdns_reflector",
                "error": repr(exc),
            },
            severity="ERROR",
        )
        return (False, f"mdns_reflector failed: {exc!r}")

    if not avahi_ok:
        await audit_logger.log_event(
            "smart_home:reapply_failed",
            details={
                "reason": reason,
                "stage": "mdns_reflector",
                "error": avahi_msg,
            },
            severity="ERROR",
        )
        return (False, f"mdns_reflector: {avahi_msg}")

    try:
        fw_ok, fw_msg = await firewall_service.apply_smart_home_firewall_rules(
            devices=devices,
        )
    except Exception as exc:  # noqa: BLE001
        await audit_logger.log_event(
            "smart_home:reapply_failed",
            details={
                "reason": reason,
                "stage": "firewall",
                "error": repr(exc),
            },
            severity="ERROR",
        )
        return (False, f"firewall apply failed: {exc!r}")

    if not fw_ok:
        await audit_logger.log_event(
            "smart_home:reapply_failed",
            details={"reason": reason, "stage": "firewall", "error": fw_msg},
            severity="ERROR",
        )
        return (False, f"firewall: {fw_msg}")

    await audit_logger.log_event(
        "smart_home:reapply_succeeded",
        details={
            "reason": reason,
            "device_count": len(devices),
            "admin_configured": admin_configured,
        },
        severity="INFO",
    )
    return (True, "reapplied")


async def disable_smart_home_artefacts(
    *,
    device_service: DeviceService,
    firewall_service: FirewallService,
    zones_dict: dict[str, NetworkZone],
    reason: str,
) -> tuple[bool, str]:
    await audit_logger.log_event(
        "smart_home:reflector_disabled",
        details={"reason": reason},
        severity="INFO",
    )

    reflector = MDNSReflectorConfigManager(
        device_service=device_service,
        zones_dict=zones_dict,
    )
    try:
        avahi_ok, avahi_msg = await reflector.apply_configuration()
    except Exception as exc:  # noqa: BLE001
        await audit_logger.log_event(
            "smart_home:reflector_disable_failed",
            details={"reason": reason, "stage": "stub_write", "error": repr(exc)},
            severity="ERROR",
        )
        return (False, f"stub write failed: {exc!r}")

    if not avahi_ok:
        await audit_logger.log_event(
            "smart_home:reflector_disable_failed",
            details={"reason": reason, "stage": "stub_write", "error": avahi_msg},
            severity="ERROR",
        )
        return (False, f"stub write: {avahi_msg}")

    try:
        fw_ok, fw_msg = await firewall_service.tear_down_smart_home_firewall_rules()
    except Exception as exc:  # noqa: BLE001
        await audit_logger.log_event(
            "smart_home:reflector_disable_failed",
            details={
                "reason": reason,
                "stage": "firewall_teardown",
                "error": repr(exc),
            },
            severity="ERROR",
        )
        return (False, f"firewall tear-down failed: {exc!r}")

    if not fw_ok:
        await audit_logger.log_event(
            "smart_home:reflector_disable_failed",
            details={"reason": reason, "stage": "firewall_teardown", "error": fw_msg},
            severity="ERROR",
        )
        return (False, f"firewall: {fw_msg}")

    try:
        rc, _stdout, stderr = await run_command_with_timeout(
            ["doas", "/sbin/rc-service", "avahi-daemon", "stop"],
            timeout=10.0,
        )
        if rc != 0:
            _logger.info(f"avahi-daemon stop returned rc={rc} stderr={stderr[:200]!r}")
    except Exception as exc:  # noqa: BLE001
        _logger.info(f"avahi-daemon stop failed (non-fatal): {exc!r}")

    await audit_logger.log_event(
        "smart_home:reflector_disable_succeeded",
        details={"reason": reason},
        severity="INFO",
    )
    return (True, "disabled")


__all__ = ["reapply_smart_home_artefacts", "disable_smart_home_artefacts"]
