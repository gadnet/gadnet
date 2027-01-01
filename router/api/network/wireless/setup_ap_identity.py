#!/usr/bin/env python3

from ...infrastructure.logging.logger_factory import get_module_logger

logger = get_module_logger(__name__)


def get_live_setup_ssid() -> str | None:
    try:
        from .. import setup_ap_manager
        from .setup_ap import APStatus

        ap_info = getattr(setup_ap_manager, "ap_info", None)
        if not ap_info:
            return None
        ssid = getattr(ap_info, "ssid", None)
        if not ssid:
            return None
        if getattr(ap_info, "status", None) not in (
            APStatus.STARTING,
            APStatus.RUNNING,
        ):
            return None
        return str(ssid)
    except Exception as exc:  # pragma: no cover
        logger.debug(f"Setup AP SSID lookup failed: {exc}")
        return None


def get_setup_ssid_label() -> str:
    from ...core.config import _get_system_value

    return get_live_setup_ssid() or _get_system_value("SETUP_AP_SSID", "GADNET-Setup")
