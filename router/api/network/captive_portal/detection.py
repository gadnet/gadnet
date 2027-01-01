import ipaddress

from fastapi import Request

from ...core.config import _get_system_value
from ...infrastructure.logging.logger_factory import get_module_logger
from ...network.utilities import get_client_ip
from ._vendor_probes import (
    client_held_in_isolation,
    client_setup_captive_released,
    register_vendor_probes,
)

_audit_silent_logger = get_module_logger(__name__)
logger = get_module_logger(__name__)


def resolve_gateway_ip(request: Request, fallback_ip: str) -> str:
    client_host = get_client_ip(request)
    if not client_host:
        return fallback_ip

    try:
        client_addr = ipaddress.ip_address(client_host)

        setup_subnet = ipaddress.ip_network(
            _get_system_value("SETUP_AP_SUBNET", "192.168.100.0/24")
        )
        if client_addr in setup_subnet:
            return _get_system_value("SETUP_AP_IP", "192.168.100.1")

        router_subnet = ipaddress.ip_network(
            _get_system_value("ROUTER_SUBNET", "192.168.1.0/24")
        )
        if client_addr in router_subnet:
            return _get_system_value("ROUTER_IP", "192.168.1.1")
    except ValueError as _silent_err:
        _audit_silent_logger.debug(
            f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
        )

    return fallback_ip


def register_detection_routes(
    app, setup_ip: str, setup_domain: str, https_port: int
) -> None:
    del setup_ip, setup_domain, https_port

    def _setup_active() -> bool:
        try:
            from .portal import _is_setup_mode

            return _is_setup_mode()
        except Exception:
            return False

    register_vendor_probes(
        app,
        mode="http",
        setup_active_callable=_setup_active,
        client_captive_callable=client_held_in_isolation,
        client_setup_released_callable=client_setup_captive_released,
    )
