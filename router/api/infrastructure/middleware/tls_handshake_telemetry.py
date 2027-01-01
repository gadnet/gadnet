from __future__ import annotations

import asyncio
import importlib
import ipaddress
from collections import OrderedDict
from typing import TYPE_CHECKING

from ...certificates.tls_groups import negotiated_group
from ..http.client_ip import get_client_ip
from ..logging.logger_factory import get_module_logger

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    from fastapi import Request
    from starlette.responses import Response

logger = get_module_logger(__name__)

_TLS_TELEMETRY_CACHE: OrderedDict[tuple[str, str], None] = OrderedDict()
_TLS_TELEMETRY_CACHE_MAX = 4096

_INFLIGHT_EMITS: set[asyncio.Task] = set()


def _record_emission(key: tuple[str, str]) -> bool:
    if key in _TLS_TELEMETRY_CACHE:
        _TLS_TELEMETRY_CACHE.move_to_end(key)
        return False
    _TLS_TELEMETRY_CACHE[key] = None
    if len(_TLS_TELEMETRY_CACHE) > _TLS_TELEMETRY_CACHE_MAX:
        _TLS_TELEMETRY_CACHE.popitem(last=False)
    return True


def _extract_ssl_facts(request: Request) -> dict[str, object | None] | None:
    transport = request.scope.get("transport") if request.scope else None
    if transport is None:
        return None
    get_extra_info = getattr(transport, "get_extra_info", None)
    if get_extra_info is None:
        return None
    ssl_object = get_extra_info("ssl_object")
    if ssl_object is None:
        return None

    cipher_tuple = ssl_object.cipher() if hasattr(ssl_object, "cipher") else None
    cipher_name = cipher_tuple[0] if cipher_tuple else None
    version = getattr(ssl_object, "version", None)
    tls_version = (
        version() if callable(version) else (cipher_tuple[1] if cipher_tuple else None)
    )
    group_name = negotiated_group(ssl_object)

    session = getattr(ssl_object, "session", None)
    session_id = getattr(session, "id", b"") if session is not None else b""
    session_id_hex = session_id.hex() if isinstance(session_id, bytes) else ""
    if not session_id_hex:
        session_id_hex = f"t{id(transport):x}"

    pq_leaf_served = False
    try:
        from ...certificates.ssl_manager import get_pq_ssl_context

        pq_ctx = get_pq_ssl_context()
        if pq_ctx is not None:
            current_ctx = getattr(ssl_object, "context", None)
            pq_leaf_served = current_ctx is pq_ctx
    except Exception:
        pq_leaf_served = False

    return {
        "cipher": cipher_name,
        "tls_version": tls_version,
        "group": group_name,
        "session_id": session_id_hex,
        "pq_leaf_served": pq_leaf_served,
    }


_UVICORN_HTTP_PROTOCOL_MODULES = (
    "uvicorn.protocols.http.h11_impl",
    "uvicorn.protocols.http.httptools_impl",
)


def install_uvicorn_transport_scope() -> int:
    installed = 0
    for module_name in _UVICORN_HTTP_PROTOCOL_MODULES:
        try:
            module = importlib.import_module(module_name)
        except Exception:
            continue
        cycle_cls = getattr(module, "RequestResponseCycle", None)
        if not isinstance(cycle_cls, type):
            continue
        if getattr(cycle_cls, "_gadnet_exposes_transport", False):
            installed += 1
            continue

        class _TransportScopedCycle(cycle_cls):  # type: ignore[valid-type,misc]

            _gadnet_exposes_transport = True

            def __init__(self, *args: object, **kwargs: object) -> None:
                super().__init__(*args, **kwargs)
                try:
                    self.scope["transport"] = self.transport
                except Exception:  # pragma: no cover
                    pass

        _TransportScopedCycle.__name__ = cycle_cls.__name__
        _TransportScopedCycle.__qualname__ = cycle_cls.__qualname__
        module.RequestResponseCycle = _TransportScopedCycle
        installed += 1

    if installed:
        logger.info(
            "TLS handshake telemetry: transport exposed in ASGI scope for "
            "%d uvicorn HTTP implementation(s) (PQC-A-04)",
            installed,
        )
    else:
        logger.warning(
            "TLS handshake telemetry: could not expose the connection "
            "transport in the ASGI scope; no tls_handshake events will be "
            "recorded and the PQC panel's 24h window stays empty"
        )
    return installed


_LOCAL_PROBE_PATHS = frozenset({"/livez", "/health"})


def _is_loopback(address: str) -> bool:
    try:
        return ipaddress.ip_address(address).is_loopback
    except ValueError:
        return False


class TLSHandshakeTelemetryMiddleware:

    def __init__(self) -> None:
        get_module_logger(__name__).info(
            "TLSHandshakeTelemetryMiddleware initialized (PQC-A-01)"
        )

    async def __call__(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        client_ip = get_client_ip(request) or "-"
        facts = (
            None
            if _is_loopback(client_ip) and request.url.path in _LOCAL_PROBE_PATHS
            else _extract_ssl_facts(request)
        )
        if facts is not None and facts.get("session_id"):
            session_id = facts.get("session_id")
            cache_key = (client_ip, session_id if isinstance(session_id, str) else "")
            if _record_emission(cache_key):
                task = asyncio.create_task(_emit_handshake_event(client_ip, facts))
                _INFLIGHT_EMITS.add(task)
                task.add_done_callback(_INFLIGHT_EMITS.discard)
        return await call_next(request)


async def _emit_handshake_event(
    client_ip: str,
    facts: dict[str, object | None],
) -> None:
    try:
        from ...certificates.ssl_manager import HYBRID_PQC_GROUPS
        from ..logging.audit_logger import audit_logger

        group_val = facts.get("group") or "unknown"
        group = group_val if isinstance(group_val, str) else "unknown"
        tls_version_val = facts.get("tls_version") or "unknown"
        cipher_val = facts.get("cipher") or "unknown"
        await audit_logger.log_security_event(
            event_type="tls_handshake",
            ip_address=client_ip,
            details={
                "tls_version": (
                    tls_version_val if isinstance(tls_version_val, str) else "unknown"
                ),
                "cipher": cipher_val if isinstance(cipher_val, str) else "unknown",
                "group": group,
                "hybrid_pqc": group in HYBRID_PQC_GROUPS,
                "pq_leaf_served": bool(facts.get("pq_leaf_served")),
            },
            severity="low",
        )
    except Exception as exc:  # pragma: no cover
        logger.debug("TLS handshake telemetry emit failed (%s); skipping", exc)
