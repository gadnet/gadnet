from __future__ import annotations

import hashlib
import json
import re
import secrets
import time
from pathlib import Path
from typing import Any

from cryptography import x509
from fastapi import Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from ..core.config import (
    WPAgentConfig,
    _get_system_value,
    get_config,
    router_hostname,
)
from ..core.database import db
from ..infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)

PLUGIN_HOST_SUFFIX_DEFAULT = "plugin.gadnet"
SESSION_COOKIE = "__Host-gadnet_plugin"
OPEN_PATH = "/_gadnet/open"

_TICKET_TTL_SECONDS = 60
_LABEL_BY_AGENT = "wp_agent:host_label:"
_AGENT_BY_LABEL = "wp_agent:host_agent:"
_TICKET_PREFIX = "wp_agent:tunnel_ticket:"
_SESSION_PREFIX = "wp_agent:tunnel_session:"
_WITHDRAWN_PREFIX = "wp_agent:tunnel_withdrawn:"

_LABEL_RE = re.compile(r"^[a-f0-9]{16}$")
_SUFFIX_RE = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)
_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

_CSP = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline' 'unsafe-eval'; "
    "worker-src 'self' blob:; "
    "child-src 'self' blob:; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: blob: https://secure.gravatar.com https://s.w.org "
    "https://ps.w.org https://ts.w.org; "
    "font-src 'self' data:; "
    "connect-src 'self'; "
    "frame-ancestors 'self'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "object-src 'none'"
)


def plugin_host_suffix() -> str:
    raw = _get_system_value("PLUGIN_HOST_SUFFIX", PLUGIN_HOST_SUFFIX_DEFAULT)
    suffix = str(raw or "").strip().lower().strip(".")
    if not _SUFFIX_RE.fullmatch(suffix):
        return ""
    panel = router_hostname().strip().lower()
    if "." in panel and (suffix == panel or suffix.endswith(f".{panel}")):
        return ""
    return suffix


def split_plugin_host(host_header: str) -> tuple[bool, str]:
    suffix = plugin_host_suffix()
    name = (host_header or "").strip().lower().partition(":")[0].rstrip(".")
    if not suffix or not (name == suffix or name.endswith(f".{suffix}")):
        return False, ""
    label = name[: -len(suffix) - 1] if name != suffix else ""
    return True, label if _LABEL_RE.fullmatch(label) else ""


def tunnel_configured() -> bool:
    return bool(WPAgentConfig().WP_AGENT_ENABLED)


def plugin_san_names() -> list[str]:
    try:
        suffix = plugin_host_suffix()
        if not suffix or not tunnel_configured():
            return []
        name = f"*.{suffix}"
        from ..certificates.internal_ca import (
            InternalCAManager,
            get_internal_ca_manager,
        )

        issuer_path = Path(str(get_internal_ca_manager().intermediate_ca_cert))
        issuer = x509.load_pem_x509_certificate(issuer_path.read_bytes())
        if InternalCAManager._name_constraint_violations(issuer, [x509.DNSName(name)]):
            _logger.error(
                "PLUGIN_HOST_SUFFIX %s is outside the Intermediate CA name "
                "constraints; the plugin host stays disabled",
                suffix,
            )
            return []
    except Exception as exc:  # noqa: BLE001
        _logger.warning("plugin host name not certified: %s", type(exc).__name__)
        return []
    return [name]


def plugin_host_certified() -> bool:
    suffix = plugin_host_suffix()
    if not suffix:
        return False
    try:
        path = Path(str(get_config().security.SERVER_CERT_PATH))
        cert = x509.load_pem_x509_certificate(path.read_bytes())
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        names = san.value.get_values_for_type(x509.DNSName)
    except Exception as exc:  # noqa: BLE001
        _logger.debug("server certificate not readable: %s", type(exc).__name__)
        return False
    return f"*.{suffix}" in {n.lower() for n in names}


def plugin_dns_lines() -> list[str]:
    suffix = plugin_host_suffix()
    if not suffix or not tunnel_configured():
        return []
    from ipaddress import IPv4Address

    router_ip = str(IPv4Address(str(_get_system_value("ROUTER_IP", "192.168.1.1"))))
    return [
        f'    local-zone: "{suffix}." redirect',
        f'    local-data: "{suffix}. IN A {router_ip}"',
    ]


async def refresh_plugin_dns() -> None:
    try:
        from ..network.dns_filter.local_records import get_local_dns_manager

        if not await get_local_dns_manager().reload():
            _logger.warning("plugin domain not applied to the DNS front")
    except Exception as exc:  # noqa: BLE001
        _logger.warning("plugin domain refresh failed: %s", type(exc).__name__)


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


async def _load(key: str) -> dict[str, Any] | None:
    raw = await db.get(key)
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8")
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            return None
    return raw if isinstance(raw, dict) else None


async def host_label(agent_id: str) -> str:
    key = f"{_LABEL_BY_AGENT}{agent_id}"
    await db.set_nx(key, json.dumps({"label": secrets.token_hex(8)}))
    label = str((await _load(key) or {}).get("label", ""))
    if not _LABEL_RE.fullmatch(label):
        raise RuntimeError("plugin host label unavailable")
    if not await db.set(
        f"{_AGENT_BY_LABEL}{label}", json.dumps({"agent_id": agent_id})
    ):
        raise RuntimeError("plugin host label not stored")
    return label


async def forget_host_label(agent_id: str) -> None:
    key = f"{_LABEL_BY_AGENT}{agent_id}"
    label = str((await _load(key) or {}).get("label", ""))
    if label:
        await db.delete(f"{_AGENT_BY_LABEL}{label}")
    await db.delete(key)


async def issue_open_url(agent_id: str, username: str, client_ip: str) -> str:
    label = await host_label(agent_id)
    token = secrets.token_urlsafe(32)
    grant = {
        "agent_id": agent_id,
        "username": username,
        "ip": client_ip,
        "issued_at": time.time(),
    }
    if not await db.set(
        f"{_TICKET_PREFIX}{_digest(token)}",
        json.dumps(grant),
        expire=_TICKET_TTL_SECONDS,
    ):
        raise RuntimeError("plugin ticket not stored")
    port = int(_get_system_value("GADNET_PORT", 8443, int))
    return f"https://{label}.{plugin_host_suffix()}:{port}{OPEN_PATH}?token={token}"


async def withdraw_sessions_for_user(username: str) -> None:
    await _withdraw(f"user:{username}")


async def withdraw_sessions_for_address(client_ip: str) -> None:
    await _withdraw(f"ip:{client_ip}")


async def withdraw_sessions_for_agent(agent_id: str) -> None:
    await _withdraw(f"agent:{agent_id}")


async def withdraw_all_sessions() -> None:
    await _withdraw("all")


async def _withdraw(subject: str) -> None:
    ttl = WPAgentConfig().WP_AGENT_TUNNEL_SESSION_SECONDS + _TICKET_TTL_SECONDS
    if not await db.set(
        f"{_WITHDRAWN_PREFIX}{subject}", json.dumps({"at": time.time()}), expire=ttl
    ):
        raise RuntimeError("plugin session withdrawal not stored")


async def _grant_stands(grant: dict[str, Any], agent_id: str, client_ip: str) -> bool:
    username = str(grant.get("username", ""))
    if not username or grant.get("agent_id") != agent_id:
        return False
    if grant.get("ip") != client_ip:
        return False
    issued_at = float(grant.get("issued_at", 0))
    for subject in ("all", f"user:{username}", f"ip:{client_ip}", f"agent:{agent_id}"):
        withdrawn = await _load(f"{_WITHDRAWN_PREFIX}{subject}")
        if withdrawn and issued_at <= float(withdrawn.get("at", 0)):
            return False
    from ..infrastructure.middleware.admin_cert import AdminCertificateMiddleware

    return await AdminCertificateMiddleware._is_active_admin(username)


def refusal(request: Request, status_code: int, code: str, text: str) -> Response:
    if "text/html" in request.headers.get("accept", ""):
        return HTMLResponse(
            "<!doctype html><meta charset=utf-8><title>GADNET</title>" f"<p>{text}</p>",
            status_code=status_code,
        )
    return JSONResponse({"error": code}, status_code=status_code)


def _is_cross_origin_write(request: Request, origin: str) -> bool:
    if request.method in _SAFE_METHODS:
        return False
    sent = request.headers.get("origin")
    if sent is not None:
        return sent.lower() != origin
    return request.headers.get("sec-fetch-site", "") != "same-origin"


async def _open(request: Request, agent_id: str, client_ip: str) -> Response:
    token = request.query_params.get("token", "")
    key = f"{_TICKET_PREFIX}{_digest(token)}"
    grant = await _load(key) if token and request.method == "GET" else None
    if (
        grant is None
        or not await db.set_nx(f"{key}:used", "1", expire=_TICKET_TTL_SECONDS * 2)
        or not await _grant_stands(grant, agent_id, client_ip)
    ):
        return refusal(
            request,
            403,
            "plugin_ticket_invalid",
            "This link has expired. Open the site again from the GADNET panel.",
        )
    await db.delete(key)
    ttl = WPAgentConfig().WP_AGENT_TUNNEL_SESSION_SECONDS
    session = secrets.token_urlsafe(32)
    if not await db.set(
        f"{_SESSION_PREFIX}{_digest(session)}", json.dumps(grant), expire=ttl
    ):
        return refusal(request, 503, "plugin_session_unavailable", "Try again.")
    response = RedirectResponse("/wp-admin/", status_code=303)
    response.set_cookie(
        SESSION_COOKIE,
        session,
        max_age=ttl,
        httponly=True,
        secure=True,
        samesite="lax",
        path="/",
    )
    return response


async def handle_plugin_request(request: Request, label: str) -> Response:
    from ..core.admin_state import household_surface_active
    from ..infrastructure.http.client_ip import get_client_ip
    from .tunnel import forward_wp_admin_request

    entry = await _load(f"{_AGENT_BY_LABEL}{label}") if label else None
    if entry is None or not tunnel_configured() or not household_surface_active():
        return refusal(request, 404, "not_found", "Not found.")
    agent_id = str(entry.get("agent_id", ""))
    client_ip = get_client_ip(request)

    if request.url.path == OPEN_PATH:
        return await _open(request, agent_id, client_ip)

    session = request.cookies.get(SESSION_COOKIE, "")
    grant = await _load(f"{_SESSION_PREFIX}{_digest(session)}") if session else None
    if grant is None or not await _grant_stands(grant, agent_id, client_ip):
        return refusal(
            request,
            401,
            "plugin_session_required",
            "Your session has ended. Open the site again from the GADNET panel.",
        )
    origin = f"https://{request.headers.get('host', '').strip().lower()}"
    if _is_cross_origin_write(request, origin):
        return refusal(request, 403, "cross_origin_write", "Request refused.")
    if request.url.path == "/":
        return RedirectResponse("/wp-admin/", status_code=303)
    return await forward_wp_admin_request(
        request,
        agent_id,
        request.url.path.lstrip("/"),
        actor=str(grant["username"]),
        origin=origin,
    )


class PluginHostMiddleware:

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return
        host = ""
        for name, value in scope.get("headers", []):
            if name == b"host":
                host = value.decode("latin-1")
                break
        is_plugin, label = split_plugin_host(host)
        if not is_plugin:
            await self.app(scope, receive, send)
            return
        if scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": 1008})
            return
        request = Request(scope, receive)
        try:
            response = await handle_plugin_request(request, label)
        except Exception as exc:  # noqa: BLE001
            _logger.error("plugin host request failed: %s", type(exc).__name__)
            response = JSONResponse({"error": "plugin_host_error"}, status_code=502)
        headers = response.headers
        headers["Content-Security-Policy"] = _CSP
        headers["X-Content-Type-Options"] = "nosniff"
        headers["X-Frame-Options"] = "SAMEORIGIN"
        headers["Referrer-Policy"] = "same-origin"
        headers["Cross-Origin-Opener-Policy"] = "same-origin"
        headers["Cross-Origin-Resource-Policy"] = "same-origin"
        headers["X-Robots-Tag"] = "noindex, nofollow"
        headers.setdefault("Cache-Control", "no-store")
        await response(scope, receive, send)


__all__ = [
    "OPEN_PATH",
    "SESSION_COOKIE",
    "PluginHostMiddleware",
    "forget_host_label",
    "handle_plugin_request",
    "issue_open_url",
    "plugin_dns_lines",
    "plugin_host_certified",
    "plugin_host_suffix",
    "plugin_san_names",
    "refresh_plugin_dns",
    "refusal",
    "split_plugin_host",
    "withdraw_all_sessions",
    "withdraw_sessions_for_address",
    "withdraw_sessions_for_agent",
    "withdraw_sessions_for_user",
]
