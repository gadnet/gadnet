from __future__ import annotations

import re
import secrets
from urllib.parse import urlsplit

from fastapi import Request, Response, status
from fastapi.responses import JSONResponse

from ..certificates.tls_peer import get_tls_peer_cert_pem
from ..core.config import WPAgentConfig
from ..infrastructure.logging.audit_logger import audit_logger
from . import store
from .host_settings import settings_of
from .stream import WPAgentTunnelError, is_agent_connected, send_tunnel_request

_ALLOWED_PREFIXES = (
    "/wp-admin",
    "/wp-login.php",
    "/wp-includes",
    "/wp-content",
    "/wp-json",
    "/favicon.ico",
)

_STATIC_ASSET_PREFIXES = (
    "/wp-includes/",
    "/wp-content/",
    "/wp-admin/css/",
    "/wp-admin/js/",
    "/wp-admin/images/",
)

_STATIC_ASSET_EXTENSIONS = (
    ".js",
    ".css",
    ".svg",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".ico",
    ".woff",
    ".woff2",
    ".ttf",
)


def _is_static_wp_asset(norm_path: str) -> bool:
    low = norm_path.lower()
    return low.startswith(_STATIC_ASSET_PREFIXES) and low.endswith(
        _STATIC_ASSET_EXTENSIONS
    )


_GADNET_COOKIE_PREFIXES = ("__host-", "gadnet_")
_GADNET_COOKIE_NAMES = frozenset({"csrftoken", "csrf_token"})
_TUNNEL_ACTOR_HEADER = "X-GADNET-Tunnel-Actor"
_TUNNEL_REQ_ID_HEADER = "X-GADNET-Tunnel-Request-Id"
_ACTOR_DISALLOWED_RE = re.compile(r"[^A-Za-z0-9._@:-]")

_HOP_BY_HOP_REQUEST = frozenset(
    {
        "host",
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "content-length",
        "accept-encoding",
        "x-csrf-token",
    }
)

_ALLOWED_RESPONSE_HEADERS = frozenset(
    {
        "accept-ranges",
        "allow",
        "content-disposition",
        "content-language",
        "content-range",
        "content-type",
        "etag",
        "expires",
        "last-modified",
        "link",
        "vary",
        "x-redirect-by",
    }
)

_WP_SEGMENTS = r"wp-admin|wp-login\.php|wp-includes|wp-content|wp-json|favicon\.ico"


def _is_valid_subpath(subpath: str) -> tuple[bool, str]:
    raw = "/" + (subpath or "").lstrip("/")
    if any(ch in raw for ch in ("\x00", "\r", "\n", "\\")) or "//" in raw:
        return False, ""
    if any(seg == ".." for seg in raw.split("/")):
        return False, ""
    for prefix in _ALLOWED_PREFIXES:
        if raw == prefix or raw.startswith(prefix + "/"):
            return True, raw
    return False, ""


def _sanitize_actor_header(username: str) -> str:
    cleaned = _ACTOR_DISALLOWED_RE.sub("", (username or "").strip())[:64]
    return cleaned or "unknown"


def _strip_gadnet_cookies(cookie_header: str) -> str:
    if not cookie_header:
        return ""
    kept: list[str] = []
    for part in cookie_header.split(";"):
        item = part.strip()
        if not item or "=" not in item:
            continue
        name = item.split("=", 1)[0].strip().lower()
        if name in _GADNET_COOKIE_NAMES or name.startswith(_GADNET_COOKIE_PREFIXES):
            continue
        kept.append(item)
    return "; ".join(kept)


def _rewrite_set_cookie(raw_cookie: str) -> str:
    parts = [p.strip() for p in raw_cookie.split(";") if p.strip()]
    if not parts or "=" not in parts[0]:
        return ""
    name = parts[0].split("=", 1)[0].strip().lower()
    if name in _GADNET_COOKIE_NAMES or name.startswith(_GADNET_COOKIE_PREFIXES):
        return ""
    kept = [parts[0]]
    has_secure = False
    has_samesite = False
    for attr in parts[1:]:
        low = attr.lower()
        if low.startswith("domain="):
            continue
        has_secure = has_secure or low == "secure"
        has_samesite = has_samesite or low.startswith("samesite=")
        kept.append(attr)
    if not has_secure:
        kept.append("Secure")
    if not has_samesite:
        kept.append("SameSite=Lax")
    return "; ".join(kept)


def _site_origin(site_url: str) -> str:
    if not site_url:
        return ""
    parts = urlsplit(site_url.strip())
    if parts.scheme in ("http", "https") and parts.netloc:
        return f"{parts.scheme}://{parts.netloc}"
    return ""


def _rewrite_location(location: str, origin: str, site_url: str) -> str:
    loc = location.strip()
    site = _site_origin(site_url)
    if site and loc.startswith(site + "/"):
        rest = loc[len(site) :]
        if _is_valid_subpath(urlsplit(rest).path)[0]:
            return origin + rest
    return loc


def _rewrite_html_body(body: bytes, origin: str, site_url: str) -> bytes:
    site = _site_origin(site_url)
    if not site:
        return body
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        return body
    text = re.sub(
        re.escape(site) + rf"(?=/(?:{_WP_SEGMENTS})(?:[/\"'?&\s#]|$))",
        lambda _m: origin,
        text,
    )
    escaped_site = site.replace("/", r"\/")
    escaped_origin = origin.replace("/", r"\/")
    text = re.sub(
        re.escape(escaped_site) + rf"(?=\\/(?:{_WP_SEGMENTS})(?:\\/|[\"'?]|$))",
        lambda _m: escaped_origin,
        text,
    )
    return text.encode("utf-8")


async def _read_bounded_body(request: Request, limit: int) -> bytes:
    buf = bytearray()
    async for chunk in request.stream():
        buf.extend(chunk)
        if len(buf) > limit:
            raise WPAgentTunnelError("request_too_large")
    return bytes(buf)


def has_verified_client_cert(request: Request) -> bool:
    if bool(getattr(request.state, "tls_cert_verified", False)):
        return True
    try:
        return bool(get_tls_peer_cert_pem(request))
    except Exception:  # noqa: BLE001
        return False


async def forward_wp_admin_request(
    request: Request,
    agent_id: str,
    subpath: str,
    *,
    actor: str,
    origin: str,
) -> Response:
    cfg = WPAgentConfig()
    if not cfg.WP_AGENT_ENABLED:
        return JSONResponse(
            {"error": "wp_admin_tunnel_disabled"},
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            headers={"Cache-Control": "no-store"},
        )

    ok_path, norm_path = _is_valid_subpath(subpath)
    if not ok_path:
        return JSONResponse(
            {"error": "path_not_allowed"},
            status_code=status.HTTP_403_FORBIDDEN,
            headers={"Cache-Control": "no-store"},
        )

    record = await store.get_agent(agent_id)
    if record is None:
        return JSONResponse(
            {"error": "agent_not_found"},
            status_code=status.HTTP_404_NOT_FOUND,
            headers={"Cache-Control": "no-store"},
        )
    if record.status == "revoked":
        return JSONResponse(
            {"error": "agent_revoked"},
            status_code=status.HTTP_403_FORBIDDEN,
            headers={"Cache-Control": "no-store"},
        )
    if not settings_of(record).tunnel_enabled:
        return JSONResponse(
            {"error": "wp_admin_tunnel_disabled"},
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            headers={"Cache-Control": "no-store"},
        )
    if not is_agent_connected(agent_id):
        return JSONResponse(
            {"error": "agent_offline"},
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            headers={"Cache-Control": "no-store"},
        )

    try:
        req_body = await _read_bounded_body(request, cfg.WP_AGENT_TUNNEL_MAX_BODY_BYTES)
    except WPAgentTunnelError:
        return JSONResponse(
            {"error": "request_too_large"},
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            headers={"Cache-Control": "no-store"},
        )

    fwd_headers: dict[str, str] = {}
    for k, v in request.headers.items():
        lk = k.lower()
        if lk in _HOP_BY_HOP_REQUEST or lk.startswith("x-gadnet-"):
            continue
        if lk == "cookie":
            cleaned_cookie = _strip_gadnet_cookies(v)
            if cleaned_cookie:
                fwd_headers["Cookie"] = cleaned_cookie
            continue
        if lk in ("origin", "referer") and v.startswith(origin):
            v = (_site_origin(record.site_url) or origin) + v[len(origin) :]
        fwd_headers[k] = v

    tunnel_req_id = secrets.token_hex(8)
    actor_hdr = _sanitize_actor_header(actor)
    fwd_headers[_TUNNEL_ACTOR_HEADER] = actor_hdr
    fwd_headers[_TUNNEL_REQ_ID_HEADER] = tunnel_req_id

    is_static = _is_static_wp_asset(norm_path)
    if (norm_path.startswith("/wp-admin") or norm_path == "/wp-login.php") and not (
        is_static
    ):
        await audit_logger.log_security_event(
            event_type="wp_agent_tunnel_access",
            severity="info",
            details={
                "agent_id": agent_id,
                "label": record.label,
                "method": request.method,
                "path": norm_path,
                "actor": actor,
                "tunnel_req_id": tunnel_req_id,
            },
        )

    try:
        upstream = await send_tunnel_request(
            agent_id,
            method=request.method,
            path=norm_path,
            query=request.url.query,
            headers=fwd_headers,
            body=req_body,
            timeout_s=cfg.WP_AGENT_TUNNEL_TIMEOUT_SECONDS,
            max_frame_bytes=cfg.WP_AGENT_MAX_FRAME_BYTES,
            max_response_bytes=cfg.WP_AGENT_TUNNEL_MAX_BODY_BYTES,
        )
    except WPAgentTunnelError as exc:
        code = str(exc)
        http_status = (
            status.HTTP_504_GATEWAY_TIMEOUT
            if code == "tunnel_timeout"
            else (
                status.HTTP_403_FORBIDDEN
                if code in ("path_not_allowed", "tunnel_disabled")
                else status.HTTP_502_BAD_GATEWAY
            )
        )
        return JSONResponse(
            {"error": code},
            status_code=http_status,
            headers={"Cache-Control": "no-store"},
        )

    resp_body = upstream.body
    content_type = ""
    for k, vals in upstream.headers.items():
        if k.lower() == "content-type" and vals:
            content_type = vals[0].lower()
            break

    if "text/html" in content_type and resp_body:
        resp_body = _rewrite_html_body(resp_body, origin, record.site_url)

    response = Response(content=resp_body, status_code=upstream.status)
    has_set_cookie = False
    for k, vals in upstream.headers.items():
        lk = k.lower()
        if lk == "location":
            for v in vals:
                response.headers.append(
                    "Location", _rewrite_location(v, origin, record.site_url)
                )
        elif lk == "set-cookie":
            has_set_cookie = True
            for v in vals:
                cookie = _rewrite_set_cookie(v)
                if cookie:
                    response.headers.append("Set-Cookie", cookie)
        elif lk in _ALLOWED_RESPONSE_HEADERS or lk.startswith("x-wp-"):
            for v in vals:
                response.headers.append(k, v)

    if (
        request.method in ("GET", "HEAD")
        and upstream.status in (200, 304)
        and is_static
        and "text/html" not in content_type
        and not has_set_cookie
    ):
        response.headers["Cache-Control"] = "private, max-age=300"
    else:
        response.headers["Cache-Control"] = "no-store"
    return response


__all__ = [
    "_is_valid_subpath",
    "_rewrite_html_body",
    "_rewrite_location",
    "_rewrite_set_cookie",
    "_sanitize_actor_header",
    "_strip_gadnet_cookies",
    "forward_wp_admin_request",
]
