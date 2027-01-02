#!/usr/bin/env python3

import asyncio
import re
import secrets
from collections.abc import Awaitable
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from fastapi import APIRouter, Depends, Request, Response, status
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

from api.admin.models.responses import (
    DashboardAggregatedResponse,
    DashboardLiveMetricsResponse,
    PwaManifestResponse,
    SetupCompletionResponse,
    SetupPinCountdownResponse,
)
from api.project_paths import PROJECT_ROOT

from ..auth import (
    User,
    require_roles,
    webauthn_manager,
)
from ..auth.dependencies import (
    require_new_passkey_proof,
    verify_csrf_token_state_changing,
)
from ..auth.validators import validate_setup_id
from ..cache.cache_headers import CachePresets, create_cached_response
from ..core.config import WPAgentConfig, get_config
from ..core.database import db
from ..core.database_keys import DatabaseKeys
from ..core.exceptions import (
    HTTPAuthorizationError,
    HTTPGoneError,
    HTTPInternalError,
    HTTPNotFoundError,
    HTTPRateLimitError,
    HTTPServiceUnavailableError,
)
from ..devices import device_manager, policy_manager
from ..i18n import _, get_current_language
from ..infrastructure.error_handling import APIResponseHelper
from ..infrastructure.errors import (
    ADMIN_RESPONSES,
    PUBLIC_RESPONSES,
)
from ..infrastructure.errors.envelope import (
    ErrorEnvelope,
    SetupExpiredEnvelope,
    SetupPinUnavailableEnvelope,
)
from ..infrastructure.logging.logger_factory import get_module_logger
from ..infrastructure.setup import setup_pin_manager
from ..monitoring.router_check import check_router_status as _check_router_status
from ..monitoring.system_info import system_info_collector
from ..version import BACKEND_VERSION, FRONTEND_VERSION
from ._etag import apply_etag_headers, make_etag, maybe_304
from .dashboard_attention import build_attention_panel
from .models.responses import (
    ActiveSessionsListResponse,
    CredentialRegisterBeginResponse,
    CredentialRegisterCompleteResponse,
    CredentialStatsResponse,
    DashboardDataResponse,
    DiscoverDevicesResponse,
    ManualSetupTokenResponse,
    PwaSimpleSuccessResponse,
    SessionPoliciesStatsResponse,
    SessionUserResponse,
    SetupPinValidationResponse,
    SetupQrResponse,
)
from .setup import setup_manager

if TYPE_CHECKING:
    from ..auth.session.manager import SessionInfo
    from ..cache.advanced_cache import AdvancedCache

_DASHBOARD_SHARED_CACHE_KEY = "cache:admin:dashboard:shared"
_DASHBOARD_SHARED_CACHE_TAG = "dashboard:shared"

_DASHBOARD_SHARED_DISPLAY_KEY = "cache:admin:dashboard:shared:display"
_DASHBOARD_SHARED_PII_KEY = "cache:admin:dashboard:shared:pii"
_DASHBOARD_PII_FIELDS = frozenset(
    {"recent_activity", "health_checks", "traffic_summary", "attention"}
)
_DASHBOARD_USER_FIELDS = ("user", "user_devices", "admin_device")


def _dashboard_aggregated_ttl_seconds() -> int:
    from ..core.config import _get_system_value

    return int(_get_system_value("DASHBOARD_AGGREGATED_TTL_SEC", 60, int))


def _read_board_model() -> str | None:
    try:
        raw = Path("/proc/device-tree/model").read_bytes()
        text = raw.decode("utf-8", "ignore").replace("\x00", "").strip()
        return text or None
    except Exception:
        return None


def _derive_environment(system_info: dict) -> dict:
    if not isinstance(system_info, dict):
        system_info = {}
    versions = system_info.get("versions") or {}
    cpu = system_info.get("cpu") or {}
    uptime = system_info.get("uptime") or {}
    temp = system_info.get("cpu_temperature") or {}
    return {
        "model": _read_board_model(),
        "hostname": system_info.get("hostname"),
        "app_version": versions.get("app_version"),
        "alpine_version": versions.get("alpine_version"),
        "kernel_version": versions.get("kernel_version"),
        "cpu_model": cpu.get("model"),
        "cpu_cores": cpu.get("cores"),
        "cpu_temp_c": temp.get("celsius"),
        "uptime_formatted": uptime.get("uptime_formatted"),
        "boot_time": uptime.get("boot_time"),
    }


def _cert_expiry_is_not_a_problem(info: dict) -> bool:
    from ..certificates.internal_ca import SETUP_AP_CERT_TYPE

    if str(info.get("status") or "active") != "active":
        return True
    cert_type = str(info.get("certificate_type") or "")
    if cert_type == SETUP_AP_CERT_TYPE:
        return True
    common_name = str(info.get("common_name") or "")
    return cert_type in ("", "server") and common_name.startswith("setup.")


async def _get_cert_expiry_soon(warning_days: int = 30) -> list[dict]:
    out: list[dict] = []
    try:
        from ..certificates.internal_ca import get_internal_ca_manager

        now = datetime.now(UTC)
        ca_manager = get_internal_ca_manager()
        cert_data = await ca_manager.list_certificates()
        certificates = (cert_data or {}).get("certificates", {})
        for serial, info in certificates.items():
            if _cert_expiry_is_not_a_problem(info):
                continue
            expiry_str = info.get("expiry_date") or info.get("not_valid_after")
            if not expiry_str:
                continue
            try:
                expiry = datetime.fromisoformat(str(expiry_str).replace("Z", "+00:00"))
            except (ValueError, AttributeError):
                continue
            if expiry.tzinfo is None:
                expiry = expiry.replace(tzinfo=UTC)
            days = (expiry - now).days
            if days <= warning_days:
                out.append(
                    {
                        "name": info.get("common_name")
                        or info.get("subject")
                        or info.get("certificate_type")
                        or f"cert {serial}",
                        "days": days,
                    }
                )
        out.sort(key=lambda c: c["days"])
    except Exception as exc:
        get_module_logger(__name__).debug(f"cert expiry scan failed: {exc}")
    return out


HEAVY_PANEL_NAMES: tuple[str, ...] = (
    "crypto_summary",
    "router_status",
    "internet_connectivity",
    "system_info",
    "health_checks",
)

_HEAVY_PANEL_INFLIGHT: set[str] = set()
_PANEL_WARM_TASKS: set[asyncio.Task] = set()


def _track_panel_warm_task(task: asyncio.Task) -> None:
    from ..infrastructure.tasks import register_bg_registry

    register_bg_registry(__name__, _PANEL_WARM_TASKS)
    _PANEL_WARM_TASKS.add(task)
    task.add_done_callback(_PANEL_WARM_TASKS.discard)


def _heavy_panel_cache_ttl() -> int:
    from ..core.config import _get_system_value

    return int(_get_system_value("DASHBOARD_PANEL_CACHE_TTL_SEC", 90, int))


def _heavy_panel_stale_grace() -> int:
    from ..core.config import _get_system_value

    return int(_get_system_value("DASHBOARD_PANEL_STALE_GRACE_SEC", 300, int))


def _dashboard_aggregated_stale_grace() -> int:
    from ..core.config import _get_system_value

    return int(_get_system_value("DASHBOARD_AGGREGATED_STALE_GRACE_SEC", 120, int))


_PANEL_HEALTH_KEY = "dashboard:panel_health"
_PANEL_HEALTH_LOCK = asyncio.Lock()


def _panel_health_ttl() -> int:
    from ..core.config import _get_system_value

    return int(_get_system_value("DASHBOARD_PANEL_HEALTH_TTL_SEC", 3600, int))


def _panel_fail_threshold() -> int:
    from ..core.config import _get_system_value

    return int(_get_system_value("DASHBOARD_PANEL_FAIL_THRESHOLD", 2, int))


async def _record_panel_health(name: str, ok: bool) -> None:
    try:
        from ..core.database import db

        async with _PANEL_HEALTH_LOCK:
            snapshot = await db.get(_PANEL_HEALTH_KEY)
            if not isinstance(snapshot, dict):
                snapshot = {}
            prev = snapshot.get(name)
            if not isinstance(prev, dict):
                prev = {}
            failures = 0 if ok else int(prev.get("consecutive_failures") or 0) + 1
            now_iso = datetime.now(UTC).isoformat()
            entry = {
                "status": "ok" if ok else "error",
                "consecutive_failures": failures,
                "failed": failures >= _panel_fail_threshold(),
                "last_ok_at": now_iso if ok else prev.get("last_ok_at"),
                "last_error_at": prev.get("last_error_at") if ok else now_iso,
            }
            snapshot[name] = entry
            try:
                await db.set(
                    _PANEL_HEALTH_KEY,
                    snapshot,
                    expire=_panel_health_ttl(),
                    durable=False,
                )
            except TypeError:
                await db.set(_PANEL_HEALTH_KEY, snapshot, expire=_panel_health_ttl())
    except Exception as exc:  # noqa: BLE001
        get_module_logger(__name__).debug(
            f"panel health record failed for {name}: {exc}"
        )


async def get_panel_health_snapshot() -> dict:
    try:
        from ..core.database import db

        snapshot = await db.get(_PANEL_HEALTH_KEY)
        return snapshot if isinstance(snapshot, dict) else {}
    except Exception as exc:  # noqa: BLE001
        get_module_logger(__name__).debug(f"panel health read failed: {exc}")
        return {}


def _heavy_panel_placeholder(name: str) -> Any:
    if name == "crypto_summary":
        return {"pqc_verdict": "PENDING", "unavailable": False}
    if name == "router_status":
        return "unknown"
    if name == "internet_connectivity":
        return {"status": "unknown", "unavailable": True}
    return {}


async def _compute_crypto_summary_panel() -> dict:
    try:
        from .routes.pqc_status import compute_pqc_status_payload

        pqc = await compute_pqc_status_payload()
        tls_groups = pqc.get("tls_groups") or {}
        hybrid_members = tls_groups.get("hybrid_pqc_members") or []
        cert_expiry_soon = await _get_cert_expiry_soon()
        handshakes = pqc.get("handshakes_24h")
        handshakes_summary = None
        if isinstance(handshakes, dict):
            handshakes_summary = {
                "total": handshakes.get("total", 0),
                "hybrid_pqc_count": handshakes.get("hybrid_pqc_count", 0),
                "hybrid_pqc_ratio": handshakes.get("hybrid_pqc_ratio", 0.0),
                "pq_leaf_served_count": handshakes.get("pq_leaf_served_count", 0),
            }
        return {
            "pqc_verdict": pqc.get("verdict", "INACTIVE"),
            "hybrid_active": bool((pqc.get("openssl") or {}).get("pqc_available")),
            "hybrid_groups": hybrid_members,
            "pq_listener_enabled": bool((pqc.get("pq_listener") or {}).get("enabled")),
            "cert_expiry_soon": cert_expiry_soon,
            "handshakes_24h": handshakes_summary,
        }
    except Exception as e:
        get_module_logger(__name__).warning(
            f"crypto_summary panel failed: {e}", exc_info=True
        )
        return {"pqc_verdict": "UNKNOWN", "unavailable": True}


async def _compute_heavy_panel(name: str) -> Any:
    if name == "crypto_summary":
        return await _compute_crypto_summary_panel()
    if name == "router_status":
        return await _check_router_status()
    if name == "internet_connectivity":
        from ..monitoring.internet_connectivity import check_internet_connectivity

        return await check_internet_connectivity()
    if name == "system_info":
        from ..monitoring.system_info import system_info_collector

        return await system_info_collector.get_system_info()
    if name == "health_checks":
        from ..monitoring.dashboard_health import dashboard_health_checker

        return await dashboard_health_checker.get_all_health_checks()
    raise ValueError(f"unknown heavy panel: {name}")


async def compute_and_cache_panel(name: str) -> Any:
    if name in _HEAVY_PANEL_INFLIGHT:
        return None
    _HEAVY_PANEL_INFLIGHT.add(name)
    try:
        from ..cache.advanced_cache import advanced_cache as _adv_cache

        try:
            value = await _compute_heavy_panel(name)
        except Exception:
            await _record_panel_health(name, ok=False)
            raise
        _panel_ok = not (isinstance(value, dict) and value.get("unavailable"))
        await _record_panel_health(name, ok=_panel_ok)
        if value is not None:
            try:
                await _adv_cache.set(
                    f"cache:admin:dashboard:panel:{name}",
                    value,
                    ttl=_heavy_panel_cache_ttl(),
                    tags=[f"dashboard:{name}"],
                    stale_grace_sec=_heavy_panel_stale_grace(),
                )
            except Exception as exc:  # noqa: BLE001
                get_module_logger(__name__).debug(
                    f"heavy panel cache set failed for {name}: {exc}"
                )
        return value
    finally:
        _HEAVY_PANEL_INFLIGHT.discard(name)


async def get_panel_or_placeholder(name: str) -> Any:
    from ..cache.advanced_cache import advanced_cache as _adv_cache

    try:
        read = await _adv_cache.get_with_meta(
            f"cache:admin:dashboard:panel:{name}", allow_stale=True
        )
    except Exception as exc:  # noqa: BLE001
        get_module_logger(__name__).debug(
            f"heavy panel cache get failed for {name}: {exc}"
        )
        read = None

    if read is not None and read.stale and name not in _HEAVY_PANEL_INFLIGHT:
        task = asyncio.create_task(compute_and_cache_panel(name))
        _track_panel_warm_task(task)

    if read is not None and read.value is not None:
        if name in {"internet_connectivity", "health_checks"} and isinstance(
            read.value, dict
        ):
            return {
                **read.value,
                "_stale": read.stale,
                "_age_seconds": round(read.age_sec),
            }
        return read.value
    if name not in _HEAVY_PANEL_INFLIGHT:
        task = asyncio.create_task(compute_and_cache_panel(name))
        _track_panel_warm_task(task)
    return _heavy_panel_placeholder(name)


async def get_device_stats_panel() -> dict:
    from ..cache.advanced_cache import advanced_cache as _adv_cache
    from ..core.config import _get_system_value

    key = "cache:admin:dashboard:panel:device_stats"
    try:
        cached = await _adv_cache.get(key)
    except Exception as exc:  # noqa: BLE001
        get_module_logger(__name__).debug(f"device_stats panel cache get failed: {exc}")
        cached = None
    if isinstance(cached, dict):
        return cached

    result = (await device_manager.get_device_stats()).model_dump()
    if result.get("all_devices_by_zone"):
        try:
            await _adv_cache.set(
                key,
                result,
                ttl=int(_get_system_value("DASHBOARD_TTL_DEVICE_STATS_SEC", 30, int)),
                tags=["dashboard:device_stats"],
                encrypt=False,
            )
        except Exception as exc:  # noqa: BLE001
            get_module_logger(__name__).debug(
                f"device_stats panel cache set failed: {exc}"
            )
    return result


def invalidate_dashboard_cache(
    username: str | None = None,
    panels: list[str] | None = None,
) -> None:
    tags = [_DASHBOARD_SHARED_CACHE_TAG]
    heavy: list[str] = []
    for p in panels or ():
        if not isinstance(p, str) or not p:
            continue
        if p in HEAVY_PANEL_NAMES:
            heavy.append(p)
        else:
            tags.append(f"dashboard:{p}")
    try:
        from ..cache.advanced_cache import advanced_cache

        loop = asyncio.get_event_loop()
        if loop.is_running():
            _track_panel_warm_task(
                loop.create_task(advanced_cache.invalidate_by_tags(tags))
            )
            for name in heavy:
                task = loop.create_task(_recompute_heavy_panel_then_evict(name))
                _track_panel_warm_task(task)
        else:
            asyncio.run(advanced_cache.invalidate_by_tags(tags))
    except Exception as _exc:
        get_module_logger(__name__).debug(
            f"dashboard cache invalidate failed: {type(_exc).__name__}: {_exc}"
        )


async def _recompute_heavy_panel_then_evict(name: str) -> None:
    try:
        value = await compute_and_cache_panel(name)
        if value is None:
            return
        from ..cache.advanced_cache import advanced_cache

        await advanced_cache.invalidate_by_tags([_DASHBOARD_SHARED_CACHE_TAG])
    except Exception as exc:  # noqa: BLE001
        get_module_logger(__name__).debug(
            f"heavy panel recompute after invalidation failed for {name}: {exc}"
        )


async def _blocked_connections_24h() -> int | None:
    try:
        from ..network.tls_fingerprint.manager import tls_fingerprint_manager

        return await tls_fingerprint_manager.count_blocked_connections(24)
    except Exception as exc:  # noqa: BLE001
        get_module_logger(__name__).debug(f"blocked connections unavailable: {exc}")
        return None


def _meta_with_age(meta: Any) -> dict:
    meta = dict(meta) if isinstance(meta, dict) else {}
    try:
        generated = datetime.fromisoformat(str(meta.get("generated_at")))
        meta["age_seconds"] = max(
            0, round((datetime.now(UTC) - generated).total_seconds())
        )
    except (TypeError, ValueError):
        pass
    return meta


_STARTUP_GRACE_MAX_SECONDS = 900


def _read_uptime_seconds() -> float | None:
    try:
        with open("/proc/uptime", encoding="ascii") as fh:
            return float(fh.read().split()[0])
    except (OSError, ValueError, IndexError):
        return None


def _startup_state(request: Request) -> dict:
    import time

    from ..core.config import _get_system_value

    try:
        grace = int(_get_system_value("DASHBOARD_STARTUP_GRACE_SECONDS", "180"))
    except (TypeError, ValueError):
        grace = 180
    grace = max(0, min(grace, _STARTUP_GRACE_MAX_SECONDS))
    uptime = _read_uptime_seconds()
    try:
        start_time = getattr(request.app.state, "start_time", None)
    except (AttributeError, KeyError):
        start_time = None
    process_age = (
        max(0.0, time.time() - float(start_time))
        if isinstance(start_time, (int, float))
        else None
    )
    ages = [a for a in (uptime, process_age) if a is not None]
    since_start = min(ages) if ages else None
    remaining = (
        max(0, round(grace - since_start)) if since_start is not None and grace else 0
    )
    return {
        "uptime_seconds": None if uptime is None else round(uptime),
        "process_age_seconds": None if process_age is None else round(process_age),
        "grace_seconds": grace,
        "remaining_seconds": remaining,
    }


def _payload_has_heavy_placeholder(data: dict) -> bool:
    crypto = data.get("crypto_summary")
    if isinstance(crypto, dict) and crypto.get("pqc_verdict") == "PENDING":
        return True
    net = data.get("internet_connectivity")
    if isinstance(net, dict) and net.get("unavailable"):
        return True
    return any(data.get(k) in (None, {}) for k in ("system_info", "health_checks"))


templates = Jinja2Templates(directory=str(Path(__file__).parent.parent / "templates"))
templates.env.globals["_"] = _


def _dev_mock_enabled() -> bool:
    from api.dev.seed import _seed_is_enabled

    return _seed_is_enabled()


templates.env.globals["dev_mock_enabled"] = _dev_mock_enabled


def _dev_mock_data_enabled() -> bool:
    from api.dev.seed import mock_data_enabled

    return mock_data_enabled()


templates.env.globals["dev_mock_data_enabled"] = _dev_mock_data_enabled


def _app_name() -> str:
    return get_config().pwa.APP_NAME


templates.env.globals["app_name"] = _app_name


def _system_hostname() -> str:
    from ..core.config import _get_system_value

    return _get_system_value("GADNET_HOSTNAME", "gadnet.lan")


templates.env.globals["system_hostname"] = _system_hostname


def _push_page_links() -> dict:
    from ..core.config import _get_system_value, get_faq_page_path
    from ..core.config import get_webpush_page_path as _configured_webpush

    registered_webpush = _configured_webpush()
    registered_faq = get_faq_page_path()
    topics: list[dict[str, str]] = []
    try:
        from api.routes.user_dashboard import WEBPUSH_PAGE_PATH

        registered_webpush = WEBPUSH_PAGE_PATH
    except Exception as exc:  # pragma: no cover
        get_module_logger(__name__).debug("Web Push path unavailable", exc_info=exc)
    try:
        from api.routes.faq import FAQ_PAGE_PATH, _topic_summary, available_topics

        registered_faq = FAQ_PAGE_PATH
        topics = [s for s in (_topic_summary(t) for t in available_topics()) if s]
    except Exception as exc:  # pragma: no cover
        get_module_logger(__name__).debug("FAQ topics unavailable", exc_info=exc)

    port = str(_get_system_value("GADNET_PORT", "8443"))
    base_url = f"https://{_system_hostname()}"
    if port and port not in ("443", ""):
        base_url = f"{base_url}:{port}"

    pending = (
        _configured_webpush() != registered_webpush
        or get_faq_page_path() != registered_faq
    )

    from ..onboarding.hosting import onboarding_http_url, onboarding_https_url

    return {
        "webpush_page_path": registered_webpush,
        "webpush_page_url": onboarding_https_url(registered_webpush),
        "onboarding_url": onboarding_https_url("/"),
        "onboarding_http_url": onboarding_http_url("/"),
        "faq_page_path": registered_faq,
        "page_base_url": base_url,
        "page_path_pending_restart": pending,
        "help_topics": topics,
    }


def _system_timezone() -> str:
    from ..core.config import _get_system_value

    return _get_system_value("TIMEZONE", "Europe/Warsaw", str)


templates.env.globals["system_timezone"] = _system_timezone


_ADMIN_ROUTER_XRW = "GadnetAdminRouter"
_SHELL_CACHE_TAG = "admin-shell"
_NON_CACHEABLE_SHELL_PAGES = frozenset({"recovery", "pqc-status"})


def _shell_cache_enabled() -> bool:
    from ..core.config import _get_system_value

    return bool(_get_system_value("ADMIN_SHELL_CACHE_ENABLED", True, bool))


def _shell_cache_ttl() -> int:
    from ..core.config import _get_system_value

    return int(_get_system_value("ADMIN_SHELL_CACHE_TTL_SEC", 900, int))


def _shell_cache_max_bytes() -> int:
    from ..core.config import _get_system_value

    return int(_get_system_value("ADMIN_SHELL_MAX_BYTES", 409600, int))


def _server_asset_version() -> str:
    from api.i18n import _ASSET_VERSION

    return _ASSET_VERSION


def _shell_cache_key(page: str) -> str:
    from ..i18n import get_current_language

    variant = ""
    if page == "dashboard":
        from .routes.voice import _is_voice_enabled

        variant = ":voice-on" if _is_voice_enabled() else ":voice-off"
    return f"{_SHELL_CACHE_TAG}:v{_server_asset_version()}:{get_current_language()}:{page}{variant}"


def _is_fragment_request(request: Request) -> bool:
    if getattr(request.state, "_force_shell_cache", False):
        return True
    return request.headers.get("x-requested-with", "") == _ADMIN_ROUTER_XRW


async def render_admin_shell(*, request: Request, name: str, context: dict) -> Response:
    page = str(context.get("current_page") or "")
    cacheable = bool(page) and page not in _NON_CACHEABLE_SHELL_PAGES
    if not (cacheable and _is_fragment_request(request) and _shell_cache_enabled()):
        return templates.TemplateResponse(request=request, name=name, context=context)

    from ..cache.advanced_cache import advanced_cache

    key = _shell_cache_key(page)
    try:
        cached = await advanced_cache.get(key)
    except Exception:
        cached = None
    if isinstance(cached, str) and cached:
        return HTMLResponse(cached)

    resp = templates.TemplateResponse(request=request, name=name, context=context)
    try:
        body = resp.body
        if body and len(body) <= _shell_cache_max_bytes():
            html = (
                body.decode("utf-8")
                if isinstance(body, (bytes, bytearray))
                else str(body)
            )
            await advanced_cache.set(
                key,
                html,
                ttl=_shell_cache_ttl(),
                tags=[_SHELL_CACHE_TAG, f"{_SHELL_CACHE_TAG}:{page}"],
                encrypt=False,
            )
    except Exception as exc:
        get_module_logger(__name__).debug(
            f"admin shell cache store failed for {page}: {type(exc).__name__}: {exc}"
        )
    return resp


def _ui_perf_config() -> dict:
    from ..core.config import _get_system_value

    return {
        "swrFloorSec": int(_get_system_value("UI_SWR_FLOOR_SEC", 10, int)),
        "devicesSwrFloorSec": int(
            _get_system_value("UI_DEVICES_SWR_FLOOR_SEC", 30, int)
        ),
        "instantMaxAgeSec": int(_get_system_value("UI_INSTANT_MAX_AGE_SEC", 300, int)),
        "instantStaleTtlSec": int(
            _get_system_value("UI_INSTANT_STALE_TTL_SEC", 86400, int)
        ),
        "instantStaleTtlSensitiveSec": int(
            _get_system_value("UI_INSTANT_STALE_TTL_SENSITIVE_SEC", 900, int)
        ),
        "routeHtmlTtlSec": int(_get_system_value("UI_ROUTE_HTML_TTL_SEC", 300, int)),
        "routeHtmlStaleTtlSec": int(
            _get_system_value("UI_ROUTE_HTML_STALE_TTL_SEC", 86400, int)
        ),
        "maxConcurrent": int(_get_system_value("UI_MAX_CONCURRENT_REQUESTS", 10, int)),
        "dataPrefetchEnabled": str(
            _get_system_value("UI_DATA_PREFETCH_ENABLED", "true")
        )
        .strip()
        .lower()
        in ("1", "true", "yes", "on"),
        "wakePrewarmHiddenSec": int(
            _get_system_value("UI_WAKE_PREWARM_HIDDEN_SEC", 240, int)
        ),
        "routeHtmlStorage": (
            (_get_system_value("UI_ROUTE_HTML_STORAGE", "local") or "local")
            .strip()
            .lower()
            if (_get_system_value("UI_ROUTE_HTML_STORAGE", "local") or "local")
            .strip()
            .lower()
            in ("local", "session")
            else "local"
        ),
        "shellBulkWarmEnabled": str(
            _get_system_value("UI_SHELL_BULK_WARM_ENABLED", "true")
        )
        .strip()
        .lower()
        in ("1", "true", "yes", "on"),
        "dataBulkWarmEnabled": str(
            _get_system_value("UI_DATA_BULK_WARM_ENABLED", "true")
        )
        .strip()
        .lower()
        in ("1", "true", "yes", "on"),
        "idleWarmSpacingMs": int(
            _get_system_value("UI_IDLE_WARM_SPACING_MS", 300, int)
        ),
    }


templates.env.globals["ui_perf_config"] = _ui_perf_config
from api.i18n import register_asset_version as _register_asset_version
from api.i18n import register_jinja_globals as _register_jinja_globals
from api.infrastructure.logging.audit_logger import audit_logger

from ..network.utilities import get_client_ip

_audit_silent_logger = get_module_logger(__name__)

_register_jinja_globals(templates)
_register_asset_version(templates)


class PinVerificationRequest(BaseModel):

    setup_id: str
    pin: str
    device_public_key: str
    signed_challenge: str


class SetupPinValidationRequest(BaseModel):

    setup_id: str
    pin: str


async def _session_policy_stats() -> dict[str, Any]:
    try:
        try:
            from ..auth.user_context import user_context_authenticator
        except ModuleNotFoundError:
            user_context_authenticator = None
        from ..auth.session import session_manager

        zta_sessions = 0
        if hasattr(user_context_authenticator, "get_active_sessions_count"):
            zta_sessions = await user_context_authenticator.get_active_sessions_count()
        total_policies = 0
        if hasattr(user_context_authenticator, "get_total_policies_count"):
            total_policies = await user_context_authenticator.get_total_policies_count()

        counts = await session_manager.get_active_session_counts()
        return {
            "active_sessions": zta_sessions + counts["active_sessions"],
            "active_users": counts["active_users"],
            "idle_sessions": counts["idle_sessions"],
            "inactive_sessions": counts["inactive_sessions"],
            "last_24h_sessions": counts["last_24h_sessions"],
            "total_policies": total_policies,
        }
    except Exception as e:
        get_module_logger(__name__).warning(
            f"session_policy_stats_error: {e}", exc_info=True
        )
        return {
            "active_sessions": None,
            "active_users": None,
            "idle_sessions": None,
            "inactive_sessions": None,
            "last_24h_sessions": None,
            "total_policies": None,
            "unavailable_reason": str(e)[:100],
        }


pwa_router = APIRouter(prefix="/admin", tags=["PWA Admin"])
api_router = APIRouter(prefix="/admin/api", tags=["PWA API"])
admin_router = APIRouter()


@pwa_router.get(
    "/manifest.json",
    responses=PUBLIC_RESPONSES | {200: {"model": PwaManifestResponse}},
    status_code=200,
    summary="PWA manifest for gadnet.pl",
)
async def get_manifest():
    manifest = {
        "name": get_config().pwa.APP_NAME,
        "short_name": get_config().pwa.APP_SHORT_NAME,
        "description": get_config().pwa.APP_DESCRIPTION,
        "start_url": "/admin/",
        "display": get_config().pwa.DISPLAY_MODE,
        "background_color": get_config().pwa.BACKGROUND_COLOR,
        "theme_color": get_config().pwa.THEME_COLOR,
        "orientation": get_config().pwa.ORIENTATION,
        "icons": [
            {
                "src": "/static/images/gadnet-logo-192x192.png",
                "sizes": "192x192",
                "type": "image/png",
                "purpose": "any maskable",
            },
            {
                "src": "/static/images/gadnet-logo-512x512.png",
                "sizes": "512x512",
                "type": "image/png",
                "purpose": "any maskable",
            },
        ],
        "categories": ["security", "networking", "utilities"],
        "lang": get_current_language(),
        "dir": "ltr",
        "scope": "/admin/",
        "prefer_related_applications": False,
    }

    return JSONResponse(content=manifest)


@pwa_router.get(
    "/sw.js",
    response_class=Response,
    responses=PUBLIC_RESPONSES,
    status_code=200,
    summary="Main admin dashboard - requires authentication",
)
async def get_service_worker():
    sw_content = """
// Legacy /admin/sw.js — self-unregistering cleanup script.
// This replaces the old gadnet-v1.0.0 SW that cached non-existent files.
// The real service worker is now registered at /sw.js with scope '/'.
self.addEventListener('install', function() { self.skipWaiting(); });
self.addEventListener('activate', function(event) {
    event.waitUntil(
        caches.delete('gadnet-v1.0.0').then(function() {
            return self.registration.unregister();
        })
    );
});
"""
    return Response(content=sw_content, media_type="application/javascript")


async def _admin_not_ready_response(request: Request) -> Response | None:
    if request.query_params.get("force") == "1":
        return None
    try:
        from ..monitoring.admin_readiness import collect_admin_readiness

        readiness = await collect_admin_readiness()
    except Exception as exc:
        get_module_logger(__name__).warning(
            f"admin readiness gate skipped, probe failed: {type(exc).__name__}: {exc}"
        )
        return None
    if readiness.ready:
        return None
    get_module_logger(__name__).warning(
        "admin readiness gate: dashboard withheld, blocking issues: "
        + ", ".join(i.code for i in readiness.issues if i.blocking)
    )
    from ..infrastructure.middleware.correlation import correlation_id_var

    try:
        correlation_id = correlation_id_var.get()
    except LookupError:
        correlation_id = None
    resp = templates.TemplateResponse(
        request=request,
        name="admin_not_ready.html",
        context={
            "request": request,
            "readiness": readiness,
            "correlation_id": correlation_id,
            "checked_at": datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "csp_nonce": getattr(request.state, "csp_nonce", None),
        },
        status_code=503,
    )
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["X-Gadnet-Readiness"] = "not-ready"
    return resp


async def _installed_version_context() -> dict[str, Any]:
    return {
        "backend_version": BACKEND_VERSION,
        "frontend_version": FRONTEND_VERSION,
        "host_versions": await system_info_collector.get_versions(),
    }


async def _dashboard_initial_snapshot() -> dict[str, Any] | None:
    from ..cache.advanced_cache import CacheLevel, advanced_cache

    entry = await advanced_cache.get(_DASHBOARD_SHARED_DISPLAY_KEY, CacheLevel.MEMORY)
    data = entry.get("data") if isinstance(entry, dict) else None
    if not isinstance(data, dict):
        return None
    return {
        key: data[key]
        for key in (
            "device_stats",
            "dns_summary",
            "ai_summary",
            "environment",
            "system_info",
            "internet_connectivity",
            "session_stats",
            "_meta",
        )
        if key in data
    }


@pwa_router.get(
    "/",
    response_class=HTMLResponse,
    responses=ADMIN_RESPONSES,
)
async def admin_dashboard(
    request: Request, current_user: User = Depends(require_roles(["admin"]))
):
    not_ready = await _admin_not_ready_response(request)
    if not_ready is not None:
        return not_ready
    from .routes.voice import _is_voice_enabled

    request.state.allow_microphone_self = _is_voice_enabled()
    if request.state.allow_microphone_self and request.url.scheme == "https":
        request.state.csp_connect_extra = f"wss://{request.url.netloc}"
    fragment = _is_fragment_request(request)
    if request.query_params.get("view") != "aura":
        response = templates.TemplateResponse(
            request=request,
            name="admin_dashboard_hub.html",
            context={
                "request": request,
                "current_page": "dashboard",
                "voice_assistant_enabled": request.state.allow_microphone_self,
                "hub_preview": False,
                "hub_cache_scope": current_user.uuid,
                "asset_version": _server_asset_version(),
                "csrf_token": request.cookies.get("__Host-csrf_token", ""),
                "csp_nonce": getattr(request.state, "csp_nonce", None),
            },
        )
        response.headers["Cache-Control"] = "private, no-store"
        return response
    response = await render_admin_shell(
        request=request,
        name="admin_dashboard_aura.html",
        context={
            "request": request,
            "current_page": "dashboard",
            "voice_assistant_enabled": request.state.allow_microphone_self,
            "aura_live": True,
            "aura_cache_scope": "" if fragment else current_user.uuid,
            "aura_initial_snapshot": (
                None if fragment else await _dashboard_initial_snapshot()
            ),
            **(await _installed_version_context()),
            "breadcrumb": "Dashboard",
            "csrf_token": request.cookies.get("__Host-csrf_token", ""),
            "csp_nonce": getattr(request.state, "csp_nonce", None),
            "debug_mode": get_config().frontend_debug_mode,
        },
    )
    if not fragment:
        response.headers["Cache-Control"] = "private, no-store"
    return response


@pwa_router.get(
    "/session-policies",
    response_class=HTMLResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="Session policies management page - requires authentication",
)
async def session_policies_page(
    request: Request, current_user: User = Depends(require_roles(["admin"]))
):
    return await render_admin_shell(
        request=request,
        name="session_policy_manager.html",
        context={
            "request": request,
            "current_page": "session-policies",
            "breadcrumb": _("Session Policies"),
            "config": get_config(),
            "csrf_token": request.cookies.get("__Host-csrf_token", ""),
            "csp_nonce": getattr(request.state, "csp_nonce", None),
            "debug_mode": get_config().frontend_debug_mode,
        },
    )


@pwa_router.get(
    "/connection-rules",
    response_class=HTMLResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="Connection rules management page - requires admin role",
)
async def connection_rules_page(
    request: Request, current_user: User = Depends(require_roles(["admin"]))
):
    return await render_admin_shell(
        request=request,
        name="connection_rules.html",
        context={
            "request": request,
            "current_page": "connection-rules",
            "breadcrumb": _("Connection Rules"),
            "config": get_config(),
            "csrf_token": request.cookies.get("__Host-csrf_token", ""),
            "csp_nonce": getattr(request.state, "csp_nonce", None),
            "debug_mode": get_config().frontend_debug_mode,
        },
    )


@pwa_router.get(
    "/active-sessions",
    response_class=HTMLResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="Active user sessions monitoring page - requires admin role",
)
async def active_sessions_page(
    request: Request, current_user: User = Depends(require_roles(["admin"]))
):
    return await render_admin_shell(
        request=request,
        name="active_sessions.html",
        context={
            "request": request,
            "current_page": "sessions",
            "breadcrumb": _("Active Sessions"),
            "csrf_token": request.cookies.get("__Host-csrf_token", ""),
            "csp_nonce": getattr(request.state, "csp_nonce", None),
            "debug_mode": get_config().frontend_debug_mode,
        },
    )


@pwa_router.get(
    "/credentials",
    response_class=HTMLResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="WebAuthn Credentials Management Page - ENHANCEMENT (2025-10-06)",
)
async def credentials_page(
    request: Request, current_user: User = Depends(require_roles(["admin"]))
):
    return await render_admin_shell(
        request=request,
        name="credentials.html",
        context={
            "request": request,
            "current_page": "credentials",
            "breadcrumb": _("WebAuthn Credentials"),
            "csrf_token": request.cookies.get("__Host-csrf_token", ""),
            "csp_nonce": getattr(request.state, "csp_nonce", None),
            "debug_mode": get_config().frontend_debug_mode,
            "current_year": datetime.now(UTC).year,
        },
    )


@pwa_router.get(
    "/certificates",
    response_class=HTMLResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="PKI Certificate Management Page - CA status, issued certs, revocation",
)
async def certificates_page(
    request: Request, current_user: User = Depends(require_roles(["admin"]))
):
    from api.certificates.algorithms import pq_supported_reason

    pq_unavailable_reason = pq_supported_reason()
    return await render_admin_shell(
        request=request,
        name="admin_certificates.html",
        context={
            "request": request,
            "current_page": "certificates",
            "breadcrumb": "Certificates",
            "csrf_token": request.cookies.get("__Host-csrf_token", ""),
            "csp_nonce": getattr(request.state, "csp_nonce", None),
            "debug_mode": get_config().frontend_debug_mode,
            "pq_supported": pq_unavailable_reason is None,
            "pq_unavailable_reason": pq_unavailable_reason,
            "server_key_algo": (
                get_config().security.SERVER_KEY_ALGO or "EC-P384"
            ).lower(),
        },
    )


@pwa_router.get(
    "/pqc-status",
    response_class=HTMLResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="PQC posture + live handshake telemetry (admin)",
)
async def pqc_status_page(
    request: Request, current_user: User = Depends(require_roles(["admin"]))
):
    from jinja2.utils import htmlsafe_json_dumps

    from .routes.pqc_status import peek_cached_pqc_payload

    try:
        cached_payload = peek_cached_pqc_payload()
        initial_payload_json = (
            str(htmlsafe_json_dumps(cached_payload))
            if cached_payload is not None
            else "null"
        )
    except Exception as exc:  # noqa: BLE001
        get_module_logger(__name__).warning(
            "PQC status SSR cache peek failed (page will fetch via JS): %s", exc
        )
        initial_payload_json = "null"
    return templates.TemplateResponse(
        request=request,
        name="pqc_status.html",
        context={
            "request": request,
            "current_page": "pqc-status",
            "breadcrumb": "PQC Status",
            "csrf_token": request.cookies.get("__Host-csrf_token", ""),
            "csp_nonce": getattr(request.state, "csp_nonce", None),
            "debug_mode": get_config().frontend_debug_mode,
            "initial_payload_json": initial_payload_json,
        },
    )


@pwa_router.get(
    "/federation",
    response_class=HTMLResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="Router identity, fleet passports and router verification page",
)
async def federation_page(
    request: Request, current_user: User = Depends(require_roles(["admin"]))
):
    return await render_admin_shell(
        request=request,
        name="admin_federation.html",
        context={
            "request": request,
            "current_page": "federation",
            "breadcrumb": "Router identity and fleets",
            "csrf_token": request.cookies.get("__Host-csrf_token", ""),
            "csp_nonce": getattr(request.state, "csp_nonce", None),
            "debug_mode": get_config().frontend_debug_mode,
        },
    )


@pwa_router.get(
    "/plugins",
    response_class=HTMLResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="Router plugins catalog and configuration page",
)
async def plugins_page(
    request: Request, current_user: User = Depends(require_roles(["admin"]))
):
    return await render_admin_shell(
        request=request,
        name="admin_plugins.html",
        context={
            "request": request,
            "current_page": "plugins",
            "breadcrumb": "Plugins",
            "initial_plugin_tab": "",
            "csrf_token": request.cookies.get("__Host-csrf_token", ""),
            "csp_nonce": getattr(request.state, "csp_nonce", None),
            "debug_mode": get_config().frontend_debug_mode,
        },
    )


@pwa_router.get(
    "/wp-agents",
    response_class=HTMLResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="WordPress Security Agents monitoring page",
)
async def wp_agents_page(
    request: Request, current_user: User = Depends(require_roles(["admin"]))
):
    return await render_admin_shell(
        request=request,
        name="admin_plugins.html",
        context={
            "request": request,
            "current_page": "plugins",
            "breadcrumb": "Plugins",
            "initial_plugin_tab": "wp-agent",
            "csrf_token": request.cookies.get("__Host-csrf_token", ""),
            "csp_nonce": getattr(request.state, "csp_nonce", None),
            "debug_mode": get_config().frontend_debug_mode,
        },
    )


@pwa_router.get(
    "/wp-tunnel/{agent_id}",
    responses=ADMIN_RESPONSES,
    status_code=303,
    summary="Open a WordPress agent's wp-admin on its isolated plugin host",
)
async def wp_tunnel_open(
    request: Request,
    agent_id: str,
    current_user: User = Depends(require_roles(["admin"])),
) -> Response:
    from ..wp_agent import plugin_host, store
    from ..wp_agent.host_settings import settings_of
    from ..wp_agent.tunnel import has_verified_client_cert

    cfg = WPAgentConfig()
    error = ""
    code = status.HTTP_503_SERVICE_UNAVAILABLE
    record = await store.get_agent(agent_id)
    settings = settings_of(record) if record else None
    if not cfg.WP_AGENT_ENABLED:
        error = "wp_admin_tunnel_disabled"
    elif record is None or settings is None:
        error, code = "agent_not_found", status.HTTP_404_NOT_FOUND
    elif record.status == "revoked":
        error, code = "agent_revoked", status.HTTP_403_FORBIDDEN
    elif not settings.tunnel_enabled:
        error = "wp_admin_tunnel_disabled"
    elif not plugin_host.plugin_host_suffix():
        error = "plugin_host_suffix_invalid"
    elif settings.tunnel_require_mtls and not has_verified_client_cert(request):
        error, code = "client_certificate_required", status.HTTP_403_FORBIDDEN
    elif not plugin_host.plugin_host_certified():
        error = "router_restart_required"
    if error:
        texts = {
            "wp_admin_tunnel_disabled": _("Opening wp-admin is turned off."),
            "client_certificate_required": _(
                "Sign in with your administrator certificate to open wp-admin."
            ),
            "router_restart_required": _(
                "Restart the router once to add the plugin address to its "
                "certificate, then open the site again."
            ),
        }
        return plugin_host.refusal(
            request, code, error, texts.get(error, _("The site cannot be opened."))
        )

    url = await plugin_host.issue_open_url(
        agent_id, current_user.username, get_client_ip(request)
    )
    await audit_logger.log_security_event(
        event_type="wp_agent_tunnel_opened",
        severity="info",
        details={"agent_id": agent_id, "actor": current_user.username},
    )
    return RedirectResponse(
        url=url,
        status_code=status.HTTP_303_SEE_OTHER,
        headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"},
    )


@pwa_router.get(
    "/est",
    response_class=HTMLResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="EST (RFC 7030) Enrollment Server and PQC posture page",
)
async def est_server_page(
    request: Request, current_user: User = Depends(require_roles(["admin"]))
):
    from api.certificates.algorithms import pq_supported, pq_supported_reason
    from api.certificates.ssl_manager import probe_pqc_kem_available

    return await render_admin_shell(
        request=request,
        name="est_server.html",
        context={
            "request": request,
            "current_page": "est",
            "breadcrumb": "EST Server",
            "csrf_token": request.cookies.get("__Host-csrf_token", ""),
            "csp_nonce": getattr(request.state, "csp_nonce", None),
            "debug_mode": get_config().frontend_debug_mode,
            "pq_supported": pq_supported(),
            "pq_unavailable_reason": pq_supported_reason(),
            "pqc_kem_available": probe_pqc_kem_available(),
        },
    )


@pwa_router.get(
    "/smart-home",
    response_class=HTMLResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="Smart-home discovery (mDNS reflector) admin page",
)
async def smart_home_page(
    request: Request, current_user: User = Depends(require_roles(["admin"]))
):
    initial_payload_json = "null"

    return await render_admin_shell(
        request=request,
        name="smart_home.html",
        context={
            "request": request,
            "current_page": "smart-home",
            "breadcrumb": "Smart-Home Discovery",
            "csrf_token": request.cookies.get("__Host-csrf_token", ""),
            "csp_nonce": getattr(request.state, "csp_nonce", None),
            "debug_mode": get_config().frontend_debug_mode,
            "initial_payload_json": initial_payload_json,
        },
    )


@pwa_router.get(
    "/printing",
    response_class=HTMLResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="Printer management (dual-mode: privacy + audit) admin page",
)
async def printing_page(
    request: Request, current_user: User = Depends(require_roles(["admin"]))
):
    initial_payload_json = "null"

    return await render_admin_shell(
        request=request,
        name="printing.html",
        context={
            "request": request,
            "current_page": "printing",
            "breadcrumb": "Printer Management",
            "csrf_token": request.cookies.get("__Host-csrf_token", ""),
            "csp_nonce": getattr(request.state, "csp_nonce", None),
            "debug_mode": get_config().frontend_debug_mode,
            "initial_payload_json": initial_payload_json,
        },
    )


@pwa_router.get(
    "/ports",
    response_class=HTMLResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="Network ports admin page",
)
async def ports_page(
    request: Request, current_user: User = Depends(require_roles(["admin"]))
):
    from ..network.switch.inventory import switch_inventory

    switches = [] if _is_fragment_request(request) else await switch_inventory()
    return await render_admin_shell(
        request=request,
        name="ports.html",
        context={
            "request": request,
            "current_page": "ports",
            "initial_switches": switches,
            "breadcrumb": "Network ports",
            "csrf_token": request.cookies.get("__Host-csrf_token", ""),
            "csp_nonce": getattr(request.state, "csp_nonce", None),
            "debug_mode": get_config().frontend_debug_mode,
        },
    )


@pwa_router.get(
    "/cameras",
    response_class=HTMLResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="Camera containment and preview admin page",
)
async def cameras_page(
    request: Request, current_user: User = Depends(require_roles(["admin"]))
):
    initial_payload_json = "null"

    return await render_admin_shell(
        request=request,
        name="cameras.html",
        context={
            "request": request,
            "current_page": "cameras",
            "breadcrumb": "Cameras",
            "csrf_token": request.cookies.get("__Host-csrf_token", ""),
            "csp_nonce": getattr(request.state, "csp_nonce", None),
            "debug_mode": get_config().frontend_debug_mode,
            "initial_payload_json": initial_payload_json,
        },
    )


_RUNBOOK_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")


def _runbooks_root() -> Path:
    from ..core.config import IS_DEVELOPMENT, IS_WINDOWS

    if IS_WINDOWS or IS_DEVELOPMENT:
        return (PROJECT_ROOT / "docs" / "runbooks").resolve()
    return Path("/opt/gadnet/docs/runbooks").resolve()


@pwa_router.get(
    "/runbooks/{slug}",
    response_class=HTMLResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="Render an operator runbook from docs/runbooks/ as HTML (admin only)",
    include_in_schema=False,
)
async def view_runbook(
    slug: str,
    request: Request,
    _current_user: User = Depends(require_roles(["admin"])),
):
    import markdown as _markdown

    if not _RUNBOOK_SLUG_RE.match(slug):
        raise HTTPNotFoundError("Runbook not found")
    root = _runbooks_root()
    target = (root / f"{slug}.md").resolve()
    try:
        target.relative_to(root)
    except ValueError as exc:
        raise HTTPNotFoundError("Runbook not found") from exc
    if not target.is_file():
        raise HTTPNotFoundError("Runbook not found")

    try:
        md_text = target.read_text(encoding="utf-8")
    except OSError as exc:
        get_module_logger(__name__).warning("Runbook read failed for %s: %s", slug, exc)
        raise HTTPNotFoundError("Runbook not found") from exc

    html_body = _markdown.markdown(
        md_text,
        extensions=["tables", "fenced_code", "toc", "sane_lists"],
        output_format="html5",
    )
    return templates.TemplateResponse(
        request=request,
        name="runbook_viewer.html",
        context={
            "request": request,
            "current_page": "pqc-status",
            "breadcrumb": f"Runbook · {slug}",
            "slug": slug,
            "html_body": html_body,
            "csrf_token": request.cookies.get("__Host-csrf_token", ""),
            "csp_nonce": getattr(request.state, "csp_nonce", None),
            "debug_mode": get_config().frontend_debug_mode,
        },
    )


@pwa_router.get(
    "/zones",
    response_class=HTMLResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="Network Zone Manager Page - VLAN and network zone management",
)
async def zones_page(
    request: Request, current_user: User = Depends(require_roles(["admin"]))
):
    return await render_admin_shell(
        request=request,
        name="zone_manager.html",
        context={
            "request": request,
            "current_page": "zones",
            "breadcrumb": "Network Zones",
            "config": get_config(),
            "csrf_token": request.cookies.get("__Host-csrf_token", ""),
            "csp_nonce": getattr(request.state, "csp_nonce", None),
            "debug_mode": get_config().frontend_debug_mode,
        },
    )


@pwa_router.get(
    "/network-map",
    response_class=HTMLResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="Network Map visualization page - requires authentication",
)
async def network_map_page(
    request: Request, current_user: User = Depends(require_roles(["admin"]))
):
    request.state.csp_frame_extra = "https:"
    return await render_admin_shell(
        request=request,
        name="network_map.html",
        context={
            "request": request,
            "current_page": "network-map",
            "breadcrumb": "Network Map",
            "csrf_token": request.cookies.get("__Host-csrf_token", ""),
            "csp_nonce": getattr(request.state, "csp_nonce", None),
            "debug_mode": get_config().frontend_debug_mode,
        },
    )


@pwa_router.get(
    "/devices",
    response_class=HTMLResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="Network Devices management page - requires authentication",
)
async def devices_page(
    request: Request, current_user: User = Depends(require_roles(["admin"]))
):
    return await render_admin_shell(
        request=request,
        name="devices.html",
        context={
            "request": request,
            "current_page": "devices",
            "breadcrumb": "Network Devices",
            "csrf_token": request.cookies.get("__Host-csrf_token", ""),
            "csp_nonce": getattr(request.state, "csp_nonce", None),
            "debug_mode": get_config().frontend_debug_mode,
        },
    )


@pwa_router.get(
    "/traffic-destinations",
    response_class=HTMLResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="Traffic Destinations page - requires admin role",
)
async def traffic_destinations_page(
    request: Request, current_user: User = Depends(require_roles(["admin"]))
):
    cfg = get_config()
    return await render_admin_shell(
        request=request,
        name="traffic_destinations.html",
        context={
            "request": request,
            "current_page": "traffic-destinations",
            "breadcrumb": "Traffic Destinations",
            "csrf_token": request.cookies.get("__Host-csrf_token", ""),
            "csp_nonce": getattr(request.state, "csp_nonce", None),
            "debug_mode": cfg.frontend_debug_mode,
            "retention_hours": (
                cfg.monitoring.effective_aggregate_ttl_seconds() // 3600
            ),
            "traffic_acct_mode": cfg.monitoring.TRAFFIC_ACCT_MODE,
            "forensic_flow_enabled": cfg.monitoring.flow_enabled,
            "forensic_retention_days": (
                cfg.monitoring.TRAFFIC_ACCT_FORENSIC_RETENTION_DAYS
            ),
        },
    )


@pwa_router.get(
    "/users",
    response_class=HTMLResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="User Management page - requires admin role",
)
async def users_page(
    request: Request, current_user: User = Depends(require_roles(["admin"]))
):
    return await render_admin_shell(
        request=request,
        name="users.html",
        context={
            "request": request,
            "current_page": "users",
            "breadcrumb": "User Management",
            "csrf_token": request.cookies.get("__Host-csrf_token", ""),
            "csp_nonce": getattr(request.state, "csp_nonce", None),
            "debug_mode": get_config().frontend_debug_mode,
            "current_year": datetime.now(UTC).year,
        },
    )


@pwa_router.get(
    "/roles",
    response_class=HTMLResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="Household policy roles page - requires admin role",
)
async def roles_page(
    request: Request, current_user: User = Depends(require_roles(["admin"]))
):
    return await render_admin_shell(
        request=request,
        name="roles.html",
        context={
            "request": request,
            "current_page": "roles",
            "breadcrumb": "Roles",
            "csrf_token": request.cookies.get("__Host-csrf_token", ""),
            "csp_nonce": getattr(request.state, "csp_nonce", None),
            "debug_mode": get_config().frontend_debug_mode,
            "current_year": datetime.now(UTC).year,
        },
    )


@pwa_router.get(
    "/dns-filter",
    response_class=HTMLResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="DNS Domain Filtering page - requires admin role",
)
async def dns_filter_page(
    request: Request, current_user: User = Depends(require_roles(["admin"]))
):
    from ..core.config import _get_system_value

    return await render_admin_shell(
        request=request,
        name="dns_filter.html",
        context={
            "request": request,
            "current_page": "dns-filter",
            "breadcrumb": "Domain Filtering",
            "csrf_token": request.cookies.get("__Host-csrf_token", ""),
            "csp_nonce": getattr(request.state, "csp_nonce", None),
            "debug_mode": get_config().frontend_debug_mode,
            "doh_default_port": _get_system_value("DOH_SERVER_PORT", 443, int),
            "doq_default_port": _get_system_value("DOQ_SERVER_PORT", 853, int),
            "allow_plain_fallback_default": _get_system_value(
                "ALLOW_PLAIN_FALLBACK", False, bool
            ),
            "doh_padding_default": _get_system_value(
                "DOH_RESPONSE_PADDING_ENABLED", True, bool
            ),
            "doh_discovery_default": _get_system_value(
                "DOH_DISCOVERY_ENABLED", True, bool
            ),
            "dot_idle_timeout_default": _get_system_value(
                "DOT_TLS_IDLE_TIMEOUT_SEC", 10, int
            ),
            "dot_health_probe_name_default": _get_system_value(
                "DOT_HEALTH_PROBE_NAME", "dns.quad9.net"
            ),
        },
    )


@pwa_router.get(
    "/network-access",
    response_class=HTMLResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="API network access control page - requires admin role",
)
async def network_access_page(
    request: Request, current_user: User = Depends(require_roles(["admin"]))
):
    return await render_admin_shell(
        request=request,
        name="network_access.html",
        context={
            "request": request,
            "current_page": "network-access",
            "breadcrumb": "Network Access",
            "csrf_token": request.cookies.get("__Host-csrf_token", ""),
            "csp_nonce": getattr(request.state, "csp_nonce", None),
            "debug_mode": get_config().frontend_debug_mode,
            "current_year": datetime.now(UTC).year,
        },
    )


@pwa_router.get(
    "/privacy",
    response_class=HTMLResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="Privacy & data subject rights page - requires admin role",
)
async def privacy_page(
    request: Request, current_user: User = Depends(require_roles(["admin"]))
):
    return await render_admin_shell(
        request=request,
        name="privacy.html",
        context={
            "request": request,
            "current_page": "privacy",
            "breadcrumb": "Privacy",
            "csrf_token": request.cookies.get("__Host-csrf_token", ""),
            "csp_nonce": getattr(request.state, "csp_nonce", None),
            "debug_mode": get_config().frontend_debug_mode,
            "current_year": datetime.now(UTC).year,
        },
    )


@pwa_router.get(
    "/remote-network", response_class=HTMLResponse, responses=ADMIN_RESPONSES
)
async def remote_network_page(
    request: Request, current_user: User = Depends(require_roles(["admin"]))
):
    return await render_admin_shell(
        request=request,
        name="remote_network.html",
        context={
            "request": request,
            "current_page": "remote-network",
            "breadcrumb": "Remote access and DDNS",
            "csrf_token": request.cookies.get("__Host-csrf_token", ""),
            "csp_nonce": getattr(request.state, "csp_nonce", None),
            "debug_mode": get_config().frontend_debug_mode,
            "current_year": datetime.now(UTC).year,
        },
    )


@pwa_router.get(
    "/internet-access",
    response_class=HTMLResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="Internet access policy page - requires admin role",
)
async def internet_access_page(
    request: Request, current_user: User = Depends(require_roles(["admin"]))
):
    from ..network.internet_access.learning import learn_days

    return await render_admin_shell(
        request=request,
        name="internet_access.html",
        context={
            "request": request,
            "current_page": "internet-access",
            "learn_days": learn_days(),
            "breadcrumb": "Internet Access",
            "csrf_token": request.cookies.get("__Host-csrf_token", ""),
            "csp_nonce": getattr(request.state, "csp_nonce", None),
            "debug_mode": get_config().frontend_debug_mode,
            "current_year": datetime.now(UTC).year,
        },
    )


@pwa_router.get(
    "/ai-access",
    response_class=HTMLResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="AI access control page - requires admin role",
)
async def ai_access_page(
    request: Request, current_user: User = Depends(require_roles(["admin"]))
):
    return await render_admin_shell(
        request=request,
        name="ai_access.html",
        context={
            "request": request,
            "current_page": "ai-access",
            "breadcrumb": "AI Access",
            "csrf_token": request.cookies.get("__Host-csrf_token", ""),
            "csp_nonce": getattr(request.state, "csp_nonce", None),
            "debug_mode": get_config().frontend_debug_mode,
            "current_year": datetime.now(UTC).year,
        },
    )


@pwa_router.get(
    "/sni-mode",
    response_class=HTMLResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="SNI observation mode page - requires admin role",
)
async def sni_mode_page(
    request: Request, current_user: User = Depends(require_roles(["admin"]))
):
    return await render_admin_shell(
        request=request,
        name="sni_mode.html",
        context={
            "request": request,
            "current_page": "sni-mode",
            "breadcrumb": "SNI Mode",
            "csrf_token": request.cookies.get("__Host-csrf_token", ""),
            "csp_nonce": getattr(request.state, "csp_nonce", None),
            "debug_mode": get_config().frontend_debug_mode,
            "current_year": datetime.now(UTC).year,
        },
    )


@pwa_router.get(
    "/audit-logs",
    response_class=HTMLResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="Activity & Audit log viewer - requires admin role",
)
async def audit_logs_page(
    request: Request, current_user: User = Depends(require_roles(["admin"]))
):
    return await render_admin_shell(
        request=request,
        name="audit_logs.html",
        context={
            "request": request,
            "current_page": "audit-logs",
            "breadcrumb": _("Activity & Audit"),
            "csrf_token": request.cookies.get("__Host-csrf_token", ""),
            "csp_nonce": getattr(request.state, "csp_nonce", None),
            "debug_mode": get_config().frontend_debug_mode,
        },
    )


@pwa_router.get(
    "/anomaly",
    response_class=HTMLResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="Anomaly detection & ML monitoring page - requires admin role",
)
async def anomaly_page(
    request: Request, current_user: User = Depends(require_roles(["admin"]))
):
    return await render_admin_shell(
        request=request,
        name="anomaly.html",
        context={
            "request": request,
            "current_page": "anomaly",
            "breadcrumb": _("Anomaly Detection"),
            "csrf_token": request.cookies.get("__Host-csrf_token", ""),
            "csp_nonce": getattr(request.state, "csp_nonce", None),
            "debug_mode": get_config().frontend_debug_mode,
        },
    )


@pwa_router.get(
    "/push-protection",
    response_class=HTMLResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="Push protection configuration - requires admin role",
)
async def push_protection_page(
    request: Request, current_user: User = Depends(require_roles(["admin"]))
):
    return await render_admin_shell(
        request=request,
        name="push_protection.html",
        context={
            "request": request,
            "current_page": "push-protection",
            "breadcrumb": _("Messages & Alerts"),
            "csrf_token": request.cookies.get("__Host-csrf_token", ""),
            "csp_nonce": getattr(request.state, "csp_nonce", None),
            "debug_mode": get_config().frontend_debug_mode,
            **_push_page_links(),
        },
    )


@pwa_router.get(
    "/onboarding-page",
    responses=ADMIN_RESPONSES,
    status_code=302,
    summary="Open the household onboarding page - requires admin role",
    include_in_schema=False,
)
async def onboarding_page_redirect(
    request: Request,
    current_user: User = Depends(require_roles(["admin"])),
    view: str | None = None,
) -> RedirectResponse:
    from ..onboarding.hosting import household_sign_in_url, onboarding_https_url

    url = household_sign_in_url() if view == "signin" else onboarding_https_url("/")
    return RedirectResponse(url=url, status_code=302)


@pwa_router.get(
    "/wifi",
    response_class=HTMLResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="WiFi configuration page - requires admin role",
)
async def wifi_page(
    request: Request, current_user: User = Depends(require_roles(["admin"]))
):
    return await render_admin_shell(
        request=request,
        name="wifi.html",
        context={
            "request": request,
            "current_page": "wifi",
            "breadcrumb": _("WiFi Configuration"),
            "csrf_token": request.cookies.get("__Host-csrf_token", ""),
            "csp_nonce": getattr(request.state, "csp_nonce", None),
            "debug_mode": get_config().frontend_debug_mode,
        },
    )


@pwa_router.get(
    "/settings",
    response_class=HTMLResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="Central settings page - curated system.conf editor",
)
async def settings_page(
    request: Request, current_user: User = Depends(require_roles(["admin"]))
):
    return await render_admin_shell(
        request=request,
        name="admin_settings.html",
        context={
            "request": request,
            "current_page": "settings",
            **(await _installed_version_context()),
            "breadcrumb": _("Settings"),
            "csrf_token": request.cookies.get("__Host-csrf_token", ""),
            "csp_nonce": getattr(request.state, "csp_nonce", None),
            "debug_mode": get_config().frontend_debug_mode,
        },
    )


@pwa_router.get(
    "/recovery",
    response_class=HTMLResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="Recovery & Escrow page - requires admin role",
)
async def recovery_page(
    request: Request, current_user: User = Depends(require_roles(["admin"]))
):
    return templates.TemplateResponse(
        request=request,
        name="recovery.html",
        context={
            "request": request,
            "current_page": "recovery",
            "breadcrumb": _("Recovery & Escrow"),
            "csrf_token": request.cookies.get("__Host-csrf_token", ""),
            "csp_nonce": getattr(request.state, "csp_nonce", None),
            "debug_mode": get_config().frontend_debug_mode,
            "current_user": current_user,
        },
    )


@pwa_router.get(
    "/setup/{setup_id}",
    response_class=HTMLResponse,
    responses=PUBLIC_RESPONSES
    | {404: {"model": ErrorEnvelope, "description": "Resource not found."}},
    status_code=200,
    summary="Device setup page - requires PIN validation",
)
async def device_setup_page(setup_id: str, request: Request, pin_validated: int = 0):
    setup_id = validate_setup_id(setup_id)

    setup_status = await setup_manager.get_setup_status(setup_id)

    if not setup_status:
        raise HTTPNotFoundError(detail=_("Setup request not found"))

    if setup_status["is_expired"]:
        raise HTTPGoneError(detail=_("Setup request expired"))

    pin_is_validated = await setup_pin_manager.is_pin_validated(setup_id)

    client_ip = get_client_ip(request)
    validated_ip = await setup_pin_manager.get_validated_ip(setup_id)

    show_pin_entry = False
    if not pin_is_validated:
        get_module_logger(__name__).info(
            f"Setup page access requires PIN validation: {setup_id} from {client_ip}"
        )
        show_pin_entry = True
    elif validated_ip is None:
        get_module_logger(__name__).warning(
            f"SECURITY: PIN validated but IP not stored for {setup_id}, requiring re-validation"
        )
        show_pin_entry = True
    elif validated_ip != client_ip:
        get_module_logger(__name__).warning(
            f"SECURITY: IP mismatch for {setup_id}: validated={validated_ip}, current={client_ip}"
        )
        show_pin_entry = True

    if show_pin_entry:
        get_module_logger(__name__).info(
            f"Redirecting to HTTP captive portal for PIN validation: {setup_id}"
        )
        from ..core.config import _get_system_value

        setup_ip = _get_system_value("SETUP_AP_IP", "192.168.100.1")
        return RedirectResponse(
            url=f"http://{setup_ip}/captive-portal/portal", status_code=302
        )

    get_module_logger(__name__).info(
        f"Setup page access granted after PIN validation: {setup_id}"
    )

    return templates.TemplateResponse(
        request=request,
        name="setup_page.html",
        context={
            "request": request,
            "setup_id": setup_id,
            "setup_status_active": not setup_status.get("is_expired"),
            "csrf_token": request.cookies.get("__Host-csrf_token", ""),
            "csp_nonce": getattr(request.state, "csp_nonce", None),
            "version": get_config().pwa.APP_VERSION,
            "debug_mode": get_config().frontend_debug_mode,
        },
    )


@api_router.post(
    "/validate-setup-pin",
    response_model=SetupPinValidationResponse,
    responses=PUBLIC_RESPONSES,
    status_code=200,
    summary="Validate setup PIN before allowing access to setup page (admin panel version)",
)
async def validate_setup_pin(request: Request, pin_request: SetupPinValidationRequest):
    try:
        client_ip = get_client_ip(request)

        success, message, retry_after = await setup_pin_manager.validate_pin(
            setup_id=pin_request.setup_id,
            entered_pin=pin_request.pin,
            client_ip=client_ip,
        )

        response_data, status_code = setup_pin_manager.build_validation_response(
            success=success,
            message=message,
            setup_id=pin_request.setup_id,
            retry_after=retry_after,
        )

        if success:
            get_module_logger(__name__).info(
                f"PIN validated for setup {pin_request.setup_id} from {client_ip}"
            )
            return response_data
        get_module_logger(__name__).warning(
            f"PIN validation failed for setup {pin_request.setup_id} from {client_ip}: {message}"
        )
        return JSONResponse(status_code=status_code, content=response_data)

    except Exception as e:
        get_module_logger(__name__).error(f"PIN validation error: {e}", exc_info=True)
        return APIResponseHelper.internal_error("PIN validation error")


@api_router.get(
    "/pin-status/{setup_id}",
    responses=PUBLIC_RESPONSES
    | {
        404: {
            "model": SetupPinUnavailableEnvelope,
            "description": "Resource not found.",
        }
    }
    | {200: {"model": SetupPinCountdownResponse}},
    status_code=200,
    summary="Get current PIN expiration status for setup page countdown",
)
async def get_pin_status(setup_id: str) -> JSONResponse:
    setup_id = validate_setup_id(setup_id)

    try:
        status = await setup_pin_manager.get_pin_status(setup_id)

        if status is None:
            return JSONResponse(
                status_code=404,
                content={
                    "expires_at": None,
                    "remaining_seconds": 0,
                    "message": _("No active PIN for this setup"),
                },
            )

        return JSONResponse(
            content={
                "expires_at": (
                    status["expires_at"].isoformat() if status["expires_at"] else None
                ),
                "remaining_seconds": status["remaining_seconds"],
            }
        )

    except Exception as e:
        get_module_logger(__name__).error(
            f"Error getting PIN status: {e}", exc_info=True
        )
        return JSONResponse(
            status_code=500,
            content={
                "expires_at": None,
                "remaining_seconds": 0,
                "message": _("Error getting PIN status"),
            },
        )


@api_router.get(
    "/setup/status/{setup_id}",
    responses=PUBLIC_RESPONSES
    | {404: {"model": SetupExpiredEnvelope, "description": "Resource not found."}}
    | {200: {"model": SetupCompletionResponse}},
    status_code=200,
    summary="Get setup completion status for the QR setup page poller",
)
async def get_setup_completion_status(setup_id: str) -> JSONResponse:
    setup_id = validate_setup_id(setup_id)

    try:
        setup_status = await setup_manager.get_setup_status(setup_id)

        if not setup_status:
            return JSONResponse(
                status_code=404,
                content={
                    "completed": False,
                    "is_expired": True,
                    "message": _("Setup request not found or expired"),
                },
            )

        return JSONResponse(
            content={
                "setup_id": setup_id,
                "completed": bool(setup_status.get("completed")),
                "is_expired": bool(setup_status.get("is_expired")),
                "expires_at": _isoformat_or_none(setup_status.get("expires_at")),
            }
        )

    except Exception as e:
        get_module_logger(__name__).error(
            f"Error getting setup status: {e}", exc_info=True
        )
        return JSONResponse(
            status_code=500,
            content={
                "completed": False,
                "is_expired": False,
                "message": _("Error getting setup status"),
            },
        )


def _isoformat_or_none(value) -> str | None:
    if value is None:
        return None
    isoformat = getattr(value, "isoformat", None)
    return isoformat() if callable(isoformat) else str(value)


def _recent_activity_config() -> tuple[frozenset[str], int, int, int]:
    from ..core.config import _get_system_value

    raw = _get_system_value("DASHBOARD_ACTIVITY_EXCLUDED_EVENTS", "api_access", str)
    excluded = frozenset(part.strip() for part in str(raw).split(",") if part.strip())
    window = max(1, int(_get_system_value("DASHBOARD_ACTIVITY_SCAN_WINDOW", 300, int)))
    window_max = int(_get_system_value("DASHBOARD_ACTIVITY_SCAN_WINDOW_MAX", 600, int))
    limit = max(1, int(_get_system_value("DASHBOARD_ACTIVITY_ITEMS", 5, int)))
    return excluded, window, max(window, window_max), limit


async def _fetch_activity_rows(
    index: str, start: int, stop: int, excluded: frozenset[str]
) -> list[dict]:
    keys = await db.zrevrange(index, start, stop)
    if not keys:
        return []
    keys = [k.decode("utf-8") if isinstance(k, bytes) else k for k in keys]
    rows = await db.mget(keys)
    return [
        row
        for row in rows
        if isinstance(row, dict) and row.get("event_type") not in excluded
    ]


def _group_activity_rows(rows: list[dict], limit: int) -> list[dict]:
    groups: list[dict] = []
    for row in rows:
        key = (
            row.get("event_type"),
            row.get("username"),
            str(row.get("severity") or "").strip().lower(),
        )
        if groups and groups[-1]["_key"] == key:
            group = groups[-1]
            group["count"] += 1
            group["first_timestamp"] = row.get("timestamp") or group["first_timestamp"]
            continue
        if len(groups) >= limit:
            break
        timestamp = row.get("timestamp")
        groups.append(
            {
                "_key": key,
                "event_id": row.get("event_id"),
                "event_type": row.get("event_type"),
                "username": row.get("username"),
                "severity": row.get("severity"),
                "timestamp": timestamp,
                "first_timestamp": timestamp,
                "count": 1,
            }
        )
    for group in groups:
        group.pop("_key", None)
    return groups


async def _get_recent_activity_batch() -> list:
    try:
        from ..infrastructure.logging.audit_logger import AUDIT_INDEX_SECURITY

        excluded, window, window_max, limit = _recent_activity_config()

        rows = await _fetch_activity_rows(AUDIT_INDEX_SECURITY, 0, window - 1, excluded)
        activity = _group_activity_rows(rows, limit)

        if len(activity) < limit and window < window_max:
            rows += await _fetch_activity_rows(
                AUDIT_INDEX_SECURITY, window, window_max - 1, excluded
            )
            activity = _group_activity_rows(rows, limit)

        return activity
    except Exception as e:
        get_module_logger(__name__).warning(
            f"Could not fetch recent activity: {e}",
            exc_info=True,
        )
        return []


async def _load_dashboard_admin_device(
    request: Request,
    current_user: User,
    *,
    error_message: str = "Error getting admin device info",
) -> dict[str, Any]:
    try:
        admin_device = await device_manager.get_admin_device(
            current_user.username,
            request.headers,
            client_ip=get_client_ip(request),
        )
        pending_devices = await device_manager.get_pending_devices(
            current_user.username
        )
        return {
            "admin_username": current_user.username,
            "admin_device": admin_device,
            "pending_devices": pending_devices or [],
            "pending_count": len(pending_devices) if pending_devices else 0,
        }
    except Exception as e:
        get_module_logger(__name__).warning(f"{error_message}: {e}", exc_info=True)
        return {
            "admin_username": current_user.username,
            "admin_device": None,
            "pending_devices": [],
            "pending_count": 0,
        }


@api_router.get(
    "/dashboard",
    response_model=DashboardDataResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="Aggregated dashboard data (admin sessions, devices, policies, health)",
)
async def get_dashboard_data(
    request: Request,
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        _get_session_policy_stats_legacy = _session_policy_stats

        async def _get_admin_device_info_legacy():
            return await _load_dashboard_admin_device(request, current_user)

        async def _get_blocked_today_legacy():
            return await _blocked_connections_24h()

        (
            device_stats,
            recent_activity,
            system_info,
            health_checks,
            session_stats,
            admin_device,
            router_status,
            blocked_today,
        ) = await asyncio.gather(
            get_device_stats_panel(),
            _get_recent_activity_batch(),
            get_panel_or_placeholder("system_info"),
            get_panel_or_placeholder("health_checks"),
            _get_session_policy_stats_legacy(),
            _get_admin_device_info_legacy(),
            get_panel_or_placeholder("router_status"),
            _get_blocked_today_legacy(),
        )
        internet_connectivity = await get_panel_or_placeholder("internet_connectivity")

        user_devices = []
        if not current_user.is_admin():
            user_devices = await policy_manager.get_user_policies(
                current_user.username, current_user
            )

        from ..dev.seed import _seed_is_enabled

        return {
            "user": {
                "username": current_user.username,
                "roles": current_user.roles,
                "is_admin": current_user.is_admin(),
                **(await _admin_credential_summary(current_user)),
                "dev_mock_enabled": _seed_is_enabled(),
            },
            "device_stats": device_stats,
            "user_devices": [d.model_dump() for d in user_devices],
            "network_status": {
                "router_ip": get_config().network.ROUTER_IP,
                "router_status": router_status,
            },
            "recent_activity": recent_activity,
            "system_info": system_info,
            "health_checks": health_checks,
            "session_stats": session_stats,
            "admin_device": admin_device,
            "blocked_today": blocked_today,
            "internet_connectivity": internet_connectivity,
        }

    except Exception as e:
        get_module_logger(__name__).error(
            f"Error getting dashboard data: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Failed to load dashboard data")) from e


async def _admin_credential_summary(current_user: User) -> dict[str, Any]:
    from ..auth.services.admin_authenticator import admin_authenticator_kind

    kind: str | None = None
    try:
        row = await db.get_user_safe(current_user.uuid) or await db.get_user_safe(
            current_user.username
        )
        if row:
            kind = await admin_authenticator_kind(db, row)
    except Exception as exc:
        _audit_silent_logger.debug(
            "Suppressed exception resolving admin authenticator kind",
            exc_info=exc,
        )
        return {
            "has_credentials": True,
            "has_passkey": True,
            "authenticator_kind": None,
        }
    return {
        "has_credentials": kind is not None,
        "has_passkey": kind == "passkey",
        "authenticator_kind": kind,
    }


@api_router.get(
    "/session-user",
    response_model=SessionUserResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="Lightweight authenticated-admin probe (user identity only)",
)
async def get_session_user(
    request: Request,
    current_user: User = Depends(require_roles(["admin"])),
):
    from ..dev.seed import _seed_is_enabled

    credential_summary = await _admin_credential_summary(current_user)
    return {
        "user": {
            "username": current_user.username,
            "roles": current_user.roles,
            "is_admin": current_user.is_admin(),
            **credential_summary,
            "dev_mock_enabled": _seed_is_enabled(),
        },
        "certificate_presented": _certificate_presented_on(
            request, credential_summary.get("authenticator_kind")
        ),
    }


def _certificate_presented_on(
    request: Request, authenticator_kind: str | None
) -> bool | None:
    from ..certificates.mtls_mode import mtls_active

    if not mtls_active() or authenticator_kind != "certificate":
        return None
    verified = getattr(request.state, "tls_cert_verified", None)
    if verified is None:
        return None
    return bool(verified)


@api_router.get(
    "/dashboard/live-metrics",
    responses=ADMIN_RESPONSES | {200: {"model": DashboardLiveMetricsResponse}},
    status_code=200,
    summary="Fast-path live metrics (CPU/RAM/Uptime) with 5s TTL",
)
async def get_live_metrics(
    request: Request,
    current_user: User = Depends(require_roles(["admin"])),
):
    from ..monitoring.system_info import system_info_collector

    async def _fetch_live():
        return await system_info_collector.get_system_info()

    from ..cache.advanced_cache import advanced_cache as _adv_cache

    data = await _adv_cache.get_or_compute(
        key="cache:admin:dashboard:live_metrics",
        compute_fn=_fetch_live,
        ttl=5,
        tags=["dashboard:system_info"],
    )

    etag = make_etag(data)
    if (not_modified := maybe_304(request, etag)) is not None:
        return not_modified

    response = create_cached_response(data, **CachePresets.DASHBOARD)
    response.headers["ETag"] = etag
    return response


def _dashboard_response_etag(shared_etag: str, data: dict[str, Any]) -> str:
    return make_etag(
        {
            "shared": shared_etag,
            "overlay": {name: data[name] for name in _DASHBOARD_USER_FIELDS},
        }
    )


async def _read_shared_dashboard_cache(
    cache: "AdvancedCache",
) -> tuple[dict | None, str | None, bool]:
    display_read, pii_read = await asyncio.gather(
        cache.get_with_meta(_DASHBOARD_SHARED_DISPLAY_KEY, allow_stale=True),
        cache.get_with_meta(_DASHBOARD_SHARED_PII_KEY, allow_stale=True),
    )
    display_entry, pii_entry = display_read.value, pii_read.value
    served_stale = display_read.stale or pii_read.stale
    cached_shared: dict | None = None
    cached_etag: str | None = None
    if isinstance(display_entry, dict) and isinstance(pii_entry, dict):
        display_data = display_entry.get("data")
        pii_data = pii_entry.get("data")
        display_etag = display_entry.get("etag")
        pii_etag = pii_entry.get("etag")
        if (
            isinstance(display_data, dict)
            and display_data
            and isinstance(pii_data, dict)
            and pii_data
            and display_etag == pii_etag
            and (display_etag is None or isinstance(display_etag, str))
        ):
            cached_etag = display_etag or None
            cached_shared = {**display_data, **pii_data}

    return cached_shared, cached_etag, served_stale


async def _store_shared_dashboard_cache(
    data: dict[str, Any], cache: "AdvancedCache"
) -> str:
    from ..core.config import _get_system_value as _sys

    shared_payload = {k: v for k, v in data.items() if k not in _DASHBOARD_USER_FIELDS}
    display_payload = {
        k: v for k, v in shared_payload.items() if k not in _DASHBOARD_PII_FIELDS
    }
    pii_payload = {
        k: v for k, v in shared_payload.items() if k in _DASHBOARD_PII_FIELDS
    }
    shared_etag = make_etag(shared_payload)
    _shared_ttl = _dashboard_aggregated_ttl_seconds()
    _shared_grace = _dashboard_aggregated_stale_grace()
    if _payload_has_heavy_placeholder(shared_payload):
        _shared_ttl = min(
            _shared_ttl,
            int(_sys("DASHBOARD_PLACEHOLDER_TTL_SEC", 5, int)),
        )
        _shared_grace = 0
    try:
        await asyncio.gather(
            cache.set(
                _DASHBOARD_SHARED_DISPLAY_KEY,
                {"data": display_payload, "etag": shared_etag},
                ttl=_shared_ttl,
                tags=[_DASHBOARD_SHARED_CACHE_TAG],
                encrypt=False,
                stale_grace_sec=_shared_grace,
            ),
            cache.set(
                _DASHBOARD_SHARED_PII_KEY,
                {"data": pii_payload, "etag": shared_etag},
                ttl=_shared_ttl,
                tags=[_DASHBOARD_SHARED_CACHE_TAG],
                encrypt=True,
                stale_grace_sec=_shared_grace,
            ),
        )
    except Exception as _silent_err:
        _audit_silent_logger.debug(
            f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
        )

    return shared_etag


async def _create_cached_dashboard_response(
    request: Request,
    current_user: User,
    cached_shared: dict[str, Any],
    cached_etag: str | None,
    startup: dict[str, Any],
) -> Response:
    from ..cache.advanced_cache import advanced_cache as _adv_cache

    admin_device_overlay = await _get_cached_dashboard_admin_device(
        request,
        current_user,
        _adv_cache,
        error_message="admin_device overlay failed on cache hit",
    )

    user_devices_overlay = []
    if not current_user.is_admin():
        try:
            user_devices_raw = await policy_manager.get_user_policies(
                current_user.username, current_user
            )
            user_devices_overlay = (
                [d.model_dump() for d in user_devices_raw] if user_devices_raw else []
            )
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "Suppressed user_devices overlay exception",
                exc_info=_audit_exc,
            )

    merged = {
        **cached_shared,
        "user": {
            "username": current_user.username,
            "roles": current_user.roles,
            "is_admin": current_user.is_admin(),
        },
        "user_devices": user_devices_overlay,
        "admin_device": admin_device_overlay,
        "_meta": {**_meta_with_age(cached_shared.get("_meta")), "startup": startup},
    }
    etag_to_use = _dashboard_response_etag(
        cached_etag or make_etag(cached_shared), merged
    )
    if cached_etag is not None and not startup["remaining_seconds"]:
        not_modified = maybe_304(request, etag_to_use)
        if not_modified is not None:
            return not_modified
    response = create_cached_response(merged, **CachePresets.DASHBOARD)
    response.headers["ETag"] = etag_to_use
    return response


async def _get_cached_dashboard_admin_device(
    request: Request,
    current_user: User,
    cache: "AdvancedCache",
    *,
    error_message: str = "Error getting admin device info",
) -> Any:

    async def _compute_miss_overlay():
        return await _load_dashboard_admin_device(
            request, current_user, error_message=error_message
        )

    return await cache.get_or_compute(
        key=(
            f"cache:admin:dashboard:admin_device:{current_user.username}:"
            f"{get_client_ip(request)}"
        ),
        compute_fn=_compute_miss_overlay,
        ttl=15,
        tags=["dashboard:admin_device"],
    )


async def _get_dashboard_traffic_panel(cache: "AdvancedCache") -> Any:
    from .dashboards.overview_sources import get_traffic_summary as _get_traffic_summary
    from .dashboards.panel_runtime import cached_panel as _cached_panel

    empty: dict = {}

    async def _compute():
        value = await _get_traffic_summary()
        if (
            isinstance(value, dict)
            and value.get("enabled")
            and not value.get("unique_destinations")
            and not value.get("top_destinations")
        ):
            empty["value"] = value
            return None
        return value

    value = await _cached_panel(
        cache,
        "traffic_summary",
        "DASHBOARD_TTL_TRAFFIC_SUMMARY_SEC",
        60,
        _compute,
    )
    return value if value is not None else empty.get("value")


async def _get_dashboard_security_summary() -> dict[str, Any]:
    from .dashboards.threat_summary import get_threat_summary

    return await get_threat_summary()


def _dashboard_panel_reads(
    request: Request, current_user: User, cache: "AdvancedCache"
) -> dict[str, Awaitable[Any]]:
    from ..core.config import _get_system_value
    from .dashboards import overview_sources
    from .dashboards.panel_runtime import cached_panel

    timeout = float(_get_system_value("DASHBOARD_PANEL_INLINE_TIMEOUT_SEC", 5.0, float))

    def _inline(coro: Awaitable[Any]) -> Awaitable[Any]:
        return asyncio.wait_for(coro, timeout=timeout)

    return {
        "device_stats": _inline(get_device_stats_panel()),
        "recent_activity": _inline(
            cached_panel(
                cache,
                "recent_activity",
                "DASHBOARD_TTL_RECENT_ACTIVITY_SEC",
                15,
                _get_recent_activity_batch,
            )
        ),
        "system_info": get_panel_or_placeholder("system_info"),
        "health_checks": get_panel_or_placeholder("health_checks"),
        "session_stats": _inline(
            cached_panel(
                cache,
                "session_stats",
                "DASHBOARD_TTL_SESSION_STATS_SEC",
                20,
                _session_policy_stats,
            )
        ),
        "admin_device": _inline(
            _get_cached_dashboard_admin_device(request, current_user, cache)
        ),
        "router_status": get_panel_or_placeholder("router_status"),
        "blocked_today": _inline(
            cached_panel(
                cache,
                "blocked_today",
                "DASHBOARD_TTL_BLOCKED_TODAY_SEC",
                30,
                _blocked_connections_24h,
            )
        ),
        "connection_geography": _inline(
            cached_panel(
                cache,
                "connection_geography",
                "DASHBOARD_TTL_CONNECTION_GEO_SEC",
                60,
                overview_sources.get_connection_geography,
            )
        ),
        "security_summary": _inline(
            cached_panel(
                cache,
                "security_summary",
                "DASHBOARD_TTL_SECURITY_SUMMARY_SEC",
                30,
                _get_dashboard_security_summary,
            )
        ),
        "crypto_summary": get_panel_or_placeholder("crypto_summary"),
        "dns_summary": _inline(
            cached_panel(
                cache,
                "dns_summary",
                "DASHBOARD_TTL_DNS_STATS_SEC",
                30,
                overview_sources.get_dns_summary,
            )
        ),
        "ai_summary": _inline(
            cached_panel(
                cache,
                "ai_summary",
                "DASHBOARD_TTL_AI_SUMMARY_SEC",
                60,
                overview_sources.get_ai_summary,
            )
        ),
        "traffic_summary": _inline(_get_dashboard_traffic_panel(cache)),
        "attention": _inline(
            cached_panel(
                cache,
                "attention",
                "DASHBOARD_TTL_ATTENTION_SEC",
                20,
                build_attention_panel,
            )
        ),
        "_panel_health": _inline(get_panel_health_snapshot()),
        "internet_connectivity": get_panel_or_placeholder("internet_connectivity"),
    }


def _compose_dashboard_payload(
    current_user: User,
    user_devices: list[Any],
    results: list[Any],
    timings: dict[str, float],
) -> dict[str, Any]:
    (
        device_stats,
        recent_activity,
        system_info,
        health_checks,
        session_stats,
        admin_device,
        router_status,
        blocked_today,
        connection_geography,
        security_summary,
        crypto_summary,
        dns_summary,
        ai_summary,
        traffic_summary,
        attention,
        panel_health,
        internet_connectivity,
    ) = results

    data = {
        "user": {
            "username": current_user.username,
            "roles": current_user.roles,
            "is_admin": current_user.is_admin(),
        },
        "device_stats": (
            device_stats
            if isinstance(device_stats, dict)
            else (
                device_stats.model_dump() if hasattr(device_stats, "model_dump") else {}
            )
        ),
        "user_devices": (
            [d.model_dump() for d in user_devices] if user_devices else []
        ),
        "network_status": {
            "router_ip": get_config().network.ROUTER_IP,
            "router_status": (
                router_status
                if not isinstance(router_status, BaseException)
                else "unknown"
            ),
        },
        "recent_activity": (
            recent_activity if not isinstance(recent_activity, BaseException) else []
        ),
        "system_info": (
            system_info if not isinstance(system_info, BaseException) else {}
        ),
        "health_checks": (
            health_checks if not isinstance(health_checks, BaseException) else {}
        ),
        "session_stats": (
            session_stats if not isinstance(session_stats, BaseException) else {}
        ),
        "admin_device": (
            admin_device if not isinstance(admin_device, BaseException) else {}
        ),
        "blocked_today": (
            blocked_today if not isinstance(blocked_today, BaseException) else None
        ),
        "connection_geography": (
            connection_geography
            if not isinstance(connection_geography, BaseException)
            else {
                "countries": [],
                "total_connections": 0,
                "total_countries": 0,
                "geoip_available": False,
                "aggregated_at": None,
            }
        ),
        "environment": _derive_environment(
            system_info if not isinstance(system_info, BaseException) else {}
        ),
        "security_summary": (
            security_summary
            if not isinstance(security_summary, BaseException)
            else {"threat_level": "unknown", "unavailable": True}
        ),
        "crypto_summary": (
            crypto_summary
            if not isinstance(crypto_summary, BaseException)
            else {"pqc_verdict": "UNKNOWN", "unavailable": True}
        ),
        "dns_summary": (
            dns_summary
            if not isinstance(dns_summary, BaseException)
            else {"qps": 0.0, "unavailable": True}
        ),
        "ai_summary": (
            ai_summary
            if isinstance(ai_summary, dict)
            else {"enabled": False, "unavailable": True}
        ),
        "traffic_summary": (
            traffic_summary
            if not isinstance(traffic_summary, BaseException)
            else {"enabled": False, "unavailable": True}
        ),
        "attention": (
            attention
            if isinstance(attention, dict)
            else {"items": [], "sources": {}, "unavailable": True}
        ),
        "_panel_health": (panel_health if isinstance(panel_health, dict) else {}),
        "internet_connectivity": (
            internet_connectivity
            if isinstance(internet_connectivity, dict)
            else {"status": "unknown", "unavailable": True}
        ),
        "_meta": {
            "generated_at": datetime.now(UTC).isoformat(),
            "cache_ttl": _dashboard_aggregated_ttl_seconds(),
        },
        "_timings": timings,
    }

    return data


@api_router.get(
    "/dashboard/aggregated",
    responses=ADMIN_RESPONSES | {200: {"model": DashboardAggregatedResponse}},
    status_code=200,
    summary="Single-request fan-out of all dashboard panels (60s per-user cache, SSE-invalidated)",
)
async def get_aggregated_dashboard_data(
    request: Request,
    current_user: User = Depends(require_roles(["admin"])),
):
    from ..cache.advanced_cache import advanced_cache as _adv_cache

    force_rebuild = bool(getattr(request.state, "dashboard_force_rebuild", False))
    cached_shared, cached_etag, served_stale = (
        (None, None, False)
        if force_rebuild
        else await _read_shared_dashboard_cache(_adv_cache)
    )

    if cached_shared is not None and served_stale and not force_rebuild:
        try:
            from .dashboard_prewarm import prewarm_dashboard

            task = asyncio.create_task(prewarm_dashboard(force=True))
            _track_panel_warm_task(task)
        except Exception as refresh_err:
            get_module_logger(__name__).debug(
                f"stale-serve refresh not scheduled: {refresh_err}"
            )
    startup = _startup_state(request)
    if cached_shared is not None and not force_rebuild:
        return await _create_cached_dashboard_response(
            request, current_user, cached_shared, cached_etag, startup
        )
    try:
        from .dashboards.panel_runtime import collect_panels

        results, timings = await collect_panels(
            _dashboard_panel_reads(request, current_user, _adv_cache)
        )

        user_devices = []
        if not current_user.is_admin():
            try:
                user_devices = await policy_manager.get_user_policies(
                    current_user.username, current_user
                )
            except Exception as _audit_exc:
                _audit_silent_logger.debug(
                    "Suppressed exception (F3.17 audit best-effort cleanup)",
                    exc_info=_audit_exc,
                )

        data = _compose_dashboard_payload(current_user, user_devices, results, timings)

        shared_etag = await _store_shared_dashboard_cache(data, _adv_cache)

        try:
            client_gone = await request.is_disconnected()
        except RuntimeError:
            client_gone = False
        if client_gone:
            raise asyncio.CancelledError()

        prior_meta = data.get("_meta")
        data["_meta"] = {
            **(prior_meta if isinstance(prior_meta, dict) else {}),
            "startup": startup,
        }
        response = create_cached_response(data, **CachePresets.DASHBOARD)
        response.headers["ETag"] = _dashboard_response_etag(shared_etag, data)
        return response

    except Exception as e:
        get_module_logger(__name__).error(
            f"Error getting aggregated dashboard data: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Failed to load dashboard data")) from e


@api_router.post(
    "/discover-devices",
    status_code=200,
    summary="Discover devices on network",
    response_model=DiscoverDevicesResponse,
    responses=ADMIN_RESPONSES,
)
async def discover_devices(
    current_user: User = Depends(require_roles(["admin"])),
    _csrf: bool = Depends(verify_csrf_token_state_changing),
):
    from ..cache.advanced_cache import advanced_cache as _adv_cache
    from ..core.config import _get_system_value
    from ..infrastructure.middleware.rate_limiting import (
        RateLimitStatus,
        unified_rate_limiter,
    )
    from ..infrastructure.middleware.rate_limiting.types import parse_rate_limit

    rate_str = _get_system_value("DISCOVER_DEVICES_RATE_PER_ADMIN", "6/minute")
    max_requests, window_seconds = parse_rate_limit(rate_str)
    rate_status, rate_details = await unified_rate_limiter.check_rate_limit(
        identifier=f"discover_devices:{current_user.username}",
        max_requests=max_requests,
        window_seconds=window_seconds,
    )
    if rate_status != RateLimitStatus.ALLOWED:
        retry_after = rate_details.get("retry_after_seconds", 10)
        raise HTTPRateLimitError(
            detail=_("Device discovery is rate limited. Please wait %(s)ss.")
            % {"s": retry_after},
        )

    async def _run_discovery() -> dict:
        devices = await device_manager.discover_devices()
        return {
            "success": True,
            "devices": [device.model_dump() for device in devices],
            "count": len(devices),
        }

    try:
        return await _adv_cache.get_or_compute(
            key="cache:admin:discover_devices",
            compute_fn=_run_discovery,
            ttl=int(_get_system_value("DISCOVER_DEVICES_CACHE_TTL_SEC", 15, int)),
            tags=["devices"],
            encrypt=True,
        )

    except Exception as e:
        get_module_logger(__name__).error(f"Device discovery error: {e}", exc_info=True)
        raise HTTPInternalError(detail=_("Device discovery failed")) from e


@api_router.post(
    "/generate-setup-qr-initial",
    response_model=SetupQrResponse,
    responses=PUBLIC_RESPONSES,
)
async def generate_setup_qr_initial(request: Request):
    try:
        from ..infrastructure.middleware.rate_limiting import (
            RateLimitStatus,
            unified_rate_limiter,
        )
        from ..infrastructure.setup import is_pre_admin_phase

        client_ip = get_client_ip(request)

        if not await is_pre_admin_phase():
            from ..core.config import _get_system_value
            from ..infrastructure.middleware.rate_limiting.types import (
                parse_rate_limit,
            )

            rate_key = f"setup_session_create:{client_ip}"
            rate_str = _get_system_value(
                "SETUP_SESSION_CREATE_RATE_PER_IP", "60/minute"
            )
            max_requests, window_seconds = parse_rate_limit(rate_str)

            rate_status, rate_details = await unified_rate_limiter.check_rate_limit(
                identifier=rate_key,
                max_requests=max_requests,
                window_seconds=window_seconds,
            )
            if rate_status != RateLimitStatus.ALLOWED:
                retry_after = rate_details.get("retry_after_seconds", 60)
                get_module_logger(__name__).warning(
                    f"Rate limit exceeded for setup session creation from IP {client_ip}"
                )
                raise HTTPRateLimitError(
                    detail=_(
                        "Too many setup requests. Please wait %(retry_after)s seconds."
                    )
                    % {"retry_after": retry_after},
                )

        from ..network import setup_ap_manager

        if await setup_ap_manager.is_admin_configured():
            raise HTTPAuthorizationError(
                detail=_(
                    "Admin already configured. Please log in and use the authenticated endpoint."
                ),
            )

        try:
            user_context = {
                "username": "system",
                "roles": ["admin"],
                "is_super_admin": True,
            }
            user_keys = await db.keys("users:*", user_context=user_context)
            for key in user_keys:
                user_data = await db.get(key)
                if user_data and isinstance(user_data, dict):
                    if "admin" in user_data.get("roles", []):
                        get_module_logger(__name__).warning(
                            f"Setup QR blocked - admin exists: {key}"
                        )
                        raise HTTPAuthorizationError(
                            detail=_("Admin already configured.")
                        )
        except HTTPAuthorizationError:
            raise
        except Exception as e:
            get_module_logger(__name__).error(
                f"Security verification failed, blocking setup: {e}", exc_info=True
            )
            raise HTTPServiceUnavailableError(
                detail=_("Security verification failed. Please try again."),
            ) from e

        device_info = {
            "hostname": "initial_setup",
            "ip_address": get_client_ip(request),
            "generated_by": "first_time_setup",
        }

        qr_data = await setup_manager.generate_setup_qr(device_info, "system")

        return {
            "success": True,
            "qr_code": qr_data.qr_data,
            "setup_url": qr_data.setup_url,
            "expires_at": qr_data.expires_at.isoformat(),
        }

    except (HTTPRateLimitError, HTTPAuthorizationError, HTTPServiceUnavailableError):
        raise
    except Exception as e:
        get_module_logger(__name__).error(
            f"Initial QR generation error: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("QR code generation failed")) from e


@api_router.post(
    "/generate-setup-qr",
    response_model=SetupQrResponse,
    responses=ADMIN_RESPONSES,
)
async def generate_setup_qr(current_user: User = Depends(require_roles(["admin"]))):
    try:
        device_info = {
            "hostname": "setup_device",
            "ip_address": "pending",
            "generated_by": current_user.username,
        }

        qr_data = await setup_manager.generate_setup_qr(
            device_info,
            current_user.username,
        )

        return {
            "success": True,
            "qr_code": qr_data.qr_data,
            "setup_url": qr_data.setup_url,
            "expires_at": qr_data.expires_at.isoformat(),
        }

    except Exception as e:
        get_module_logger(__name__).error(f"QR generation error: {e}", exc_info=True)
        raise HTTPInternalError(detail=_("QR code generation failed")) from e


@api_router.post(
    "/setup/manual-token",
    response_model=ManualSetupTokenResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="Generate manual setup token (same as QR but returns just the URL/token)",
)
async def generate_manual_setup_token(
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        device_info = {
            "hostname": "manual_setup_device",
            "ip_address": "pending",
            "generated_by": current_user.username,
        }

        qr_data = await setup_manager.generate_setup_qr(
            device_info, current_user.username
        )

        setup_id = (
            qr_data.setup_url.split("/")[-1]
            if qr_data.setup_url
            else secrets.token_urlsafe(16)
        )

        return {
            "success": True,
            "token": setup_id,
            "setup_url": qr_data.setup_url,
            "expires_at": qr_data.expires_at.isoformat(),
            "expires_in_seconds": 600,
        }

    except Exception as e:
        get_module_logger(__name__).error(
            f"Manual token generation error: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Manual token generation failed")) from e


@api_router.post(
    "/setup/manual-token-initial",
    response_model=ManualSetupTokenResponse,
    responses=PUBLIC_RESPONSES,
)
async def generate_manual_setup_token_initial(request: Request):
    try:
        from ..infrastructure.middleware.rate_limiting import (
            RateLimitStatus,
            unified_rate_limiter,
        )
        from ..infrastructure.setup import is_pre_admin_phase

        client_ip = get_client_ip(request)

        if not await is_pre_admin_phase():
            from ..core.config import _get_system_value
            from ..infrastructure.middleware.rate_limiting.types import (
                parse_rate_limit,
            )

            rate_key = f"setup_session_create:{client_ip}"
            rate_str = _get_system_value(
                "SETUP_SESSION_CREATE_RATE_PER_IP", "60/minute"
            )
            max_requests, window_seconds = parse_rate_limit(rate_str)

            rate_status, rate_details = await unified_rate_limiter.check_rate_limit(
                identifier=rate_key,
                max_requests=max_requests,
                window_seconds=window_seconds,
            )
            if rate_status != RateLimitStatus.ALLOWED:
                retry_after = rate_details.get("retry_after_seconds", 60)
                get_module_logger(__name__).warning(
                    f"Rate limit exceeded for manual setup token from IP {client_ip}"
                )
                raise HTTPRateLimitError(
                    detail=_(
                        "Too many setup requests. Please wait %(retry_after)s seconds."
                    )
                    % {"retry_after": retry_after},
                )

        from ..network import setup_ap_manager

        if await setup_ap_manager.is_admin_configured():
            raise HTTPAuthorizationError(
                detail=_(
                    "Admin already configured. Please log in and use the authenticated endpoint."
                ),
            )

        try:
            user_context = {
                "username": "system",
                "roles": ["admin"],
                "is_super_admin": True,
            }
            user_keys = await db.keys("users:*", user_context=user_context)
            for key in user_keys:
                user_data = await db.get(key)
                if user_data and isinstance(user_data, dict):
                    if "admin" in user_data.get("roles", []):
                        get_module_logger(__name__).warning(
                            f"Setup token blocked - admin exists: {key}"
                        )
                        raise HTTPAuthorizationError(
                            detail=_("Admin already configured.")
                        )
        except HTTPAuthorizationError:
            raise
        except Exception as e:
            get_module_logger(__name__).error(
                f"Security verification failed, blocking setup: {e}", exc_info=True
            )
            raise HTTPServiceUnavailableError(
                detail=_("Security verification failed. Please try again."),
            ) from e

        device_info = {
            "hostname": "initial_manual_setup",
            "ip_address": client_ip,
            "generated_by": "first_time_setup",
        }

        qr_data = await setup_manager.generate_setup_qr(device_info, "system")
        setup_id = (
            qr_data.setup_url.rsplit("/", 1)[-1]
            if qr_data.setup_url
            else secrets.token_urlsafe(16)
        )

        return {
            "success": True,
            "token": setup_id,
            "setup_url": qr_data.setup_url,
            "expires_at": qr_data.expires_at.isoformat(),
            "expires_in_seconds": 600,
        }

    except (HTTPRateLimitError, HTTPAuthorizationError, HTTPServiceUnavailableError):
        raise
    except Exception as e:
        get_module_logger(__name__).error(
            f"Initial manual token generation error: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Manual token generation failed")) from e


@api_router.post(
    "/credentials/register",
    response_model=CredentialRegisterBeginResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="Start passkey registration for current admin",
)
async def register_new_credential(
    request: Request,
    credential_name: str = "New Passkey",
    current_user: User = Depends(require_new_passkey_proof),
    _csrf: bool = Depends(verify_csrf_token_state_changing),
):
    try:
        existing_creds = await webauthn_manager.list_user_credentials(current_user)
        if len(existing_creds) >= get_config().security.WEBAUTHN_MAX_RESIDENT_KEYS:
            return JSONResponse(
                status_code=400,
                content={
                    "success": False,
                    "message": _("Maximum of %(max)s passkeys allowed per user")
                    % {"max": get_config().security.WEBAUTHN_MAX_RESIDENT_KEYS},
                },
            )

        options = await webauthn_manager.generate_registration_options(current_user)

        return {"success": True, "options": options, "credential_name": credential_name}

    except Exception as e:
        get_module_logger(__name__).error(
            f"Error starting credential registration: {e}", exc_info=True
        )
        raise HTTPInternalError(
            detail=_("Failed to start credential registration")
        ) from e


@api_router.post(
    "/credentials/register/complete",
    response_model=CredentialRegisterCompleteResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="Complete passkey registration (admin-only)",
)
async def complete_credential_registration(
    request: Request,
    registration_data: dict,
    current_user: User = Depends(require_roles(["admin"])),
    _csrf: bool = Depends(verify_csrf_token_state_changing),
):
    try:
        from ..auth.webauthn import WebAuthnRegistrationResponse

        response = WebAuthnRegistrationResponse(
            **registration_data.get("credential", {})
        )
        credential_name = registration_data.get("credential_name", "New Passkey")

        credential = await webauthn_manager.verify_registration(
            current_user,
            response,
            credential_name,
        )

        return {
            "success": True,
            "message": _("Passkey '%(credential_name)s' registered successfully")
            % {"credential_name": credential_name},
            "credential_id": credential.credential_id,
        }

    except Exception as e:
        get_module_logger(__name__).error(
            f"Error completing credential registration: {e}", exc_info=True
        )
        return JSONResponse(
            status_code=400,
            content={
                "success": False,
                "message": _("Failed to complete credential registration"),
            },
        )


@api_router.delete(
    "/credentials/{credential_id}",
    response_model=PwaSimpleSuccessResponse,
    responses=ADMIN_RESPONSES
    | {404: {"model": ErrorEnvelope, "description": "Resource not found."}},
    status_code=200,
    summary="Revoke a passkey credential (admin-only)",
)
async def revoke_credential(
    credential_id: str,
    current_user: User = Depends(require_roles(["admin"])),
    _csrf: bool = Depends(verify_csrf_token_state_changing),
):
    try:
        success = await webauthn_manager.revoke_credential(current_user, credential_id)

        if success:
            return {"success": True, "message": _("Passkey revoked successfully")}
        return JSONResponse(
            status_code=404,
            content={"success": False, "message": _("Credential not found")},
        )

    except Exception as e:
        get_module_logger(__name__).error(
            f"Error revoking credential: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Failed to revoke credential")) from e


@api_router.get(
    "/credentials/stats",
    response_model=CredentialStatsResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="Get credential statistics for admin",
)
async def get_credential_stats(
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        credentials = await webauthn_manager.list_user_credentials(current_user)

        total_creds = len(credentials)
        active_creds = sum(1 for cred in credentials if cred.get("is_active", True))
        recent_usage = sum(
            1
            for cred in credentials
            if cred.get("last_used")
            and (datetime.now(UTC) - datetime.fromisoformat(cred["last_used"])).days
            < 30
        )

        return {
            "success": True,
            "stats": {
                "total_credentials": total_creds,
                "active_credentials": active_creds,
                "recently_used": recent_usage,
                "max_allowed": get_config().security.WEBAUTHN_MAX_RESIDENT_KEYS,
                "can_add_more": total_creds
                < get_config().security.WEBAUTHN_MAX_RESIDENT_KEYS,
            },
        }

    except Exception as e:
        get_module_logger(__name__).error(
            f"Error getting credential stats: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Failed to get credential statistics")) from e


@api_router.get(
    "/session-policies/stats",
    response_model=SessionPoliciesStatsResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="Get session policy statistics for dashboard (admin-only)",
)
async def get_session_policies_stats(
    request: Request,
    response: Response,
    current_user: User = Depends(require_roles(["admin"])),
):
    payload = await _session_policy_stats()

    etag = make_etag(payload)
    if (not_modified := maybe_304(request, etag)) is not None:
        return not_modified
    apply_etag_headers(response, etag)
    return payload


@api_router.get(
    "/session-policies/active-sessions",
    response_model=ActiveSessionsListResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="List all active sessions (JWT admin + ZTA device sessions). Admin-only",
)
async def get_active_sessions_list(
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        sessions = await _active_admin_session_rows()
        device_rows = await _active_device_session_rows()
        await _enrich_active_device_session_rows(device_rows)
        sessions.extend(device_rows)
        return {"active_sessions": sessions}
    except Exception as exc:
        get_module_logger(__name__).error(
            f"Error listing active sessions: {exc}", exc_info=True
        )
        return {"active_sessions": []}


async def _active_admin_session_rows() -> list[dict[str, Any]]:
    from ..auth.session import SessionStatus, session_manager

    freshest: dict[tuple[str, str], tuple[str, SessionInfo]] = {}
    for session in await session_manager.snapshot_sessions(active_only=True):
        key = (session.user_id, session.ip_address)
        recency = max(session.last_activity or "", session.created_at or "")
        previous = freshest.get(key)
        if previous is None or recency > previous[0]:
            freshest[key] = (recency, session)

    return [
        {
            "session_id": session.session_id,
            "username": session.user_id,
            "session_type": "admin",
            "device_name": session.device_name or "",
            "device_mac": "",
            "ip_address": session.ip_address,
            "zone": "admin",
            "status": (
                session.status.value
                if isinstance(session.status, SessionStatus)
                else str(session.status)
            ),
            "login_time": session.created_at,
            "last_heartbeat": session.last_activity,
            "is_mobile": session.is_mobile,
            "windows_username": "",
        }
        for _, session in freshest.values()
    ]


async def _active_device_session_rows() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        from ..auth.user_context import user_context_authenticator

        records = await user_context_authenticator.get_active_session_records()
        for record in records or ():
            if record:
                rows.append(_active_device_session_row(record))
    except Exception as exc:
        get_module_logger(__name__).warning(
            f"Could not fetch ZTA device sessions: {exc}", exc_info=True
        )
    return rows


def _active_device_session_row(record: Any) -> dict[str, Any]:
    def field(name: str, default: str = "") -> Any:
        return (
            record.get(name, default)
            if isinstance(record, dict)
            else getattr(record, name, default)
        )

    expired = getattr(record, "is_expired", False) or getattr(
        record, "heartbeat_expired", False
    )
    return {
        "session_id": field("session_id"),
        "username": field("username"),
        "session_type": "device",
        "device_name": field("device_name"),
        "device_mac": field("device_mac"),
        "ip_address": field("ip_address"),
        "zone": field("zone", "isolation"),
        "status": "expired" if expired else "active",
        "login_time": field("login_time"),
        "last_heartbeat": field("last_heartbeat"),
        "is_mobile": False,
        "windows_username": field("windows_username"),
    }


async def _enrich_active_device_session_rows(sessions: list[dict[str, Any]]) -> None:
    try:
        from ..devices.identity import resolve_identities

        device_rows = [row for row in sessions if row.get("device_mac")]
        if device_rows:
            identities = await resolve_identities(
                str(row["device_mac"]) for row in device_rows
            )
            for row in device_rows:
                try:
                    mac_key = DatabaseKeys.normalize_mac_for_key(row["device_mac"])
                except ValueError:
                    continue
                identity = identities.get(mac_key)
                if identity is None:
                    continue
                row["identity"] = identity.to_public_dict()
                if not row.get("device_name"):
                    row["device_name"] = identity.name
    except Exception as e:
        get_module_logger(__name__).debug(
            "active sessions identity resolution skipped: %s", e
        )


@api_router.post(
    "/session-policies/active-sessions/{session_id}/terminate",
    response_model=PwaSimpleSuccessResponse,
    responses=ADMIN_RESPONSES
    | {404: {"model": ErrorEnvelope, "description": "Resource not found."}},
    status_code=200,
    summary="Terminate a specific session by ID",
)
async def terminate_active_session(
    session_id: str,
    request: Request,
    current_user: User = Depends(require_roles(["admin"])),
    _csrf: bool = Depends(verify_csrf_token_state_changing),
):
    try:
        from ..auth.session import session_manager

        ended = await session_manager.get_session(session_id)
        success = await session_manager.invalidate_session_immediately(
            session_id, reason="admin_terminated"
        )
        if success:
            await audit_logger.log_security_event(
                event_type="session_terminated",
                username=current_user.username,
                details={
                    "session_id": session_id,
                    "reason": "admin_terminated",
                    "target_username": getattr(ended, "user_id", None),
                },
                severity="medium",
            )
            return {"success": True, "message": _("Session terminated")}
        raise HTTPNotFoundError(detail=_("Session not found or already terminated"))

    except HTTPNotFoundError:
        raise
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error terminating session {session_id}: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Failed to terminate session")) from e


_SIDEBAR_SHELL_HANDLERS = [
    ("/admin/network-map", network_map_page),
    ("/admin/settings", settings_page),
    ("/admin/plugins", plugins_page),
    ("/admin/devices", devices_page),
    ("/admin/traffic-destinations", traffic_destinations_page),
    ("/admin/zones", zones_page),
    ("/admin/wifi", wifi_page),
    ("/admin/ports", ports_page),
    ("/admin/smart-home", smart_home_page),
    ("/admin/cameras", cameras_page),
    ("/admin/printing", printing_page),
    ("/admin/connection-rules", connection_rules_page),
    ("/admin/dns-filter", dns_filter_page),
    ("/admin/ai-access", ai_access_page),
    ("/admin/internet-access", internet_access_page),
    ("/admin/anomaly", anomaly_page),
    ("/admin/sni-mode", sni_mode_page),
    ("/admin/audit-logs", audit_logs_page),
    ("/admin/users", users_page),
    ("/admin/roles", roles_page),
    ("/admin/active-sessions", active_sessions_page),
    ("/admin/session-policies", session_policies_page),
    ("/admin/credentials", credentials_page),
    ("/admin/push-protection", push_protection_page),
    ("/admin/network-access", network_access_page),
    ("/admin/privacy", privacy_page),
    ("/admin/certificates", certificates_page),
    ("/admin/est", est_server_page),
]


@api_router.get(
    "/shells",
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="Bulk-render every cacheable admin page shell in one response (SPA first-paint warm)",
    include_in_schema=False,
)
async def bulk_admin_shells(
    request: Request, current_user: User = Depends(require_roles(["admin"]))
):
    from ..i18n import get_current_language

    request.state._force_shell_cache = True
    shells: dict[str, str] = {}
    for path, handler in _SIDEBAR_SHELL_HANDLERS:
        try:
            resp = await handler(request, current_user)
            body = getattr(resp, "body", b"")
            html = (
                body.decode("utf-8")
                if isinstance(body, (bytes, bytearray))
                else str(body or "")
            )
            if html:
                shells[path] = html
        except Exception as exc:
            get_module_logger(__name__).debug(
                f"bulk shell warm failed for {path}: {type(exc).__name__}: {exc}"
            )
    return JSONResponse(
        {
            "shells": shells,
            "asset_version": _server_asset_version(),
            "locale": get_current_language(),
        }
    )


admin_router.include_router(pwa_router)
admin_router.include_router(api_router)
