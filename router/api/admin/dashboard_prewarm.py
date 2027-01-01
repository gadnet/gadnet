from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager

from ..core.config import _get_system_value
from ..core.database import db
from ..infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)

ACTIVE_ADMINS_SET_KEY = "admin:active_last_5min"
ACTIVE_ADMINS_TTL_SEC = 300

_PREWARM_USERNAME = "__prewarm__"

_prewarm_in_flight: str | None = None


@asynccontextmanager
async def _prewarm_gate(label: str):
    global _prewarm_in_flight

    if _prewarm_in_flight is not None:
        _logger.debug(
            f"prewarm '{label}' skipped - '{_prewarm_in_flight}' already in flight"
        )
        yield False
        return

    _prewarm_in_flight = label
    try:
        yield True
    finally:
        _prewarm_in_flight = None


def _build_synthetic_admin_user():
    from ..auth import User

    return User(
        username=_PREWARM_USERNAME,
        full_name="Dashboard Prewarm Background Task",
        email="prewarm@gadnet.local",
        hashed_password="prewarm-placeholder",
        roles=["admin"],
    )


def _build_synthetic_request():
    from starlette.requests import Request

    scope = {
        "type": "http",
        "method": "GET",
        "headers": [],
        "path": "/admin/api/dashboard/aggregated",
        "query_string": b"",
        "asgi": {"version": "3.0"},
        "scheme": "https",
        "http_version": "1.1",
        "server": ("127.0.0.1", 8443),
        "client": ("127.0.0.1", 0),
        "root_path": "",
    }
    return Request(scope=scope)


async def _has_active_admin() -> bool:
    try:
        return bool(await db.exists(ACTIVE_ADMINS_SET_KEY))
    except Exception as exc:  # noqa: BLE001
        _logger.debug(f"active-admins exists failed: {exc}")
        return False


async def prewarm_dashboard(force: bool = False) -> None:
    async with _prewarm_gate("dashboard") as owned:
        if not owned:
            return
        await _prewarm_dashboard_unguarded(force=force)


async def _prewarm_dashboard_unguarded(force: bool = False) -> None:
    if not force and not await _has_active_admin():
        return

    rebuild = force or await _shared_cache_due_for_refresh()

    try:
        from .pwa import get_aggregated_dashboard_data

        synthetic_user = _build_synthetic_admin_user()
        synthetic_request = _build_synthetic_request()
        if rebuild:
            synthetic_request.state.dashboard_force_rebuild = True

        await asyncio.wait_for(
            get_aggregated_dashboard_data(
                request=synthetic_request,
                current_user=synthetic_user,
            ),
            timeout=prewarm_timeout_seconds(),
        )
        _logger.debug("dashboard prewarm completed")
    except TimeoutError:
        _logger.warning(
            "dashboard prewarm exceeded %ss budget - aborted to keep the "
            "scheduler tick from piling up",
            prewarm_timeout_seconds(),
        )
    except Exception as exc:  # noqa: BLE001
        _logger.warning(f"dashboard prewarm failed: {exc}", exc_info=True)


def prewarm_interval_seconds() -> int:
    return int(_get_system_value("DASHBOARD_PREWARM_INTERVAL_SEC", 45, int))


def prewarm_timeout_seconds() -> int:
    return int(_get_system_value("DASHBOARD_PREWARM_TIMEOUT_SEC", 20, int))


def _prewarm_refresh_margin_seconds() -> int:
    return int(_get_system_value("DASHBOARD_PREWARM_REFRESH_MARGIN_SEC", 20, int))


async def _shared_cache_due_for_refresh() -> bool:
    from datetime import UTC, datetime

    try:
        from ..cache.advanced_cache import advanced_cache
        from .pwa import (
            _DASHBOARD_SHARED_DISPLAY_KEY,
            _dashboard_aggregated_ttl_seconds,
        )

        entry = await advanced_cache.get(_DASHBOARD_SHARED_DISPLAY_KEY)
    except Exception as exc:  # noqa: BLE001
        _logger.debug(f"shared-cache age probe failed: {exc}")
        return True
    if not isinstance(entry, dict):
        return True
    data = entry.get("data")
    if not isinstance(data, dict):
        return True
    metadata = data.get("_meta")
    if not isinstance(metadata, dict):
        return True
    gen = metadata.get("generated_at")
    if not gen:
        return True
    try:
        age = (datetime.now(UTC) - datetime.fromisoformat(gen)).total_seconds()
    except (ValueError, TypeError):
        return True
    return age >= (
        _dashboard_aggregated_ttl_seconds() - _prewarm_refresh_margin_seconds()
    )


_ADMIN_PREWARM_DEBOUNCE_KEY = "admin:prewarm:debounce"


def admin_prewarm_timeout_seconds() -> int:
    return int(_get_system_value("ADMIN_PREWARM_TIMEOUT_SEC", 15, int))


def _admin_prewarm_debounce_seconds() -> int:
    return int(_get_system_value("ADMIN_PREWARM_DEBOUNCE_SEC", 60, int))


def admin_prewarm_keepwarm_interval_seconds() -> int:
    return int(_get_system_value("ADMIN_PREWARM_KEEPWARM_INTERVAL_SEC", 30, int))


async def _safe_warm(name: str, thunk) -> None:
    try:
        await thunk()
    except Exception as exc:  # noqa: BLE001
        _logger.debug(f"admin prewarm dataset '{name}' failed: {exc}")


async def _warm_ui_options() -> None:
    from .routes.config import get_ui_options

    await get_ui_options(current_user=_build_synthetic_admin_user())


async def _warm_devices() -> None:
    from ..devices.manager import device_manager

    await device_manager.get_all_devices()


def _network_map_refresh_margin_seconds() -> int:
    return int(_get_system_value("NETWORK_MAP_PREWARM_REFRESH_MARGIN_SEC", 10, int))


async def _network_map_due_for_refresh() -> bool:
    from datetime import UTC, datetime

    try:
        from ..network.ui.network_map import (
            DEFAULT_NETWORK_MAP_CACHE_KEY,
            network_map_cached_at,
            network_map_service,
        )

        entry = await db.get(DEFAULT_NETWORK_MAP_CACHE_KEY)
        ttl = network_map_service._network_map_cache_ttl()
    except Exception as exc:  # noqa: BLE001
        _logger.debug(f"network-map age probe failed: {exc}")
        return True
    stamp = network_map_cached_at(entry)
    if stamp is None:
        return True
    age = (datetime.now(UTC) - stamp).total_seconds()
    return not 0 <= age < ttl - _network_map_refresh_margin_seconds()


async def _warm_network_map() -> None:
    from ..network.ui.network_map import network_map_service

    due = await _network_map_due_for_refresh()
    await network_map_service.get_network_map(None, None, True, force_refresh=due)


async def prewarm_admin_datasets(
    force: bool = False, *, rebuild_dashboard: bool = False
) -> None:
    async with _prewarm_gate("admin_datasets") as owned:
        if not owned:
            return
        await _prewarm_admin_datasets_unguarded(
            force=force, rebuild_dashboard=rebuild_dashboard
        )


async def _prewarm_admin_datasets_unguarded(
    force: bool = False, *, rebuild_dashboard: bool = False
) -> None:
    if not force and not await _has_active_admin():
        return

    in_flight: dict[str, str] = {"dataset": "?"}

    async def _run() -> None:
        for name, thunk in (
            (
                "dashboard",
                lambda: _prewarm_dashboard_unguarded(force=rebuild_dashboard),
            ),
            ("ui_options", _warm_ui_options),
            ("devices", _warm_devices),
            ("network_map", _warm_network_map),
        ):
            in_flight["dataset"] = name
            await _safe_warm(name, thunk)
            await asyncio.sleep(0)

    try:
        await asyncio.wait_for(_run(), timeout=admin_prewarm_timeout_seconds())
    except TimeoutError:
        _logger.warning(
            "admin dataset prewarm exceeded %ss budget while warming '%s' - "
            "aborted to keep the event loop responsive",
            admin_prewarm_timeout_seconds(),
            in_flight["dataset"],
        )
    except Exception as exc:  # noqa: BLE001
        _logger.warning(f"admin dataset prewarm failed: {exc}", exc_info=True)


async def prewarm_on_login(username: str) -> None:
    try:
        await db.sadd(ACTIVE_ADMINS_SET_KEY, username)
        await db.expire(ACTIVE_ADMINS_SET_KEY, ACTIVE_ADMINS_TTL_SEC)
    except Exception as exc:  # noqa: BLE001
        _logger.debug(f"active-admins seed failed: {exc}")

    try:
        if await db.exists(_ADMIN_PREWARM_DEBOUNCE_KEY):
            return
        await db.set(
            _ADMIN_PREWARM_DEBOUNCE_KEY,
            username,
            expire=_admin_prewarm_debounce_seconds(),
        )
    except Exception as exc:  # noqa: BLE001
        _logger.debug(f"admin prewarm debounce check failed: {exc}")

    await prewarm_admin_datasets(force=True, rebuild_dashboard=True)
