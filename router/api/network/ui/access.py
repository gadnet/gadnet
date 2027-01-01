#!/usr/bin/env python3

import ipaddress
from datetime import UTC, datetime
from typing import Any
from urllib.parse import unquote

from fastapi import APIRouter, Depends, Path
from pydantic import BaseModel, Field, field_validator

from api.i18n import _

from ...auth.dependencies import require_roles
from ...auth.models import User
from ...core.config import get_config
from ...core.database import db
from ...core.exceptions import (
    HTTPAuthorizationError,
    HTTPConflictError,
    HTTPInternalError,
    HTTPNotFoundError,
    HTTPValidationError,
)
from ...infrastructure.errors import ADMIN_RESPONSES
from ...infrastructure.errors.envelope import ErrorEnvelope
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger

_audit_silent_logger = get_module_logger(__name__)
NETWORK_ACCESS_KEY = "network_access:settings"

_settings_cache: dict | None = None
_cache_timestamp: datetime | None = None
CACHE_TTL_SECONDS = 60

network_access_router = APIRouter(
    prefix="/admin/api/network-access", tags=["Network Access Control"]
)

class AllowedNetwork(BaseModel):

    cidr: str = Field(
        ..., description="Network in CIDR notation (e.g., 192.168.1.0/24)"
    )
    description: str | None = Field(None, description="Description of the network")
    enabled: bool = Field(True, description="Whether this network is currently allowed")
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    created_by: str = Field(..., description="Username of admin who added this network")
    is_system: bool = Field(False, description="System network (cannot be deleted)")

    @field_validator("cidr")
    @classmethod
    def validate_cidr(cls, v: str) -> str:
        try:
            network = ipaddress.IPv4Network(v, strict=False)
            return str(network)
        except ValueError:
            try:
                network = ipaddress.IPv6Network(v, strict=False)
                return str(network)
            except ValueError:
                raise ValueError(f"Invalid CIDR notation: {v}")


class NetworkAccessSettings(BaseModel):

    allowed_networks: list[AllowedNetwork] = Field(default_factory=list)
    use_static_config: bool = Field(
        True, description="Also check networks from system.conf"
    )
    last_modified: datetime | None = None
    modified_by: str | None = None


class AddNetworkRequest(BaseModel):

    cidr: str = Field(..., description="Network in CIDR notation")
    description: str | None = Field(None, description="Optional description")
    enabled: bool = Field(True, description="Whether to enable immediately")


class UpdateSettingsRequest(BaseModel):

    use_static_config: bool | None = Field(
        None, description="Whether to also use static config"
    )
    allowed_networks: list[AllowedNetwork] | None = Field(
        None, description="Replace all networks"
    )


class TestNetworkRequest(BaseModel):

    ip_address: str = Field(..., description="IP address to test")


class TestNetworkResponse(BaseModel):

    ip_address: str
    allowed: bool
    matched_network: str | None = None
    source: str | None = None


async def read_stored_network_access_settings(
    *, primary_only: bool = False
) -> NetworkAccessSettings | None:
    if primary_only:
        (data,) = await db.mget_primary([NETWORK_ACCESS_KEY])
    else:
        data = await db.get(NETWORK_ACCESS_KEY)
    return NetworkAccessSettings.model_validate(data) if data else None


async def _get_settings_from_redis() -> NetworkAccessSettings | None:
    try:
        return await read_stored_network_access_settings()
    except Exception as e:
        get_module_logger(__name__).error(f"Error reading network access settings: {e}")
        return None


async def _save_settings_to_redis(settings: NetworkAccessSettings) -> bool:
    global _settings_cache, _cache_timestamp
    try:
        await db.set(NETWORK_ACCESS_KEY, settings.model_dump(mode="json"))
        _settings_cache = None
        _cache_timestamp = None
        return True
    except Exception as e:
        get_module_logger(__name__).error(f"Error saving network access settings: {e}")
        return False


async def get_network_access_settings() -> NetworkAccessSettings:
    global _settings_cache, _cache_timestamp

    now = datetime.now(UTC)
    if _settings_cache and _cache_timestamp:
        cache_age = (now - _cache_timestamp).total_seconds()
        if cache_age < CACHE_TTL_SECONDS:
            return NetworkAccessSettings(**_settings_cache)

    settings = await _get_settings_from_redis()

    if not settings:
        static_networks = get_config().security.ALLOWED_NETWORKS
        settings = NetworkAccessSettings(
            allowed_networks=[
                AllowedNetwork(
                    cidr=net,
                    description="Imported from system.conf",
                    created_by="system",
                    is_system=True,
                )
                for net in static_networks
            ],
            use_static_config=True,
            last_modified=now,
            modified_by="system",
        )
        await _save_settings_to_redis(settings)

    _settings_cache = settings.model_dump()
    _cache_timestamp = now

    return settings


async def check_ip_allowed(
    ip_address: str,
) -> tuple[bool, str | None, str | None]:
    try:
        client_addr = ipaddress.ip_address(ip_address)
    except ValueError:
        return False, None, None

    return evaluate_ip_access(client_addr, await get_network_access_settings())


def evaluate_ip_access(
    client_addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
    settings: NetworkAccessSettings,
) -> tuple[bool, str | None, str | None]:
    for network in settings.allowed_networks:
        if not network.enabled:
            continue
        try:
            network_obj = ipaddress.ip_network(network.cidr, strict=False)
            if client_addr in network_obj:
                return True, network.cidr, "dynamic"
        except ValueError:
            continue

    if settings.use_static_config:
        for network_str in get_config().security.ALLOWED_NETWORKS:
            try:
                network_obj = ipaddress.ip_network(network_str, strict=False)
                if client_addr in network_obj:
                    return True, network_str, "static"
            except ValueError:
                continue

    return False, None, None


def invalidate_cache():
    global _settings_cache, _cache_timestamp
    _settings_cache = None
    _cache_timestamp = None


async def _audit(event_type: str, user: User, details: dict[str, Any]) -> None:
    await audit_logger.log_security_event(
        event_type=event_type,
        username=user.username,
        details=details,
        severity="high",
    )


@network_access_router.get(
    "",
    response_model=NetworkAccessSettings,
    responses=ADMIN_RESPONSES,
)
async def get_settings(
    current_user: User = Depends(require_roles(["admin"])),
) -> NetworkAccessSettings:
    return await get_network_access_settings()


@network_access_router.put(
    "",
    response_model=dict,
    responses=ADMIN_RESPONSES
    | {
        500: {"model": ErrorEnvelope, "description": "Failed to persist settings."},
    },
)
async def update_settings(
    request: UpdateSettingsRequest,
    current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    settings = await get_network_access_settings()

    if request.use_static_config is not None:
        settings.use_static_config = request.use_static_config

    if request.allowed_networks is not None:
        system_networks = [n for n in settings.allowed_networks if n.is_system]
        new_networks = [n for n in request.allowed_networks if not n.is_system]
        settings.allowed_networks = system_networks + new_networks

    settings.last_modified = datetime.now(UTC)
    settings.modified_by = current_user.username

    if await _save_settings_to_redis(settings):
        get_module_logger(__name__).info(
            f"Network access settings updated by {current_user.username}"
        )
        await _audit(
            "network_access_settings_updated",
            current_user,
            {
                "use_static_config": settings.use_static_config,
                "networks": [
                    {"cidr": n.cidr, "enabled": n.enabled}
                    for n in settings.allowed_networks
                ],
            },
        )
        return {"success": True, "message": "Settings updated"}
    raise HTTPInternalError(detail=_("Failed to save settings"))


@network_access_router.post(
    "/networks",
    response_model=dict,
    responses=ADMIN_RESPONSES
    | {
        409: {"model": ErrorEnvelope, "description": "Network already exists."},
        422: {"model": ErrorEnvelope, "description": "Invalid CIDR notation."},
        500: {"model": ErrorEnvelope, "description": "Failed to persist settings."},
    },
)
async def add_network(
    request: AddNetworkRequest, current_user: User = Depends(require_roles(["admin"]))
) -> dict[str, Any]:
    settings = await get_network_access_settings()

    try:
        network = ipaddress.ip_network(request.cidr, strict=False)
        normalized_cidr = str(network)
    except ValueError as e:
        raise HTTPValidationError(detail=_("Invalid CIDR: %(e)s") % {"e": e}) from e

    for existing in settings.allowed_networks:
        if existing.cidr == normalized_cidr:
            raise HTTPConflictError(
                detail=_("Network %(normalized_cidr)s already exists")
                % {"normalized_cidr": normalized_cidr},
            )

    new_network = AllowedNetwork(
        cidr=normalized_cidr,
        description=request.description,
        enabled=request.enabled,
        created_by=current_user.username,
        is_system=False,
    )
    settings.allowed_networks.append(new_network)
    settings.last_modified = datetime.now(UTC)
    settings.modified_by = current_user.username

    if await _save_settings_to_redis(settings):
        get_module_logger(__name__).info(
            f"Network {normalized_cidr} added by {current_user.username}"
        )
        await _audit(
            "network_access_network_added",
            current_user,
            {"cidr": normalized_cidr, "enabled": new_network.enabled},
        )
        return {
            "success": True,
            "message": f"Network {normalized_cidr} added",
            "network": new_network.model_dump(),
        }
    raise HTTPInternalError(detail=_("Failed to save network"))


@network_access_router.delete(
    "/networks/{cidr:path}",
    response_model=dict,
    responses=ADMIN_RESPONSES
    | {
        403: {
            "model": ErrorEnvelope,
            "description": "Cannot remove system / localhost network.",
        },
        404: {"model": ErrorEnvelope, "description": "Network not found."},
        500: {"model": ErrorEnvelope, "description": "Failed to persist settings."},
    },
)
async def remove_network(
    cidr: str = Path(..., description="Network CIDR to remove (URL encoded)"),
    current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    decoded_cidr = unquote(cidr)

    settings = await get_network_access_settings()

    network_to_remove = None
    for i, network in enumerate(settings.allowed_networks):
        if network.cidr == decoded_cidr:
            network_to_remove = (i, network)
            break

    if not network_to_remove:
        raise HTTPNotFoundError(
            detail=_("Network %(decoded_cidr)s not found")
            % {"decoded_cidr": decoded_cidr},
        )

    idx, network = network_to_remove

    if network.is_system:
        raise HTTPAuthorizationError(detail=_("Cannot remove system network"))

    try:
        net_obj = ipaddress.ip_network(decoded_cidr, strict=False)
        if ipaddress.ip_address("127.0.0.1") in net_obj:
            raise HTTPAuthorizationError(
                detail=_("Cannot remove localhost network"),
            )
    except ValueError as _silent_err:
        _audit_silent_logger.debug(
            f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
        )

    settings.allowed_networks.pop(idx)
    settings.last_modified = datetime.now(UTC)
    settings.modified_by = current_user.username

    if await _save_settings_to_redis(settings):
        get_module_logger(__name__).info(
            f"Network {decoded_cidr} removed by {current_user.username}"
        )
        await _audit(
            "network_access_network_removed", current_user, {"cidr": decoded_cidr}
        )
        return {"success": True, "message": f"Network {decoded_cidr} removed"}
    raise HTTPInternalError(detail=_("Failed to save settings"))


@network_access_router.post(
    "/test",
    response_model=TestNetworkResponse,
    responses=ADMIN_RESPONSES,
)
async def test_ip_access(
    request: TestNetworkRequest, current_user: User = Depends(require_roles(["admin"]))
) -> TestNetworkResponse:
    allowed, matched_network, source = await check_ip_allowed(request.ip_address)

    return TestNetworkResponse(
        ip_address=request.ip_address,
        allowed=allowed,
        matched_network=matched_network,
        source=source,
    )


@network_access_router.post(
    "/networks/{cidr:path}/toggle",
    response_model=dict,
    responses=ADMIN_RESPONSES
    | {
        404: {"model": ErrorEnvelope, "description": "Network not found."},
        500: {"model": ErrorEnvelope, "description": "Failed to persist settings."},
    },
)
async def toggle_network(
    cidr: str = Path(..., description="Network CIDR to toggle"),
    current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    decoded_cidr = unquote(cidr)
    settings = await get_network_access_settings()

    for network in settings.allowed_networks:
        if network.cidr == decoded_cidr:
            network.enabled = not network.enabled
            settings.last_modified = datetime.now(UTC)
            settings.modified_by = current_user.username

            if await _save_settings_to_redis(settings):
                state = "enabled" if network.enabled else "disabled"
                get_module_logger(__name__).info(
                    f"Network {decoded_cidr} {state} by {current_user.username}"
                )
                await _audit(
                    "network_access_network_toggled",
                    current_user,
                    {"cidr": decoded_cidr, "enabled": network.enabled},
                )
                return {
                    "success": True,
                    "message": f"Network {decoded_cidr} {state}",
                    "enabled": network.enabled,
                }
            raise HTTPInternalError(detail=_("Failed to save settings"))

    raise HTTPNotFoundError(
        detail=_("Network %(decoded_cidr)s not found") % {"decoded_cidr": decoded_cidr},
    )
