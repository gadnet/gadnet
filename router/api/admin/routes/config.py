#!/usr/bin/env python3

import pytz
from fastapi import APIRouter, Depends, Path, Query, status

from api.i18n import _

from ...auth import User, get_current_user_from_request, require_roles
from ...auth.dependencies import verify_csrf_token_state_changing
from ...core.exceptions import (
    HTTPAuthorizationError,
    HTTPConflictError,
    HTTPInternalError,
    HTTPNotFoundError,
    HTTPValidationError,
)
from ...infrastructure.configuration.config_store import get_config_store
from ...infrastructure.errors.responses import ADMIN_RESPONSES, AUTH_RESPONSES
from ...infrastructure.logging.logger_factory import get_module_logger
from ...network.zones import zone_manager
from ..models.requests import (
    ALLOWED_CONFIG_KEYS,
    READONLY_CONFIG_KEYS,
    ConfigUpdateRequest,
)
from ..models.responses import (
    ConfigDefaultsResponse,
    DeviceTagsListResponse,
    GetConfigValueResponse,
    SimpleSuccessResponse,
    SupportedCountriesResponse,
    UIOptionsResponse,
    UpdateConfigValueResponse,
    WiFiChannelsResponse,
    WiFiSecurityModesResponse,
    ZoneLabelsResponse,
)
from ._common import crud_endpoint

config_router = APIRouter(
    tags=["Configuration"], dependencies=[Depends(verify_csrf_token_state_changing)]
)


@config_router.get(
    "/config/ui-options",
    response_model=UIOptionsResponse,
    responses=AUTH_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Get all configurable options for UI dropdowns and filters",
)
async def get_ui_options(current_user: User = Depends(get_current_user_from_request)):
    from ...cache.advanced_cache import advanced_cache

    async def _compute():
        try:
            config_store = get_config_store()

            zones = await zone_manager.list_zones()
            zone_options = [
                {
                    "value": zone.zone_id,
                    "label": zone.zone_name,
                    "color": await config_store.get_zone_color(zone.zone_id),
                    "vlan_id": zone.vlan_id,
                    "subnet": zone.subnet,
                    "internet_access": zone.internet_access,
                }
                for zone in zones
            ]

            ui_options = await config_store.get_ui_options()
            from ...scheduling.calendar_manager import CalendarManager

            calendars = [
                item
                for item in ui_options["holiday_calendars"]
                if item["value"] in CalendarManager.SUPPORTED_COUNTRIES
            ]

            return {
                "zones": zone_options,
                "device_types": ui_options["device_types"],
                "timezones": ui_options["timezones"],
                "all_timezones": list(pytz.common_timezones),
                "holiday_calendars": calendars,
                "session_modes": ui_options["session_modes"],
                "timeout_options": ui_options["timeout_options"],
                "unauthorized_actions": ui_options["unauthorized_actions"],
                "qos_priorities": ui_options["qos_priorities"],
                "device_tags": ui_options.get("device_tags", []),
                "zone_labels": ui_options.get("zone_labels", {}),
                "updated_at": ui_options["updated_at"],
            }

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error getting UI options: {e}", exc_info=True
            )
            raise HTTPInternalError(
                detail=_("Failed to get configuration options")
            ) from e

    return await advanced_cache.get_or_compute(
        key="cache:admin:config:ui_options:v2",
        compute_fn=_compute,
        ttl=3600,
        tags=["config", "ui"],
    )


@config_router.post(
    "/prewarm",
    response_model=SimpleSuccessResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Re-warm the hot admin dataset caches (wake-on-focus)",
)
async def trigger_admin_prewarm(
    current_user: User = Depends(require_roles(["admin"])),
):
    import asyncio

    from ..dashboard_prewarm import prewarm_on_login

    asyncio.create_task(prewarm_on_login(current_user.username))
    return {"success": True, "message": _("Prewarm scheduled")}


@config_router.get(
    "/config/defaults",
    response_model=ConfigDefaultsResponse,
    responses=AUTH_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Get default values for forms",
)
async def get_config_defaults(
    current_user: User = Depends(get_current_user_from_request),
):
    from ...cache.advanced_cache import advanced_cache

    async def _compute():
        try:
            config_store = get_config_store()
            defaults = await config_store.get_defaults()
            return defaults
        except Exception as e:
            get_module_logger(__name__).error(
                f"Error getting config defaults: {e}", exc_info=True
            )
            raise HTTPInternalError(
                detail=_("Failed to get configuration defaults")
            ) from e

    return await advanced_cache.get_or_compute(
        key="cache:admin:config:defaults",
        compute_fn=_compute,
        ttl=3600,
        tags=["config", "defaults"],
    )


@config_router.post(
    "/config/reset-defaults",
    response_model=SimpleSuccessResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Reset all configuration to default values. Requires admin role",
)
async def reset_config_to_defaults(
    current_user: User = Depends(require_roles(["admin"])),
):
    from ...infrastructure.logging.audit_logger import audit_logger

    try:
        config_store = get_config_store()
        success = await config_store.reset_to_defaults()

        if not success:
            raise HTTPInternalError(detail=_("Failed to reset configuration"))

        get_module_logger(__name__).warning(
            f"Configuration reset to defaults by {current_user.username}"
        )

        await audit_logger.log_security_event(
            event_type="config_reset_defaults",
            username=current_user.username,
            details={"scope": "all"},
            severity="critical",
        )

        return {"success": True, "message": _("Configuration reset to defaults")}
    except HTTPInternalError:
        raise
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error resetting config to defaults: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Failed to reset configuration")) from e


@config_router.post(
    "/config/device-types",
    response_model=SimpleSuccessResponse,
    responses=ADMIN_RESPONSES | {409: {"description": "Device type already exists"}},
    status_code=status.HTTP_201_CREATED,
    summary="Add a new device type. Requires admin role",
)
@crud_endpoint("config device type", "create")
async def add_device_type(
    value: str = Query(..., description="Device type value"),
    label: str = Query(..., description="Display label"),
    icon: str = Query(default="help-circle", description="Lucide icon name"),
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        config_store = get_config_store()
        success = await config_store.add_device_type(value, label, icon)

        if not success:
            raise HTTPConflictError(
                detail=_("Device type '%(value)s' already exists or failed to add")
                % {"value": value},
            )

        get_module_logger(__name__).info(
            f"Device type '{value}' added by {current_user.username}"
        )

        return {
            "success": True,
            "message": _("Device type '%(value)s' added") % {"value": value},
        }
    except HTTPConflictError:
        raise
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error adding device type '{value}': {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Failed to add device type")) from e


@config_router.delete(
    "/config/device-types/{value}",
    response_model=SimpleSuccessResponse,
    responses=ADMIN_RESPONSES | {404: {"description": "Device type not found"}},
    status_code=status.HTTP_200_OK,
    summary="Remove a device type. Requires admin role",
)
@crud_endpoint("config device type", "delete")
async def remove_device_type(
    value: str = Path(
        ..., pattern=r"^[a-z0-9_]{1,32}$", description="Device type identifier"
    ),
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        config_store = get_config_store()
        success = await config_store.remove_device_type(value)

        if not success:
            raise HTTPNotFoundError(
                detail=_("Device type '%(value)s' not found") % {"value": value}
            )

        get_module_logger(__name__).info(
            f"Device type '{value}' removed by {current_user.username}"
        )

        return {
            "success": True,
            "message": _("Device type '%(value)s' removed") % {"value": value},
        }
    except HTTPNotFoundError:
        raise
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error removing device type '{value}': {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Failed to remove device type")) from e


@config_router.put(
    "/config/zone-colors/{zone_id}",
    response_model=SimpleSuccessResponse,
    responses=ADMIN_RESPONSES | {422: {"description": "Invalid color format"}},
    status_code=status.HTTP_200_OK,
    summary="Update color for a specific zone. Requires admin role",
)
@crud_endpoint("config zone color", "update")
async def update_zone_color(
    zone_id: str,
    color: str = Query(
        ..., pattern=r"^#[0-9A-Fa-f]{6}$", description="Hex color (e.g., #22c55e)"
    ),
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        config_store = get_config_store()
        success = await config_store.set_zone_color(zone_id, color)

        if not success:
            raise HTTPValidationError(
                detail=_("Invalid color format or failed to update")
            )

        get_module_logger(__name__).info(
            f"Zone color for '{zone_id}' updated to '{color}' by {current_user.username}"
        )

        return {
            "success": True,
            "message": _("Zone color updated for '%(zone_id)s'") % {"zone_id": zone_id},
        }
    except HTTPValidationError:
        raise
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error updating zone color for '{zone_id}': {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Failed to update zone color")) from e


@config_router.get(
    "/config/device-tags",
    response_model=DeviceTagsListResponse,
    responses=AUTH_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Get all predefined device tags",
)
async def get_device_tags(current_user: User = Depends(get_current_user_from_request)):
    try:
        config_store = get_config_store()
        tags = await config_store.get_device_tags()
        return {"tags": tags}
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error getting device tags: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Failed to get device tags")) from e


@config_router.post(
    "/config/device-tags",
    response_model=SimpleSuccessResponse,
    responses=ADMIN_RESPONSES | {409: {"description": "Device tag already exists"}},
    status_code=status.HTTP_201_CREATED,
    summary="Add a new predefined device tag. Requires admin role",
)
@crud_endpoint("config device tag", "create")
async def add_device_tag(
    value: str = Query(
        ...,
        pattern=r"^[a-z0-9_]{1,32}$",
        description="Tag value (lowercase, alphanumeric, underscore)",
    ),
    label: str = Query(..., min_length=1, max_length=64, description="Display label"),
    color: str = Query(
        default="#6b7280", pattern=r"^#[0-9A-Fa-f]{6}$", description="Hex color"
    ),
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        config_store = get_config_store()
        success = await config_store.add_device_tag(value, label, color)

        if not success:
            raise HTTPConflictError(
                detail=_("Device tag '%(value)s' already exists or invalid format")
                % {"value": value},
            )

        get_module_logger(__name__).info(
            f"Device tag '{value}' added by {current_user.username}"
        )

        return {
            "success": True,
            "message": _("Device tag '%(value)s' added") % {"value": value},
        }
    except HTTPConflictError:
        raise
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error adding device tag '{value}': {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Failed to add device tag")) from e


@config_router.delete(
    "/config/device-tags/{value}",
    response_model=SimpleSuccessResponse,
    responses=ADMIN_RESPONSES | {404: {"description": "Device tag not found"}},
    status_code=status.HTTP_200_OK,
    summary="Remove a device tag. Requires admin role",
)
@crud_endpoint("config device tag", "delete")
async def remove_device_tag(
    value: str = Path(
        ..., pattern=r"^[a-z0-9_]{1,32}$", description="Device tag identifier"
    ),
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        config_store = get_config_store()
        success = await config_store.remove_device_tag(value)

        if not success:
            raise HTTPNotFoundError(
                detail=_("Device tag '%(value)s' not found") % {"value": value}
            )

        get_module_logger(__name__).info(
            f"Device tag '{value}' removed by {current_user.username}"
        )

        return {
            "success": True,
            "message": _("Device tag '%(value)s' removed") % {"value": value},
        }
    except HTTPNotFoundError:
        raise
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error removing device tag '{value}': {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Failed to remove device tag")) from e


@config_router.get(
    "/config/wifi-security-modes",
    response_model=WiFiSecurityModesResponse,
    responses=AUTH_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Get available WiFi security modes",
)
async def get_wifi_security_modes(
    current_user: User = Depends(get_current_user_from_request),
):
    try:
        config_store = get_config_store()
        modes = await config_store.get_wifi_security_modes()
        return {"security_modes": modes}
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error getting WiFi security modes: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Failed to get WiFi security modes")) from e


@config_router.post(
    "/config/wifi-security-modes",
    response_model=SimpleSuccessResponse,
    responses=ADMIN_RESPONSES
    | {409: {"description": "WiFi security mode already exists"}},
    status_code=status.HTTP_201_CREATED,
    summary="Add a new WiFi security mode. Requires admin role",
)
@crud_endpoint("config wifi security mode", "create")
async def add_wifi_security_mode(
    value: str = Query(..., pattern=r"^[a-z0-9_]{1,32}$", description="Mode value"),
    label: str = Query(..., min_length=1, max_length=64, description="Display label"),
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        config_store = get_config_store()
        success = await config_store.add_wifi_security_mode(value, label)

        if not success:
            raise HTTPConflictError(
                detail=_(
                    "WiFi security mode '%(value)s' already exists or invalid format"
                )
                % {"value": value},
            )

        get_module_logger(__name__).info(
            f"WiFi security mode '{value}' added by {current_user.username}"
        )

        return {
            "success": True,
            "message": _("WiFi security mode '%(value)s' added") % {"value": value},
        }
    except HTTPConflictError:
        raise
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error adding WiFi security mode '{value}': {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Failed to add WiFi security mode")) from e


@config_router.delete(
    "/config/wifi-security-modes/{value}",
    response_model=SimpleSuccessResponse,
    responses=ADMIN_RESPONSES | {404: {"description": "WiFi security mode not found"}},
    status_code=status.HTTP_200_OK,
    summary="Remove a WiFi security mode. Requires admin role",
)
@crud_endpoint("config wifi security mode", "delete")
async def remove_wifi_security_mode(
    value: str = Path(
        ..., pattern=r"^[a-z0-9_]{1,32}$", description="WiFi security mode identifier"
    ),
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        config_store = get_config_store()
        success = await config_store.remove_wifi_security_mode(value)

        if not success:
            raise HTTPNotFoundError(
                detail=_("WiFi security mode '%(value)s' not found") % {"value": value}
            )

        get_module_logger(__name__).info(
            f"WiFi security mode '{value}' removed by {current_user.username}"
        )

        return {
            "success": True,
            "message": _("WiFi security mode '%(value)s' removed") % {"value": value},
        }
    except HTTPNotFoundError:
        raise
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error removing WiFi security mode '{value}': {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Failed to remove WiFi security mode")) from e


@config_router.get(
    "/config/wifi-channels/{country_code}",
    response_model=WiFiChannelsResponse,
    responses=AUTH_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Get allowed WiFi channels for a specific country",
)
async def get_wifi_channels(
    country_code: str, current_user: User = Depends(get_current_user_from_request)
):
    try:
        config_store = get_config_store()
        channels = config_store.get_wifi_channels(country_code)
        return {
            "country_code": country_code.upper(),
            "channels_2ghz": channels["2ghz"],
            "channels_5ghz": channels["5ghz"],
        }
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error getting WiFi channels for '{country_code}': {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Failed to get WiFi channels")) from e


@config_router.get(
    "/config/wifi-channels",
    response_model=SupportedCountriesResponse,
    responses=AUTH_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Get list of countries with defined WiFi channel regulations",
)
async def get_supported_countries(
    current_user: User = Depends(get_current_user_from_request),
):
    try:
        config_store = get_config_store()
        countries = config_store.get_supported_countries()
        return {"countries": countries}
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error getting supported countries: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Failed to get supported countries")) from e


@config_router.get(
    "/config/zone-labels",
    response_model=ZoneLabelsResponse,
    responses=AUTH_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Get all zone labels (display names)",
)
async def get_zone_labels(current_user: User = Depends(get_current_user_from_request)):
    try:
        config_store = get_config_store()
        labels = await config_store.get_zone_labels()
        return {"labels": labels}
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error getting zone labels: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Failed to get zone labels")) from e


@config_router.put(
    "/config/zone-labels/{zone_id}",
    response_model=SimpleSuccessResponse,
    responses=ADMIN_RESPONSES | {422: {"description": "Invalid zone_id or label"}},
    status_code=status.HTTP_200_OK,
    summary="Update display label for a specific zone. Requires admin role",
)
@crud_endpoint("config zone label", "update")
async def update_zone_label(
    zone_id: str,
    label: str = Query(..., min_length=1, max_length=64, description="Display label"),
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        config_store = get_config_store()
        success = await config_store.set_zone_label(zone_id, label)

        if not success:
            raise HTTPValidationError(detail=_("Invalid zone_id or label format"))

        get_module_logger(__name__).info(
            f"Zone label for '{zone_id}' updated to '{label}' by {current_user.username}"
        )

        return {
            "success": True,
            "message": _("Zone label updated for '%(zone_id)s'") % {"zone_id": zone_id},
        }
    except HTTPValidationError:
        raise
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error updating zone label for '{zone_id}': {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Failed to update zone label")) from e


@config_router.get(
    "/config/{config_key}",
    response_model=GetConfigValueResponse,
    responses=AUTH_RESPONSES
    | {
        404: {"description": "Config key not found"},
        422: {"description": "Invalid or unknown config key"},
    },
    status_code=status.HTTP_200_OK,
    summary="Get a specific configuration value",
)
async def get_config_value(
    config_key: str, current_user: User = Depends(get_current_user_from_request)
):
    try:
        if ".." in config_key or "/" in config_key or "\\" in config_key:
            get_module_logger(__name__).warning(
                f"Path traversal attempt in config key: {config_key}"
            )
            raise HTTPValidationError(detail=_("Invalid config key format"))

        if config_key not in ALLOWED_CONFIG_KEYS:
            get_module_logger(__name__).warning(
                f"Unknown config key requested: {config_key}"
            )
            raise HTTPValidationError(
                detail=_("Unknown configuration key: %(config_key)s")
                % {"config_key": config_key}
            )

        config_store = get_config_store()
        value = await config_store.get(config_key)

        if value is None:
            raise HTTPNotFoundError(
                detail=_("Configuration key '%(config_key)s' not found")
                % {"config_key": config_key}
            )

        return {"key": config_key, "value": value}
    except (HTTPValidationError, HTTPNotFoundError):
        raise
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error getting config '{config_key}': {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Failed to get configuration value")) from e


@config_router.put(
    "/config/{config_key}",
    response_model=UpdateConfigValueResponse,
    responses=ADMIN_RESPONSES
    | {
        403: {"description": "Config key is read-only"},
        422: {"description": "Invalid or unknown config key"},
    },
    status_code=status.HTTP_200_OK,
    summary="Update a configuration value. Requires admin role",
)
@crud_endpoint("config value", "update")
async def update_config_value(
    config_key: str,
    request: ConfigUpdateRequest,
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        if ".." in config_key or "/" in config_key or "\\" in config_key:
            get_module_logger(__name__).warning(
                f"Path traversal attempt in config update: {config_key} by {current_user.username}"
            )
            raise HTTPValidationError(detail=_("Invalid config key format"))

        if config_key in READONLY_CONFIG_KEYS:
            get_module_logger(__name__).warning(
                f"Attempt to modify readonly config: {config_key} by {current_user.username}"
            )
            raise HTTPAuthorizationError(
                detail=_("Configuration key '%(config_key)s' is read-only")
                % {"config_key": config_key}
            )

        if config_key not in ALLOWED_CONFIG_KEYS:
            get_module_logger(__name__).warning(
                f"Unknown config key update attempt: {config_key} by {current_user.username}"
            )
            raise HTTPValidationError(
                detail=_("Unknown configuration key: %(config_key)s")
                % {"config_key": config_key}
            )

        config_store = get_config_store()
        success = await config_store.set(config_key, request.value)

        if not success:
            raise HTTPInternalError(detail=_("Failed to update configuration"))

        get_module_logger(__name__).info(
            f"Config '{config_key}' updated by {current_user.username}"
        )

        return {
            "success": True,
            "message": _("Configuration updated"),
            "data": {"key": config_key},
        }
    except (HTTPValidationError, HTTPAuthorizationError, HTTPInternalError):
        raise
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error updating config '{config_key}': {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Failed to update configuration value")) from e
