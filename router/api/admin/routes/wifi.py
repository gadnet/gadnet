#!/usr/bin/env python3

import asyncio
from pathlib import Path

from fastapi import APIRouter, Depends, Request, Response, status
from fastapi.responses import JSONResponse

from api.admin.models.responses import WifiPopupDiagnosticsResponse
from api.i18n import _

from ...auth import User, get_current_user_from_request, require_admin, require_roles
from ...auth.dependencies import verify_csrf_token_state_changing
from ...core.config import get_config
from ...core.database import db
from ...core.exceptions import (
    HTTPInternalError,
    HTTPNotFoundError,
    HTTPRateLimitError,
    HTTPServiceUnavailableError,
    HTTPValidationError,
)
from ...infrastructure.configuration.config_store import get_config_store
from ...infrastructure.errors import ADMIN_RESPONSES, WRITE_RESPONSES
from ...infrastructure.errors.envelope import ErrorEnvelope
from ...infrastructure.logging.logger_factory import get_module_logger
from ...network.utilities import get_client_ip
from ...network.wireless import connection_profiles, radio_profile
from ...network.wireless.wifi_config import (
    WiFiRadioSettings,
    WiFiSecurityMode,
    wifi_config_manager,
)
from ..models.requests import WiFiConfigRequest, WiFiConnectionProfileRequest
from ..models.responses import (
    GenerateWiFiCredentialsResponse,
    UpdateWiFiConfigResponse,
    WiFiClientLinkResponse,
    WiFiConfigResponse,
    WiFiConnectionProfileResponse,
    WiFiDefaultsResponse,
    WiFiPasswordResponse,
    WiFiQRCodeResponse,
    WiFiStationsResponse,
    WiFiStatusResponse,
)
from ._common import crud_endpoint, standard_response

_NO_CACHE_HEADERS = {
    "Cache-Control": "no-store, no-cache, must-revalidate",
    "Pragma": "no-cache",
}


from .._bg_tasks import spawn_bg as _spawn_bg_impl  # noqa: E402

_BACKGROUND_TASKS: set[asyncio.Task] = set()


def _spawn_bg(coro, name: str) -> asyncio.Task:
    return _spawn_bg_impl(coro, name, registry=_BACKGROUND_TASKS, module_name=__name__)


wifi_router = APIRouter(
    tags=["WiFi"],
    dependencies=[Depends(verify_csrf_token_state_changing), Depends(require_admin)],
)


def _wifi_channel_details(
    channels: dict[str, list[int]], dfs_allowed: bool
) -> list[dict[str, object]]:
    allowed_5ghz = set(channels["5ghz"])
    if not dfs_allowed:
        allowed_5ghz.difference_update(radio_profile.DFS_CHANNELS)
    allowed = {
        radio_profile.BAND_24: set(channels["2ghz"]),
        radio_profile.BAND_5: allowed_5ghz,
    }
    details: list[dict[str, object]] = []
    for channel in channels["2ghz"] + channels["5ghz"]:
        band = radio_profile.channel_band(channel)
        dfs = radio_profile.is_dfs_channel(channel)
        details.append(
            {
                "channel": channel,
                "band": band,
                "frequency_mhz": radio_profile.channel_frequency_mhz(channel),
                "dfs": dfs,
                "selectable": bool(dfs_allowed or not dfs),
                "max_width": radio_profile.plan_width(
                    channel, radio_profile.WIDTH_80, allowed[band]
                ).effective,
            }
        )
    return details


def _wifi_radio_form_options() -> dict[str, object]:
    return {
        "channel_widths": [
            {
                "value": radio_profile.WIDTH_AUTO,
                "label": "Auto",
                "hint": _("20 MHz on 2.4 GHz, 80 MHz on 5 GHz"),
            },
            {
                "value": radio_profile.WIDTH_20,
                "label": "20 MHz",
                "hint": _(
                    "Most compatible; the only sane choice on a crowded 2.4 GHz band"
                ),
            },
            {
                "value": radio_profile.WIDTH_40,
                "label": "40 MHz",
                "hint": _(
                    "802.11n HT40 - doubles throughput, doubles the interference footprint"
                ),
            },
            {
                "value": radio_profile.WIDTH_80,
                "label": "80 MHz",
                "hint": _("802.11ac VHT80, 5 GHz only"),
            },
        ],
        "pmf_modes": [
            {
                "value": radio_profile.PMF_AUTO,
                "label": "Auto (follow security mode)",
            },
            {
                "value": radio_profile.PMF_DISABLED,
                "label": "Disabled",
                "hint": _(
                    "Leaves deauthentication and disassociation frames unprotected"
                ),
            },
            {
                "value": radio_profile.PMF_OPTIONAL,
                "label": "Optional",
                "hint": _("Protects capable clients, still admits those that cannot"),
            },
            {
                "value": radio_profile.PMF_REQUIRED,
                "label": "Required",
                "hint": _("Refuses clients without 802.11w; mandatory for WPA3"),
            },
        ],
        "radio_limits": {
            "beacon_interval": [
                radio_profile.BEACON_INTERVAL_MIN,
                radio_profile.BEACON_INTERVAL_MAX,
            ],
            "dtim_period": [
                radio_profile.DTIM_PERIOD_MIN,
                radio_profile.DTIM_PERIOD_MAX,
            ],
            "ap_max_inactivity": [
                radio_profile.AP_MAX_INACTIVITY_MIN,
                radio_profile.AP_MAX_INACTIVITY_MAX,
            ],
            "rts_threshold": [-1, radio_profile.RTS_THRESHOLD_MAX],
            "fragm_threshold": [-1, radio_profile.FRAGM_THRESHOLD_MAX],
            "tx_power_dbm": [0, radio_profile.TX_POWER_MAX_DBM],
            "max_clients": [1, 200],
        },
    }


@wifi_router.get(
    "/wifi/defaults",
    response_model=WiFiDefaultsResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Get WiFi default configuration values",
)
@crud_endpoint("WiFi defaults", "get", audit_log=False)
async def get_wifi_defaults(current_user: User = Depends(require_roles(["admin"]))):
    config_store = get_config_store()
    wifi_defaults = await config_store.get("wifi_defaults") or {}
    country_code = wifi_defaults.get("country_code", "PL")
    channels = config_store.get_wifi_channels(country_code)
    security_modes = await config_store.get_wifi_security_modes()

    config = get_config()
    net = config.network
    dfs_allowed = net.WIFI_DFS_AP_ENABLED
    sae_allowed = config.security.WIFI_WPA3_SAE_AP_ENABLED

    he_cap = await wifi_config_manager.get_he_capability()
    he_bands = await wifi_config_manager.resolve_he_bands()
    he_bands_5 = radio_profile.BAND_5 in he_bands
    selectable_5ghz = [
        channel
        for channel in channels["5ghz"]
        if dfs_allowed or not radio_profile.is_dfs_channel(channel)
    ]

    return {
        "max_clients": wifi_defaults.get("max_clients", 50),
        "hidden": wifi_defaults.get("hidden", False),
        "default_channel": wifi_defaults.get("default_channel", 6),
        "security_mode": wifi_defaults.get("security_mode", "wpa2_wpa3"),
        "country_code": country_code,
        "channels_2ghz": channels["2ghz"],
        "channels_5ghz": selectable_5ghz,
        "security_modes": security_modes,
        "channels_detail": _wifi_channel_details(channels, dfs_allowed),
        "bands": [
            {
                "value": radio_profile.BAND_24,
                "label": "2.4 GHz (802.11b/g/n"
                + ("/ax)" if radio_profile.BAND_24 in he_bands else ")"),
            },
            {
                "value": radio_profile.BAND_5,
                "label": "5 GHz (802.11a/n/ac" + ("/ax)" if he_bands_5 else ")"),
            },
        ],
        **_wifi_radio_form_options(),
        "capabilities": {
            "wpa3_sae": sae_allowed,
            "dfs_channels": dfs_allowed,
            "wifi6_11ax": bool(he_bands),
            "wifi6_bands": sorted(he_bands),
            "wifi6_detail": {
                "interface": he_cap.interface,
                "phy": he_cap.phy,
                "hardware_bands": sorted(he_cap.he_ap_bands),
                "hostapd_support": he_cap.hostapd_he,
                "mode": net.WIFI_80211AX_ENABLED,
                "reason": he_cap.reason,
            },
            "wps": False,
            "band_5ghz": bool(selectable_5ghz),
            "tx_power_control": True,
        },
        "radio_defaults": {
            "channel_width": net.WIFI_DEFAULT_CHANNEL_WIDTH,
            "tx_power_dbm": net.WIFI_DEFAULT_TX_POWER_DBM,
            "pmf_mode": radio_profile.PMF_AUTO,
            "wmm_enabled": True,
            "beacon_interval": net.WIFI_DEFAULT_BEACON_INTERVAL,
            "dtim_period": net.WIFI_DEFAULT_DTIM_PERIOD,
            "ap_max_inactivity": net.WIFI_DEFAULT_AP_MAX_INACTIVITY,
            "rts_threshold": -1,
            "fragm_threshold": -1,
            "disable_legacy_rates": False,
            "ap_isolation": net.AP_ISOLATION,
        },
    }


@wifi_router.get(
    "/wifi/config",
    response_model=WiFiConfigResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Get current WiFi configuration",
)
@crud_endpoint("WiFi config", "get", audit_log=False)
async def get_wifi_config(current_user: User = Depends(require_roles(["admin"]))):
    current_config = await wifi_config_manager.get_current_config()

    if not current_config:
        return {"configured": False, "message": _("WiFi not configured yet")}

    is_configured = current_config.modified_by is not None

    return {"configured": is_configured, "config": current_config.to_dict()}


async def _refuse_without_presented_certificate(
    http_request: Request, current_user: User
) -> JSONResponse | None:
    from ...auth.services.admin_authenticator import admin_authenticator_kind
    from ...certificates.mtls_mode import mtls_active

    if not mtls_active():
        return None
    if getattr(http_request.state, "tls_cert_verified", None) is not False:
        return None
    try:
        row = await db.get_user_safe(current_user.uuid) or await db.get_user_safe(
            current_user.username
        )
        kind = await admin_authenticator_kind(db, row) if row else None
    except Exception as kind_err:
        get_module_logger(__name__).warning(
            f"WiFi apply: could not resolve the admin authenticator kind for "
            f"{current_user.username}: {kind_err} — refusing on an unknown state"
        )
        kind = "certificate"
    if kind != "certificate":
        return None
    get_module_logger(__name__).warning(
        f"WiFi apply refused for {current_user.username} from "
        f"{get_client_ip(http_request)}: certificate admin on a CERT_OPTIONAL "
        "listener whose browser presented no certificate (DF22-02)"
    )
    return JSONResponse(
        status_code=status.HTTP_409_CONFLICT,
        content={
            "success": False,
            "error": "certificate_not_presented",
            "message": _(
                "Your browser is not presenting the device certificate on this "
                "connection. Applying Wi-Fi moves this device to a new address, "
                "and signing in from a new address requires the certificate. "
                "Import the .p12 from setup on this device (Android: VPN & app "
                "user certificate), reload, choose the certificate when asked, "
                "then apply."
            ),
            "detail": "certificate_not_presented",
        },
    )


@wifi_router.put(
    "/wifi/config",
    response_model=UpdateWiFiConfigResponse,
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Update WiFi configuration",
)
@crud_endpoint("WiFi config", "update")
async def update_wifi_config(
    request: WiFiConfigRequest,
    http_request: Request,
    current_user: User = Depends(require_roles(["admin"])),
):
    get_module_logger(__name__).info(
        f"WiFi config update requested by {current_user.username}"
    )

    refusal = await _refuse_without_presented_certificate(http_request, current_user)
    if refusal is not None:
        return refusal

    channel = request.channel
    if request.auto_channel:
        band = request.band or (
            radio_profile.channel_band(channel) if channel else radio_profile.BAND_24
        )
        channel = await wifi_config_manager.resolve_auto_channel(
            band, request.country_code
        )
        get_module_logger(__name__).info(
            f"Auto channel selection on {band} picked channel {channel}"
        )

    success, message, new_config, failure_kind = (
        await wifi_config_manager.save_config_only(
            ssid=request.ssid,
            password=request.password,
            username=current_user.username,
            channel=channel,
            hidden=request.hidden,
            security_mode=WiFiSecurityMode(request.security_mode),
            country_code=request.country_code,
            max_clients=request.max_clients,
            radio=WiFiRadioSettings(
                channel_width=request.channel_width,
                tx_power_dbm=request.tx_power_dbm,
                pmf_mode=request.pmf_mode,
                wmm_enabled=request.wmm_enabled,
                beacon_interval=request.beacon_interval,
                dtim_period=request.dtim_period,
                ap_max_inactivity=request.ap_max_inactivity,
                rts_threshold=request.rts_threshold,
                fragm_threshold=request.fragm_threshold,
                disable_legacy_rates=request.disable_legacy_rates,
            ),
        )
    )

    if not success:
        get_module_logger(__name__).error(
            f"WiFi config update failed [{failure_kind}]: {message}"
        )
        if failure_kind == "ratelimit":
            raise HTTPRateLimitError(detail=message)
        if failure_kind == "infra":
            raise HTTPInternalError(detail=message)
        raise HTTPValidationError(detail=message)

    from ...infrastructure.system.lbu_debounce import schedule_lbu_commit_debounced

    schedule_lbu_commit_debounced("wifi config change")

    _spawn_bg(wifi_config_manager.restart_hostapd_safe(), "hostapd_restart_safe")

    get_module_logger(__name__).info(
        f"WiFi config saved by {current_user.username}, restart scheduled"
    )
    effective = new_config.to_dict() if new_config else {}
    return standard_response(
        message=_("WiFi configuration saved. Restarting network..."),
        ssid=request.ssid,
        channel=effective.get("channel", channel or 6),
        band=effective.get("band"),
        channel_width=effective.get("effective_channel_width"),
        channel_width_note=effective.get("channel_width_note"),
        restart_pending=True,
        warning="WiFi clients will be disconnected momentarily.",
    )


@wifi_router.get(
    "/wifi/status",
    response_model=WiFiStatusResponse,
    responses=ADMIN_RESPONSES
    | {
        503: {
            "model": ErrorEnvelope,
            "description": "WiFi manager still initializing (lifespan phase 3.5).",
        }
    },
    status_code=status.HTTP_200_OK,
    summary="Get WiFi AP status",
)
@crud_endpoint("WiFi status", "get", audit_log=False)
async def get_wifi_status(current_user: User = Depends(require_roles(["admin"]))):
    if not wifi_config_manager.is_ready:
        raise HTTPServiceUnavailableError(
            detail=_("WiFi configuration manager is still initializing."),
            headers={"Retry-After": "2"},
        )

    status = await wifi_config_manager.get_wifi_status()

    return standard_response(status=status)


@wifi_router.get(
    "/wifi/stations",
    response_model=WiFiStationsResponse,
    responses=ADMIN_RESPONSES
    | {
        503: {
            "model": ErrorEnvelope,
            "description": "WiFi manager still initializing (lifespan phase 3.5).",
        }
    },
    status_code=status.HTTP_200_OK,
    summary="List connected WiFi stations",
)
@crud_endpoint("WiFi stations", "get", audit_log=False)
async def get_wifi_stations(current_user: User = Depends(require_roles(["admin"]))):
    if not wifi_config_manager.is_ready:
        raise HTTPServiceUnavailableError(
            detail=_("WiFi configuration manager is still initializing."),
            headers={"Retry-After": "2"},
        )

    stations = await wifi_config_manager.get_connected_stations()

    return standard_response(stations=stations, count=len(stations))


@wifi_router.get(
    "/debug/wifi-popup-state",
    responses=ADMIN_RESPONSES | {200: {"model": WifiPopupDiagnosticsResponse}},
    status_code=status.HTTP_200_OK,
    summary="Diagnostic: dump every input the WiFi-popup auto-launch checks",
)
@crud_endpoint("WiFi popup debug", "get", audit_log=False)
async def debug_wifi_popup_state(
    current_user: User = Depends(require_roles(["admin"])),
):
    config_obj = None
    config_err: str | None = None
    try:
        config_obj = await wifi_config_manager.get_current_config()
    except Exception as e:  # noqa: BLE001
        config_err = f"{type(e).__name__}: {e}"

    hostapd_path = wifi_config_manager.hostapd_config_path
    hostapd_exists = False
    hostapd_size = None
    hostapd_mode = None
    try:
        hostapd_exists = Path(str(hostapd_path)).exists()
        if hostapd_exists:
            stat = Path(str(hostapd_path)).stat()
            hostapd_size = stat.st_size
            hostapd_mode = oct(stat.st_mode & 0o777)
    except Exception as e:  # noqa: BLE001
        config_err = (config_err or "") + f" | stat: {type(e).__name__}: {e}"

    redis_metadata = None
    redis_err: str | None = None
    try:
        redis_metadata = await db.get(wifi_config_manager.config_metadata_key)
    except Exception as e:  # noqa: BLE001
        redis_err = f"{type(e).__name__}: {e}"

    status_payload = None
    status_err: str | None = None
    try:
        if wifi_config_manager.is_ready:
            status_payload = await wifi_config_manager.get_wifi_status()
    except Exception as e:  # noqa: BLE001
        status_err = f"{type(e).__name__}: {e}"

    config_response_preview = (
        {"configured": False, "message": _("WiFi not configured yet")}
        if config_obj is None
        else {
            "configured": config_obj.modified_by is not None,
            "config": config_obj.to_dict(),
        }
    )

    return {
        "wifi_config_endpoint_would_return": config_response_preview,
        "raw_current_config": (
            config_obj.to_dict() if config_obj is not None else None
        ),
        "current_config_error": config_err,
        "manager_is_ready": wifi_config_manager.is_ready,
        "hostapd_conf_path": str(hostapd_path),
        "hostapd_conf_exists": hostapd_exists,
        "hostapd_conf_size_bytes": hostapd_size,
        "hostapd_conf_mode": hostapd_mode,
        "redis_metadata_key": wifi_config_manager.config_metadata_key,
        "redis_metadata_value": redis_metadata,
        "redis_metadata_error": redis_err,
        "wifi_status": status_payload,
        "wifi_status_error": status_err,
    }


@wifi_router.post(
    "/wifi/generate-credentials",
    response_model=GenerateWiFiCredentialsResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_201_CREATED,
    summary="Generate random WiFi SSID and password",
)
async def generate_wifi_credentials(
    request: Request,
    current_user: User = Depends(get_current_user_from_request),
):
    from ...infrastructure.logging.audit_logger import audit_logger

    csrf_header = request.headers.get("x-csrf-token") or ""
    get_module_logger(__name__).info(
        "wifi.generate_credentials entered: user=%s roles=%s csrf_prefix=%s",
        current_user.username,
        current_user.roles,
        (csrf_header[:8] + "...") if csrf_header else "<missing>",
    )

    ssid, password = wifi_config_manager.generate_random_credentials()
    await audit_logger.log_security_event(
        event_type="wifi_password_generated",
        username=current_user.username,
        details={"ssid": ssid, "method": "random"},
        severity="high",
    )
    return JSONResponse(
        content={"ssid": ssid, "password": password},
        headers=_NO_CACHE_HEADERS,
    )


@wifi_router.get(
    "/wifi/qr-code",
    response_model=WiFiQRCodeResponse,
    responses=ADMIN_RESPONSES | {404: {"description": "WiFi not configured"}},
    status_code=status.HTTP_200_OK,
    summary="Generate QR code for the current WiFi network",
)
async def get_wifi_qr_code(
    response: Response,
    current_user: User = Depends(require_roles(["admin"])),
):
    response.headers.update(_NO_CACHE_HEADERS)
    password = await wifi_config_manager.get_password_for_qr()
    if not password:
        raise HTTPNotFoundError(
            detail=_("WiFi not configured or password not available"),
        )

    current_config = await wifi_config_manager.get_current_config()
    if not current_config:
        raise HTTPNotFoundError(detail=_("WiFi not configured"))

    ssid = current_config.ssid

    qr_image = connection_profiles.wifi_qr_png_data_url(
        ssid, password, current_config.hidden
    )

    return WiFiQRCodeResponse(
        qr_image=qr_image,
        ssid=ssid,
        password=None,
        security_mode=current_config.security_mode,
        hidden=current_config.hidden,
    )


@wifi_router.get(
    "/wifi/password",
    response_model=WiFiPasswordResponse,
    responses=ADMIN_RESPONSES | {404: {"description": "WiFi not configured"}},
    summary="Get current WiFi password",
)
async def get_wifi_password(
    response: Response,
    current_user: User = Depends(require_roles(["admin"])),
):
    from ...infrastructure.logging.audit_logger import audit_logger

    response.headers.update(_NO_CACHE_HEADERS)
    password = await wifi_config_manager.get_password_for_qr()
    if not password:
        raise HTTPNotFoundError(
            detail=_("WiFi not configured or password not available"),
        )

    await audit_logger.log_security_event(
        event_type="wifi_password_retrieved",
        username=current_user.username,
        details={"method": "reveal_button"},
        severity="high",
    )

    return WiFiPasswordResponse(password=password)


@wifi_router.get(
    "/wifi/client-link",
    response_model=WiFiClientLinkResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Is this admin session riding the router's own WiFi?",
)
async def get_wifi_client_link(
    request: Request,
    response: Response,
    current_user: User = Depends(require_roles(["admin"])),
):
    response.headers.update(_NO_CACHE_HEADERS)
    client_ip = get_client_ip(request)

    match: dict | None = None
    if wifi_config_manager.is_ready:
        try:
            for station in await wifi_config_manager.get_connected_stations():
                if station.get("ip_address") == client_ip and station.get(
                    "is_online", True
                ):
                    match = station
                    break
        except Exception as exc:  # noqa: BLE001
            get_module_logger(__name__).debug(
                f"client-link: station lookup failed, answering wired: {exc}"
            )

    return WiFiClientLinkResponse(
        client_ip=client_ip,
        via_wifi=match is not None,
        mac=(match or {}).get("mac"),
        hostname=(match or {}).get("hostname"),
    )


async def _admin_device_identity(username: str, client_ip: str) -> dict | None:
    from ...auth.services import admin_wifi_device
    from ...registration.mdm_profile import scep_payload
    from ...routes.provisioning import apple_scep_endpoint
    from ...routes.scep import create_scep_challenge

    try:
        reservation_serial = await admin_wifi_device.reservation_serial_for(client_ip)
        if reservation_serial is None:
            return None
        scep_url, thumbprint = await apple_scep_endpoint()
        challenge = await create_scep_challenge(
            username,
            purpose="admin_wifi_device",
            reservation_serial=reservation_serial,
            validity_seconds=admin_wifi_device.challenge_validity_seconds(),
        )
        return scep_payload(
            username,
            scep_url,
            challenge.challenge_password,
            thumbprint,
            identifier=f"pl.gadnet.admin-device.{challenge.challenge_id}",
            display_name="GADNET administrator device certificate",
        )
    except Exception as err:  # noqa: BLE001
        get_module_logger(__name__).warning(
            f"WiFi profile without device certificate: {err}"
        )
        return None


@wifi_router.post(
    "/wifi/connection-profile",
    response_model=WiFiConnectionProfileResponse,
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Render an OS auto-join profile for the WiFi settings about to be saved",
)
async def create_wifi_connection_profile(
    request: WiFiConnectionProfileRequest,
    response: Response,
    http_request: Request,
    current_user: User = Depends(require_roles(["admin"])),
):
    from ...infrastructure.logging.audit_logger import audit_logger

    response.headers.update(_NO_CACHE_HEADERS)

    device_identity = None
    if request.platform == connection_profiles.PLATFORM_APPLE:
        device_identity = await _admin_device_identity(
            current_user.username, get_client_ip(http_request)
        )
    profile = connection_profiles.build_connection_profile(
        platform=request.platform,
        ssid=request.ssid,
        password=request.password,
        security_mode=WiFiSecurityMode(request.security_mode),
        hidden=request.hidden,
        device_identity=device_identity,
    )

    await audit_logger.log_security_event(
        event_type="wifi_profile_downloaded",
        username=current_user.username,
        details={
            "ssid": request.ssid,
            "platform": request.platform,
            "security_mode": request.security_mode,
            "device_identity": device_identity is not None,
        },
        severity="high",
    )

    recognize_url = None
    if device_identity is not None:
        from ...auth.services.admin_wifi_device import recognize_url as _url

        recognize_url = _url()
    return WiFiConnectionProfileResponse(
        platform=profile.platform,
        filename=profile.filename,
        content_type=profile.content_type,
        content=profile.content,
        device_recognize_url=recognize_url,
    )
