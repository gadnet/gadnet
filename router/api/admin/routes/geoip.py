#!/usr/bin/env python3

import asyncio
import csv
import os
import shutil
import tempfile
from dataclasses import replace
from typing import Annotated, BinaryIO, Literal

from fastapi import APIRouter, Depends, File, UploadFile, status
from pydantic import BaseModel, Field, SecretStr

from api.admin.models.responses import GeoblockStatusResponse, GeoblockUploadResponse
from api.core.responses import APIResponse

from ...auth import User, require_admin, require_roles
from ...auth.dependencies import verify_csrf_token_state_changing
from ...core.exceptions import (
    HTTPBadGatewayError,
    HTTPInternalError,
    HTTPValidationError,
    SecurityError,
)
from ...infrastructure.errors import ADMIN_RESPONSES, WRITE_RESPONSES
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.security.url_validator import make_hardened_aiohttp_connector
from ...network.geoip_service import GEOIP_DB_PATH, geoip_service
from ...network.geoip_updates import (
    DEFAULT_INTERVAL_HOURS,
    DownloadError,
    UpdateSettings,
    download_database,
    forget_settings,
    load_settings,
    save_settings,
    settings_status,
    update_lock,
)
from ..models.responses import GeoIPStatusResponse
from ._common import crud_endpoint, standard_response

_logger = get_module_logger(__name__)

from api.core.config import _get_system_value
from api.i18n import _

MAX_UPLOAD_SIZE = _get_system_value("GEOIP_MAX_UPLOAD_SIZE_MB", 10, int) * 1024 * 1024
MMDB_METADATA_MARKER = b"\xab\xcd\xefMaxMind.com"

geoip_router = APIRouter(
    tags=["GeoIP"],
    dependencies=[Depends(verify_csrf_token_state_changing), Depends(require_admin)],
)


class DownloadRequest(BaseModel):
    account_id: str = Field(..., pattern=r"^[0-9]{1,20}$")
    license_key: str = Field(..., min_length=1, max_length=256, repr=False)


class UpdateSettingsRequest(BaseModel):
    interval_hours: Literal[6, 12, 24] = DEFAULT_INTERVAL_HOURS
    account_id: str | None = Field(default=None, pattern=r"^[0-9]{1,20}$")
    license_key: SecretStr | None = None


@geoip_router.get(
    "/geoip/updates",
    response_model=GeoIPStatusResponse,
    responses=ADMIN_RESPONSES,
    summary="Get GeoIP automatic update settings",
)
async def get_geoip_updates(
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        settings = await asyncio.to_thread(load_settings)
    except (OSError, SecurityError, TypeError, ValueError):
        raise HTTPInternalError(detail=_("GeoIP update settings unavailable")) from None
    return standard_response(data=settings_status(settings))


@geoip_router.put(
    "/geoip/updates",
    response_model=GeoIPStatusResponse,
    responses=WRITE_RESPONSES,
    summary="Save encrypted MaxMind credentials or change the check interval",
)
@crud_endpoint("GeoIP automatic updates", "update")
async def save_geoip_updates(
    body: UpdateSettingsRequest,
    current_user: User = Depends(require_roles(["admin"])),
):
    key = body.license_key.get_secret_value() if body.license_key is not None else None
    if (key is None) != (body.account_id is None) or (
        key is not None
        and (
            not key.isascii()
            or not 1 <= len(key) <= 256
            or not key.isprintable()
            or any(c.isspace() for c in key)
        )
    ):
        raise HTTPValidationError(
            detail=_("Enter a valid MaxMind account ID and license key")
        )
    try:
        async with update_lock:
            if key is not None and body.account_id is not None:
                settings = UpdateSettings(body.account_id, key, body.interval_hours)
            else:
                saved = await asyncio.to_thread(load_settings)
                if saved is None:
                    raise HTTPValidationError(
                        detail=_("Enter your MaxMind account ID and license key")
                    )
                settings = replace(saved, interval_hours=body.interval_hours)
            await asyncio.to_thread(save_settings, settings)
    except (OSError, SecurityError, TypeError, ValueError):
        raise HTTPInternalError(
            detail=_("Could not securely save GeoIP update settings")
        ) from None
    return standard_response(data=settings_status(settings))


@geoip_router.delete(
    "/geoip/updates",
    response_model=GeoIPStatusResponse,
    responses=WRITE_RESPONSES,
    summary="Disable GeoIP automatic updates and remove the saved key",
)
@crud_endpoint("GeoIP automatic updates", "delete")
async def delete_geoip_updates(
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        async with update_lock:
            await asyncio.to_thread(forget_settings)
    except OSError:
        raise HTTPInternalError(
            detail=_("Could not remove saved MaxMind credentials")
        ) from None
    return standard_response(data=settings_status(None))


@geoip_router.get(
    "/geoip/status",
    response_model=GeoIPStatusResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Return current GeoIP database status",
)
@crud_endpoint("GeoIP status", "get", audit_log=False)
async def get_geoip_status(
    current_user: User = Depends(require_roles(["admin"])),
):
    return standard_response(data=geoip_service.get_status())


@geoip_router.post(
    "/geoip/download",
    response_model=GeoIPStatusResponse,
    responses=WRITE_RESPONSES | {502: {"description": "MaxMind upstream failure"}},
    status_code=status.HTTP_201_CREATED,
    summary="Download GeoLite2-Country database from MaxMind",
)
@crud_endpoint("GeoIP database", "download")
async def download_geoip(
    body: DownloadRequest,
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        async with update_lock:
            await download_database(
                body.account_id,
                body.license_key,
                GEOIP_DB_PATH,
                MAX_UPLOAD_SIZE,
                connector=make_hardened_aiohttp_connector,
            )
            await geoip_service.reinitialize()
    except DownloadError as error:
        if error.status in (401, 403):
            raise HTTPValidationError(
                detail=_(
                    "Check the MaxMind account ID, license key and database download permissions"
                ),
            ) from None
        raise HTTPBadGatewayError(detail=_("GeoIP database download failed")) from None
    except Exception as error:
        _logger.error("GeoIP download failed (%s)", type(error).__name__)
        raise HTTPInternalError(detail=_("GeoIP download failed")) from None
    return standard_response(
        data=geoip_service.get_status(),
        message=_("GeoIP database downloaded successfully"),
    )


@geoip_router.post(
    "/geoip/upload",
    response_model=GeoIPStatusResponse,
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Upload a .mmdb file directly",
)
@crud_endpoint("GeoIP database", "upload")
async def upload_geoip(
    file: UploadFile = File(...),
    current_user: User = Depends(require_roles(["admin"])),
):
    if not file.filename or not file.filename.endswith(".mmdb"):
        raise HTTPValidationError(detail=_("File must have .mmdb extension"))

    data = await file.read()

    if len(data) > MAX_UPLOAD_SIZE:
        raise HTTPValidationError(detail=_("File exceeds 10 MB limit"))

    if MMDB_METADATA_MARKER not in data:
        raise HTTPValidationError(
            detail=_("Invalid mmdb file — MaxMind metadata marker not found"),
        )

    async with update_lock:
        GEOIP_DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        tmp_fd, tmp_path = tempfile.mkstemp(
            suffix=".mmdb", dir=str(GEOIP_DB_PATH.parent)
        )
        try:
            os.write(tmp_fd, data)
            os.close(tmp_fd)
            tmp_fd = -1
            os.replace(tmp_path, str(GEOIP_DB_PATH))
        except Exception:
            if tmp_fd >= 0:
                os.close(tmp_fd)
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
            raise

        await geoip_service.reinitialize()
    _logger.info(f"GeoIP database uploaded by {current_user.username}")

    return standard_response(
        data=geoip_service.get_status(),
        message=_("GeoIP database uploaded successfully"),
    )


@geoip_router.delete(
    "/geoip/database",
    response_model=GeoIPStatusResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Remove the current GeoIP database",
)
@crud_endpoint("GeoIP database", "delete")
async def delete_geoip(
    current_user: User = Depends(require_roles(["admin"])),
):
    async with update_lock:
        GEOIP_DB_PATH.unlink(missing_ok=True)
        await geoip_service.reinitialize()
    _logger.info(f"GeoIP database removed by {current_user.username}")

    return standard_response(
        data=geoip_service.get_status(),
        message=_("GeoIP database removed"),
    )


class GeoBlockConfigRequest(BaseModel):
    enabled: bool = Field(default=False)
    countries: list[str] = Field(default_factory=list, max_length=250)
    direction: str = Field(default="both", pattern=r"^(dst|src|both)$")
    country_directions: dict[
        Annotated[str, Field(pattern=r"^[A-Z]{2}$")],
        Literal["dst", "src", "both", "none"],
    ] = Field(default_factory=dict, max_length=250)


async def _geoblock_status(applied: dict | None = None) -> dict:
    from ...core.config import get_config
    from ...network.geoblock_manager import (
        _normalize_countries,
        country_directions,
        geoblock_manager,
    )

    net = get_config().network
    csv_available = geoblock_manager.csvs_available()
    csv_modified_at = None
    if csv_available:
        for setting in _GEOBLOCK_CSV_MEMBERS.values():
            try:
                modified_at = os.path.getmtime(getattr(net, setting))
            except OSError:
                continue
            csv_modified_at = max(csv_modified_at or modified_at, modified_at)
    status_data = {
        "enabled": net.GEOBLOCK_ENABLED,
        "countries": _normalize_countries(net.GEOBLOCK_COUNTRIES),
        "direction": net.GEOBLOCK_DIRECTION,
        "country_directions": country_directions(),
        "csv_available": csv_available,
        "csv_modified_at": csv_modified_at,
        "firewall": await geoblock_manager.firewall_status(),
    }
    last_apply = applied if applied is not None else geoblock_manager.last_apply
    if last_apply is not None:
        status_data["last_apply"] = last_apply
    return status_data


def _require_geoblock_applied(data: dict) -> None:
    if (
        data.get("last_apply", {}).get("error")
        or not data["firewall"]["available"]
        or not data["firewall"]["matches_config"]
    ):
        raise HTTPInternalError(
            detail=_(
                "Settings were saved, but the firewall change could not be confirmed. Check the firewall status and retry."
            )
        )


@geoip_router.get(
    "/geoblock/status",
    responses=ADMIN_RESPONSES | {200: {"model": APIResponse[GeoblockStatusResponse]}},
    status_code=status.HTTP_200_OK,
    summary="Return current geo-blocking configuration and status",
)
@crud_endpoint("Geo-block status", "get", audit_log=False)
async def get_geoblock_status(
    current_user: User = Depends(require_roles(["admin"])),
):
    from ...network.geoblock_manager import geoblock_manager

    async with geoblock_manager.configuration_lock:
        return standard_response(data=await _geoblock_status())


@geoip_router.put(
    "/geoblock/config",
    responses=WRITE_RESPONSES | {200: {"model": APIResponse[GeoblockStatusResponse]}},
    status_code=status.HTTP_200_OK,
    summary="Update country geo-blocking configuration and apply it live",
)
@crud_endpoint("Geo-block configuration", "update")
async def update_geoblock_config(
    body: GeoBlockConfigRequest,
    current_user: User = Depends(require_roles(["admin"])),
):
    from ...core.admin_state import is_admin_configured
    from ...core.config import _set_system_values, get_config
    from ...network.geoblock_manager import _normalize_countries, geoblock_manager

    countries = _normalize_countries(",".join(body.countries))
    countries_csv = ",".join(countries)
    if set(body.country_directions) - set(countries):
        raise HTTPValidationError(
            detail=_("Direction overrides must refer to selected countries")
        )
    overrides = ",".join(
        f"{code}:{direction}"
        for code, direction in sorted(body.country_directions.items())
    )

    async with geoblock_manager.configuration_lock:
        _set_system_values(
            {
                "GEOBLOCK_ENABLED": "true" if body.enabled else "false",
                "GEOBLOCK_COUNTRIES": countries_csv,
                "GEOBLOCK_DIRECTION": body.direction,
                "GEOBLOCK_COUNTRY_DIRECTIONS": overrides,
            }
        )
        net = get_config().network
        net.GEOBLOCK_ENABLED = body.enabled
        net.GEOBLOCK_COUNTRIES = countries_csv
        net.GEOBLOCK_DIRECTION = body.direction

        admin_configured = await is_admin_configured()
        applied = await geoblock_manager.apply_geoblock(
            admin_configured=admin_configured
        )
        status_data = await _geoblock_status(applied=applied)
        _require_geoblock_applied(status_data)

    _logger.info(
        "Geo-block config updated by %s: enabled=%s countries=%s",
        current_user.username,
        body.enabled,
        countries_csv or "-",
    )
    return standard_response(
        data=status_data,
        message=_("Geo-block configuration applied"),
    )


_GEOBLOCK_CSV_MEMBERS = {
    "GeoLite2-Country-Blocks-IPv4.csv": "GEOBLOCK_BLOCKS_V4_CSV_PATH",
    "GeoLite2-Country-Blocks-IPv6.csv": "GEOBLOCK_BLOCKS_V6_CSV_PATH",
    "GeoLite2-Country-Locations-en.csv": "GEOBLOCK_LOCATIONS_CSV_PATH",
}

MAX_GEOBLOCK_CSV_UPLOAD_SIZE = (
    _get_system_value("GEOBLOCK_CSV_MAX_UPLOAD_SIZE_MB", 80, int) * 1024 * 1024
)

MAX_GEOBLOCK_CSV_MEMBER_DECOMPRESSED = (
    _get_system_value("GEOBLOCK_CSV_MAX_MEMBER_MB", 400, int) * 1024 * 1024
)
MAX_GEOBLOCK_CSV_TOTAL_DECOMPRESSED = (
    _get_system_value("GEOBLOCK_CSV_MAX_TOTAL_MB", 800, int) * 1024 * 1024
)


@geoip_router.post(
    "/geoblock/database/upload",
    responses=WRITE_RESPONSES | {200: {"model": APIResponse[GeoblockUploadResponse]}},
    status_code=status.HTTP_200_OK,
    summary="Upload the MaxMind GeoLite2-Country-CSV archive for geo-blocking",
)
@crud_endpoint("Geo-block CSV database", "upload")
async def upload_geoblock_csv(
    file: UploadFile = File(...),
    current_user: User = Depends(require_roles(["admin"])),
):
    import zipfile

    from ...core.config import get_config
    from ...network.geoblock_manager import geoblock_manager

    if not file.filename or not file.filename.lower().endswith(".zip"):
        raise HTTPValidationError(detail=_("File must be a .zip archive"))

    net = get_config().network
    targets = {name: getattr(net, attr) for name, attr in _GEOBLOCK_CSV_MEMBERS.items()}

    async def install_archive() -> tuple[list[str], dict]:
        async with geoblock_manager.configuration_lock:
            async with geoblock_manager.operation_lock:
                written = await asyncio.to_thread(
                    _extract_geoblock_csvs, file.file, targets
                )
                if written:
                    geoblock_manager.invalidate_cache()
            if not written:
                raise HTTPValidationError(
                    detail=_(
                        "Archive did not contain the expected GeoLite2-Country CSV files"
                    )
                )
            from ...core.admin_state import is_admin_configured

            applied = await geoblock_manager.apply_geoblock(
                admin_configured=await is_admin_configured()
            )
            status_data = await _geoblock_status(applied)
            _require_geoblock_applied(status_data)
            return written, status_data

    install = asyncio.create_task(install_archive())
    try:
        written, status_data = await asyncio.shield(install)
    except asyncio.CancelledError:
        await asyncio.gather(install, return_exceptions=True)
        raise
    except zipfile.BadZipFile as e:
        raise HTTPValidationError(detail=_("Invalid .zip archive")) from e

    _logger.info(
        "Geo-block CSV uploaded by %s: %s", current_user.username, ",".join(written)
    )
    return standard_response(
        data={**status_data, "loaded_files": written},
        message=_("Geo-block CSV database uploaded"),
    )


def _extract_geoblock_csvs(
    archive: str | BinaryIO, targets: dict[str, str]
) -> list[str]:
    import zipfile

    if not isinstance(archive, str):
        size = archive.seek(0, os.SEEK_END)
        if size > MAX_GEOBLOCK_CSV_UPLOAD_SIZE:
            raise HTTPValidationError(
                detail=_("File exceeds the CSV upload size limit")
            )
        archive.seek(0)
    staged: dict[str, tuple[str, str]] = {}
    backups: dict[str, str | None] = {}
    replaced: list[str] = []
    extracted_total = 0
    try:
        with zipfile.ZipFile(archive) as zf:
            by_base = {os.path.basename(zi.filename): zi for zi in zf.infolist()}
            if not set(targets).intersection(by_base):
                return []
            if set(targets) - set(by_base):
                raise HTTPValidationError(
                    detail=_(
                        "The archive must contain all three GeoLite2-Country CSV files"
                    )
                )
            for member_name, dest in targets.items():
                zi = by_base[member_name]
                if zi.file_size > MAX_GEOBLOCK_CSV_MEMBER_DECOMPRESSED:
                    raise HTTPValidationError(
                        detail=_("A file inside the archive is too large")
                    )
                dst_dir = os.path.dirname(dest) or "."
                os.makedirs(dst_dir, exist_ok=True)
                mfd, mtmp = tempfile.mkstemp(suffix=".csv", dir=dst_dir)
                staged[member_name] = (mtmp, dest)
                extracted = 0
                with os.fdopen(mfd, "wb") as out, zf.open(zi) as src:
                    while chunk := src.read(1 << 16):
                        extracted += len(chunk)
                        extracted_total += len(chunk)
                        if extracted_total > MAX_GEOBLOCK_CSV_TOTAL_DECOMPRESSED:
                            raise HTTPValidationError(
                                detail=_("The extracted archive is too large")
                            )
                        if extracted > MAX_GEOBLOCK_CSV_MEMBER_DECOMPRESSED:
                            raise HTTPValidationError(
                                detail=_("A file inside the archive is too large")
                            )
                        out.write(chunk)
                with open(mtmp, newline="", encoding="utf-8") as fh:
                    columns = csv.DictReader(fh).fieldnames or []
                required = (
                    {"geoname_id", "country_iso_code"}
                    if "Locations" in member_name
                    else {"network", "geoname_id"}
                )
                if not required.issubset(columns):
                    raise HTTPValidationError(
                        detail=_("Invalid GeoLite2-Country CSV columns")
                    )

        for _member, (_tmp, dest) in staged.items():
            if os.path.exists(dest):
                fd, backup = tempfile.mkstemp(
                    suffix=".csv.bak", dir=os.path.dirname(dest) or "."
                )
                os.close(fd)
                backups[dest] = backup
                shutil.copyfile(dest, backup)
            else:
                backups[dest] = None
        for _member, (tmp, dest) in staged.items():
            os.replace(tmp, dest)
            replaced.append(dest)
        return list(staged)
    except BaseException:
        for dest in reversed(replaced):
            backup = backups[dest]
            if backup:
                os.replace(backup, dest)
            else:
                os.unlink(dest)
        raise
    finally:
        for path in [tmp for tmp, _dest in staged.values()] + [
            b for b in backups.values() if b
        ]:
            if os.path.exists(path):
                os.unlink(path)
